"""Which published keys are usable, and what the key cache decides. No server, no clock."""

from __future__ import annotations

import unittest
from typing import Any

from chabi import KeysUnavailableError
from chabi.jwks import ALGORITHMS, MIN_REFETCH, CacheState, Lookup, decodes, usable_keys

from tests.keys import rsa_key


def jwk(kid: str | None = "k1", bits: int = 2048, **members: Any) -> dict[str, Any]:
    """The shared public key of this size, published under ``kid`` with ``members``."""
    _, key = rsa_key(bits)
    if kid is not None:
        key["kid"] = kid
    key.update(members)
    return key


def kept(kid: str, alg: str) -> dict[str, Any]:
    """What the cache should hold for the shared key published under this pair."""
    _, key = rsa_key(2048)
    return {"kty": "RSA", "kid": kid, "n": key["n"], "e": key["e"], "alg": alg}


def document(*keys: dict[str, Any]) -> dict[str, Any]:
    return {"keys": list(keys)}


class JwksTest(unittest.TestCase):
    def test_unusable_keys_are_left_out_of_the_key_set(self) -> None:
        good = jwk("good", use="sig", alg="RS256")
        keys = usable_keys(
            document(
                good,
                jwk("ec", kty="EC"),
                jwk("oct", kty="oct"),
                jwk("enc", use="enc"),
                jwk("short", bits=1024),
                jwk(None),
                jwk("", alg="RS256"),
                jwk("pss", alg="PS256"),
                jwk("bad-n", n="not base64url!"),
            )
        )
        self.assertEqual(len(keys), 1)
        self.assertIsNotNone(keys.find("good", "RS256"))
        for kid in ("ec", "oct", "enc", "short", "", "pss", "bad-n"):
            for alg in ALGORITHMS:
                self.assertIsNone(keys.find(kid, alg), kid)

        # Each of these alone is refused too, so the count above is not luck.
        for bad in (
            jwk("x", n=5),
            jwk("x", n=""),
            jwk("x", n=good["n"] + "="),
            jwk("x", e="!"),
            jwk("x", e=""),
            jwk("x", e="AQ"),  # 1
            jwk("x", e="BA"),  # 4, even
            jwk("x", e="AQABAAE"),  # five bytes
            jwk("x", use=7),
            jwk("x", alg=7),
            jwk("x", alg="none"),
            jwk("x", alg="HS256"),
            jwk(7),  # type: ignore[arg-type]
            "a string",
            None,
            ["kty", "RSA"],
        ):
            self.assertEqual(len(usable_keys({"keys": [bad]})), 0, repr(bad)[:40])

        for not_a_key_set in (None, {}, {"keys": "x"}, {"keys": {"k1": good}}, [good], "keys", 7):
            self.assertEqual(len(usable_keys(not_a_key_set)), 0)

        # A key carries only its public members out of the set.
        found = usable_keys(document(jwk("good", alg="RS256", d="private", x5c=["cert"]))).find(
            "good", "RS256"
        )
        assert found is not None
        self.assertEqual(sorted(found), ["alg", "e", "kid", "kty", "n"])

    def test_a_key_verifies_only_the_algorithm_it_is_published_for(self) -> None:
        keys = usable_keys(
            document(jwk("a", alg="RS256"), jwk("b", alg="RS512"), jwk("c"))
        )
        self.assertEqual(len(keys), 3)
        a = keys.find("a", "RS256")
        assert a is not None
        self.assertEqual((a["kid"], a["alg"]), ("a", "RS256"))
        self.assertIsNone(keys.find("a", "RS512"))
        self.assertIsNone(keys.find("a", "RS384"))
        self.assertIsNone(keys.find("b", "RS256"))
        self.assertIsNotNone(keys.find("b", "RS512"))
        for alg in ALGORITHMS:
            c = keys.find("c", alg)
            assert c is not None
            self.assertEqual(c["kid"], "c")
            self.assertNotIn("alg", c)
        # A key without "alg" is still an RSA key: it is not offered for other algorithms.
        for alg in ("none", "HS256", "PS256", "ES256", ""):
            self.assertIsNone(keys.find("c", alg), alg)

        # One key ID published twice: the exact pair wins over the key without "alg".
        both = usable_keys(document(jwk("d"), jwk("d", alg="RS384", use="sig")))
        self.assertEqual(len(both), 2)
        exact = both.find("d", "RS384")
        loose = both.find("d", "RS256")
        assert exact is not None and loose is not None
        self.assertEqual(exact.get("alg"), "RS384")
        self.assertNotIn("alg", loose)

    def test_made_up_key_ids_cannot_hammer_the_jwks_endpoint(self) -> None:
        self.assertEqual(MIN_REFETCH, 30.0)
        state = CacheState(300.0)
        state.fetched(document(jwk("k1", alg="RS256")), 0.0)

        def ask(kid: str, now: float) -> bool:
            found = state.lookup(kid, "RS256", now)
            self.assertIsNone(found.key)
            self.assertFalse(found.known)
            if found.start_fetch:
                state.failed(now)
            return found.start_fetch

        # The fetch at 0 was the one for this half minute.
        started = sum(ask(f"made-up-{i}", i * 0.299) for i in range(101))
        self.assertEqual(started, 0)
        self.assertTrue(ask("made-up", 30.0))
        self.assertEqual(sum(ask(f"again-{i}", 30.0 + i * 0.299) for i in range(101)), 0)
        self.assertTrue(ask("made-up", 60.0))
        # A fetch that succeeds counts the same as one that fails.
        state.fetched(document(jwk("k1", alg="RS256")), 60.0)
        self.assertEqual(sum(state.lookup(f"x{i}", "RS256", 89.9).start_fetch for i in range(100)), 0)
        self.assertTrue(state.lookup("x", "RS256", 90.0).start_fetch)
        # The known key was never disturbed.
        self.assertIsNotNone(state.lookup("k1", "RS256", 90.0).key)

    def test_a_fresh_key_needs_no_fetch(self) -> None:
        state = CacheState(300.0)
        state.fetched(document(jwk("k1", alg="RS256")), 1000.0)
        for now in (1000.0, 1150.0, 1299.9):
            found = state.lookup("k1", "RS256", now)
            assert found.key is not None
            self.assertEqual(found.key["kid"], "k1")
            self.assertEqual((found.known, found.start_fetch, found.fetching), (True, False, False))
        self.assertTrue(state.has_keys)

    def test_a_stale_key_is_still_returned_and_asks_for_a_fetch(self) -> None:
        state = CacheState(300.0)
        state.fetched(document(jwk("k1", alg="RS256")), 1000.0)
        found = state.lookup("k1", "RS256", 1300.0)
        assert found.key is not None
        self.assertEqual(found.key["kid"], "k1")
        self.assertEqual((found.known, found.start_fetch, found.fetching), (True, True, True))

        # The fetch fails: the key stays, and the next try waits for the floor.
        state.failed(1300.0)
        self.assertTrue(state.has_keys)
        again = state.lookup("k1", "RS256", 1310.0)
        self.assertIsNotNone(again.key)
        self.assertEqual((again.known, again.start_fetch, again.fetching), (True, False, False))
        late = state.lookup("k1", "RS256", 1330.0)
        self.assertIsNotNone(late.key)
        self.assertTrue(late.start_fetch)

        # The fetch succeeds with a rotated set: the old key is gone, the new one is fresh.
        state.fetched(document(jwk("k2", alg="RS256")), 1331.0)
        self.assertEqual(state.lookup("k2", "RS256", 1332.0), Lookup(kept("k2", "RS256"), True, False, False))
        gone = state.lookup("k1", "RS256", 1332.0)
        self.assertIsNone(gone.key)
        self.assertFalse(gone.known)

    def test_only_one_fetch_is_marked_running(self) -> None:
        state = CacheState(300.0)
        first = state.lookup("k1", "RS256", 0.0)
        self.assertEqual(first, Lookup(None, False, True, True))
        for _ in range(10):
            self.assertEqual(state.lookup("k1", "RS256", 0.0), Lookup(None, False, False, True))
            self.assertEqual(state.lookup("other", "RS512", 1000.0), Lookup(None, False, False, True))

        state.fetched(document(jwk("k1", alg="RS256")), 0.5)
        # Stale and known: one caller starts the fetch, the rest see it running.
        stale = [state.lookup("k1", "RS256", 400.0) for _ in range(10)]
        self.assertEqual([s.start_fetch for s in stale], [True] + [False] * 9)
        self.assertTrue(all(s.fetching and s.known and s.key is not None for s in stale))
        # A fresh key reports the running fetch without asking for one.
        state.failed(400.0)
        state.fetched(document(jwk("k1", alg="RS256")), 401.0)
        self.assertTrue(state.lookup("new", "RS256", 431.0).start_fetch)
        self.assertEqual(
            state.lookup("k1", "RS256", 431.0), Lookup(kept("k1", "RS256"), True, False, True)
        )

    def test_no_keys_ignores_the_floor(self) -> None:
        state = CacheState(300.0)
        self.assertFalse(state.has_keys)
        self.assertTrue(state.lookup("k1", "RS256", 0.0).start_fetch)
        state.failed(0.0)
        self.assertFalse(state.has_keys)
        found = state.lookup("k1", "RS256", 1.0)
        self.assertEqual(found, Lookup(None, False, True, True))
        # Still one at a time.
        self.assertFalse(state.lookup("k1", "RS256", 1.0).start_fetch)
        state.failed(1.0)
        self.assertTrue(state.lookup("k1", "RS256", 1.5).start_fetch)

    def test_keys_means_a_fetch_that_worked(self) -> None:
        # "No keys" is "never fetched", as in src/guard: only then is the floor off.
        state = CacheState(300.0)
        self.assertTrue(state.lookup("k1", "RS256", 0.0).start_fetch)
        state.fetched(document(), 0.0)
        self.assertTrue(state.has_keys)
        self.assertEqual(state.lookup("k1", "RS256", 29.9), Lookup(None, False, False, False))
        self.assertEqual(state.lookup("k1", "RS256", 30.0), Lookup(None, False, True, True))

    def test_a_missing_key_is_unknown_only_after_a_fetch_that_worked(self) -> None:
        state = CacheState(300.0)

        def unavailable(kid: str) -> None:
            with self.assertRaises(KeysUnavailableError):
                state.answer(kid, "RS256")

        unavailable("k1")
        state.lookup("k1", "RS256", 0.0)
        state.failed(0.0)
        unavailable("k1")
        state.lookup("k1", "RS256", 1.0)
        state.fetched(document(jwk("k1", alg="RS256")), 1.0)
        self.assertEqual(state.answer("k1", "RS256"), kept("k1", "RS256"))
        self.assertIsNone(state.answer("k2", "RS256"))

        # A fetch that has not ended has said nothing yet, and one that failed never will.
        self.assertTrue(state.lookup("k2", "RS256", 40.0).start_fetch)
        unavailable("k2")
        state.failed(40.0)
        unavailable("k2")
        self.assertEqual(state.answer("k1", "RS256"), kept("k1", "RS256"))
        # Asking again before the floor starts nothing and changes nothing.
        self.assertFalse(state.lookup("k2", "RS256", 69.9).start_fetch)
        unavailable("k2")
        self.assertTrue(state.lookup("k2", "RS256", 70.0).start_fetch)
        state.fetched(document(), 70.0)
        self.assertIsNone(state.answer("k1", "RS256"))

    def test_find_reads_the_cache_and_changes_nothing(self) -> None:
        state = CacheState(300.0)
        self.assertIsNone(state.find("k1", "RS256"))
        state.fetched(document(jwk("k1", alg="RS256")), 0.0)
        # Stale, and past the floor: lookup would mark a fetch, find never does.
        for _ in range(3):
            self.assertEqual(state.find("k1", "RS256"), kept("k1", "RS256"))
            self.assertIsNone(state.find("k1", "RS512"))
            self.assertIsNone(state.find("made-up", "RS256"))
        self.assertEqual(state.lookup("k1", "RS256", 1000.0), Lookup(kept("k1", "RS256"), True, True, True))
        self.assertIsNotNone(state.find("k1", "RS256"))
        self.assertEqual(state.lookup("k1", "RS256", 1000.0), Lookup(kept("k1", "RS256"), True, False, True))

    def test_fresh_is_the_cache_lifetime_after_a_fetch_that_worked(self) -> None:
        state = CacheState(300.0)
        self.assertFalse(state.fresh(0.0))
        state.failed(0.0)
        self.assertFalse(state.fresh(1.0))
        state.fetched(document(jwk("k1", alg="RS256")), 1000.0)
        self.assertTrue(state.fresh(1000.0))
        self.assertTrue(state.fresh(1299.9))
        self.assertFalse(state.fresh(1300.0))
        # A failed fetch does not make old keys fresh again.
        state.failed(1300.0)
        self.assertFalse(state.fresh(1301.0))

    def test_a_document_of_the_wrong_shape_does_not_decode(self) -> None:
        # What src/guard's JSON decoding accepts: an object, "keys" a list of objects,
        # and the six members it reads strings. Anything else is a failed fetch.
        good = jwk("k1", alg="RS256", use="sig")
        for fine in (
            {},
            {"other": 7},
            {"keys": None},
            {"keys": []},
            {"keys": [None]},
            {"keys": [{}]},
            {"keys": [good]},
            {"keys": [{"kty": "EC", "crv": "P-256", "x": 7}]},
            {"keys": [{**good, "x5c": ["cert"], "key_ops": ["verify"], "alg": None}]},
        ):
            self.assertTrue(decodes(fine), repr(fine)[:40])
        for broken in (
            None,
            [],
            [good],
            "keys",
            7,
            {"keys": "k1"},
            {"keys": {"k1": good}},
            {"keys": 7},
            {"keys": [good, 7]},
            {"keys": [good, "k2"]},
            {"keys": [[good]]},
            *({"keys": [{**good, member: wrong}]} for member in ("kty", "use", "alg", "kid", "n", "e") for wrong in (7, True, [], {})),
        ):
            self.assertFalse(decodes(broken), repr(broken)[:40])


if __name__ == "__main__":
    unittest.main()
