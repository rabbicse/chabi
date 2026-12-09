"""Sealing (CONTRACT.md section 3.2), including the Go-made vectors of the contract."""

import pytest

from app.config import ConfigError, load
from app.sealer import MFA_INFO, SESSION_INFO, Sealer, derive_key, mfa_payload, session_payload

from .conftest import env

VECTOR_SECRET = "0123456789abcdef0123456789abcdef"
SESSION_KEY = "24d39f60f708e88e737e43929fa57625dd7273a99d5bb5e2f003483104a6a223"
MFA_KEY = "efc7666b2ca36e27ba1927631ce7a7c3ca3a1a02031b5b2c7e94df38d02114e6"
SESSION_VALUE = (
    "AAECAwQFBgcICQoLTIA6TaaDoBQylQb0C-HkQ21XtL0YyDgF8h8DayDZnDNcPFmjGmVV_o7AUOlmJTtCS47iHgHg3DW7Q5ArXdL00MukAbjNFOOYRYmz83Ih-IWBTeJgHSU4A63KGXBEPOd4Dg"
)
MFA_VALUE = "AAECAwQFBgcICQoLsilGDERInaRxr7CB1_cK6wKG5BJAXHFmR_XNnPjRkq4NfXFK1f-i9aYBQeNElGHUvx6JvUxXv4Ur"
NONCE = bytes(range(12))


def test_vector_keys():
    assert derive_key(VECTOR_SECRET, SESSION_INFO).hex() == SESSION_KEY
    assert derive_key(VECTOR_SECRET, MFA_INFO).hex() == MFA_KEY


def test_vector_values_open():
    s = Sealer(VECTOR_SECRET, SESSION_INFO)
    m = Sealer(VECTOR_SECRET, MFA_INFO)
    got = s.open("chabi-vite-go", SESSION_VALUE)
    assert got == {"access_token": "a", "refresh_token": "r", "expires_at": 1700000000, "session_id": "s"}
    assert session_payload(got) == got
    mfa = m.open("chabi-vite-go-mfa", MFA_VALUE)
    assert mfa == {"mfa_token": "m", "expires_at": 1700000300}
    assert mfa_payload(mfa, now=1700000299) == mfa
    assert mfa_payload(mfa, now=1700000300) is None  # expired


def test_vector_values_do_not_open_under_the_other_name():
    s = Sealer(VECTOR_SECRET, SESSION_INFO)
    m = Sealer(VECTOR_SECRET, MFA_INFO)
    assert s.open("chabi-vite-go-mfa", SESSION_VALUE) is None
    assert m.open("chabi-vite-go", MFA_VALUE) is None
    # and not with the other key under its own name
    assert m.open("chabi-vite-go", SESSION_VALUE) is None
    assert s.open("chabi-vite-go-mfa", MFA_VALUE) is None


def test_seal_reproduces_vectors_with_the_fixed_nonce():
    s = Sealer(VECTOR_SECRET, SESSION_INFO)
    payload = {"access_token": "a", "refresh_token": "r", "expires_at": 1700000000, "session_id": "s"}
    assert s.seal("chabi-vite-go", payload, nonce=NONCE) == SESSION_VALUE
    m = Sealer(VECTOR_SECRET, MFA_INFO)
    assert m.seal("chabi-vite-go-mfa", {"mfa_token": "m", "expires_at": 1700000300}, nonce=NONCE) == MFA_VALUE


def test_round_trip_and_fresh_nonce():
    s = Sealer(VECTOR_SECRET, SESSION_INFO)
    p = {"x": "y"}
    a, b = s.seal("n", p), s.seal("n", p)
    assert a != b
    assert s.open("n", a) == p and s.open("n", b) == p
    assert "=" not in a


def test_tamper_fails():
    s = Sealer(VECTOR_SECRET, SESSION_INFO)
    for i in (0, 13, len(SESSION_VALUE) // 2, len(SESSION_VALUE) - 1):
        ch = "A" if SESSION_VALUE[i] != "A" else "B"
        assert s.open("chabi-vite-go", SESSION_VALUE[:i] + ch + SESSION_VALUE[i + 1 :]) is None


def test_wrong_cookie_name_fails():
    s = Sealer(VECTOR_SECRET, SESSION_INFO)
    assert s.open("__Host-chabi-vite-go", SESSION_VALUE) is None
    assert s.open("chabi-vite-gO", SESSION_VALUE) is None


@pytest.mark.parametrize(
    "value",
    ["", "AAAA", SESSION_VALUE + "=", SESSION_VALUE[:20] + "+" + SESSION_VALUE[21:], "A" * 38, "ü" * 40],
)
def test_malformed_values_fail(value):
    assert Sealer(VECTOR_SECRET, SESSION_INFO).open("chabi-vite-go", value) is None


def test_payload_types_checked():
    s = Sealer(VECTOR_SECRET, SESSION_INFO)
    for bad in (
        {"access_token": "a", "refresh_token": "r", "expires_at": "1", "session_id": "s"},
        {"access_token": "a", "refresh_token": "r", "expires_at": 1},
        {"access_token": 1, "refresh_token": "r", "expires_at": 1, "session_id": "s"},
    ):
        assert session_payload(s.open("n", s.seal("n", bad))) is None
    assert s.open("n", s.seal("n", ["not", "an", "object"])) is None  # type: ignore[arg-type]


def test_short_secret_refused():
    with pytest.raises(ValueError):
        Sealer("x" * 31, SESSION_INFO)
    Sealer("x" * 32, SESSION_INFO)
    with pytest.raises(ConfigError) as e:
        load(env(SESSION_SECRET="short-secret-value"))
    assert "SESSION_SECRET" in str(e.value) and "short-secret-value" not in str(e.value)
    # counted as UTF-8 bytes: 16 two-byte characters are 32 bytes
    load(env(SESSION_SECRET="é" * 16))
