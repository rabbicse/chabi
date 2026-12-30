"""The SDK against a real Chabi. Every test registers a user of its own.

Not found by ``unittest discover``: ``tests.live.run`` loads it, and lets nothing be skipped.
"""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import threading
import time
import unittest
import urllib.parse
from typing import Any

from chabi import (
    ChabiApiError,
    MfaEnrollmentRequiredError,
    MfaRequiredError,
    SignedOutError,
    TokenError,
    Tokens,
    User,
)
from chabi.aio import AsyncConfidentialClient, AsyncPublicClient
from chabi.client import ConfidentialClient, PublicClient
from chabi.pkce import create_pkce
from chabi.verify import Verifier
from tests.live import env
from tests.live.totp import totp

PASSWORD = "correct-horse-battery-staple-9"
CALLERS = 20
WAIT = 30.0


def segment(value: object) -> str:
    text = json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(text).rstrip(b"=").decode("ascii")


def decoded(part: str) -> dict[str, object]:
    claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    assert isinstance(claims, dict)
    return claims


class LiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.env, missing = env.load()
        if missing:
            self.fail(f"not set: {', '.join(missing)}")
        self.url = self.env["CHABI_URL"].rstrip("/")
        self.issuer = self.env["CHABI_ISSUER"]
        self.client_id = self.env["CHABI_CLIENT_ID"]
        host = urllib.parse.urlsplit(self.url).hostname or ""
        loopback = host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")
        self.insecure = not loopback
        self.client = self.confidential(self.client_id, self.env["CHABI_CLIENT_SECRET"])

    # -- helpers -----------------------------------------------------------

    def confidential(self, client_id: str, secret: str) -> ConfidentialClient:
        return ConfidentialClient(
            self.url, client_id, secret, issuer=self.issuer, allow_insecure_http=self.insecure
        )

    def public(self) -> PublicClient:
        return PublicClient(
            self.url,
            self.env["CHABI_PKCE_CLIENT_ID"],
            issuer=self.issuer,
            allow_insecure_http=self.insecure,
        )

    def verifier(self, audience: str) -> Verifier:
        return Verifier(
            self.issuer,
            audience,
            jwks_url=self.url + "/.well-known/jwks.json",
            allow_insecure_http=self.insecure,
        )

    def register(self) -> tuple[str, User]:
        email = f"sdk-py-{secrets.token_hex(8)}@example.com"
        return email, self.client.register(email, PASSWORD)

    def sign_in(self) -> tuple[str, User, Tokens]:
        email, user = self.register()
        return email, user, self.client.login(email, PASSWORD)

    def api_error(self, status: int, code: str | None, call: object) -> None:
        assert callable(call)
        with self.assertRaises(ChabiApiError) as caught:
            call()
        self.assertEqual(caught.exception.status, status)
        if code is not None:
            self.assertEqual(caught.exception.code, code)

    def refused(self, verifier: Verifier, token: str, reason: str | None = None) -> None:
        with self.assertRaises(TokenError) as caught:
            verifier.verify(token)
        self.assertEqual(caught.exception.code, "invalid_token")
        if reason is not None:
            self.assertEqual(caught.exception.reason, reason)

    # -- the tests ---------------------------------------------------------

    def test_live_register_and_sign_in(self) -> None:
        email, user = self.register()
        self.assertIsInstance(user, User)
        self.assertEqual(user.email, email)
        self.api_error(409, "email_taken", lambda: self.client.register(email, PASSWORD))
        self.api_error(401, "invalid_credentials", lambda: self.client.login(email, PASSWORD + "x"))
        tokens = self.client.login(email, PASSWORD)
        self.assertTrue(tokens.refresh_token)
        self.assertTrue(tokens.session_id)
        assert tokens.user is not None
        self.assertEqual(tokens.user.email, email)

    def test_live_a_real_access_token_verifies_and_carries_the_claims(self) -> None:
        email, user, tokens = self.sign_in()
        claims = self.verifier(self.client_id).verify(tokens.access_token)
        self.assertEqual(claims.sub, user.id)
        self.assertEqual(claims.email, email)
        self.assertEqual(claims.aud, (self.client_id,))
        self.assertEqual(claims.sid, tokens.session_id)

    def test_live_a_token_of_another_application_is_refused(self) -> None:
        email, _ = self.register()
        other_id = self.env["CHABI_OTHER_CLIENT_ID"]
        other = self.confidential(other_id, self.env["CHABI_OTHER_CLIENT_SECRET"])
        token = other.login(email, PASSWORD).access_token
        # A good token, for the application it was issued to.
        self.assertEqual(self.verifier(other_id).verify(token).aud, (other_id,))
        self.refused(self.verifier(self.client_id), token, "aud")

    def test_live_a_real_id_token_is_refused(self) -> None:
        email, _ = self.register()
        redirect_uri = self.env["CHABI_VERIFY_REDIRECT_URI"]
        pkce = create_pkce()
        authorization = self.client.authorize(
            redirect_uri, pkce, email=email, password=PASSWORD, scope="openid email"
        )
        tokens = self.client.exchange_code(authorization.code, redirect_uri, pkce.verifier)
        assert tokens.id_token is not None
        verifier = self.verifier(self.client_id)
        verifier.verify(tokens.access_token)
        # The reason, so that a refusal of its algorithm or audience does not pass for this one.
        self.refused(verifier, tokens.id_token, "token_use")

    def test_live_tampered_and_garbage_tokens_are_refused(self) -> None:
        _, _, tokens = self.sign_in()
        verifier = self.verifier(self.client_id)
        verifier.verify(tokens.access_token)
        header, payload, signature = tokens.access_token.split(".")
        forged = segment({**decoded(payload), "sub": "usr_someone_else"})
        self.refused(verifier, f"{header}.{forged}.{signature}", "signature")
        middle = len(signature) // 2
        changed = "A" if signature[middle] != "A" else "B"
        self.refused(
            verifier, f"{header}.{payload}.{signature[:middle]}{changed}{signature[middle + 1:]}", "signature"
        )
        unsigned = segment({**decoded(header), "alg": "none"})
        self.refused(verifier, f"{unsigned}.{payload}.{signature}", "algorithm")
        self.refused(verifier, f"{unsigned}.{payload}.")
        for garbage in ("garbage", "a.b.c", "", tokens.access_token + "x.y"):
            with self.subTest(garbage=garbage[:20]):
                self.refused(verifier, garbage)

    def test_live_refresh_rotates_and_reuse_ends_the_session(self) -> None:
        _, _, tokens = self.sign_in()
        old = tokens.refresh_token
        assert old is not None
        new = self.client.refresh(old).refresh_token
        assert new is not None
        self.assertNotEqual(new, old)
        self.api_error(401, "refresh_token_reused", lambda: self.client.refresh(old))
        self.api_error(401, None, lambda: self.client.refresh(new))

    def test_live_introspection_sees_a_sign_out_that_offline_verification_cannot(self) -> None:
        _, user, tokens = self.sign_in()
        before = self.client.introspect(tokens.access_token)
        self.assertTrue(before.active)
        self.assertEqual(before.sub, user.id)
        assert tokens.refresh_token is not None
        self.client.logout(tokens.refresh_token)
        self.assertEqual(self.verifier(self.client_id).verify(tokens.access_token).sub, user.id)
        self.assertFalse(self.client.introspect(tokens.access_token).active)

    def test_live_client_credentials(self) -> None:
        tokens = self.client.client_credentials()
        self.assertIsNone(tokens.refresh_token)
        claims = self.verifier(self.client_id).verify(tokens.access_token)
        self.assertEqual(claims.sub, self.client_id)
        self.assertIsNone(claims.sid)

    def test_live_pkce_sign_in_as_a_public_application(self) -> None:
        client = self.public()
        email = f"sdk-py-{secrets.token_hex(8)}@example.com"
        client.register(email, PASSWORD)
        tokens = client.sign_in_with_pkce(
            self.env["CHABI_PKCE_REDIRECT_URI"], email=email, password=PASSWORD
        )
        claims = self.verifier(self.env["CHABI_PKCE_CLIENT_ID"]).verify(tokens.access_token)
        self.assertEqual(claims.email, email)
        self.assertEqual(client.profile(tokens.access_token).email, email)

    def test_live_twenty_threads_cause_one_refresh_and_the_session_survives(self) -> None:
        client = self.public()
        email, _ = self.register()
        session = client.session()
        session.adopt(client.login(email, PASSWORD))
        current = session.access_token()
        start = threading.Barrier(CALLERS)
        got: list[str] = []
        errors: list[BaseException] = []

        def refresh() -> None:
            try:
                start.wait(WAIT)
                got.append(session.access_token(rejected=current))
            except BaseException as error:  # noqa: BLE001
                errors.append(error)

        threads = [threading.Thread(target=refresh, daemon=True) for _ in range(CALLERS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(WAIT)
        self.assertEqual(errors, [])
        self.assertEqual(len(got), CALLERS)
        self.assertEqual(len(set(got)), 1)
        self.assertNotEqual(got[0], current)
        # A second refresh with the same token would have ended the session at Chabi.
        again = session.access_token(rejected=got[0])
        self.assertNotEqual(again, got[0])
        self.assertEqual(client.profile(again).email, email)
        session.sign_out()
        with self.assertRaises(SignedOutError):
            session.access_token()

    def test_live_twenty_tasks_cause_one_refresh_async(self) -> None:
        email, _ = self.register()

        async def scenario() -> None:
            client = AsyncPublicClient(
                self.url,
                self.env["CHABI_PKCE_CLIENT_ID"],
                issuer=self.issuer,
                allow_insecure_http=self.insecure,
            )
            session = client.session()
            await session.adopt(await client.login(email, PASSWORD))
            current = await session.access_token()
            got = await asyncio.gather(
                *(session.access_token(rejected=current) for _ in range(CALLERS))
            )
            self.assertEqual(len(got), CALLERS)
            self.assertEqual(len(set(got)), 1)
            self.assertNotEqual(got[0], current)
            again = await session.access_token(rejected=got[0])
            self.assertNotEqual(again, got[0])
            self.assertEqual((await client.profile(again)).email, email)
            await session.sign_out()
            with self.assertRaises(SignedOutError):
                await session.access_token()

        asyncio.run(scenario())

    def test_live_the_mfa_step_with_a_recovery_code(self) -> None:
        email, _, tokens = self.sign_in()
        try:
            setup = self.client.request(
                "POST",
                "/api/v1/users/me/mfa/totp",
                bearer=tokens.access_token,
                body={"password": PASSWORD},
            )
        except ChabiApiError as error:
            if error.code == "mfa_unavailable":
                self.fail("start Chabi with CHABI_MFA_KEY")
            raise
        confirmed = self.client.request(
            "POST",
            "/api/v1/users/me/mfa/totp/confirm",
            bearer=tokens.access_token,
            body={"mfa_code": totp(setup["secret"], time.time())},
        )
        codes = confirmed["recovery_codes"]

        with self.assertRaises(MfaRequiredError) as caught:
            self.client.login(email, PASSWORD)
        mfa_token = caught.exception.mfa_token
        self.assertTrue(mfa_token)
        self.assertGreater(caught.exception.expires_in, 0)
        self.api_error(401, "invalid_mfa_code", lambda: self.client.login_mfa(mfa_token, "000000"))
        signed_in = self.client.login_mfa(mfa_token, codes[0])
        self.assertTrue(signed_in.refresh_token)
        self.verifier(self.client_id).verify(signed_in.access_token)
        self.api_error(401, "invalid_mfa_token", lambda: self.client.login_mfa(mfa_token, codes[0]))

    def tenant_that_requires_mfa(self) -> tuple[ConfidentialClient, PublicClient, str]:
        """A tenant of its own with ``mfa_required: all``, a client of each kind and its redirect URI."""
        admin, key = self.client, self.env["CHABI_ADMIN_KEY"]
        slug = f"sdk-py-mfa-{secrets.token_hex(6)}"
        tenant = admin.request("POST", "/api/v1/tenants", bearer=key, body={"slug": slug, "name": slug})
        base = f"/api/v1/tenants/{tenant['id']}"
        redirect_uri = "http://localhost:9099/mfa-callback"
        confidential, public = (
            admin.request(
                "POST",
                f"{base}/applications",
                bearer=key,
                body={"name": kind, "type": kind, "redirect_uris": [redirect_uri]},
            )
            for kind in ("confidential", "public")
        )
        admin.request("PATCH", f"{base}/policy", bearer=key, body={"mfa_required": "all"})
        server = self.confidential(confidential["client_id"], confidential["client_secret"])
        native = PublicClient(
            self.url, public["client_id"], issuer=self.issuer, allow_insecure_http=self.insecure
        )
        return server, native, redirect_uri

    def test_live_a_server_sets_up_the_second_factor_a_tenant_requires(self) -> None:
        server, _, _ = self.tenant_that_requires_mfa()
        email = f"sdk-py-{secrets.token_hex(8)}@example.com"
        server.register(email, PASSWORD)
        with self.assertRaises(MfaEnrollmentRequiredError) as caught:
            server.login(email, PASSWORD)
        token = caught.exception.enrollment_token
        self.assertGreater(caught.exception.expires_in, 0)
        setup = server.begin_mfa_enrollment(token)
        self.api_error(
            401, "invalid_mfa_code", lambda: server.login_mfa(enrollment_token=token, mfa_code="000000")
        )
        tokens = server.login_mfa(enrollment_token=token, mfa_code=totp(setup.secret, time.time()))
        self.assertEqual(len(tokens.recovery_codes), 10)
        claims = self.verifier(server._client_id).verify(tokens.access_token)
        self.assertIn("mfa", claims.amr)
        self.api_error(401, "invalid_enrollment_token", lambda: server.begin_mfa_enrollment(token))
        with self.assertRaises(MfaRequiredError) as again:
            server.login(email, PASSWORD)
        signed_in = server.login_mfa(again.exception.mfa_token, tokens.recovery_codes[0])
        self.assertEqual(signed_in.recovery_codes, ())

    def test_live_pkce_sets_up_the_second_factor_and_a_session_takes_the_tokens(self) -> None:
        _, client, redirect_uri = self.tenant_that_requires_mfa()
        email = f"sdk-py-{secrets.token_hex(8)}@example.com"
        client.register(email, PASSWORD)
        with self.assertRaises(MfaEnrollmentRequiredError) as caught:
            client.sign_in_with_pkce(redirect_uri, email=email, password=PASSWORD)
        token = caught.exception.enrollment_token
        setup = client.begin_mfa_enrollment(token)
        tokens = client.sign_in_with_pkce(
            redirect_uri, enrollment_token=token, mfa_code=totp(setup.secret, time.time())
        )
        self.assertEqual(len(tokens.recovery_codes), 10)
        session = client.session()
        session.adopt(tokens)
        refreshed = session.access_token(rejected=session.access_token())
        self.assertEqual(client.profile(refreshed).email, email)
        session.sign_out()

    def test_live_custom_fields_from_the_form_to_the_token(self) -> None:
        admin, key = self.client, self.env["CHABI_ADMIN_KEY"]
        slug = f"sdk-py-fields-{secrets.token_hex(6)}"
        tenant = admin.request("POST", "/api/v1/tenants", bearer=key, body={"slug": slug, "name": slug})
        base = f"/api/v1/tenants/{tenant['id']}"
        for field in (
            {"name": "team", "type": "string", "edit": "user", "options": ["R&D", "Sales"], "required_at_sign_up": True},
            {"name": "seats", "type": "integer", "edit": "user"},
            {"name": "vip", "type": "boolean", "edit": "user"},
            {"name": "score", "type": "integer", "edit": "admin"},
        ):
            admin.request("POST", f"{base}/user-fields", bearer=key, body={**field, "label": field["name"]})
        body = {"name": "public", "type": "public", "token_fields": ["team", "seats", "vip"]}
        made = admin.request("POST", f"{base}/applications", bearer=key, body=body)
        most = 9007199254740991

        def used(call: Any) -> Any:
            """What a call of either client returns."""
            return asyncio.run(call) if asyncio.iscoroutine(call) else call

        for kind in (PublicClient, AsyncPublicClient):
            client: Any = kind(
                self.url, made["client_id"], issuer=self.issuer, allow_insecure_http=self.insecure
            )
            with self.subTest(client=kind.__name__):
                # By name: fields made in the same millisecond come in any order.
                form = sorted(used(client.sign_up_fields()), key=lambda field: field.name)
                self.assertEqual([field.name for field in form], ["seats", "team", "vip"])
                self.assertEqual((form[1].options, form[1].required_at_sign_up), (("R&D", "Sales"), True))
                email = f"sdk-py-{secrets.token_hex(8)}@example.com"
                values = {"team": "R&D", "seats": most, "vip": True}
                self.assertEqual(used(client.register(email, PASSWORD, fields=values)).fields, values)
                tokens = used(client.login(email, PASSWORD))
                claims = self.verifier(made["client_id"]).verify(tokens.access_token)
                self.assertEqual(dict(claims.fields), values)
                self.assertIs(claims.fields["vip"], True)
                changed = {"team": None, "seats": -most, "vip": False}
                profile = used(client.update_profile(tokens.access_token, fields=changed))
                self.assertEqual(profile.fields, {"seats": -most, "vip": False})
                self.assertIs(profile.fields["vip"], False)
                for name, value in (("score", 1), ("seats", most + 1), ("team", "Other"), ("vip", 1)):
                    with self.assertRaises(ChabiApiError) as caught:
                        used(client.update_profile(tokens.access_token, fields={name: value}))
                    self.assertEqual(caught.exception.code, "validation_failed")
                    self.assertEqual(list(caught.exception.details), [f"fields.{name}"])
                self.assertEqual(used(client.profile(tokens.access_token)), profile)

    def test_live_an_invitation_while_sign_up_is_closed(self) -> None:
        admin, key = self.client, self.env["CHABI_ADMIN_KEY"]
        slug = f"sdk-py-invite-{secrets.token_hex(6)}"
        tenant_id = admin.request("POST", "/api/v1/tenants", bearer=key, body={"slug": slug, "name": slug})["id"]
        base = f"/api/v1/tenants/{tenant_id}"
        for field in ({"name": "team", "edit": "user"}, {"name": "note", "edit": "admin"}):
            admin.request("POST", f"{base}/user-fields", bearer=key, body={**field, "type": "string", "label": field["name"]})
        admin.request("POST", f"{base}/permissions", bearer=key, body={"name": "notes:write"})
        role = admin.request("POST", f"{base}/roles", bearer=key, body={"name": "editor", "permissions": ["notes:write"]})
        group = admin.create_group(key, tenant_id, "support")
        app = admin.request("POST", f"{base}/applications", bearer=key, body={"name": "public", "type": "public"})
        admin.request("PATCH", f"{base}/policy", bearer=key, body={"sign_up": "invited"})

        def used(call: Any) -> Any:
            """What a call of either client returns."""
            return asyncio.run(call) if asyncio.iscoroutine(call) else call

        more = {"issuer": self.issuer, "allow_insecure_http": self.insecure}
        for manager_kind, person_kind in ((ConfidentialClient, PublicClient), (AsyncConfidentialClient, AsyncPublicClient)):
            with self.subTest(client=person_kind.__name__):
                manager: Any = manager_kind(self.url, self.client_id, self.env["CHABI_CLIENT_SECRET"], **more)
                person: Any = person_kind(self.url, app["client_id"], **more)
                email = f"sdk-py-{secrets.token_hex(8)}@example.com"
                self.api_error(403, "sign_up_closed", lambda: used(person.register(email, PASSWORD)))

                made = used(
                    manager.create_invitation(
                        key,
                        tenant_id,
                        email,
                        name="Grace",
                        role_ids=[role["id"]],
                        group_ids=(group.id,),
                        fields={"team": "Research", "note": "x"},
                        expires_in_seconds=3600,
                        send_email=False,
                    )
                )
                invitation = made.invitation
                self.assertEqual((invitation.status, invitation.mailed, invitation.user_id), ("pending", False, None))
                self.assertEqual((invitation.role_ids, invitation.group_ids), ((role["id"],), (group.id,)))
                self.assertEqual(invitation.fields, {"team": "Research", "note": "x"})
                self.assertEqual(used(manager.get_invitation(key, tenant_id, invitation.id)), invitation)
                self.assertIn(invitation, used(manager.list_invitations(key, tenant_id, 100, 0, status="pending")))

                again = used(manager.resend_invitation(key, tenant_id, invitation.id, send_email=False))
                self.api_error(400, "invalid_verification_token", lambda: used(person.inspect_invitation(made.token)))
                info = used(person.inspect_invitation(again.token))
                self.assertEqual((info.tenant_name, info.email, info.name), (slug, email, "Grace"))
                user = used(person.accept_invitation(again.token, PASSWORD, "", fields={"team": None}))
                self.assertEqual((user.email, user.name, user.fields, user.email_verified), (email, "", {}, False))
                self.api_error(
                    400, "invalid_verification_token", lambda: used(person.accept_invitation(again.token, PASSWORD))
                )

                claims = self.verifier(app["client_id"]).verify(used(person.login(email, PASSWORD)).access_token)
                self.assertEqual((claims.roles, claims.permissions), (("editor",), ("notes:write",)))
                ended = used(manager.get_invitation(key, tenant_id, invitation.id))
                self.assertEqual((ended.status, ended.user_id, ended.fields), ("accepted", user.id, {}))
                self.assertIsNotNone(ended.closed_at)
                for call in (manager.resend_invitation, manager.revoke_invitation):
                    self.api_error(409, "invitation_closed", lambda: used(call(key, tenant_id, invitation.id)))

                other = used(manager.create_invitation(key, tenant_id, f"x{email}"))  # Chabi mails this one
                self.assertEqual((other.token, other.invitation.mailed), (None, True))
                used(manager.revoke_invitation(key, tenant_id, other.invitation.id))
                self.assertEqual(used(manager.get_invitation(key, tenant_id, other.invitation.id)).status, "revoked")
