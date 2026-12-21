"""Access-token verification (CONTRACT.md section 4.3).

PyJWT checks the signature with the one pinned algorithm; every claim check is done
here against the injected clock, so each rule has its own test. The key set comes from
CHABI_URL/.well-known/jwks.json over HTTP (async httpx, so the event loop never blocks),
cached 5 minutes; an unknown ``kid`` refetches at most once every 30 seconds.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from typing import Any, Callable, Iterable

import httpx
import jwt

from .chabi.errors import ChabiError

JWKS_TTL = 300.0
JWKS_MIN_REFETCH = 30.0
LEEWAY = 5


class TokenError(Exception):
    def __init__(self, code: str) -> None:  # invalid_token or token_expired
        super().__init__(code)
        self.code = code


def _invalid() -> TokenError:
    return TokenError("invalid_token")


class KeySet:
    def __init__(self, url: str, alg: str, http: httpx.AsyncClient, clock: Callable[[], float] = time.time):
        self._url = url
        self._alg = alg
        self._http = http
        self._clock = clock
        self._keys: dict[str, Any] = {}
        self._fetched_at: float | None = None
        self.readable = True  # false while the latest fetch failed or was not a key set
        self._lock = asyncio.Lock()

    async def _fetch(self) -> None:
        """Replaces the keys only with a valid key set: a failed fetch, a non-200 answer or
        anything that is not ``{"keys": [...]}`` keeps the keys already held (so one bad
        answer cannot sign every user out). Either way the attempt counts for the limits."""
        self._fetched_at = self._clock()
        self.readable = False
        try:
            resp = await self._http.get(self._url, timeout=5.0, follow_redirects=False)
            if resp.status_code != 200:
                return
            doc = resp.json()
        except (httpx.HTTPError, ValueError):
            return
        if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
            return
        keys: dict[str, Any] = {}
        for jwk in doc["keys"]:
            if not isinstance(jwk, dict) or jwk.get("kty") != "RSA" or jwk.get("alg") != self._alg:
                continue
            kid = jwk.get("kid")
            if not isinstance(kid, str) or not kid:
                continue
            try:
                keys[kid] = jwt.PyJWK(jwk, algorithm=self._alg).key
            except jwt.PyJWTError:
                continue
        self._keys = keys
        self.readable = True

    async def key(self, kid: str) -> Any:
        async with self._lock:
            now = self._clock()
            if self._fetched_at is None or now - self._fetched_at >= JWKS_TTL:
                await self._fetch()
            elif kid not in self._keys and now - self._fetched_at >= JWKS_MIN_REFETCH:
                await self._fetch()
            return self._keys.get(kid)


def _header(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise _invalid()
    try:
        raw = base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4))
        header = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise _invalid() from None
    if not isinstance(header, dict):
        raise _invalid()
    return header


class Verifier:
    def __init__(self, keys: KeySet, alg: str, issuer: str, clock: Callable[[], float] = time.time):
        self._keys = keys
        self._alg = alg
        self._issuer = issuer
        self._clock = clock

    async def verify(self, token: str, audiences: Iterable[str]) -> dict[str, Any]:
        # 1. Compact JWS, pinned alg, non-empty kid.
        header = _header(token)
        if header.get("alg") != self._alg:
            raise _invalid()
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise _invalid()
        # 2. The JWKS key with that kid (RSA, same alg).
        key = await self._keys.key(kid)
        if key is None:
            if not self._keys.readable:  # section 4.3 rule 2: the token was not shown to be bad
                raise ChabiError("chabi_unavailable", "the key set could not be read")
            raise _invalid()
        # 3. Signature.
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=[self._alg],
                options={
                    "verify_signature": True,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                    "verify_aud": False,
                    "verify_iss": False,
                    "verify_sub": False,
                    "verify_jti": False,
                    "require": [],
                },
            )
        except jwt.PyJWTError:
            raise _invalid() from None
        if not isinstance(claims, dict):
            raise _invalid()
        now = self._clock()
        # 4. exp (with 5 s leeway) and nbf.
        exp = claims.get("exp")
        if not _number(exp):
            raise _invalid()
        if not now < exp + LEEWAY:
            raise TokenError("token_expired")
        nbf = claims.get("nbf")
        if nbf is not None and (not _number(nbf) or not nbf - LEEWAY <= now):
            raise _invalid()
        # 5. iss.
        if claims.get("iss") != self._issuer:
            raise _invalid()
        # 6. aud contains an expected audience.
        aud = claims.get("aud")
        auds = [aud] if isinstance(aud, str) else aud
        if not isinstance(auds, list) or not all(isinstance(a, str) for a in auds):
            raise _invalid()
        if not set(auds) & set(audiences):
            raise _invalid()
        # 7. token_use.
        if claims.get("token_use") != "access":
            raise _invalid()
        # 8. sub and sid.
        for name in ("sub", "sid"):
            v = claims.get(name)
            if not isinstance(v, str) or not v:
                raise _invalid()
        return claims


def _number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def str_list(claims: dict[str, Any], name: str) -> list[str]:
    v = claims.get(name)
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
