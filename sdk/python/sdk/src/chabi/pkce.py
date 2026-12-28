"""PKCE with the S256 method of RFC 7636, and the random values and the comparison
that an authorization request needs. New, not independently reviewed, not published yet.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

__all__ = ["Pkce", "create_pkce"]

# What a verifier can be (RFC 7636 section 4.1): 43 to 128 unreserved characters.
_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")


@dataclass(frozen=True, repr=False)
class Pkce:
    """A verifier and its challenge.

    The verifier is a secret: it stays with the application until the code is
    exchanged. The challenge goes with the authorization request.
    """

    verifier: str
    challenge: str
    method: str  # always "S256"

    def __repr__(self) -> str:
        return f"Pkce(method={self.method!r})"


def random_token(nbytes: int = 32) -> str:
    """``nbytes`` bytes from the secure source of ``secrets``, in base64url."""
    return secrets.token_urlsafe(nbytes)


def same_string(a: str, b: str) -> bool:
    """Whether two strings, such as a state and the one that came back, are equal.

    The time taken does not show where they first differ. Any ``str`` may be given:
    ``hmac.compare_digest`` takes non-ASCII text only as bytes, and ``surrogatepass``
    gives bytes to a lone surrogate too.
    """
    return hmac.compare_digest(
        a.encode("utf-8", "surrogatepass"), b.encode("utf-8", "surrogatepass")
    )


def challenge_of(verifier: str) -> str:
    """The S256 challenge of a verifier: base64url of its SHA-256, without padding.

    Raises ``ValueError``, which does not quote it, for what cannot be a verifier.
    """
    if _VERIFIER.fullmatch(verifier) is None:
        raise ValueError("a verifier is 43 to 128 unreserved characters")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def create_pkce() -> Pkce:
    """A fresh verifier of 32 random bytes and its challenge."""
    verifier = random_token()
    return Pkce(verifier=verifier, challenge=challenge_of(verifier), method="S256")
