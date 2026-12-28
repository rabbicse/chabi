"""Where a session keeps its refresh token. New, not independently reviewed, not published yet.

A store gets the refresh token only, never an access token. The one store here keeps
it in memory.
"""

from __future__ import annotations

import threading
from typing import Protocol

__all__ = ["MemoryTokenStore", "TokenStore"]


class TokenStore(Protocol):
    """What keeps one session's refresh token."""

    def load(self) -> str | None:
        """The kept refresh token, or ``None`` when there is none."""
        ...

    def save(self, refresh_token: str) -> None:
        """Keeps this refresh token in place of the one before."""
        ...

    def clear(self) -> None:
        """Forgets the refresh token."""
        ...


class MemoryTokenStore(TokenStore):
    """A store in memory, safe to use from several threads: it is gone when the process is."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kept: str | None = None

    def load(self) -> str | None:
        with self._lock:
            return self._kept

    def save(self, refresh_token: str) -> None:
        with self._lock:
            self._kept = refresh_token

    def clear(self) -> None:
        with self._lock:
            self._kept = None
