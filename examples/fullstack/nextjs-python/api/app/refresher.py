"""Refresh, single-flight (CONTRACT.md section 4.2).

One map from SHA-256(refresh token) to one refresh: in flight, or finished and kept
for 10 seconds (success or refusal) so requests still carrying the old cookie take the
same result. A transient failure is forgotten at once. Per process: with several
instances, use sticky sessions or a shared store.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from dataclasses import dataclass, field
from typing import Callable

from .chabi.client import ChabiClient, ClientMeta, Tokens
from .chabi.errors import ChabiError, upstream

MEMORY_SECONDS = 10.0


def refused(err: ChabiError) -> bool:
    """Chabi said no for good: any section 8.3 code with status 400, 401 or 403."""
    return err.code not in ("chabi_unavailable", "upstream_error") and err.status in (400, 401, 403)


def _key(refresh_token: str) -> str:
    return hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()


@dataclass
class _Entry:
    task: asyncio.Task
    session_ids: set[str] = field(default_factory=set)
    done_at: float | None = None


class Refresher:
    def __init__(self, client: ChabiClient, clock: Callable[[], float] = time.time) -> None:
        self._client = client
        self._clock = clock
        self._entries: dict[str, _Entry] = {}

    def _prune(self) -> None:
        """Sweeps every finished entry older than the memory window, whatever its key."""
        now = self._clock()
        for k in [k for k, e in self._entries.items() if e.done_at is not None and now - e.done_at >= MEMORY_SECONDS]:
            del self._entries[k]

    async def refresh(self, refresh_token: str, session_id: str, meta: ClientMeta) -> Tokens:
        self._prune()
        key = _key(refresh_token)
        entry = self._entries.get(key)
        if entry is None:
            entry = _Entry(task=None, session_ids={session_id})  # type: ignore[arg-type]
            entry.task = asyncio.ensure_future(self._run(key, entry, refresh_token, meta))
            self._entries[key] = entry
        return await asyncio.shield(entry.task)

    def _drop(self, key: str, entry: _Entry) -> None:
        # Only this refresh's own entry: after forget() a newer request may own the key.
        if self._entries.get(key) is entry:
            del self._entries[key]

    async def _run(self, key: str, entry: _Entry, refresh_token: str, meta: ClientMeta) -> Tokens:
        try:
            tokens = await self._client.refresh(refresh_token, meta)
        except ChabiError as err:
            if refused(err):
                entry.done_at = self._clock()
            else:
                self._drop(key, entry)
            raise
        except BaseException:
            self._drop(key, entry)
            raise
        if not tokens.session_id:  # section 5.4: unreadable answer, not remembered
            self._drop(key, entry)
            raise upstream()
        entry.done_at = self._clock()
        entry.session_ids.add(tokens.session_id)
        return tokens

    def newest(self, refresh_token: str) -> str:
        """The newest refresh token known for a cookie's token (for sign-out)."""
        self._prune()
        seen: set[str] = set()
        current = refresh_token
        while True:
            key = _key(current)
            entry = self._entries.get(key)
            if key in seen or entry is None or not entry.task.done() or entry.task.cancelled():
                return current
            seen.add(key)
            if entry.task.exception() is not None:
                return current
            current = entry.task.result().refresh_token

    def forget(self, session_id: str) -> None:
        """Removes every entry of the session, so a copied cookie cannot collect rotated tokens."""
        self._prune()
        if not session_id:
            return
        for k in [k for k, e in self._entries.items() if session_id in e.session_ids]:
            del self._entries[k]

    def __len__(self) -> int:
        return len(self._entries)
