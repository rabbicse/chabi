"""Notes in memory (CONTRACT.md section 7): there to show authorization, not storage."""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

TEXT_MESSAGE = "must be 1 to 500 characters without control characters"


@dataclass(frozen=True)
class Viewer:
    sub: str
    email: str
    roles: list[str]
    permissions: list[str]

    def can(self, permission: str) -> bool:
        return permission in self.permissions

    def has_role(self, role: str) -> bool:
        return role in self.roles


@dataclass(frozen=True)
class Note:
    id: str
    text: str
    author_sub: str
    author_email: str
    created: float


def valid_text(text: object) -> bool:
    """Section 7.2, counted in code points."""
    if not isinstance(text, str) or not 1 <= len(text) <= 500:
        return False
    if all(ch in " \n" for ch in text):
        return False
    for ch in text:
        o = ord(ch)
        if (o < 0x20 and o != 0x0A) or o == 0x7F or o == 0xFFFD or 0xD800 <= o <= 0xDFFF:
            return False
    return True


def can_delete(viewer: Viewer, note: Note) -> bool:
    return viewer.can("notes:write") and (note.author_sub == viewer.sub or viewer.has_role("editor"))


class NoteStore:
    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._notes: list[Note] = []  # oldest first

    def view(self, viewer: Viewer, note: Note) -> dict[str, Any]:
        return {
            "id": note.id,
            "text": note.text,
            "author": note.author_email,
            "created_at": datetime.fromtimestamp(int(note.created), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "can_delete": can_delete(viewer, note),
        }

    def list(self, viewer: Viewer) -> list[dict[str, Any]]:
        with self._lock:
            notes = list(reversed(self._notes))
        return [self.view(viewer, n) for n in notes]

    def add(self, viewer: Viewer, text: str) -> dict[str, Any]:
        note = Note(secrets.token_bytes(8).hex(), text, viewer.sub, viewer.email, self._clock())
        with self._lock:
            self._notes.append(note)
        return self.view(viewer, note)

    def delete(self, viewer: Viewer, note_id: str) -> str:
        """``ok``, ``not_found`` or ``forbidden``."""
        with self._lock:
            for idx, n in enumerate(self._notes):
                if n.id == note_id:
                    if not can_delete(viewer, n):
                        return "forbidden"
                    del self._notes[idx]
                    return "ok"
        return "not_found"

    def report(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        with self._lock:
            for n in self._notes:
                counts[n.author_email] = counts.get(n.author_email, 0) + 1
            total = len(self._notes)
        authors = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        return {"notes": total, "authors": [{"email": e, "count": n} for e, n in authors]}
