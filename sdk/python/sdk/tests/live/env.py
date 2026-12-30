"""The settings of the live tests, as ``examples/verify.py`` reads them.

The file ``CHABI_ENV_FILE`` names, by default ``examples/.env`` as ``examples/setup.sh``
writes it; a ``CHABI_*`` variable of the process wins over it.
"""

from __future__ import annotations

import os
import pathlib

# tests/live/env.py is five folders below the repository root.
DEFAULT_FILE = pathlib.Path(__file__).resolve().parents[5] / "examples" / ".env"

NEEDED = (
    "CHABI_URL",
    "CHABI_CLIENT_ID",
    "CHABI_CLIENT_SECRET",
    "CHABI_OTHER_CLIENT_ID",
    "CHABI_OTHER_CLIENT_SECRET",
    "CHABI_PKCE_CLIENT_ID",
    "CHABI_PKCE_REDIRECT_URI",
    "CHABI_VERIFY_REDIRECT_URI",
    "CHABI_ADMIN_KEY",
)


def load() -> tuple[dict[str, str], list[str]]:
    """The settings, and the names of the needed ones that are missing."""
    values: dict[str, str] = {}
    path = pathlib.Path(os.environ.get("CHABI_ENV_FILE") or DEFAULT_FILE)
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                name, value = line.split("=", 1)
                values[name] = value
    values.update({name: value for name, value in os.environ.items() if name.startswith("CHABI_")})
    missing = [name for name in NEEDED if not values.get(name)]
    if values.get("CHABI_URL"):
        values.setdefault("CHABI_ISSUER", values["CHABI_URL"])
    return values, missing
