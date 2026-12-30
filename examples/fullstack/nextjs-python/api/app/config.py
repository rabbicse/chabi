"""Settings, read once at start (CONTRACT.md section 2.2).

A missing required setting or an invalid value stops the start with a message that
names the setting, never its value.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

STACK = "nextjs-python"
BACKEND = "python"
DEFAULT_ORIGIN = "http://localhost:3003"
DEFAULT_LISTEN = "127.0.0.1:9023"
DEFAULT_COOKIE = "chabi-nextjs-python"
GRPC_USER_AGENT = "chabi-example/" + STACK


class ConfigError(Exception):
    """A setting is missing or invalid. The message names the setting only."""


@dataclass(frozen=True)
class Config:
    chabi_url: str
    chabi_issuer: str
    access_token_alg: str
    client_id: str
    client_secret: str
    transport: str
    grpc_target: str
    api_audiences: tuple[str, ...]
    app_origin: str
    session_secret: str
    session_cookie: str
    refresh_leeway: int
    listen_host: str
    listen_port: int
    trust_proxy_headers: bool

    @property
    def secure(self) -> bool:
        return self.app_origin.startswith("https://")

    @property
    def cookie_name(self) -> str:
        return ("__Host-" if self.secure else "") + self.session_cookie

    @property
    def mfa_cookie_name(self) -> str:
        return self.cookie_name + "-mfa"


def read_dotenv(path: Path) -> dict[str, str]:
    """KEY=VALUE lines; blank lines and # comments skipped; optional quotes removed."""
    out: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key] = value
    return out


_COOKIE_RE = re.compile(r"^[a-z0-9-]{1,40}$")


def load(env: dict[str, str] | None = None, dotenv: Path | None = None) -> Config:
    """Builds the configuration; the environment wins over the .env file."""
    if env is None:
        merged = read_dotenv(dotenv or Path(".env"))
        merged.update(os.environ)
    else:
        merged = dict(env)

    def get(name: str, default: str | None = None) -> str:
        value = merged.get(name, "")
        if value == "":
            if default is None:
                raise ConfigError(f"{name} is required")
            return default
        return value

    chabi_url = get("CHABI_URL", "http://localhost:8080").rstrip("/")
    if urlsplit(chabi_url).scheme not in ("http", "https"):
        raise ConfigError("CHABI_URL must be an http or https URL")
    issuer = get("CHABI_ISSUER", chabi_url).rstrip("/")

    alg = get("CHABI_ACCESS_TOKEN_ALG", "RS512")
    if alg not in ("RS256", "RS384", "RS512"):
        raise ConfigError("CHABI_ACCESS_TOKEN_ALG must be RS256, RS384 or RS512")

    client_id = get("CHABI_CLIENT_ID")
    client_secret = get("CHABI_CLIENT_SECRET")

    transport = get("CHABI_TRANSPORT", "rest")
    if transport not in ("rest", "graphql", "grpc"):
        raise ConfigError("CHABI_TRANSPORT must be rest, graphql or grpc")
    grpc_target = get("CHABI_GRPC_TARGET", "127.0.0.1:9090")
    # Checked here so a bad value stops the start instead of failing every gRPC call.
    g_host, g_sep, g_port = grpc_target.rpartition(":")
    if (not g_sep or not g_host.strip("[]") or "/" in grpc_target or "@" in grpc_target
            or not (g_port.isascii() and g_port.isdecimal() and len(g_port) <= 5) or not 0 < int(g_port) < 65536):
        raise ConfigError("CHABI_GRPC_TARGET must be host:port")

    audiences = tuple(a.strip() for a in get("API_AUDIENCES", client_id).split(",") if a.strip())
    if not audiences or "*" in audiences:
        raise ConfigError("API_AUDIENCES must list at least one client ID and no *")

    origin = get("APP_ORIGIN", DEFAULT_ORIGIN)
    parts = urlsplit(origin)
    if (
        parts.scheme not in ("http", "https")
        or not parts.netloc
        or parts.path
        or parts.query
        or parts.fragment
        or "?" in origin
        or "#" in origin
    ):
        raise ConfigError("APP_ORIGIN must be scheme://host[:port] without a path")

    secret = get("SESSION_SECRET")
    if len(secret.encode("utf-8")) < 32:
        raise ConfigError("SESSION_SECRET must be at least 32 bytes")

    cookie = get("SESSION_COOKIE", DEFAULT_COOKIE)
    if not _COOKIE_RE.fullmatch(cookie):
        raise ConfigError("SESSION_COOKIE must be 1 to 40 characters from a-z, 0-9 and -")

    leeway_raw = get("SESSION_REFRESH_LEEWAY_SECONDS", "30")
    if not re.fullmatch(r"[0-9]{1,4}", leeway_raw) or int(leeway_raw) > 3600:
        raise ConfigError("SESSION_REFRESH_LEEWAY_SECONDS must be an integer from 0 to 3600")

    listen = get("LISTEN_ADDR", DEFAULT_LISTEN)
    host, sep, port = listen.rpartition(":")
    if not sep or not host or not (port.isascii() and port.isdecimal()) or not 0 < int(port) < 65536:
        raise ConfigError("LISTEN_ADDR must be host:port")
    host = host.strip("[]")

    trust = get("TRUST_PROXY_HEADERS", "false")
    if trust not in ("true", "false"):
        raise ConfigError("TRUST_PROXY_HEADERS must be true or false")

    return Config(
        chabi_url=chabi_url,
        chabi_issuer=issuer,
        access_token_alg=alg,
        client_id=client_id,
        client_secret=client_secret,
        transport=transport,
        grpc_target=grpc_target,
        api_audiences=audiences,
        app_origin=origin,
        session_secret=secret,
        session_cookie=cookie,
        refresh_leeway=int(leeway_raw),
        listen_host=host,
        listen_port=int(port),
        trust_proxy_headers=trust == "true",
    )
