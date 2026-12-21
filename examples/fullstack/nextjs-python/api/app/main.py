"""The nextjs-python backend: the BFF for the Next.js web and the notes resource server.

Run: ``python -m app.main`` (reads the environment, then ./.env).
"""

from __future__ import annotations

import contextlib
import logging
import sys
import time
from typing import Any, Callable

import httpx
from fastapi import FastAPI
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import bff, resource
from .chabi.client import TIMEOUT_SECONDS, ChabiClient
from .config import Config, ConfigError, load
from .headers import CrossSiteCheck, SecurityHeaders
from .notes import NoteStore
from .refresher import Refresher
from .sealer import MFA_INFO, SESSION_INFO, Sealer
from .verifier import KeySet, Verifier
from .web import Deps


def make_client(cfg: Config, http: httpx.AsyncClient) -> ChabiClient:
    if cfg.transport == "graphql":
        from .chabi.graphql import GraphQLClient

        return GraphQLClient(cfg.chabi_url, cfg.client_id, cfg.client_secret, http)
    if cfg.transport == "grpc":
        from .chabi.grpc import GrpcClient

        return GrpcClient(cfg.grpc_target, cfg.client_id, cfg.client_secret)
    from .chabi.rest import RestClient

    return RestClient(cfg.chabi_url, cfg.client_id, cfg.client_secret, http)


async def _not_routed(request: Request, exc: HTTPException) -> JSONResponse:
    if exc.status_code == 405:
        code, message = "method_not_allowed", "method not allowed"
    else:
        code, message = "not_found", "not found"
    return JSONResponse(
        {"error": {"code": code, "message": message}},
        status_code=405 if code == "method_not_allowed" else 404,
        headers=dict(exc.headers or {}),
    )


def build(
    cfg: Config,
    client: ChabiClient | None = None,
    http: httpx.AsyncClient | None = None,
    clock: Callable[[], float] = time.time,
) -> Any:
    """The ASGI app. ``http`` reaches Chabi's HTTP side (REST, GraphQL, the key set)."""
    http = http or httpx.AsyncClient(timeout=TIMEOUT_SECONDS, follow_redirects=False)
    client = client or make_client(cfg, http)
    keys = KeySet(cfg.chabi_url + "/.well-known/jwks.json", cfg.access_token_alg, http, clock)
    deps = Deps(
        cfg=cfg,
        client=client,
        verifier=Verifier(keys, cfg.access_token_alg, cfg.chabi_issuer, clock),
        refresher=Refresher(client, clock),
        notes=NoteStore(clock),
        session_sealer=Sealer(cfg.session_secret, SESSION_INFO),
        mfa_sealer=Sealer(cfg.session_secret, MFA_INFO),
        clock=clock,
    )

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        await client.close()
        await http.aclose()

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
        redirect_slashes=False,
        routes=[*bff.routes(deps), *resource.routes(deps), Route("/healthz", healthz, methods=["GET"])],
        exception_handlers={HTTPException: _not_routed},
    )
    app.state.deps = deps
    # Outermost first: headers on every answer, then the CSRF check before routing.
    return SecurityHeaders(CrossSiteCheck(app, cfg.app_origin), cfg.secure)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        cfg = load()
    except ConfigError as err:
        print(f"error: {err}", file=sys.stderr)
        sys.exit(2)
    import uvicorn

    # proxy_headers=False: the client address comes from TRUST_PROXY_HEADERS (section 4.4),
    # never from uvicorn's own X-Forwarded-For handling.
    uvicorn.run(
        build(cfg),
        host=cfg.listen_host,
        port=cfg.listen_port,
        proxy_headers=False,
        server_header=False,
        lifespan="on",
    )


if __name__ == "__main__":
    main()
