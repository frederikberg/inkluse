"""The vault's HTTP application; routes follow spec/api/openapi.yaml."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.exceptions import HTTPException

from inkluse_vault.access import ConfigDep, DbDep
from inkluse_vault.auth.gate import AuthGate
from inkluse_vault.auth.sign_ins import SignInRegistry
from inkluse_vault.auth.tokens import TokenVerifier
from inkluse_vault.blobs import BlobStore
from inkluse_vault.config import VaultConfig
from inkluse_vault.db import Database
from inkluse_vault.format import Refused
from inkluse_vault.routes import accounts, blobs, imports, records, statements, tenants
from inkluse_vault.schemas import AuthConfigOut, Health
from inkluse_vault.sweeper import run_sweeper

logger = logging.getLogger(__name__)


def _error(status: int, code: str, detail: str | None = None) -> JSONResponse:
    """The API's Error body."""
    body = {"error": code} if detail is None else {"error": code, "detail": detail}
    return JSONResponse(status_code=status, content=body)


def create_app(config: VaultConfig, *, sweeper: bool = True) -> FastAPI:
    """
    Build the application for one configuration.

    Args:
        config: Validated startup configuration
        sweeper: Whether the lifespan runs the blob sweeper

    Returns:
        The FastAPI application
    """
    db = Database(config.database)
    store = BlobStore(config.blobs.path)
    sign_ins = SignInRegistry(db, config.auth)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(run_sweeper(db, store, config.blobs)) if sweeper else None
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            await db.close()

    # No /docs and no /openapi.json: nothing beyond the contract is served.
    app = FastAPI(
        title="Inkluse vault API",
        version="1.0.0-draft",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.config = config
    app.state.db = db
    app.state.blobs = store
    app.state.sign_ins = sign_ins

    @app.exception_handler(Refused)
    async def refused(request: Request, exc: Refused) -> JSONResponse:
        return _error(exc.status, exc.code, exc.detail or None)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        return _error(400, "invalid_request", "; ".join(str(e.get("msg")) for e in exc.errors()))

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
        codes = {404: "not_found", 405: "method_not_allowed"}
        return _error(exc.status_code, codes.get(exc.status_code, "http_error"), str(exc.detail))

    @app.get("/api/health", operation_id="health", tags=["public"], response_model=Health)
    async def health(db: DbDep) -> JSONResponse:
        """Liveness and database reachability."""
        try:
            async with db.transaction() as session:
                await session.execute(text("SELECT 1"))
        except Exception:
            logger.warning("Health check: the database does not answer", exc_info=True)
            return _error(503, "database_unavailable")
        return JSONResponse({"status": "ok"})

    @app.get(
        "/api/auth/config",
        operation_id="authConfig",
        tags=["public"],
        response_model=AuthConfigOut,
        response_model_exclude_none=True,
    )
    async def auth_config(settings: ConfigDep) -> AuthConfigOut:
        """What a native client needs to sign in."""
        return AuthConfigOut(
            issuer=settings.auth.issuer,
            client_id=settings.auth.native_client_id,
            scopes=settings.auth.native_scopes,
            sign_in_days=settings.auth.sign_in_days,
        )

    for module in (tenants, records, blobs, imports, statements, accounts):
        app.include_router(module.router)

    app.add_middleware(
        AuthGate, config=config, verifier=TokenVerifier(config.auth), sign_ins=sign_ins
    )
    return app
