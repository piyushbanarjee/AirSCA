"""AirSCA FastAPI application.

Air-gapped Software Composition Analysis and Vulnerability Blast-Radius Visualizer.

The offline loopback guard is installed at module import, before any module that could
construct an HTTP client is imported, so nothing in this process can ever open a
non-loopback socket while ``OFFLINE_MODE`` is enabled.

Run with::

    python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

from core.offline_guard import install_offline_guard

# The guard must be in place before httpx, psycopg or anything else can reach the network.
install_offline_guard()

import logging  # noqa: E402  - deliberately imported after the guard is installed
import uuid  # noqa: E402
from contextlib import asynccontextmanager  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, AsyncIterator  # noqa: E402

from fastapi import FastAPI, Request, status  # noqa: E402
from fastapi.exceptions import RequestValidationError  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import FileResponse, JSONResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from starlette.concurrency import run_in_threadpool  # noqa: E402
from starlette.exceptions import HTTPException as StarletteHTTPException  # noqa: E402

from api.middleware import BodySizeLimitMiddleware  # noqa: E402
from api.routers import APP_NAME, APP_VERSION  # noqa: E402
from api.routers import audit as audit_router  # noqa: E402
from api.routers import auth as auth_router  # noqa: E402
from api.routers import catalog as catalog_router  # noqa: E402
from api.routers import findings as findings_router  # noqa: E402
from api.routers import health as health_router  # noqa: E402
from api.routers import projects as projects_router  # noqa: E402
from api.routers import scans as scans_router  # noqa: E402
from core.config import DEFAULT_JWT_SECRET, PROJECT_ROOT, get_settings  # noqa: E402
from core.offline_guard import OfflineGuardError, guard_status  # noqa: E402
from db.session import check_database  # noqa: E402
from services.project_roots import ensure_project_roots  # noqa: E402

__all__ = ["app", "lifespan"]

logger = logging.getLogger("airsca")

#: Only the loopback origins this application is ever served from.
ALLOWED_ORIGINS = (
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:5173",
)

STATIC_DIR = PROJECT_ROOT / "static"
VENDOR_DIR = STATIC_DIR / "vendor"
SPA_FILENAME = "AirSCA.html"

#: The SPA must never be cached: the token-gated shell has to re-evaluate on every load.
NO_CACHE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
}

# StaticFiles refuses to mount a directory that does not exist, and the frontend assets are
# produced by a later build step, so make sure the mount points are present.
STATIC_DIR.mkdir(parents=True, exist_ok=True)
VENDOR_DIR.mkdir(parents=True, exist_ok=True)


def spa_path() -> Path | None:
    """Absolute path of the single-page application, or ``None`` when it is not built yet.

    ``static/AirSCA.html`` is the shipped location; the prototype at the project root is
    accepted as a fallback so the API is browsable before the frontend build step runs.
    """
    for candidate in (STATIC_DIR / SPA_FILENAME, PROJECT_ROOT / SPA_FILENAME):
        if candidate.is_file():
            return candidate
    return None


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Verify the offline guard and the database before accepting a single request."""
    settings = get_settings()
    install_offline_guard()
    guard = guard_status()
    logger.info(
        "AirSCA %s starting - offline_mode=%s guard_installed=%s datasets=%s",
        APP_VERSION,
        guard["offline_mode"],
        guard["installed"],
        settings.DATASETS_DIR,
    )

    if settings.JWT_SECRET == DEFAULT_JWT_SECRET or len(settings.JWT_SECRET.encode()) < 32:
        logger.warning(
            "JWT_SECRET is the shipped default or shorter than 32 bytes; set a random "
            "value in .env (see README)"
        )

    database = await run_in_threadpool(check_database)
    if not database.get("ok"):
        message = (
            f"AirSCA cannot start: PostgreSQL at {database.get('url')} is unreachable - "
            f"{database.get('error')}. Check that the server is running and that "
            "DATABASE_URL in .env is correct, then run 'python scripts/init_db.py'."
        )
        logger.error(message)
        raise RuntimeError(message)

    logger.info("database ok - %s", database.get("version"))
    # Create the default project drop zone; a missing custom root only logs a warning.
    for line in await run_in_threadpool(ensure_project_roots, settings):
        logger.info("project root: %s", line)
    if spa_path() is None:
        logger.warning(
            "the single-page application was not found at %s - the API is serving, but "
            "GET / will answer 503 until the frontend asset exists",
            STATIC_DIR / SPA_FILENAME,
        )
    yield
    logger.info("AirSCA shutting down")


app = FastAPI(
    title=f"{APP_NAME} API",
    version=APP_VERSION,
    description=(
        "Air-gapped Software Composition Analysis and Vulnerability Blast-Radius "
        "Visualizer. Every dependency of this service is local: PostgreSQL and Ollama on "
        "loopback, and an offline advisory catalog imported from ZIP archives."
    ),
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url=None,
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(ALLOWED_ORIGINS),
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)
# Added last, so it is the outermost layer and rejects oversized bodies before anything else.
app.add_middleware(BodySizeLimitMiddleware)


# --- error envelope --------------------------------------------------------------------


def _error_response(
    request: Request, status_code: int, detail: str, error: str, headers: dict[str, str] | None = None
) -> JSONResponse:
    """Every error leaves this process as ``{detail, error, path}`` JSON."""
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail, "error": error, "path": request.url.path},
        headers=headers,
    )


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    """Expected failures: 401, 403, 404, 413, 422 and the rest."""
    detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
    return _error_response(
        request,
        exc.status_code,
        detail,
        type(exc).__name__,
        headers=getattr(exc, "headers", None),
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Malformed request bodies and query parameters, flattened into one message."""
    problems: list[str] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error.get("loc", ()) if part != "body")
        message = str(error.get("msg") or "invalid value")
        problems.append(f"{location}: {message}" if location else message)
    detail = "; ".join(problems) or "the request could not be validated"
    return _error_response(
        request, status.HTTP_422_UNPROCESSABLE_CONTENT, detail, type(exc).__name__
    )


@app.exception_handler(OfflineGuardError)
async def offline_guard_exception_handler(
    request: Request, exc: OfflineGuardError
) -> JSONResponse:
    """A blocked egress attempt is a deployment fault, not a client error."""
    logger.error("offline guard refused a connection: %s", exc)
    return _error_response(
        request, status.HTTP_502_BAD_GATEWAY, str(exc), type(exc).__name__
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Anything unexpected, logged with a traceback and returned without one."""
    reference = uuid.uuid4().hex[:12]
    logger.exception(
        "unhandled error %s on %s %s", reference, request.method, request.url.path
    )
    return _error_response(
        request,
        status.HTTP_500_INTERNAL_SERVER_ERROR,
        f"internal server error (reference {reference})",
        "InternalServerError",
    )


# --- routes ----------------------------------------------------------------------------

app.include_router(auth_router.router)
app.include_router(health_router.router)
app.include_router(scans_router.router)
app.include_router(projects_router.router)
app.include_router(findings_router.router)
app.include_router(catalog_router.router)
app.include_router(audit_router.router)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.mount("/vendor", StaticFiles(directory=str(VENDOR_DIR)), name="vendor")


@app.get("/", include_in_schema=False)
def index() -> Any:
    """Serve the single-page application with caching disabled."""
    path = spa_path()
    if path is None:
        raise StarletteHTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                f"the single-page application is not present at {STATIC_DIR / SPA_FILENAME}"
            ),
        )
    return FileResponse(path, media_type="text/html; charset=utf-8", headers=NO_CACHE_HEADERS)
