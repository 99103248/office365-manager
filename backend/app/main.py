import asyncio
from contextlib import asynccontextmanager, suppress
import ipaddress
import os
from pathlib import Path
import re
from typing import AsyncGenerator, Dict, List, Union
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import auth, dashboard, orgs, self_register, settings as settings_api, tasks, users
from app.config import settings
from app.db.init_db import init_db
from app.services.graph_client import graph_client
from app.services.task_engine import task_engine
from app.services.registration_review import monitor_holds, recover_holds
from app.services.fleet import stop_scans

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'self'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)
_PUBLIC_REGISTER_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' https://challenges.cloudflare.com; "
    "frame-src 'self' https://challenges.cloudflare.com; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self' https://challenges.cloudflare.com; "
    "frame-ancestors 'self'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)
_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
_VALID_HOST_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])(?::\d{1,5})?$"
)
_INTERNAL_UPSTREAM_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "[::1]", "::1", "office365-manager", "testserver"}


def _parse_trusted_proxy_nets() -> List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network, str]]:
    raw = os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1").strip()
    if raw == "*":
        return ["*"]
    nets: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network, str]] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        if token == "*":
            return ["*"]
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            nets.append(token.lower())
    return nets


def _is_trusted_proxy_peer(client_host: str, *, allow_testclient: bool = False) -> bool:
    if not client_host:
        return False
    if client_host == "testclient":
        return allow_testclient
    nets = _parse_trusted_proxy_nets()
    if nets == ["*"]:
        return True
    try:
        ip_obj = ipaddress.ip_address(client_host)
        return any(not isinstance(n, str) and ip_obj in n for n in nets)
    except ValueError:
        return client_host.lower() in nets


def _is_internal_upstream_host(host_header: str) -> bool:
    if not host_header:
        return True
    bare = host_header
    if bare.startswith("[") and "]" in bare:
        bare = bare[1 : bare.index("]")]
    elif ":" in bare:
        bare = bare.rsplit(":", 1)[0]
    if bare in _INTERNAL_UPSTREAM_HOSTS:
        return True
    try:
        ip_obj = ipaddress.ip_address(bare)
        return bool(ip_obj.is_loopback or ip_obj.is_private)
    except ValueError:
        return "." not in bare


def _effective_request_host(request: Request) -> str:
    raw_host = (request.headers.get("host") or request.url.netloc or "").strip().lower()
    fwd_host = request.headers.get("x-forwarded-host", "").split(",", 1)[0].strip().lower()
    client_host = request.client.host if request.client else ""
    if (
        fwd_host
        and _VALID_HOST_RE.fullmatch(fwd_host)
        and (_is_internal_upstream_host(raw_host) or _is_trusted_proxy_peer(client_host))
    ):
        return fwd_host
    return raw_host


def _is_same_origin_url(raw_url: str, expected_host: str) -> bool:
    if not raw_url or raw_url.strip().lower() == "null" or not expected_host:
        return False
    try:
        parsed = urlsplit(raw_url.strip())
    except Exception:
        return False
    return bool(parsed.scheme in ("http", "https") and parsed.netloc.lower() == expected_host)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    init_db()
    graph_client.start()
    recover_holds()
    monitor = asyncio.create_task(monitor_holds(), name="registration-review")
    try:
        yield
    finally:
        monitor.cancel()
        with suppress(asyncio.CancelledError):
            await monitor
        await stop_scans()
        await task_engine.shutdown()
        await graph_client.close()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="统一的 Microsoft 365 / Office 365 多租户与批量运维管理平台",
    lifespan=lifespan,
    docs_url="/docs" if settings.enable_api_docs else None,
    redoc_url="/redoc" if settings.enable_api_docs else None,
    openapi_url="/openapi.json" if settings.enable_api_docs else None,
)

app.add_middleware(GZipMiddleware, minimum_size=1000)


@app.middleware("http")
async def security_and_cache_headers(request: Request, call_next):
    path = request.url.path
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sfs = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sfs and sfs not in ("same-origin", "none"):
            return JSONResponse({"detail": "请在管理页面内操作"}, status_code=403)
        expected_host = _effective_request_host(request)
        origin = request.headers.get("origin")
        if origin is not None:
            if not _is_same_origin_url(origin, expected_host):
                return JSONResponse({"detail": "跨源写请求已被拦截"}, status_code=403)
        else:
            referer = request.headers.get("referer")
            if referer is not None and not _is_same_origin_url(referer, expected_host):
                return JSONResponse({"detail": "跨源引用请求已被拦截"}, status_code=403)
        auth_hdr = (request.headers.get("authorization") or "").strip().lower()
        if (
            path.startswith("/api/")
            and not path.startswith("/api/public/")
            and settings.cookie_name in request.cookies
            and not auth_hdr.startswith("bearer ")
            and not (request.headers.get("x-requested-with") or "").strip()
        ):
            return JSONResponse({"detail": "缺少安全请求头，请在管理页面内操作"}, status_code=403)

    response = await call_next(request)
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "private, no-store"
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", _PERMISSIONS_POLICY)
    if not (settings.enable_api_docs and path in ("/docs", "/redoc")):
        csp = _PUBLIC_REGISTER_CSP_HEADER if (path == "/r" or path.startswith("/r/")) else _CSP_HEADER
        response.headers.setdefault("Content-Security-Policy", csp)
    client_host = request.client.host if request.client else ""
    raw_host = (request.headers.get("host") or request.url.netloc or "").strip().lower()
    fwd_proto_https = (
        request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower() == "https"
        and _is_trusted_proxy_peer(client_host, allow_testclient=_is_internal_upstream_host(raw_host))
    )
    is_https = settings.cookie_secure or request.url.scheme == "https" or fwd_proto_https
    if is_https:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    if path.startswith("/assets/") and response.status_code == 200:
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    elif path in ("/mark.svg", "/theme-init.js") and response.status_code == 200:
        response.headers["Cache-Control"] = "public, max-age=86400"
    elif "text/html" in response.headers.get("content-type", "").lower():
        response.headers["Cache-Control"] = "no-cache"
    return response


# Register API routers
app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(orgs.router)
app.include_router(users.router)
app.include_router(tasks.router)
app.include_router(self_register.router)
app.include_router(settings_api.router)


@app.get("/api/health", tags=["系统"])
def health_check() -> Dict[str, str]:
    return {"status": "ok", "version": settings.app_version}


# Serve compiled React SPA if present
_static_dir: Path = settings.static_dir
if _static_dir.exists() and (_static_dir / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(_static_dir / "assets")), name="assets")


@app.api_route("/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False)
def serve_spa(full_path: str):
    if full_path == "api" or full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API endpoint not found")
    if not settings.enable_api_docs and full_path in ("docs", "redoc", "openapi.json"):
        raise HTTPException(status_code=404, detail="Not found")
    static_root = settings.static_dir
    if static_root.exists():
        resolved_root = static_root.resolve()
        candidate = (static_root / full_path).resolve()
        if full_path and candidate.is_relative_to(resolved_root) and candidate.is_file():
            return FileResponse(str(candidate))
        index_file = static_root / "index.html"
        if index_file.is_file():
            return FileResponse(str(index_file))
    return {"message": "Office365 Manager API is running."}
