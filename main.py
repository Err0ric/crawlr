import asyncio
import hashlib
import os
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from core.house_key import quota_status
from core.logging import configure_logging, get_logger
from middleware.observability import BodyLimitMiddleware, RequestContextMiddleware, SecurityHeadersMiddleware, client_ip
from middleware.rate_limit import RateLimitMiddleware
from middleware.run_session import RunSessionMiddleware
from modules import phone_lookup
from modules.ai_provider import AIError
from routers import recon, analyze, recon_infra, hash_lookup, email_headers, phone, recon_identity, recon_people, recon_domain

configure_logging()
log = get_logger("crawlr")

APP_VERSION = "0.2.0"
SITE_URL = os.getenv("SITE_URL", "https://crawlr.lol").rstrip("/")
UI_DIR = Path("static/v2")
PAGES_DIR = Path("pages")
REPO_URL = "https://github.com/Err0ric/crawlr"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    log.info("crawlr started", extra={"version": APP_VERSION, "assets": asset_fingerprint()})
    # One throwaway phone worker run in the background, so the first real lookup is not the one
    # that compiles the numbering library. It never blocks startup and its failure is ignored.
    warm = asyncio.create_task(phone_lookup.warm())
    yield
    warm.cancel()
    log.info("crawlr stopping")


# The generated API docs are for development. In production they only advertise the
# endpoint list, so they are off unless ENABLE_API_DOCS is set.
API_DOCS = os.getenv("ENABLE_API_DOCS", "").strip().lower() in ("1", "true", "yes", "on")

app = FastAPI(
    title="CrawlR", version=APP_VERSION, lifespan=lifespan,
    docs_url="/docs" if API_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if API_DOCS else None,
)

# Middleware runs in reverse registration order on the way in, so the request context
# (request id + access log) is registered last to wrap everything, and gzip sits just
# inside it so every response body can be compressed.
app.add_middleware(RunSessionMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(BodyLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(GZipMiddleware, minimum_size=1024)
app.add_middleware(RequestContextMiddleware)


@app.exception_handler(AIError)
async def ai_error_handler(_request: Request, exc: AIError):
    """Provider failures (bad key, rate limit, outage) become a typed JSON error, not a bare 500."""
    headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
    return JSONResponse(status_code=exc.status, content={"detail": exc.message, "code": exc.code}, headers=headers)


# ---- static assets ---------------------------------------------------------------
# The UI is plain ES modules with no build step. To make them cacheable forever without
# renaming files, the page references them under /assets/<fingerprint>/..., where the
# fingerprint is a hash of every file in static/v2. Relative imports between modules
# resolve under the same prefix, so one changed file gives every asset a new URL.
_fingerprint_cache: tuple[tuple, str] | None = None


def asset_fingerprint() -> str:
    global _fingerprint_cache
    files = sorted(p for p in UI_DIR.rglob("*") if p.is_file() and p.suffix != ".md")
    signature = tuple((str(p), p.stat().st_mtime_ns, p.stat().st_size) for p in files)
    if _fingerprint_cache and _fingerprint_cache[0] == signature:
        return _fingerprint_cache[1]
    h = hashlib.sha256()
    for p in files:
        h.update(str(p.relative_to(UI_DIR)).encode())
        h.update(p.read_bytes())
    _fingerprint_cache = (signature, h.hexdigest()[:12])
    return _fingerprint_cache[1]


def _render(path: Path) -> str:
    html = path.read_text(encoding="utf-8")
    return html.replace("/static/v2/", f"/assets/{asset_fingerprint()}/").replace("{{SITE_URL}}", SITE_URL)


def render_index() -> str:
    return _render(UI_DIR / "index.html")


def render_page(name: str) -> str:
    """A standalone page from pages/ (privacy, not found). Same asset and URL rewriting as the app."""
    return _render(PAGES_DIR / f"{name}.html")


class FingerprintedStatic(StaticFiles):
    """Serves static/v2 under /assets/<anything>/. The first path segment is only a cache
    key, so a page loaded before a deploy can still fetch its assets afterwards."""

    async def get_response(self, path: str, scope):
        _, _, rest = path.partition("/")
        return await super().get_response(rest, scope)


app.mount("/assets", FingerprintedStatic(directory=str(UI_DIR)), name="assets")
app.mount("/static", StaticFiles(directory="static"), name="static")

app.include_router(recon.router, prefix="/api/recon", tags=["recon"])
app.include_router(recon_identity.router, prefix="/api/recon", tags=["recon"])
app.include_router(recon_people.router, prefix="/api/recon", tags=["recon"])
app.include_router(recon_domain.router, prefix="/api/recon", tags=["recon"])
app.include_router(analyze.router, prefix="/api/analyze", tags=["analyze"])
app.include_router(recon_infra.router, prefix="/api/infra", tags=["infra"])
app.include_router(hash_lookup.router, prefix="/api/hash", tags=["hash"])
app.include_router(email_headers.router, prefix="/api/email", tags=["email"])
app.include_router(phone.router, prefix="/api/phone", tags=["phone"])


# HEAD is allowed on pages so uptime monitors, link checkers and crawlers get a 200.
@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def root():
    return HTMLResponse(render_index())


@app.api_route("/v2", methods=["GET", "HEAD"], include_in_schema=False)
def v2():
    """Alias for links shared during the v2 rollout."""
    return RedirectResponse("/", status_code=308)


@app.api_route("/classic", methods=["GET", "HEAD"], include_in_schema=False)
def classic():
    """The original single-file interface was retired; old bookmarks land on the current UI."""
    return RedirectResponse("/", status_code=308)


@app.api_route("/privacy", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def privacy():
    return HTMLResponse(render_page("privacy"))


# Paths that answer machines: a miss there stays JSON (or the static mount's plain text).
_MACHINE_PREFIXES = ("/api/", "/assets/", "/static/", "/.well-known/")


@app.exception_handler(StarletteHTTPException)
async def http_error_handler(request: Request, exc: StarletteHTTPException):
    """A person who follows a dead link gets a page with a way back; everything else keeps
    FastAPI's JSON error. The status is 404 either way."""
    wants_html = "text/html" in request.headers.get("accept", "")
    if exc.status_code == 404 and wants_html and not request.url.path.startswith(_MACHINE_PREFIXES):
        return HTMLResponse(render_page("404"), status_code=404)
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=getattr(exc, "headers", None))


@app.api_route("/.well-known/security.txt", methods=["GET", "HEAD"], include_in_schema=False)
def security_txt():
    """RFC 9116. Reports go through GitHub's private advisories, as SECURITY.md says. Expires is
    required and must stay in the future, so it is always 180 days from now, at midnight UTC."""
    expires = (datetime.now(timezone.utc) + timedelta(days=180)).strftime("%Y-%m-%dT00:00:00Z")
    return PlainTextResponse(
        f"Contact: {REPO_URL}/security/advisories/new\n"
        f"Expires: {expires}\n"
        "Preferred-Languages: en\n"
        f"Canonical: {SITE_URL}/.well-known/security.txt\n"
        f"Policy: {REPO_URL}/security/policy\n"
    )


@app.api_route("/robots.txt", methods=["GET", "HEAD"], include_in_schema=False)
def robots():
    return PlainTextResponse(f"User-agent: *\nAllow: /\nDisallow: /api/\n\nSitemap: {SITE_URL}/sitemap.xml\n")


@app.api_route("/sitemap.xml", methods=["GET", "HEAD"], include_in_schema=False)
def sitemap():
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{SITE_URL}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n"
        f"  <url><loc>{SITE_URL}/privacy</loc><changefreq>yearly</changefreq><priority>0.3</priority></url>\n"
        "</urlset>\n"
    )
    return Response(content=xml, media_type="application/xml")


@app.api_route("/favicon.ico", methods=["GET", "HEAD"], include_in_schema=False)
def favicon():
    """A real .ico for clients that do not read the SVG icon (some feed readers, link unfurlers
    and older browsers ask for this path whatever the page says)."""
    return Response(content=Path("static/favicon.ico").read_bytes(), media_type="image/x-icon")


@app.get("/api/quota", tags=["meta"])
def quota(request: Request):
    """Free-AI availability and remaining calls for the caller's IP. Drives the Settings UI."""
    return quota_status(client_ip(request))


@app.get("/api/health", tags=["meta"])
def health():
    """Liveness probe for Railway and uptime monitors."""
    return {"status": "ok", "service": "crawlr", "version": APP_VERSION}


@app.head("/api/health", include_in_schema=False)
def health_head():
    """HEAD for monitors that do not send GET. Kept out of the schema so the operation id stays unique."""
    return Response()
