"""
What a site is built with, matched on the headers and the markup of its home page.

One guarded GET, redirects followed. At most MAX_BYTES of the page are read (core.capfetch),
the call has DEADLINE seconds, and the matching runs on the parse pool (core.parsepool).
"""

import asyncio
import re

import httpx

from core import charset, parsepool
from core.capfetch import CappedTransport, release
from core.errors import error_fields
from core.netguard import safe_fetch

MAX_BYTES = 1_500_000
TIMEOUT = 10                  # seconds per connect or read
DEADLINE = 25                 # seconds for the fetch, its redirects included


SIGNATURES = {
    "cms": {
        "WordPress": [
            lambda h, b, c: "wordpress" in h.get("x-powered-by", "").lower(),
            lambda h, b, c: "wp-content" in b or "wp-json" in b,
        ],
        "Drupal": [
            lambda h, b, c: "drupal" in h.get("x-generator", "").lower(),
            lambda h, b, c: "sites/default/files" in b,
        ],
        "Joomla": [
            lambda h, b, c: "/components/com_" in b,
        ],
        "Shopify": [
            lambda h, b, c: "x-shopid" in h,
            lambda h, b, c: "myshopify.com" in b,
        ],
        "Ghost": [
            lambda h, b, c: "x-ghost-cache" in h,
        ],
        "Squarespace": [
            lambda h, b, c: "static.squarespace.com" in b,
        ],
        "Wix": [
            lambda h, b, c: "x-wix-request-id" in h,
        ],
    },
    "server": {
        "nginx": [lambda h, b, c: "nginx" in h.get("server", "").lower()],
        "Apache": [lambda h, b, c: "apache" in h.get("server", "").lower()],
        "IIS": [lambda h, b, c: "iis" in h.get("server", "").lower()],
        "Caddy": [lambda h, b, c: "caddy" in h.get("server", "").lower()],
        "LiteSpeed": [lambda h, b, c: "litespeed" in h.get("server", "").lower()],
    },
    "language": {
        "PHP": [
            lambda h, b, c: "php" in h.get("x-powered-by", "").lower(),
            lambda h, b, c: "PHPSESSID" in c,
        ],
        "Python": [
            lambda h, b, c: any(
                x in h.get("x-powered-by", "").lower()
                for x in ["python", "django", "flask"]
            ),
        ],
        "Ruby": [
            lambda h, b, c: "phusion passenger" in h.get("x-powered-by", "").lower(),
        ],
        "Node.js": [
            lambda h, b, c: "express" in h.get("x-powered-by", "").lower(),
        ],
    },
    "cdn": {
        "Cloudflare": [lambda h, b, c: "cf-ray" in h],
        "Fastly": [lambda h, b, c: "x-served-by" in h],
        "AWS CloudFront": [lambda h, b, c: "x-amz-cf-id" in h],
        "Akamai": [lambda h, b, c: "x-check-cacheable" in h],
        "Varnish": [lambda h, b, c: "x-varnish" in h],
    },
    "frameworks": {
        "React": [lambda h, b, c: bool(re.search(r"react\.production|react\.js|react\.min\.js", b))],
        "Vue.js": [lambda h, b, c: bool(re.search(r"vue\.js|vue\.min\.js", b))],
        "Angular": [lambda h, b, c: "__ng_app__" in b or "angular.js" in b],
        "jQuery": [lambda h, b, c: bool(re.search(r"jquery\.min\.js|jquery-", b))],
        "Next.js": [lambda h, b, c: "_next/static" in b],
        "Nuxt.js": [lambda h, b, c: "nuxt.js" in b or "__nuxt" in b],
    },
    "analytics": {
        "Google Analytics": [
            lambda h, b, c: bool(re.search(r"gtag/js|ga\.js|analytics\.js", b)),
        ],
        "Meta Pixel": [lambda h, b, c: "connect.facebook.net/fbevents" in b],
        "Hotjar": [lambda h, b, c: "static.hotjar.com" in b],
        "Mixpanel": [lambda h, b, c: "cdn.mxpnl.com" in b],
    },
}

SECURITY_HEADERS = [
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "strict-transport-security",
    "permissions-policy",
]


def _inner_transport() -> httpx.AsyncBaseTransport:
    """The real network transport. Tests replace this with a mock.
    verify=False is deliberate: sites with broken certificates are still worth fingerprinting.
    safe_fetch vets and pins every hop, so this cannot reach internal hosts."""
    return httpx.AsyncHTTPTransport(verify=False)


async def _fetch(url: str) -> httpx.Response:
    transport = CappedTransport(_inner_transport(), MAX_BYTES, truncate=True)
    async with httpx.AsyncClient(transport=transport, timeout=TIMEOUT) as client:
        # Only gzip is asked for: it is the one compression the cap can bound.
        got = await safe_fetch(client, url, headers={"Accept-Encoding": "gzip"})
    return release(got.response)


def _detect(headers: dict, content: bytes, cookies: str) -> dict:
    """{category: [technology]} for a page's lower-case headers, body and cookies."""
    body = charset.decode(content, headers.get("content-type", "")).lower()
    detected: dict[str, list[str]] = {}
    for category, techs in SIGNATURES.items():
        names = [name for name, checks in techs.items() if any(check(headers, body, cookies) for check in checks)]
        if names:
            detected[category] = names
    return detected


async def run_tech_fingerprint(domain: str) -> dict:
    """Fetch a URL and fingerprint its technology stack."""
    url = domain.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    result = {
        "domain": domain,
        "found": False,
        "detected_tech": {},
        "security_headers": {"present": [], "missing": []},
    }

    try:
        resp = await asyncio.wait_for(_fetch(url), DEADLINE)
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        cookies_str = resp.headers.get("set-cookie", "")
        result["detected_tech"] = await parsepool.run(_detect, headers_lower, resp.content, cookies_str)

        # Check security headers
        for header in SECURITY_HEADERS:
            if header in headers_lower:
                result["security_headers"]["present"].append(header)
            else:
                result["security_headers"]["missing"].append(header)
        if result["security_headers"]["present"] or result["security_headers"]["missing"]:
            result["found"] = True

    except Exception as e:
        result.update(error_fields(e))

    return result
