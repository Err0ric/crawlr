"""
Files a site publishes about itself: security.txt, robots.txt, and the favicon.

Three small requests to the target's web server, each through the outbound guard.
robots.txt often names the paths an owner would rather not have indexed; the favicon
hash lets an investigator find other hosts serving the same icon in Shodan.

At most MAX_BYTES of each file are read (core.capfetch) and the whole call has DEADLINE
seconds. An icon longer than that is left out: the hash of part of a file matches nothing.
"""

import asyncio
import base64
import hashlib
import re

import httpx

from core import charset
from core.capfetch import BadEncoding, CappedTransport, was_capped
from core.errors import error_fields
from core.netguard import BlockedTarget, safe_fetch

UA = "Mozilla/5.0 (compatible; CrawlR/1.0; +https://crawlr.lol)"
MAX_BYTES = 300_000
TIMEOUT = 10                  # seconds per connect or read
DEADLINE = 40                 # seconds for the whole call
INTERESTING = re.compile(r"admin|login|signin|backup|\.bak|\.sql|\.zip|\.env|\.git|config|internal|private|staging|dev\b|test\b|api|graphql|swagger|debug|phpinfo|wp-admin|cgi-bin|dashboard|console|upload|secret|token|\.json|\.xml|\.log", re.I)


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, returned as a signed int (the form Shodan indexes)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed
    rounded = len(data) & ~3
    for i in range(0, rounded, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[rounded:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= len(data)
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def favicon_hash(data: bytes) -> int:
    # Shodan hashes the base64 text with a newline every 76 characters, as encodebytes writes it.
    return murmur3_32(base64.encodebytes(data))


def parse_security_txt(text: str) -> dict:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        if k in ("contact", "expires", "policy", "encryption", "acknowledgments", "hiring", "canonical", "preferred-languages"):
            fields.setdefault(k, []).append(v.strip()[:300])
    return fields


def parse_robots(text: str) -> dict:
    paths, maps = {}, {}          # dicts keep the order and drop repeats without a scan of the list
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        k, sep, v = line.partition(":")
        v = v.strip()
        if not sep or not v:
            continue
        if k.strip().lower() == "disallow" and v != "/":
            paths.setdefault(v[:200])
        elif k.strip().lower() == "sitemap":
            maps.setdefault(v[:300])
    disallow, sitemaps = list(paths), list(maps)
    return {
        "disallow_count": len(disallow),
        "interesting": [p for p in disallow if INTERESTING.search(p)][:40],
        "disallow": disallow[:80],
        "sitemaps": sitemaps[:10],
    }


def _inner_transport() -> httpx.AsyncBaseTransport:
    """The real network transport. Tests replace this with a mock."""
    return httpx.AsyncHTTPTransport()


async def _get(client: httpx.AsyncClient, url: str) -> httpx.Response:
    # Only gzip is asked for: it is the one compression the cap can bound.
    got = await safe_fetch(client, url, headers={"User-Agent": UA, "Accept-Encoding": "gzip"}, max_redirects=4)
    return got.response


def _text(r: httpx.Response) -> str:
    return charset.decode(r.content, r.headers.get("content-type", "")) if r.status_code == 200 else ""


async def run_wellknown(domain: str) -> dict:
    out: dict = {"domain": domain, "found": False, "security_txt": None, "robots": None, "favicon": None}
    base = f"https://{domain}"
    transport = CappedTransport(_inner_transport(), MAX_BYTES, truncate=True)
    try:
        async with asyncio.timeout(DEADLINE), httpx.AsyncClient(transport=transport, timeout=TIMEOUT) as client:
            for path in ("/.well-known/security.txt", "/security.txt"):
                body = _text(await _get(client, base + path))
                if body and "contact:" in body.lower() and "<html" not in body[:300].lower():
                    out["security_txt"] = {"url": base + path, **parse_security_txt(body)}
                    break
            r = await _get(client, base + "/robots.txt")
            body = _text(r)
            if r.status_code == 200 and "<html" not in body[:300].lower():
                out["robots"] = parse_robots(body)
            r = await _get(client, base + "/favicon.ico")
            data = r.content if r.status_code == 200 else b""
            if data and not data[:200].lstrip().lower().startswith((b"<!doctype", b"<html")) and not was_capped(r):
                h = favicon_hash(data)
                out["favicon"] = {
                    "hash": h, "md5": hashlib.md5(data).hexdigest(), "bytes": len(data),
                    "shodan_query": f"http.favicon.hash:{h}",
                }
    except (BadEncoding, BlockedTarget, httpx.HTTPError, LookupError, OSError) as e:      # OSError holds the deadline's TimeoutError
        if not (out["security_txt"] or out["robots"] or out["favicon"]):
            return {**out, **error_fields(e)}
    out["found"] = bool(out["security_txt"] or out["robots"] or out["favicon"])
    return out
