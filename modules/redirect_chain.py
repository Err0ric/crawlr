"""
Where a link goes: every redirect for a URL or a domain, hop by hop.

Only the status and the headers of each hop are read (core.capfetch.HeadersOnlyTransport), and
the whole chain has DEADLINE seconds.
"""

import asyncio
from urllib.parse import urlsplit

import httpx

from core.capfetch import HeadersOnlyTransport
from core.errors import error_fields
from core.netguard import safe_fetch
from core.validate import same_site

TIMEOUT = 15                  # seconds per connect or read
DEADLINE = 45                 # seconds for the whole chain
MAX_REDIRECTS = 20


def _inner_transport() -> httpx.AsyncBaseTransport:
    """The real network transport. Tests replace this with a mock.
    verify=False is deliberate: the point is to trace where a link goes, even over a bad
    certificate. safe_fetch vets and pins every hop, so the chain cannot reach internal hosts."""
    return httpx.AsyncHTTPTransport(verify=False)


def is_clean_chain(start_url: str, final_url: str) -> bool:
    """A chain is clean when it ends on the same registrable domain it started on
    and does not drop from https to http. 'evila.com' is not the same site as 'a.com'."""
    start, final = urlsplit(start_url), urlsplit(final_url)
    if not final.hostname:
        return False
    if start.scheme == "https" and final.scheme != "https":
        return False
    return same_site(start.hostname or "", final.hostname)


async def _follow(url: str):
    """(the url the chain started on, what safe_fetch returned)."""
    async with httpx.AsyncClient(transport=HeadersOnlyTransport(_inner_transport()), timeout=TIMEOUT) as client:
        try:
            return url, await safe_fetch(client, url, max_redirects=MAX_REDIRECTS)
        except httpx.ConnectError:
            # Nothing on 443: try plain http once.
            if not url.startswith("https://"):
                raise
            url = "http://" + url[8:]
            return url, await safe_fetch(client, url, max_redirects=MAX_REDIRECTS)


async def run_redirect_chain(target: str) -> dict:
    """Follow all redirects for a URL/domain and capture each hop."""
    url = target.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    empty = {"target": target, "found": False, "hops": [], "final_url": "", "hop_count": 0, "is_clean": False}
    try:
        url, got = await asyncio.wait_for(_follow(url), DEADLINE)
    except Exception as e:
        return {**empty, **error_fields(e)}

    hops = [{"step": i, "url": h["url"], "status_code": h["status_code"], "server": h["server"]} for i, h in enumerate(got.hops, 1)]
    return {
        "target": target,
        "found": True,
        "hops": hops,
        "final_url": got.url,
        "hop_count": len(hops),
        "is_clean": is_clean_chain(url if target.startswith("http") else "https://" + target.strip(), got.url),
    }
