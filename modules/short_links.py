"""
Short links: where a link shortener's address leads.

A link-in-bio page often lists a short address (bit.ly/abc) in place of the account it leads
to. This asks the shortener, and only the shortener, where the address goes.

What this module touches:

  * one GET per hop to a host in SHORTENERS, through core.pinned (so through core.netguard:
    the name is resolved once and the connection goes to a vetted public address). The body is
    never read: only the status and the Location header are.
  * A hop is followed only when it leads to another shortener's address, MAX_HOPS requests at
    most. The address a chain ends on is returned and never requested: no host outside
    SHORTENERS is ever contacted from here.
  * The destination goes through base.safe_link like every other link, so an adult or dating
    site, a picture and an address that is not plain http or https are answered "".
  * A short address that leads to an adult or dating site is taken off the row by the caller,
    like a plain link to one: expand() names it with an empty destination.

Any failure (a shortener that will not answer, a chain longer than MAX_HOPS, a short address
that does not redirect) is "": the short address then stays on the row as it was. Nothing
from an address is logged.
"""

import asyncio
from urllib.parse import urljoin, urlsplit

import httpx

from core import adult_sites, pinned
from modules.profiles.base import safe_link

SHORTENERS = frozenset({"bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "rebrand.ly", "cutt.ly", "t.ly", "tiny.cc", "shorturl.at"})
MAX_HOPS = 3
DEADLINE = 4.0                # seconds for one hop
MAX_PER_PAGE = 3              # short addresses asked about on one page


def is_short(url) -> bool:
    """A shortener's address with something after the host: https://bit.ly/abc."""
    address = safe_link(url)
    if not address:
        return False
    parts = urlsplit(address)
    host = (parts.hostname or "").lower().removeprefix("www.")
    return host in SHORTENERS and len(parts.path.strip("/")) > 0


async def unwrap(client: httpx.AsyncClient, url: str) -> str:
    """The address a short address leads to, or "" when that could not be read."""
    return await _follow(client, url) or ""


async def _follow(client: httpx.AsyncClient, url: str) -> str | None:
    """Where a short address leads. "": an adult or dating site. None: not known."""
    current = safe_link(url)
    for _ in range(MAX_HOPS):
        if not is_short(current):
            return None
        parts = urlsplit(current)
        asked = f"https://{parts.hostname.lower()}{parts.path}" + (f"?{parts.query}" if parts.query else "")
        try:
            got = await pinned.get(client, asked, max_bytes=1, read_statuses=(), deadline=DEADLINE)
        except Exception:  # noqa: BLE001 - a shortener that cannot be asked leaves the short address as it was
            return None
        if got.status not in (301, 302, 303, 307, 308) or not got.location:
            return None
        target = urljoin(asked, got.location.strip())
        if adult_sites.is_adult_site(url=target):
            return ""
        current = safe_link(target)
        if current and not is_short(current):
            return current
    return None


async def expand(client: httpx.AsyncClient, links: list[str]) -> dict[str, str]:
    """{short address: where it leads} for the first MAX_PER_PAGE short addresses in `links`
    that could be read. An empty destination: an adult or dating site, which is not named."""
    short = [u for u in links if is_short(u)][:MAX_PER_PAGE]
    if not short:
        return {}
    found = await asyncio.gather(*(_follow(client, u) for u in short))
    return {u: dest for u, dest in zip(short, found) if dest is not None}
