"""
Names, bios, links and addresses read from public profile pages.

Each page is one guarded GET (every redirect vetted before it is requested). At most MAX_BYTES
of it are read (core.capfetch), it has PAGE_DEADLINE seconds, a whole call has CALL_DEADLINE,
and reading the markup runs on the parse pool (core.parsepool) with patterns whose repeats are
all bounded, so a page's size or shape cannot hold the server up. A page that was not reached
in time is a failed row, never an empty profile.
"""

import asyncio
import re
import time
from urllib.parse import urljoin

import httpx

from core import adult_sites, charset, parsepool
from core.boilerplate import clean_bio
from core.capfetch import CappedTransport, release
from core.errors import error_fields
from core.netguard import safe_fetch

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                  "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    # Only gzip is asked for: it is the one compression the cap can bound.
    "Accept-Encoding": "gzip",
}
TIMEOUT = 12                  # seconds per connect or read
PAGE_DEADLINE = 20            # seconds for one page, its redirects included
CALL_DEADLINE = 120           # seconds for all the pages of one call
MAX_BYTES = 2_000_000
MAX_NAME = 300                # characters of a title read before it is tidied
MAX_META = 2000               # characters kept of a meta tag

# Patterns for extraction
EMAIL_RE = re.compile(r'(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,63}')
CLASS_RE = re.compile(r'class="([^"]{0,1000})"', re.IGNORECASE)
CLASS_TEXT_RE = re.compile(r'[^>]{0,1000}>([^<]{5,500})')
BIO_CLASSES = ("bio", "about", "description")      # in order of preference
MAX_BIO_BLOCKS = 200          # matching elements looked at on one page
URL_RE = re.compile(r'https?://[^\s"\'<>]{5,120}')
LOCATION_KEYWORDS = re.compile(
    r'\b(?:based in|located in|living in|from|📍|🌍|🏠)\s*([A-Z][a-zA-Z\s,]{3,40})',
    re.IGNORECASE
)


def _extract_meta(html: str, attr: str) -> str:
    """Extract content from meta tags."""
    m = re.search(
        rf'<meta\s+(?:property|name)="{re.escape(attr)}"\s+content="([^"]*)"',
        html, re.IGNORECASE
    )
    if not m:
        m = re.search(
            rf'<meta\s+content="([^"]*)"\s+(?:property|name)="{re.escape(attr)}"',
            html, re.IGNORECASE
        )
    return m.group(1)[:MAX_META].strip() if m else ""


def _extract_text_block(html: str, max_len: int = 500) -> str:
    """Extract visible text from bio/about sections."""
    found: dict[str, str] = {}
    looked = 0
    for m in CLASS_RE.finditer(html):
        names = m.group(1).lower()
        kinds = [k for k in BIO_CLASSES if k in names and k not in found]
        if not kinds:
            continue
        text = CLASS_TEXT_RE.match(html, m.end())
        if text:
            found.update(dict.fromkeys(kinds, text.group(1).strip()[:max_len]))
        looked += 1
        if BIO_CLASSES[0] in found or looked >= MAX_BIO_BLOCKS:
            break
    return next((found[k] for k in BIO_CLASSES if k in found), "")


def _read_page(content: bytes, content_type: str, url: str, site: str) -> dict:
    return _scrape_profile(charset.decode(content, content_type), url, site=site)


def _scrape_profile(html: str, url: str, site: str = "") -> dict:
    """Extract structured data from a profile page's HTML."""
    result = {
        "display_name": "",
        "bio": "",
        "emails": [],
        "links": [],
        "location": "",
    }

    # Display name from og:title or title tag
    og_title = _extract_meta(html, "og:title")[:MAX_NAME]
    if og_title:
        # Clean common suffixes like "(@user) / X" or "| GitHub"
        name = re.sub(r'\s*[\|/·–—-]\s*\S+$', '', og_title).strip()
        name = re.sub(r'\s*\(@?\w+\)\s*', ' ', name).strip()
        result["display_name"] = name[:100]
    elif not og_title:
        title_m = re.search(r'<title>([^<]{1,200})</title>', html)
        if title_m:
            name = re.sub(r'\s*[\|/·–—-]\s*\S+$', '', title_m.group(1)).strip()
            result["display_name"] = name[:100]

    # Bio from og:description or bio elements
    og_desc = _extract_meta(html, "og:description")
    bio_block = _extract_text_block(html)
    # Platform boilerplate ("x streams live on Twitch! ...") is not a bio. Take the first
    # candidate that has something a person wrote; flag it when all there was is boilerplate.
    name = result["display_name"]
    candidates = [c for c in (bio_block, og_desc) if c and c.strip()]
    bio = next((b for b in (clean_bio(c, site, "", name) for c in candidates) if b), "")
    result["bio"] = bio[:500]
    if candidates and not bio:
        result["bio_boilerplate"] = True

    # Emails
    emails = set(EMAIL_RE.findall(html))
    # Filter out common false positives
    emails = {e for e in emails if not any(
        fp in e.lower() for fp in ['@example.', '@sentry.', '@w3.org', 'noreply', 'webpack']
    )}
    result["emails"] = sorted(emails)[:5]

    # Linked URLs (from href attributes, filtering noise)
    href_urls = re.findall(r'href="(https?://[^"]{5,120})"', html)
    seen = set()
    external_links = []
    for u in href_urls:
        u_lower = u.lower()
        # Skip same-site links, assets, trackers
        if any(skip in u_lower for skip in [
            'cdn.', 'static.', 'assets.', 'analytics.', 'google-analytics.',
            'favicon', '.css', '.js', '.png', '.jpg', '.svg', 'javascript:',
            'policies', 'terms', 'privacy', 'help.', 'support.',
        ]):
            continue
        domain = re.search(r'https?://([^/]+)', u)
        if domain and domain.group(1) not in seen:
            seen.add(domain.group(1))
            external_links.append(u)
        if len(external_links) >= 8:
            break
    result["links"] = external_links

    # Location
    loc_m = LOCATION_KEYWORDS.search(html)
    if loc_m:
        result["location"] = loc_m.group(1).strip()[:60]
    else:
        # Try og:locale or location meta
        loc_meta = _extract_meta(html, "og:locale")
        if loc_meta:
            result["location"] = loc_meta

    return result


ADULT_REFUSAL = "CrawlR does not read profile pages on adult or dating sites."
MAX_REDIRECTS = 5


class AdultSiteRefused(Exception):
    """The URL, or a redirect on the way, is on an adult or dating site."""


def _inner_transport() -> httpx.AsyncBaseTransport:
    """The real network transport."""
    return httpx.AsyncHTTPTransport()


async def _fetch_page(client: httpx.AsyncClient, url: str) -> httpx.Response:
    """GET `url` through core.netguard, one hop at a time, so that a redirect to an adult or
    dating site is refused before it is requested. This scraper has no handle to run the minor
    guard on and no opt-in, so it never opens such a site at all."""
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        if adult_sites.is_adult_site(url=current):
            raise AdultSiteRefused()
        resp = (await safe_fetch(client, current, follow_redirects=False)).response
        location = resp.headers.get("location", "")
        if not (resp.is_redirect and location):
            return release(resp)
        current = urljoin(current, location)
    raise httpx.TooManyRedirects(f"more than {MAX_REDIRECTS} redirects", request=resp.request)


async def scrape_profiles(urls: list[dict], timeout: int = TIMEOUT) -> list[dict]:
    """Scrape a list of profile URLs.

    Each item in urls should be: {"site": "GitHub", "url": "https://..."}
    Returns list of: {"site": ..., "url": ..., "display_name": ..., "bio": ..., ...}
    """
    results = []
    started = time.monotonic()
    transport = CappedTransport(_inner_transport(), MAX_BYTES, truncate=True)
    # Redirects are walked by safe_fetch so every hop is checked against the SSRF rules.
    async with httpx.AsyncClient(transport=transport, timeout=timeout, headers=HEADERS) as client:
        for item in urls[:20]:  # Cap at 20 profiles
            site = item.get("site", "")
            url = item.get("url", "")
            if not url:
                continue
            try:
                left = CALL_DEADLINE - (time.monotonic() - started)
                if left <= 0:
                    raise TimeoutError("the time for this set of pages ran out")
                resp = await asyncio.wait_for(_fetch_page(client, url), min(PAGE_DEADLINE, left))
                if resp.status_code != 200:
                    results.append({
                        "site": site, "url": url,
                        **error_fields(code="upstream", detail=f"HTTP {resp.status_code}"),
                    })
                    continue
                data = await parsepool.run(_read_page, resp.content, resp.headers.get("content-type", ""), url, site)
                data["site"] = site
                data["url"] = url
                results.append(data)
            except AdultSiteRefused:
                results.append({
                    "site": site, "url": url,
                    **error_fields(code="adult_site", message=ADULT_REFUSAL),
                })
            except Exception as e:
                results.append({
                    "site": site, "url": url,
                    **error_fields(e),
                })
    return results
