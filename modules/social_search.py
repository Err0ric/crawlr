"""Profile pages on the large social sites for a person's name, through Brave Search.

Instagram, X, TikTok, YouTube, Reddit and LinkedIn have no name search that can be asked without
an account. A search engine has read their public profile pages, so the name is searched there,
once per site, as an exact phrase held to that site.

The investigator brings their own Brave Search key (Settings); CrawlR has none. One search is six
requests to api.search.brave.com.

What comes back is kept narrow on purpose:

  - only the address of a profile page itself (not a post, a video or a search page), with the
    handle read from that address and the page title the search engine gave it
  - no snippet, no picture, no date and nothing else from the result
  - no cache and no copy on the server: Brave's terms allow transient use only, and the page
    keeps these rows out of saved cases and exports for the same reason

A profile found for a name is a candidate. It is not shown to be the person meant.
A site that could not be asked is "failed", never "none".
"""

import asyncio
import re
from urllib.parse import unquote, urlsplit

import httpx

from core.errors import error_fields

API = "https://api.search.brave.com/res/v1/web/search"
PER_SITE = 10          # results asked per site (the API allows up to 20)
MAX_PROFILES = 40      # rows returned over all sites
TITLE_MAX = 120
TIMEOUT = 12
AT_ONCE = 3            # requests in flight; the plan allows far more a second
SOURCE = "Brave Search"

_HANDLE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")

# Each site: the host searched, the hosts a result may be on, the path of a profile page (group 1
# is the handle), the address a profile is given back as, and first path words that are pages of the site, not people. Kept in step with
# PROFILE_SITES in static/v2/js/core.js, which reads the same addresses again in the browser.
SITES = [
    {"site": "Instagram", "page": "https://www.instagram.com/{}/", "search": "instagram.com", "hosts": {"instagram.com"}, "path": re.compile(r"^/([^/]+)/?$"),
     "not": {"p", "reel", "reels", "explore", "accounts", "stories", "direct", "about", "developer", "legal", "tv"}},
    {"site": "X", "page": "https://x.com/{}", "search": "x.com", "hosts": {"x.com", "twitter.com"}, "path": re.compile(r"^/([^/]+)/?$"),
     "not": {"home", "explore", "search", "i", "settings", "login", "signup", "notifications", "messages", "compose", "tos", "privacy", "hashtag", "intent", "share"}},
    {"site": "TikTok", "page": "https://www.tiktok.com/@{}", "search": "tiktok.com", "hosts": {"tiktok.com"}, "path": re.compile(r"^/@([^/]+)/?$"), "not": set()},
    {"site": "YouTube", "page": "https://www.youtube.com/@{}", "search": "youtube.com", "hosts": {"youtube.com"}, "path": re.compile(r"^/@([^/]+)/?$"), "not": set()},
    {"site": "Reddit", "page": "https://www.reddit.com/user/{}/", "search": "reddit.com", "hosts": {"reddit.com"}, "path": re.compile(r"^/(?:user|u)/([^/]+)/?$"), "not": set()},
    {"site": "LinkedIn", "page": "https://www.linkedin.com/in/{}/", "search": "linkedin.com", "hosts": {"linkedin.com"}, "path": re.compile(r"^/in/([^/]+)/?$"), "not": set()},
]
SITE_NAMES = [s["site"] for s in SITES]
_PREFIXES = ("www.", "m.", "mobile.", "old.", "new.")

# Brave's error codes (its API reference) and what they mean for the investigator.
_KEY_CODES = {"SUBSCRIPTION_TOKEN_INVALID", "SUBSCRIPTION_NOT_FOUND"}
_SPENT_CODES = {"QUOTA_LIMITED", "CREDIT_EXHAUSTED", "USAGE_LIMIT_EXCEEDED"}
KEY_MESSAGE = "Brave Search rejected the key. Check it in Settings."
SPENT_MESSAGE = "The Brave Search key has no credit left for this month. Nothing more can be asked with it until it is topped up or the month ends."


def query_for(name: str, site: dict) -> str:
    """The exact name, in quotes, held to one site. A quote mark in the name would end the phrase,
    so it is dropped; inside the quotes a word like OR is only a word."""
    phrase = re.sub(r"\s+", " ", re.sub(r'["“”]', " ", name)).strip()
    return f'"{phrase}" site:{site["search"]}'


def profile_of(url: object, site: dict) -> dict | None:
    """{"handle", "url"} when the address is a profile page on this site, else None. The address
    returned is written from the site's own pattern and the handle, so nothing else of the result's URL (a
    query string, a fragment) is passed on."""
    if not isinstance(url, str) or len(url) > 300:
        return None
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or parts.username or parts.password or port:
        return None
    host = (parts.hostname or "").lower()
    for prefix in _PREFIXES:
        if host.startswith(prefix):
            host = host[len(prefix):]
            break
    if site["site"] == "LinkedIn":
        host = re.sub(r"^[a-z]{2}\.(?=linkedin\.com$)", "", host)      # uk.linkedin.com and the like
    if host not in site["hosts"]:
        return None
    found = site["path"].match(unquote(parts.path))
    if not found:
        return None
    handle = found.group(1)
    if handle.lower() in site["not"] or not _HANDLE.fullmatch(handle):
        return None
    return {"handle": handle, "url": site["page"].format(handle)}


def _title(value: object) -> str:
    """The page title as plain text on one line. Tags the engine may leave in are taken out."""
    if not isinstance(value, str):
        return ""
    text = re.sub(r"<[^>]{0,200}>", "", value)
    return re.sub(r"\s+", " ", "".join(ch for ch in text if ch.isprintable())).strip()[:TITLE_MAX]


def read_results(body: object, site: dict) -> list[dict]:
    """The profile rows in one answer: site, handle, url and title, and nothing else."""
    web = body.get("web") if isinstance(body, dict) else None
    results = web.get("results") if isinstance(web, dict) else None
    rows, seen = [], set()
    for item in results if isinstance(results, list) else []:
        if not isinstance(item, dict):
            continue
        profile = profile_of(item.get("url"), site)
        if not profile or profile["handle"].lower() in seen:
            continue
        seen.add(profile["handle"].lower())
        rows.append({"site": site["site"], "handle": profile["handle"], "url": profile["url"], "title": _title(item.get("title"))})
    return rows


def _refusal(resp: httpx.Response) -> str:
    """Brave's own error code for a refused request, or ""."""
    try:
        error = resp.json().get("error")
        return str(error.get("code") or "")[:60] if isinstance(error, dict) else ""
    except (ValueError, AttributeError):
        return ""


class _Stop(Exception):
    """The key is wrong or spent: asking the other sites would only repeat it."""
    def __init__(self, fields: dict):
        self.fields = fields


async def _ask(client: httpx.AsyncClient, name: str, site: dict, key: str) -> dict:
    """One site's answer: {"state": "ok"|"none", "count", "rows"} or {"state": "failed", ...}."""
    params = {"q": query_for(name, site), "count": PER_SITE, "result_filter": "web", "text_decorations": "false",
              "extra_snippets": "false", "spellcheck": "false", "safesearch": "moderate"}
    headers = {"X-Subscription-Token": key, "Accept": "application/json"}
    try:
        resp = await client.get(API, params=params, headers=headers)
        if resp.status_code == 429 and _refusal(resp) == "RATE_LIMITED":
            # The per-second limit: Brave says to try again after about a second. Once.
            await asyncio.sleep(1.1)
            resp = await client.get(API, params=params, headers=headers)
        if resp.status_code != 200:
            code = _refusal(resp)
            if code in _KEY_CODES or resp.status_code in (401, 403):
                raise _Stop(error_fields(code="auth", message=KEY_MESSAGE, detail=code or f"HTTP {resp.status_code}"))
            if code in _SPENT_CODES or resp.status_code == 402:
                raise _Stop(error_fields(code="rate_limited", message=SPENT_MESSAGE, detail=code or f"HTTP {resp.status_code}"))
            return {"state": "failed", **error_fields(code="rate_limited" if resp.status_code == 429 else "upstream", detail=code or f"HTTP {resp.status_code}")}
        try:
            body = resp.json()
        except ValueError:
            return {"state": "failed", **error_fields(code="bad_response", detail="not JSON")}
        rows = read_results(body, site)
        return {"state": "ok" if rows else "none", "count": len(rows), "rows": rows}
    except _Stop:
        raise
    except Exception as exc:  # noqa: BLE001 - one site's failure is that site's state
        # The type only: an httpx message can carry the request URL, and with it the name.
        return {"state": "failed", **error_fields(exc, detail=type(exc).__name__)}


async def run_social_search(name: str, key: str) -> dict:
    """{name, profiles: [{site, handle, url, title}], sites: {site: {state, ...}}, source, requests}.
    `name` has been through core.validate.person_name. Nothing is cached or stored."""
    empty = {"name": name, "profiles": [], "sites": {}, "source": SOURCE, "requests": 0}
    gate = asyncio.Semaphore(AT_ONCE)
    asked = 0

    async def one(client, site):
        nonlocal asked
        async with gate:
            asked += 1
            return await _ask(client, name, site, key)

    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as client:
            # The first site alone: a wrong key is found with one request, not six.
            first = await one(client, SITES[0])
            rest = await asyncio.gather(*(one(client, s) for s in SITES[1:]), return_exceptions=True)
    except _Stop as stop:
        return {**empty, "requests": asked, **stop.fields}
    stopped = next((r for r in rest if isinstance(r, _Stop)), None)
    answers = [first, *[r if isinstance(r, dict) else {"state": "failed", **error_fields(code="unknown", detail=type(r).__name__)} for r in rest]]
    profiles = [row for a in answers for row in a.get("rows", [])][:MAX_PROFILES]
    sites = {s["site"]: {k: v for k, v in a.items() if k != "rows"} for s, a in zip(SITES, answers)}
    out = {**empty, "profiles": profiles, "sites": sites, "requests": asked}
    if stopped and not any(a["state"] != "failed" for a in answers):
        return {**out, **stopped.fields}
    return out
