"""
Off-platform leads for the adult and dating site mode: where a person's own link page points.

OnlyFans and LoyalFans send the same empty page for every handle, so the adult check cannot say
whether an account exists there. The account is usually reachable another way: creators list it
on a link hub. This module reads those hubs for one handle and returns the creator accounts
they link to, as text. It also runs the two other lookups the mode offers on a click.

Everything here is part of the adult pass:

  - core.adult_guard.gate runs first in every function (and in the router before that). No
    parameter turns it off.
  - Text met on the way goes through the guard again before anything is returned: the page of
    a hub or an archived profile (guard_entries, found_text_block) and the name of every link
    page and linked account (found_name_block). One hit refuses the whole answer, and every
    later adult pass for the handle while its record lasts.
  - Text only. No image, thumbnail or media address is fetched, kept or returned, and every
    answer passes adult_guard.strip_media.
  - Only on a click, one handle at a time. Nothing here runs with the ordinary sources.
  - No paid service and no scraping of a creator search engine. The web search uses the
    investigator's own Brave key for one request and keeps nothing.

1. run_hub_leads(username, pages)
   Reads the handle's page on each hub in HUBS, and up to MAX_PAGES link pages the case already
   found (Linktree, Beacons and the rest: modules/profiles/linkinbio.py drops links to adult
   sites in an ordinary run, so they are read again here for those links alone).

   What each hub sent to CrawlR's own client on 2026-12-20, for its official page and for a
   random 17-character handle:

     AllMyLinks    200 with <link rel="canonical" href="https://allmylinks.com/<handle>">, or 404
     hoo.be        200 with the same canonical form, or 404
     Direct.me     200 with the same canonical form, or 302 to /404
     GetAllMyLinks 301 to another host (gaml.io), which answered 404 for the page asked: no
                   confirmed rule, so no request is made
     mylinks.ai    308 to another site for every handle: no request is made

   "found" needs the page to name itself by that address. A bare 200 is never "found".

   A hub page under the same handle is not shown to be the person's. Whether a linked account
   is "corroborated" is decided in the page (static/v2/js/adult.js), and only for a link page
   the case already ties to the person. An account whose name differs from the handle is
   returned like any other, with the page it was found on.

2. run_promo_search(username, key)
   One Brave Search request with the investigator's own key: the handle as an exact phrase on
   the creator sites and the hubs. Only the address of each result is read, for the account it
   names. Titles and snippets are not returned. A search result is never corroboration.

3. run_profile_archive(username, site, slug)
   For the app-shell sites: asks the Internet Archive which days it captured the profile
   address, then reads the title and description of the newest capture as plain text.

States, everywhere: found / not_found / blocked / unknown stay separate, and a lookup that
could not be made is "failed" with a code. Nothing about a handle is logged.
"""

import asyncio
import json
import re
from html import unescape
from urllib.parse import urlsplit

import httpx

from core import adult_guard, creator_links, pinned
from core.errors import classify, error_fields
from core.logging import get_logger
from modules import archive_diff, link_pages, profile_archive, web_search
from modules.profiles import linkinbio

log = get_logger(__name__)

TIMEOUT = 10.0
MAX_BODY = 600_000
MAX_PAGES = 4
CHUNK = 3500               # characters the guard is given at once: under the rules file's own limit
OVERLAP = 200
MAX_LINES = 1500           # lines of a page the guard also reads each on its own
CONCURRENCY = 3

HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,39}$")
# name, host, how a missing page answers
HUBS = (
    {"name": "AllMyLinks", "host": "allmylinks.com", "gone": (404,)},
    {"name": "hoo.be", "host": "hoo.be", "gone": (404,)},
    {"name": "Direct.me", "host": "direct.me", "gone": (404,), "gone_location": "/404"},
)
# On the adult list (core/adult_sites.py) so no ordinary path reads them, and not read here either.
UNREAD_HUBS = ("getallmylinks.com", "gaml.io", "mylinks.ai")
HUB_HOSTS = tuple(h["host"] for h in HUBS) + UNREAD_HUBS

_HREF = re.compile(r"""href\s*=\s*(?:"([^"]{1,600})"|'([^']{1,600})')""", re.I)
_TITLE = re.compile(r"<title[^>]*>([^<]{0,300})</title>", re.I)
_META = re.compile(r"<meta\s[^>]*>", re.I)
_ATTR = re.compile(r"""([a-zA-Z:_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_DROP = re.compile(r"<(script|style|noscript|svg|template)\b[^>]*>.*?</\1\s*>", re.I | re.S)
_TAG = re.compile(r"<[^>]{0,2000}>")
# Tags that end a line on the page. The guard's rules read a line break as the end of a statement.
_BREAK = re.compile(r"</?(?:a|address|article|aside|blockquote|br|button|dd|div|dl|dt|figcaption|footer|form|h[1-6]|header|hr|li|main|nav|ol|option|p|section|span|table|td|th|title|tr|ul)\b[^>]{0,2000}>", re.I)
_WORDS_META = ("og:title", "twitter:title", "og:description", "twitter:description", "description")
_CHALLENGE = ("_cf_chl_opt", "cf-browser-verification", "challenges.cloudflare.com/turnstile", "captcha-delivery.com", "px-captcha")


def _transport() -> httpx.AsyncBaseTransport | None:
    """None for the real network. Tests replace this with a mock."""
    return None


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False, transport=_transport())


def _refused(username: str, refused: tuple[int, dict]) -> dict:
    return {"username": username, "state": "refused", "refusal": {"status": refused[0], "body": refused[1]}}


def refusal_of(answer: dict) -> tuple[int, dict] | None:
    """(HTTP status, body) when an answer is a refusal by the guard, for the router."""
    r = answer.get("refusal") if isinstance(answer, dict) else None
    return (r["status"], r["body"]) if isinstance(r, dict) else None


# --------------------------------------------------------------------------------------
# Reading a page
# --------------------------------------------------------------------------------------
def meta_fields(page: str) -> dict:
    """title, og:title, og:description and description of a page, unescaped and flattened."""
    out = {}
    m = _TITLE.search(page[:200_000])
    if m:
        out["title"] = re.sub(r"\s+", " ", unescape(m.group(1))).strip()
    for tag in _META.findall(page[:200_000]):
        attrs = {(k or "").lower(): (a if a else b) for k, a, b in _ATTR.findall(tag)}
        key = (attrs.get("property") or attrs.get("name") or "").lower()
        if key in ("og:title", "og:description", "description") and key not in out and attrs.get("content"):
            out[key] = re.sub(r"\s+", " ", unescape(attrs["content"])).strip()
    return out


def page_lines(page: str) -> list[str]:
    """What a page says in words, line by line as it is laid out: no markup and no script."""
    text = unescape(_TAG.sub(" ", _BREAK.sub("\n", _DROP.sub(" ", page[:MAX_BODY]))))
    return [x for x in (re.sub(r"\s+", " ", line).strip() for line in text.split("\n")) if x]


def _meta_words(page: str) -> list[str]:
    """Every title and description a page states about itself, not only the first."""
    out = [unescape(t) for t in _TITLE.findall(page)]
    for tag in _META.findall(page):
        attrs = {(k or "").lower(): (a if a else b) for k, a, b in _ATTR.findall(tag)}
        if (attrs.get("property") or attrs.get("name") or "").lower() in _WORDS_META:
            out.append(unescape(attrs.get("content") or ""))
    return [x for x in dict.fromkeys(re.sub(r"\s+", " ", t).strip() for t in out) if x]


def guard_entries(source: str, page: str) -> list[dict]:
    """Everything a page says, as the entries the guard scans. The text is given as the page lays
    it out, run together (a statement can span elements) and line by line (a word elsewhere on
    the page must not excuse one). No part is left out: it is cut to the size the rules read."""
    data = [x for text in linkinbio.page_data_texts(page) for x in page_lines(text)]
    metas, lines = _meta_words(page), list(dict.fromkeys([*page_lines(page), *data]))
    flat, laid = " ".join(lines), "\n".join(lines)
    texts = [t[i:i + CHUNK] for t in (flat, laid) for i in range(0, len(t), CHUNK - OVERLAP)]
    entry = {"source": source, "url": "", "name": "", "bio": "", "text": ""}
    return [*({**entry, "name": t, "bio": t} for t in metas), *({**entry, "text": t} for t in dict.fromkeys([*texts, *lines[:MAX_LINES]]))]


def linked_creators(page: str) -> list[dict]:
    """The creator accounts a page links to: its links and the addresses in its page data."""
    hrefs = [unescape(a or b) for a, b in _HREF.findall(page[:MAX_BODY])]
    return creator_links.creators([*hrefs, *linkinbio.page_data_links(page)])


def _names_itself(page: str, host: str, handle: str) -> bool:
    want = f"{host}/{handle}".lower()
    for address in linkinbio.own_addresses(page):
        parts = urlsplit(address.strip())
        if f"{(parts.hostname or '').lower().removeprefix('www.')}{parts.path.rstrip('/')}".lower() == want:
            return True
    return False


def _row(name: str, url: str, state: str, **more) -> dict:
    return {"hub": name, "url": url, "state": state, "creators": [], **more}


async def _read(client: httpx.AsyncClient, name: str, host: str, handle: str, url: str, gone=(404,), gone_location: str = "", must_name: bool = True) -> tuple[dict, list[dict]]:
    """(row, what the page says, for the guard). The row's state is found, not_found, blocked or unknown."""
    try:
        got = await pinned.get(client, url, max_bytes=MAX_BODY, read_statuses=(200,), deadline=TIMEOUT, headers={"Accept": "text/html"})
    except Exception as e:  # noqa: BLE001 - every failure becomes a state with a code
        return _row(name, url, "unknown", **error_fields(code=classify(e), detail=type(e).__name__)), []
    if got.status in gone or (gone_location and got.status in (301, 302) and urlsplit(got.location).path == gone_location):
        return _row(name, url, "not_found"), []
    if got.status in (401, 403, 429):
        return _row(name, url, "blocked"), []
    if got.status != 200:
        return _row(name, url, "unknown"), []
    page = got.body.decode("utf-8", "replace")
    if any(mark in page for mark in _CHALLENGE):
        return _row(name, url, "blocked"), []
    if must_name and not _names_itself(page, host, handle):
        return _row(name, url, "unknown"), []
    return {**_row(name, url, "found"), "creators": linked_creators(page)}, await asyncio.to_thread(guard_entries, name, page)


async def run_hub_leads(username: str, pages: list[str] | None = None) -> dict:
    """{username, state: "ok", hubs: [{hub, url, state, same_handle, creators: [{site, slug,
    url}]}], unread: [host]} or a refusal. `username` has been through core.validate."""
    refused = adult_guard.gate(username)
    if refused:
        return _refused(username, refused)
    jobs = []
    if HANDLE_RE.fullmatch(username):
        for hub in HUBS:
            jobs.append((hub["name"], hub["host"], username.lower(), f"https://{hub['host']}/{username.lower()}", hub.get("gone", (404,)), hub.get("gone_location", ""), True, True))
    seen = set()
    for address in (pages or [])[: MAX_PAGES * 3]:
        found = link_pages.page_of(address)
        if not found or len(seen) >= MAX_PAGES:
            continue
        src, handle = found
        # The name a page goes by is checked before any page is asked for.
        named = adult_guard.found_name_block(username, handle, src.SITE)
        if named:
            return _refused(username, named)
        url = link_pages.page_address(src, handle)
        if url in seen:
            continue
        seen.add(url)
        # A link page the case found: read for its creator links alone. It may sit under another
        # handle than the one searched, which the row says.
        jobs.append((src.SITE, src.HOST, handle, url, (404,), "", False, handle == username.lower()))
    sem = asyncio.Semaphore(CONCURRENCY)

    async def one(client, job):
        name, host, handle, url, gone, gone_location, must_name, same = job
        async with sem:
            row, said = await _read(client, name, host, handle, url, gone, gone_location, must_name)
        return {**row, "same_handle": same}, said

    async with _client() as client:
        read = await asyncio.gather(*(one(client, job) for job in jobs))
    # The guard, again, over what was just read: the words of every page, then every account name.
    entries = [entry for _row_read, said in read for entry in said]
    block = await asyncio.to_thread(adult_guard.found_text_block, username, entries) if entries else None
    for row, _said in read:
        for c in row["creators"]:
            block = block or adult_guard.found_name_block(username, c["slug"], row["hub"])
    if block:
        return _refused(username, block)
    hubs = [row for row, _said in read]
    log.info("adult hub leads", extra={"hubs": len(hubs), "found": sum(1 for h in hubs if h["state"] == "found"), "accounts": sum(len(h["creators"]) for h in hubs)})
    return adult_guard.strip_media({"username": username, "state": "ok", "hubs": hubs, "unread": list(UNREAD_HUBS), "requests": len(jobs)})


# --------------------------------------------------------------------------------------
# One web search, with the investigator's own key
# --------------------------------------------------------------------------------------
SEARCH_SITES = (*creator_links.HOSTS, *(h["host"] for h in HUBS))
SEARCH_COUNT = 20


def promo_query(username: str) -> str:
    """The handle as an exact phrase, on the creator sites and the hubs."""
    return f'{web_search.phrase(username)} ({" OR ".join(f"site:{h}" for h in SEARCH_SITES)})'


def read_promo_results(body, username: str) -> list[dict]:
    """[{site, slug, url, same_handle}] from a Brave answer: the address of each result, read
    for the account it names. A hub page is returned as {hub, url}. Nothing else is read."""
    web = body.get("web") if isinstance(body, dict) else None
    results = web.get("results") if isinstance(web, dict) else None
    out, seen = [], set()
    for item in results if isinstance(results, list) else []:
        address = item.get("url") if isinstance(item, dict) else None
        found = creator_links.creator(address)
        if found:
            key = (found["site"], found["slug"])
            if key not in seen:
                seen.add(key)
                out.append({**found, "same_handle": found["slug"] == username.lower()})
            continue
        if isinstance(address, str) and len(address) <= 400:
            parts = urlsplit(address)
            host = (parts.hostname or "").lower().removeprefix("www.")
            segments = [s for s in parts.path.split("/") if s]
            hub = next((h for h in HUBS if h["host"] == host), None)
            if parts.scheme == "https" and hub and len(segments) == 1 and HANDLE_RE.fullmatch(segments[0].lstrip("@")) and ("hub", host, segments[0].lower()) not in seen:
                seen.add(("hub", host, segments[0].lower()))
                slug = segments[0].lstrip("@").lower()
                out.append({"hub": hub["name"], "slug": slug, "url": f"https://{host}/{slug}", "same_handle": slug == username.lower()})
        if len(out) >= SEARCH_COUNT:
            break
    return out


async def run_promo_search(username: str, key: str) -> dict:
    """{username, state: "ok"|"none"|"failed"|"refused", results, source, requests}. Nothing is
    cached or stored, and the key is used for this one request."""
    refused = adult_guard.gate(username)
    if refused:
        return _refused(username, refused)
    out = {"username": username, "results": [], "source": web_search.SOURCE, "requests": 1}
    # Safe search is off for this one request: only result addresses are read, never a title,
    # a snippet or a picture, and the sites asked about are filtered out by safe search.
    params = {"q": promo_query(username), "count": SEARCH_COUNT, "result_filter": "web", "text_decorations": "false",
              "extra_snippets": "false", "spellcheck": "false", "safesearch": "off"}
    try:
        async with httpx.AsyncClient(timeout=web_search.TIMEOUT, follow_redirects=False, transport=_transport()) as client:
            resp = await client.get(web_search.API, params=params, headers={"X-Subscription-Token": key, "Accept": "application/json"})
    except Exception as exc:  # noqa: BLE001 - the type only: a message can carry the request URL
        return {**out, "state": "failed", **error_fields(exc, detail=type(exc).__name__)}
    if resp.status_code != 200:
        if resp.status_code in (401, 403):
            return {**out, "state": "failed", **error_fields(code="auth", message=web_search.KEY_MESSAGE, detail=f"HTTP {resp.status_code}")}
        return {**out, "state": "failed", **error_fields(code="rate_limited" if resp.status_code in (402, 429) else "upstream", detail=f"HTTP {resp.status_code}")}
    try:
        rows = read_promo_results(resp.json(), username)
    except ValueError:
        return {**out, "state": "failed", **error_fields(code="bad_response", detail="not JSON")}
    for row in rows:
        block = adult_guard.found_name_block(username, row["slug"], web_search.SOURCE)
        if block:
            return _refused(username, block)
    return adult_guard.strip_media({**out, "state": "ok" if rows else "none", "results": rows})


# --------------------------------------------------------------------------------------
# The Internet Archive's copy of a profile the site will not show
# --------------------------------------------------------------------------------------
ARCHIVE_SITES = {"OnlyFans": "onlyfans.com/{slug}", "LoyalFans": "loyalfans.com/{slug}", "Fansly": "fansly.com/{slug}", "JustFor.Fans": "justfor.fans/{slug}"}
ARCHIVE_ROWS = 2000
ARCHIVE_BODY = 400_000


async def _captures(client: httpx.AsyncClient, address: str) -> list[tuple[str, str]] | dict:
    params = {"url": address, "matchType": "exact", "output": "json", "fl": "timestamp,digest",
              "filter": "statuscode:200", "collapse": "timestamp:8", "limit": str(ARCHIVE_ROWS)}
    try:
        got = await pinned.get(client, profile_archive.CDX_URL, params=params, max_bytes=ARCHIVE_BODY, read_statuses=(200,), deadline=profile_archive.DEADLINE)
    except Exception as e:  # noqa: BLE001
        return error_fields(code=classify(e), detail=type(e).__name__)
    if got.status == 429:
        return error_fields(code="rate_limited", detail="HTTP 429 from web.archive.org")
    if got.status != 200 or got.truncated:
        return error_fields(code="upstream" if got.status != 200 else "bad_response", detail=f"HTTP {got.status} from web.archive.org")
    try:
        rows = profile_archive.parse_rows(json.loads(got.body.decode("utf-8")))
    except (ValueError, RecursionError):
        rows = None
    return rows if rows is not None else error_fields(code="bad_response", detail="not a capture list")


async def run_profile_archive(username: str, site: str, slug: str) -> dict:
    """{username, site, slug, state: "ok"|"none"|"failed"|"refused", captures, first, last,
    title, description}. Dates and two lines of plain text. Never an image, and never a link
    into the archived page."""
    refused = adult_guard.gate(username) or adult_guard.found_name_block(username, slug, site)
    if refused:
        return _refused(username, refused)
    name = slug.lower()
    if site not in ARCHIVE_SITES or not creator_links.SLUG_RE.fullmatch(name):
        return {"username": username, "site": site if site in ARCHIVE_SITES else "", "slug": "", "state": "failed", **error_fields(code="validation", detail="not a profile this looks up")}
    address = ARCHIVE_SITES[site].format(slug=name)
    out = {"username": username, "site": site, "slug": name, "captures": 0, "first": "", "last": "", "title": "", "description": ""}
    async with _client() as client:
        rows = await _captures(client, address)
        if isinstance(rows, dict):
            return {**out, "state": "failed", **rows}
        if not rows:
            return {**out, "state": "none"}
        out.update(captures=len(rows), first=profile_archive.iso(rows[0][0]), last=profile_archive.iso(rows[-1][0]))
        copy = await archive_diff._fetch(client, f"https://{address}", rows[-1][0])
    if copy.get("state") == "ok":
        page = copy["body"].decode("utf-8", "replace")
        fields = meta_fields(page)
        title, about = fields.get("og:title") or fields.get("title", ""), fields.get("og:description") or fields.get("description", "")
        # The whole copy is checked, not only the two lines that are shown.
        entries = await asyncio.to_thread(guard_entries, f"{site} (archived copy)", page)
        block = await asyncio.to_thread(adult_guard.found_text_block, username, entries) if entries else None
        if block:
            return _refused(username, block)
        # Plain prose only: a line that carries markup, a link or a media address is dropped whole.
        out.update(title=adult_guard.plain_text(title, 160), description=adult_guard.plain_text(about, adult_guard.BIO_MAX))
    else:
        out["copy"] = "unread"
    return adult_guard.strip_media({**out, "state": "ok"})
