"""Pages the web holds for a person's name, through Brave Search.

The directories of a name search (modules/name_search.py) list people. They are not an index of
the web, so a person who is written about on a news site, a company page, a forum or their own
site is not found there. This asks a search engine the way a person would: the exact name as a
phrase, with whatever the investigator knows about the person (a place, an employer, a keyword)
beside it as phrases of their own.

The investigator brings their own Brave Search key (Settings); CrawlR has none. One search is one
request to api.search.brave.com.

What comes back, and what does not:

  - a result is the page's address, its host, its title and the search engine's snippet, as text
  - no picture, no date, and nothing else of the result
  - a phone number in a title or a snippet is taken out, and a people-search site (a data broker)
    keeps its address and title but loses its snippet: CrawlR does not gather addresses and
    phone numbers about a person
  - an adult or dating site is left out: those are asked about only in their own mode
  - no cache and no copy on the server: Brave's terms allow transient use only, and the page
    keeps these rows out of saved cases and exports for the same reason

A page that carries a name is not shown to be about the person meant. CrawlR opens none of them.
"""

import html
import re
from urllib.parse import urlsplit

import httpx

from core.adult_sites import is_adult_site
from core.errors import error_fields
from modules.name_search import strip_images
from modules.social_search import API, KEY_MESSAGE, SOURCE, SPENT_MESSAGE, TIMEOUT, _KEY_CODES, _SPENT_CODES, _refusal

COUNT = 20             # the most one request returns
TITLE_MAX = 160
SNIPPET_MAX = 320
URL_MAX = 500
TERM_MAX = 80
TERMS = ("location", "employer", "keyword")
NUMBER_GONE = "[number not shown]"

# People-search sites and data brokers. Their snippets are lists of addresses, ages, relatives and
# phone numbers, so the snippet is not passed on. Each row says whether its host is one ("broker").
BROKERS = frozenset({
    "411.com", "addresses.com", "advancedbackgroundchecks.com", "anywho.com", "beenverified.com", "checkpeople.com",
    "clustrmaps.com", "cyberbackgroundchecks.com", "familytreenow.com", "fastbackgroundcheck.com", "fastpeoplesearch.com",
    "instantcheckmate.com", "intelius.com", "mylife.com", "nuwber.com", "peekyou.com", "peoplefinders.com", "peoplelooker.com",
    "peoplesearchnow.com", "publicrecordsnow.com", "radaris.com", "searchpeoplefree.com", "smartbackgroundchecks.com",
    "spokeo.com", "thatsthem.com", "truepeoplesearch.com", "truthfinder.com", "unmask.com", "usphonebook.com", "ussearch.com",
    "voterrecords.com", "whitepages.com", "zabasearch.com",
})

_HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")
# Seven or more digits written as a phone number is written: with spaces, dots, dashes or brackets.
_PHONE = re.compile(r"(?<![\w.])\+?\(?\d[\d().\-\s]{5,18}\d(?![\w])")
_YEAR = r"(?:1[5-9]|20)\d\d"
# A date or a span of years is digits and dashes too, and is not a phone number.
_NOT_PHONE = re.compile(rf"{_YEAR}[-./]\d{{1,2}}[-./]\d{{1,2}}|\d{{1,2}}[-./]\d{{1,2}}[-./]{_YEAR}|{_YEAR}\s?-\s?{_YEAR}")


def _no_numbers(text: str) -> str:
    def swap(m: re.Match) -> str:
        found = m.group()
        return found if sum(c.isdigit() for c in found) < 7 or _NOT_PHONE.fullmatch(found.strip()) else NUMBER_GONE
    return _PHONE.sub(swap, text)


def phrase(text: object) -> str:
    """One thing to search for, as an exact phrase. A quote mark would end the phrase, so it is
    dropped; inside the quotes a word like OR or site: is only a word."""
    if not isinstance(text, str):
        return ""
    plain = "".join(ch if ch.isprintable() else " " for ch in text)
    plain = re.sub(r"\s+", " ", re.sub(r'["“”„‟«»]', " ", plain)).strip()[:TERM_MAX].strip()
    return f'"{plain}"' if plain else ""


def query_for(name: str, terms: dict | None = None) -> str:
    """The exact name, then each detail given, every one a phrase of its own."""
    given = terms or {}
    return " ".join(p for p in [phrase(name), *(phrase(given.get(k, "")) for k in TERMS)] if p)


def sent(terms: dict | None) -> list[str]:
    """Which details went into the query, by their names."""
    given = terms or {}
    return [k for k in TERMS if phrase(given.get(k, ""))]


def broker(host: str) -> bool:
    """Is this host a people-search site, or a subdomain of one?"""
    return any(host == b or host.endswith("." + b) for b in BROKERS)


def page_of(url: object) -> dict | None:
    """{"url", "host"} for a page a result may point at, else None: https only, a named host, no
    sign-in part, no port. The fragment is dropped; it is not part of what the engine indexed."""
    if not isinstance(url, str) or not url.strip() or len(url) > URL_MAX:
        return None
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or parts.username or parts.password or port:
        return None
    host = (parts.hostname or "").lower()
    if not _HOST.fullmatch(host) or any(not ch.isprintable() or ch.isspace() for ch in url.strip()):
        return None
    shown = host[4:] if host.startswith("www.") else host
    return {"url": parts._replace(fragment="").geturl(), "host": shown}


def plain(value: object, cap: int) -> str:
    """Text from a result: tags and character references taken out, one line, no picture address,
    no phone number, capped."""
    if not isinstance(value, str):
        return ""
    text = html.unescape(re.sub(r"<[^>]{0,200}>", "", value))
    text = re.sub(r"<[^>]{0,200}>", "", text)            # a tag that was written as references
    text = strip_images("".join(ch if ch.isprintable() else " " for ch in text))
    text = _no_numbers(text)
    return re.sub(r"\s+", " ", text).strip()[:cap].strip()


def read_results(body: object) -> list[dict]:
    """The rows in one answer: url, host, title, snippet and whether the host is a people-search
    site. Nothing else of a result is read."""
    web = body.get("web") if isinstance(body, dict) else None
    results = web.get("results") if isinstance(web, dict) else None
    rows, seen = [], set()
    for item in results if isinstance(results, list) else []:
        if not isinstance(item, dict):
            continue
        page = page_of(item.get("url"))
        if not page or page["url"] in seen or is_adult_site(url=page["url"]):
            continue
        seen.add(page["url"])
        held = broker(page["host"])
        rows.append({**page, "title": plain(item.get("title"), TITLE_MAX), "snippet": "" if held else plain(item.get("description"), SNIPPET_MAX), "broker": held})
        if len(rows) >= COUNT:
            break
    return rows


async def run_web_search(name: str, key: str, location: str = "", employer: str = "", keyword: str = "") -> dict:
    """{name, sent, state: "ok"|"none", results: [{url, host, title, snippet, broker}], source,
    requests} or the same with state "failed" and the error fields. `name` has been through
    core.validate.person_name. Nothing is cached or stored."""
    terms = {"location": location, "employer": employer, "keyword": keyword}
    out = {"name": name, "sent": sent(terms), "results": [], "source": SOURCE, "requests": 1}
    params = {"q": query_for(name, terms), "count": COUNT, "result_filter": "web", "text_decorations": "false",
              "extra_snippets": "false", "spellcheck": "false", "safesearch": "strict"}
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as client:
            resp = await client.get(API, params=params, headers={"X-Subscription-Token": key, "Accept": "application/json"})
    except Exception as exc:  # noqa: BLE001 - a search that could not be made is "failed", with no detail of the request
        # The type only: an httpx message can carry the request URL, and with it the name.
        return {**out, "state": "failed", **error_fields(exc, detail=type(exc).__name__)}
    if resp.status_code != 200:
        code = _refusal(resp)
        detail = code or f"HTTP {resp.status_code}"
        if code in _KEY_CODES or resp.status_code in (401, 403):
            return {**out, "state": "failed", **error_fields(code="auth", message=KEY_MESSAGE, detail=detail)}
        if code in _SPENT_CODES or resp.status_code == 402:
            return {**out, "state": "failed", **error_fields(code="rate_limited", message=SPENT_MESSAGE, detail=detail)}
        return {**out, "state": "failed", **error_fields(code="rate_limited" if resp.status_code == 429 else "upstream", detail=detail)}
    try:
        body = resp.json()
    except ValueError:
        return {**out, "state": "failed", **error_fields(code="bad_response", detail="not JSON")}
    rows = read_results(body)
    return {**out, "state": "ok" if rows else "none", "results": rows}
