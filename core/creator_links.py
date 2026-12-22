"""
Creator accounts named by a link: which paid-content site, and which account there.

A link hub or a bio can point at an account on a site CrawlR cannot read (OnlyFans and
LoyalFans send the same empty page for every handle). The link itself still names the account.
This module reads that name out of an address and nothing else: it makes no request.

  creator("https://onlyfans.com/samexample?ref=1")  ->  {"site": "OnlyFans", "slug": "samexample",
                                                         "url": "https://onlyfans.com/samexample"}

Only a profile address counts. A site's own pages (onlyfans.com/onlyfans, /action/..., /about,
/login) are not accounts and return None, so they never show up as a lead. The slug is lower
case, the address is rebuilt from the site and the slug (so no query, no tracking value and no
path past the profile survives), and two spellings of one account compare equal.

static/v2/js/adult.js holds the same rules as `creatorAccount`. tests/fixtures/adult/
creator_links.json is read by both test suites, so the two cannot drift.
"""

import re
from urllib.parse import unquote, urlsplit

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,49}$")
_COMMON = frozenset({
    "about", "help", "support", "terms", "tos", "privacy", "contact", "login", "signin", "signup", "register", "join",
    "api", "static", "assets", "public", "files", "blog", "store", "shop", "search", "explore", "discover", "home", "feed",
    "settings", "messages", "notifications", "dmca", "cookies", "legal", "faq", "press", "careers", "safety", "www",
})

# host -> (site name, reserved first segments, prefixes whose next segment is the account)
SITES = {
    "onlyfans.com": ("OnlyFans", _COMMON | {"onlyfans", "action", "my", "posts", "api2", "brand", "transparency-center", "usc2257", "contract",
                                             "acceptable-use-policy", "complaints-policy", "antislavery", "complaints", "subscriptions", "collections",
                                             "bookmarks", "lists", "vault", "queue", "statements", "statistics", "payments", "chats", "onlyfans.com"}, ()),
    "fansly.com": ("Fansly", _COMMON | {"fansly", "application", "subscriptions", "lists", "bookmarks", "post", "creator", "media", "collection",
                                         "payments", "wallet", "a", "embed"}, ("live", "r")),
    "loyalfans.com": ("LoyalFans", _COMMON | {"loyalfans", "categories", "trending", "videos", "post", "clips", "wallet", "onboarding"}, ()),
    "justfor.fans": ("JustFor.Fans", _COMMON | {"justforfans", "jff", "models", "performers", "studios", "affiliates"}, ()),
}
MANYVIDS = "manyvids.com"
NAMES = tuple(name for name, _r, _p in SITES.values()) + ("ManyVids",)
HOSTS = tuple(SITES) + (MANYVIDS,)
MAX_URL = 400
MAX_PER_PAGE = 20


def _slug(segment: str) -> str:
    s = segment.strip().lstrip("@").lower()
    # A file name (explore.php, robots.txt) is a page of the site, never an account.
    if not SLUG_RE.fullmatch(s) or re.search(r"\.(?:php|html?|js|css|txt|xml|json|png|jpe?g|gif|webp|svg|ico)$", s):
        return ""
    return s


def creator(url) -> dict | None:
    """{site, slug, url} for an address that names one creator account, else None."""
    if not isinstance(url, str) or not url.strip() or len(url) > MAX_URL:
        return None
    v = url.strip()
    if not re.match(r"^https?://", v, re.I):
        v = "https://" + v
    try:
        parts = urlsplit(v)
        host = (parts.hostname or "").lower()
        # Reading the port is what raises for "javascript: void(0);" and the like.
        if parts.username or parts.password or parts.port is not None:
            return None
    except ValueError:
        return None
    host = re.sub(r"^(?:www|m|mobile)\.", "", host)
    segments = [unquote(s) for s in parts.path.split("/") if s]      # decoded, as the page does it
    if not segments:
        return None
    if host == MANYVIDS:
        # manyvids.com/Profile/<numeric id>/<name>/...: the account is the ID and the name together.
        if len(segments) >= 3 and segments[0].lower() == "profile" and segments[1].isdigit() and len(segments[1]) <= 12:
            slug = _slug(segments[2])
            if slug:
                return {"site": "ManyVids", "slug": slug, "url": f"https://www.manyvids.com/Profile/{segments[1]}/{slug}/"}
        return None
    if host not in SITES:
        return None
    name, reserved, prefixes = SITES[host]
    first = segments[0].lower()
    if first in prefixes or (host == "onlyfans.com" and first.isdigit()):
        # fansly.com/live/<name>, fansly.com/r/<name>, onlyfans.com/<post id>/<name>
        if len(segments) < 2:
            return None
        first = segments[1].lower()
    slug = _slug(first)
    if not slug or slug in reserved or slug.isdigit():
        return None
    return {"site": name, "slug": slug, "url": f"https://{host}/{slug}"}


def creators(urls) -> list[dict]:
    """The accounts a list of addresses names: one entry per account, in first-seen order."""
    out, seen = [], set()
    for u in urls or []:
        found = creator(u)
        if found and (found["site"], found["slug"]) not in seen:
            seen.add((found["site"], found["slug"]))
            out.append(found)
            if len(out) >= MAX_PER_PAGE:
                break
    return out


_URLISH = re.compile(r"(?:https?://)?(?:[a-z0-9-]+\.)*(?:onlyfans\.com|fansly\.com|loyalfans\.com|justfor\.fans|manyvids\.com)/[^\s<>\"')\]}\\]{1,200}", re.I)


def in_text(text) -> list[dict]:
    """The accounts named by addresses written in a piece of text (a bio, a search snippet)."""
    return creators(m.group(0).rstrip(".,;:!?") for m in _URLISH.finditer(text if isinstance(text, str) else ""))
