"""
Second hop from a link-in-bio page: do the accounts a page lists point back at it?

A link page lists accounts its holder chose to show. That alone is the page's claim. This
reads the listed accounts themselves, on a click, and reports two things about each: whether
its own bio or links name this same link page (a link back), and the hash of its picture, so
the page can compare it with the link page's picture. An account that links back to the page
that lists it is tied to the page from both sides. The check stops there: nothing an account
links to is followed.

What this module touches, per click:

  * at most MAX_CHECKS accounts, each read once by a reader this app already has:
      GitHub                       modules/github.py
      Instagram, Threads, TikTok,  modules/platform_check.py (the sites whose page carries a
      Reddit                       bio)
      GitLab, Keybase, dev.to, Codeberg, Lichess, Chess.com, Hacker News, Bluesky
      (name.bsky.social) and the listed Mastodon instances
                                   modules/profiles
    Every one of those keeps its own cache, limits and waits. An account on any other site,
    X and Facebook included (their pages carry no bio a server can read), is "not_asked" and
    nothing is requested for it.
  * the pictures of the accounts that were read, through modules/avatar_hash.py. Only a hash,
    the placeholder flag and a small thumbnail leave the server.
  * The link page itself is not requested again: its picture hash comes from the profile
    sources' cache when the page was read live, and is "" otherwise.

`page` must be the address of a link-in-bio page (modules/link_pages.page_of) and each account
an address base.account_from_url reads as an account, which drops adult and dating sites. No
other address is asked about.

Answer: {"state": "ok" | "refused", "page": {"url", "source", "handle", "avatar_hash",
"avatar_default"}, "checks": [{"url", "site", "handle", "state", "back", "profile"?}]}.
`state` of a check is found, not_found, blocked, rate_limited, unknown, failed or not_asked;
only "found" carries a profile, and `back` is true only when that profile names the page.
A check that did not answer is unknown, never "no link back". Nothing about a handle is logged.
"""

import asyncio
import re
from urllib.parse import urlsplit

from core import validate
from core.errors import classify
from core.logging import get_logger
from modules import link_pages
from modules.avatar_hash import run_avatar_hash
from modules.github import run_github
from modules.platform_check import run_platform_check
from modules.profiles import base, linkinbio, mastodon, run_profiles

log = get_logger(__name__)

MAX_CHECKS = 8
TIMEOUT = 20.0                # seconds for one account, its reader's own waits included
STATES = ("found", "not_found", "blocked", "rate_limited", "unknown", "failed", "not_asked")

PLATFORM_HOSTS = {"instagram.com": "Instagram", "threads.net": "Threads", "threads.com": "Threads", "tiktok.com": "TikTok", "reddit.com": "Reddit"}
PROFILE_HOSTS = {"gitlab.com": "gitlab", "keybase.io": "keybase", "dev.to": "devto", "codeberg.org": "codeberg", "lichess.org": "lichess",
                 "chess.com": "chesscom", "news.ycombinator.com": "hackernews", **{s.HOST: s.ID for s in mastodon.SOURCES}}
_BARE_PAGE = re.compile(r"(?<![\w@/.-])((?:" + "|".join(re.escape(s.HOST) for s in linkinbio.SOURCES if not getattr(s, "subdomain", False))
                        + r")/[A-Za-z0-9._-]{1,60}|[a-z0-9-]{1,60}\.carrd\.co)(?![\w-])", re.I)


def reader_of(url) -> tuple[str, str, str, str] | None:
    """(kind, reader name, handle, the account's address) for a listed account this app can
    read, or None. kind is "github", "platform" or "profiles"."""
    account = base.account_from_url(url, "listed")
    if not account:
        return None
    host = (urlsplit(account["url"]).hostname or "").lower()
    for sub in ("www.", "old.", "m."):
        host = host.removeprefix(sub)
    handle = str(account["handle"]).lstrip("@")
    if host == "bsky.app":
        if not handle.lower().endswith(".bsky.social"):
            return None                 # a custom domain is not a name the Bluesky source asks about
        kind, name, handle = "profiles", "bluesky", handle[: -len(".bsky.social")]
    elif host == "github.com":
        kind, name = "github", "GitHub"
    elif host in PLATFORM_HOSTS:
        kind, name = "platform", PLATFORM_HOSTS[host]
    elif host in PROFILE_HOSTS:
        kind, name = "profiles", PROFILE_HOSTS[host]
    else:
        return None
    try:
        handle = validate.username(handle)
    except Exception:  # noqa: BLE001 - not a handle this app sends anywhere
        return None
    return kind, name, handle, account["url"]


def names_page(profile: dict, src, handle: str) -> bool:
    """A profile's own links or bio carry the address of this link page."""
    bio = profile.get("bio") if isinstance(profile.get("bio"), str) else ""
    links = profile.get("links") if isinstance(profile.get("links"), list) else []
    found = [*links, profile.get("website") or "", *base.text_links(bio), *(m.group(1) for m in _BARE_PAGE.finditer(bio))]
    for address in found:
        hit = link_pages.page_of(address.rstrip(".,;:!?") if isinstance(address, str) else "")
        if hit and hit[0].ID == src.ID and hit[1] == handle:
            return True
    return False


def _shown(site: str, url: str, *, name="", bio="", links=(), avatar="") -> dict:
    return {"site": site, "url": url, "state": "found", "name": base.clean(name, base.NAME_MAX), "display_name": base.clean(name, base.NAME_MAX),
            "bio": base.clean(bio, base.BIO_MAX), "links": [u for u in (base.safe_link(x) for x in links or []) if u][: base.MAX_LINKS],
            "_avatar": avatar if isinstance(avatar, str) and avatar.startswith("https://") and len(avatar) <= 600 else ""}


async def _github(handle: str, url: str) -> tuple[str, dict | None]:
    d = await run_github(handle)
    if d.get("error") or d.get("error_code"):
        return ("rate_limited" if d.get("error_code") == "rate_limited" else "failed"), None
    if not d.get("found"):
        return "not_found", None
    return "found", _shown("GitHub", url, name=d.get("name"), bio=d.get("bio"), links=[d.get("blog") or ""], avatar=d.get("avatar_url"))


async def _platform(name: str, handle: str, url: str) -> tuple[str, dict | None]:
    out = await run_platform_check(handle, only=(name,))
    row = next((r for r in out.get("results") or [] if r.get("platform") == name), None)
    if not row:
        return "unknown", None
    state = "rate_limited" if row.get("error_code") == "rate_limited" else row.get("state")
    if state != "found":
        return (state if state in STATES else "unknown"), None
    return "found", _shown(name, url, name=row.get("display_name"), bio=row.get("bio"), links=row.get("links"), avatar=row.get("avatar_url"))


async def _profiles(source: str, handle: str, url: str) -> tuple[str, dict | None]:
    answer = await run_profiles(handle, only=(source,))
    state = (answer["sources"].get(source) or {}).get("state", "unknown")
    if state != "found" or not answer["profiles"]:
        return ("unknown" if state == "found" else state), None
    p = answer["profiles"][0]
    row = _shown(p["site"], p["url"], name=p["display_name"], bio=(p.get("guard") or {}).get("bio") or p["bio"], links=[p["website"], *p["links"]])
    row.pop("_avatar")
    row.update({k: p.get(k, "") for k in ("avatar_hash", "thumb", "avatar_state")}, avatar_default=bool(p.get("avatar_default")))
    return "found", row


async def _check(url: str) -> dict:
    reader = reader_of(url)
    if reader is None:
        return {"url": base.safe_link(url), "site": "", "handle": "", "state": "not_asked", "back": False}
    kind, name, handle, address = reader
    row = {"url": address, "site": name, "handle": handle, "back": False}
    try:
        read = _github(handle, address) if kind == "github" else _platform(name, handle, address) if kind == "platform" else _profiles(name, handle, address)
        state, profile = await asyncio.wait_for(read, TIMEOUT)
    except Exception as e:  # noqa: BLE001 - one account that cannot be read does not fail the rest
        log.warning("link hop reader did not answer", extra={"source": name, "error_code": classify(e)})
        return {**row, "state": "failed"}
    row["state"] = state if state in STATES else "unknown"
    if profile is not None and row["state"] == "found":
        row["site"] = profile["site"]
        row["profile"] = profile
    return row


async def _hash(checks: list[dict]) -> None:
    """Hash the pictures of the rows that came with a picture address, and drop the address."""
    todo = [c["profile"] for c in checks if c.get("profile") and "_avatar" in c["profile"]]
    images = [{"id": str(i), "url": p["_avatar"]} for i, p in enumerate(todo) if p["_avatar"]]
    hashed = {}
    if images:
        try:
            hashed = {r["id"]: r for r in (await run_avatar_hash(images)).get("results", [])}
        except Exception as e:  # noqa: BLE001
            log.warning("link hop pictures failed", extra={"error_code": classify(e)})
    for i, p in enumerate(todo):
        had = bool(p.pop("_avatar"))
        h = hashed.get(str(i)) or {}
        p["avatar_hash"] = h.get("hash", "") if not h.get("error") else ""
        p["avatar_default"] = bool(h.get("default")) if p["avatar_hash"] else False
        p["thumb"] = h.get("thumb", "") if p["avatar_hash"] and not p["avatar_default"] else ""
        p["avatar_state"] = ("default" if p["avatar_default"] else "ok") if p["avatar_hash"] else "failed" if had else "none"


async def _page_picture(src, handle: str) -> dict:
    """The link page's own picture hash, from the profile sources' cache only."""
    try:
        if not src.HANDLE_RE.fullmatch(handle):
            return {}
        from modules import profiles as pf
        kept = pf._cache_get((src.ID, handle))
    except Exception:  # noqa: BLE001
        kept = None
    profile = kept[1] if kept else None
    return {"avatar_hash": profile.get("avatar_hash", ""), "avatar_default": bool(profile.get("avatar_default"))} if profile else {}


async def run_link_hop(page: str, accounts: list[str]) -> dict:
    hit = link_pages.page_of(page)
    if hit is None:
        return {"state": "refused", "reason": "not_a_link_page", "checks": []}
    src, handle = hit
    wanted, seen = [], set()
    for url in accounts:
        key = (base.safe_link(url) or "").lower()
        if key and key not in seen:
            seen.add(key)
            wanted.append(url)
    checks = list(await asyncio.gather(*(_check(u) for u in wanted[:MAX_CHECKS])))
    await _hash(checks)
    for c in checks:
        if c.get("profile"):
            c["back"] = names_page(c["profile"], src, handle)
    picture = await _page_picture(src, handle)
    tally = {s: sum(1 for c in checks if c["state"] == s) for s in STATES}
    log.info("link hop answered", extra={"asked": len(checks), **{k: v for k, v in tally.items() if v}, "back": sum(1 for c in checks if c["back"])})
    return {"state": "ok", "page": {"url": link_pages.page_address(src, handle), "source": src.ID, "handle": handle,
                                    "avatar_hash": picture.get("avatar_hash", ""), "avatar_default": picture.get("avatar_default", False)},
            "checks": checks}
