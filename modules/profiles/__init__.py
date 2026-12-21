"""
Profile sources: what a handle's public record says on sites with an official, keyless API.

The username tools say that an account exists. These sources read the record itself: the name,
the bio, the location, the links and the accounts on other sites that the profile names. One
file per source in this package; `SOURCES` below is the registry and `run_profiles` asks them
all at once, each with its own time limit, so one slow or broken source costs the others nothing.

  GitLab, Keybase, Hacker News, Mastodon (eight instances, each a source of its own: the list
  is modules/profiles/mastodon.py INSTANCES), Docker Hub, npm, dev.to, Lichess, Chess.com,
  Codeberg, Bluesky, Wikipedia, Gravatar, Codeforces, Lobsters, Hugging Face, Launchpad,
  Gitea.com, and five link-in-bio services (Linktree, Carrd, Beacons, bio.link, lnk.bio:
  modules/profiles/linkinbio.py), which have no API and whose page is read once

Every host is a fixed constant and no redirect is followed. None of them is an adult or dating
site (tests/test_profiles.py asks core.adult_sites). Per uncached call: one request per source
(three small ones to Hacker News; a second one to Docker Hub for an organization and to Hugging
Face for a handle typed in another case), so at most 34 for the 30 sources, and one picture
download per profile that has one, through modules/avatar_hash.py and so through core.netguard.

The answer:

  {username, cached, asked,
   profiles: [{site, source, handle, url, state: "found", display_name, name, bio, location,
               company, website, links, emails, created, last_active, accounts, stats,
               followers, items, note, avatar_hash, avatar_default, thumb, avatar_state
               [, guard]}],
   sources:  {id: {site, state[, note][, error, error_code, error_detail][, retry_after]}}}

Each source keeps its own state, so a site that refused is never read as an absent account:
found, not_found, blocked, rate_limited, unknown, failed, and not_asked for a handle the site
cannot hold. A profile carries a hash, the placeholder flag, a small grayscale thumbnail and
`avatar_state` ("ok", "default", "none" or "failed"), and never a picture address. `guard`,
when present, is the whole bio for the minor guard's content check (core.profile_record), as
on a Maigret row; the page reads it and does not keep it.

The cache is per source, keyed on (source id, handle as typed), and each answer is kept for as
long as its own state deserves: found and not_found for a day; blocked, rate_limited, unknown
and failed for ten minutes, and so is a profile whose picture could not be read or whose source
said a part of it was not read. A repeat lookup is put together from that cache and only the
sources without a kept answer are asked again, so one site that fails does not make the
others be asked again. `asked` lists the sources asked in this call, and `cached` is true
when that list is empty: every answer came from the cache or needed no request.

A source that answers 429 is left alone for everyone until its Retry-After has passed (five
minutes when it names none, an hour at most). Meanwhile it is reported as `rate_limited` with
`retry_after` in seconds and no request is made.

Nothing about the handle or a profile is logged: only source IDs, states, codes and counts.
"""

import asyncio
import time
from collections import OrderedDict

import httpx

from core.errors import classify, error_fields
from core.logging import get_logger
from modules.avatar_hash import run_avatar_hash

from . import (base, bluesky, chesscom, codeberg, codeforces, devto, dockerhub, gitea, gitlab, gravatar, hackernews, huggingface, keybase,
               launchpad, lichess, linkinbio, lobsters, mastodon, npm, wikipedia)

log = get_logger(__name__)

# A module per source, except Mastodon: one source per instance (mastodon.SOURCES), the first of
# which is mastodon.social under the ID "mastodon".
SOURCES = (gitlab, keybase, hackernews, *mastodon.SOURCES, dockerhub, npm, devto, lichess, chesscom, codeberg, bluesky, wikipedia,
           gravatar, codeforces, lobsters, huggingface, launchpad, gitea, *linkinbio.SOURCES)
STATES = ("found", "not_found", "blocked", "rate_limited", "unknown", "failed", "not_asked")
# Asking again today would not change these. "blocked" is not one of them: a 403 or a challenge
# page is usually a passing condition of the site's edge, so it is asked again soon.
SETTLED = ("found", "not_found", "not_asked")

SOURCE_TIMEOUT = 8.0          # seconds for one source, all of its requests together
TOTAL_TIMEOUT = 12.0          # seconds for all sources
PICTURES_TIMEOUT = 12.0       # seconds for all pictures

CACHE_TTL_OK = 24 * 3600
CACHE_TTL_PARTIAL = 600       # the source did not settle: keep it only long enough to stop a retry loop
CACHE_MAX = 25_000            # entries, one per (source, handle): about a thousand handles
# (source id, handle as typed) -> (expires_at, the source's entry, its profile or None)
_cache: "OrderedDict[tuple[str, str], tuple[float, dict, dict | None]]" = OrderedDict()

BACKOFF_DEFAULT = 300         # seconds a source is left alone after a 429 that names no wait
BACKOFF_MAX = 3600
_backoff: dict[str, float] = {}      # source id -> the time before which it is not asked, for anyone


def clear_cache_for_tests() -> None:
    _cache.clear()
    _backoff.clear()


def _cache_get(key: tuple[str, str]) -> tuple[dict, dict | None] | None:
    hit = _cache.get(key)
    if not hit:
        return None
    if time.time() > hit[0]:
        _cache.pop(key, None)
        return None
    _cache.move_to_end(key)
    return dict(hit[1]), dict(hit[2]) if hit[2] is not None else None


def _cache_put(key: tuple[str, str], entry: dict, profile: dict | None, ttl: int) -> None:
    _cache[key] = (time.time() + ttl, dict(entry), dict(profile) if profile is not None else None)
    _cache.move_to_end(key)
    while len(_cache) > CACHE_MAX:
        _cache.popitem(last=False)


def _back_off(source_id: str, seconds: int | None) -> int:
    """Leave a source alone after a 429. Returns the seconds it will be left alone."""
    wait = min(BACKOFF_MAX, max(1, seconds)) if seconds else BACKOFF_DEFAULT
    _backoff[source_id] = max(_backoff.get(source_id, 0.0), time.time() + wait)
    return wait


def _backing_off(source_id: str) -> int:
    """Seconds until the source may be asked again, or 0."""
    until = _backoff.get(source_id)
    if until is None:
        return 0
    left = until - time.time()
    if left <= 0:
        _backoff.pop(source_id, None)
        return 0
    return max(1, int(left + 0.999))


def _timed_out() -> base.Result:
    return base.failed("timeout", "TimeoutError")


async def _ask(src, client: httpx.AsyncClient, username: str) -> base.Result:
    """One source, never raising."""
    if not src.HANDLE_RE.fullmatch(username):
        return base.Result("not_asked")       # not a name this site can hold, so nothing is requested
    try:
        return await asyncio.wait_for(src.read(client, username), SOURCE_TIMEOUT)
    except base.SourceError as e:
        return base.failed(e.code, e.detail)
    except asyncio.CancelledError:
        raise
    except Exception as e:  # noqa: BLE001
        # The class name only: an exception message can carry the request URL, and the URL
        # carries the handle.
        return base.Result("failed", error=error_fields(code=classify(e), detail=type(e).__name__))


async def _pictures(profiles: list[dict]) -> None:
    """Hash each profile's picture on the server and replace its address with the hash, the
    placeholder flag, the thumbnail and `avatar_state`."""
    images = [{"id": p["source"], "url": p["_avatar"]} for p in profiles if p["_avatar"]]
    hashed = {}
    if images:
        try:
            done = await asyncio.wait_for(run_avatar_hash(images), PICTURES_TIMEOUT)
            hashed = {r["id"]: r for r in done.get("results", [])}
        except Exception as e:  # noqa: BLE001
            log.warning("profile pictures failed", extra={"error_code": classify(e)})
    asked = {i["id"] for i in images}
    for p in profiles:
        h = hashed.get(p["source"]) or {}
        p.pop("_avatar")
        known_default = p.pop("_avatar_default")
        p["avatar_hash"] = h.get("hash", "") if not h.get("error") else ""
        p["avatar_default"] = bool(h.get("default")) if p["avatar_hash"] else known_default
        p["thumb"] = h.get("thumb", "") if p["avatar_hash"] and not p["avatar_default"] else ""
        # "failed": the profile has a picture and it could not be fetched or read. That is not
        # the same as having none.
        p["avatar_state"] = ("default" if p["avatar_default"] else "ok") if p["avatar_hash"] else "failed" if p["source"] in asked else "default" if known_default else "none"


async def run_profiles(username: str, only: tuple[str, ...] | None = None) -> dict:
    """Ask every source for one handle. See the module docstring for the answer's shape and
    for what is kept. The caller validates the handle first (core.validate.username).
    `only`: source IDs to ask, for a caller that reads one page (modules/link_pages.py)."""
    chosen = [src for src in SOURCES if only is None or src.ID in only]
    answers: dict[str, tuple[dict, dict | None]] = {}
    todo = []
    for src in chosen:
        if not src.HANDLE_RE.fullmatch(username):
            answers[src.ID] = ({"site": src.SITE, "state": "not_asked"}, None)     # not a name this site can hold
            continue
        kept = _cache_get((src.ID, username))
        if kept is not None:
            answers[src.ID] = kept
            continue
        wait = _backing_off(src.ID)
        if wait:
            # The site said 429 to this server a moment ago. No request, and not "not found".
            answers[src.ID] = ({"site": src.SITE, "state": "rate_limited", "retry_after": wait,
                                **error_fields(code="rate_limited", detail="Waiting after HTTP 429")}, None)
            continue
        todo.append(src)

    if todo:
        async with httpx.AsyncClient(timeout=httpx.Timeout(SOURCE_TIMEOUT, connect=5.0), follow_redirects=False) as client:
            tasks = [asyncio.ensure_future(_ask(src, client, username)) for src in todo]
            _done, pending = await asyncio.wait(tasks, timeout=TOTAL_TIMEOUT)
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        results = [t.result() if not t.cancelled() and t.exception() is None else _timed_out() for t in tasks]

        fresh: list[tuple[object, dict, dict | None, bool]] = []
        for src, res in zip(todo, results):
            state = res.state if res.state in STATES else "unknown"
            if state == "found" and not res.profile:
                state = "unknown"
            entry = {"site": src.SITE, "state": state}
            if res.note:
                entry["note"] = res.note
            if res.error and state in ("failed", "rate_limited"):
                entry.update(res.error)
            if state == "rate_limited" or res.limited:
                wait = _back_off(src.ID, res.retry_after)
                if state == "rate_limited":
                    entry["retry_after"] = wait
            settled = res.settled if res.settled is not None else state in SETTLED
            fresh.append((src, entry, dict(res.profile) if state == "found" else None, settled))
            if state in ("failed", "rate_limited"):
                # The source and an error code only. The handle is never logged.
                log.warning("profile source did not answer", extra={"source": src.ID, "state": state, "error_code": entry.get("error_code", "")})

        await _pictures([profile for _src, _entry, profile, _settled in fresh if profile is not None])
        for src, entry, profile, settled in fresh:
            answers[src.ID] = (entry, profile)
            if entry["state"] == "not_asked":
                continue
            # A picture that could not be read is asked for again soon, with its profile.
            whole = settled and (profile is None or profile["avatar_state"] != "failed")
            _cache_put((src.ID, username), entry, profile, CACHE_TTL_OK if whole else CACHE_TTL_PARTIAL)

    sources = {src.ID: answers[src.ID][0] for src in chosen}
    profiles = [answers[src.ID][1] for src in chosen if answers[src.ID][1] is not None]
    tally = {s: sum(1 for e in sources.values() if e["state"] == s) for s in STATES}
    log.info("profile sources answered", extra={"asked": len(todo), **{k: v for k, v in tally.items() if v}})
    return {"username": username, "profiles": profiles, "sources": sources, "cached": not todo, "asked": [src.ID for src in todo]}
