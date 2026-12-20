"""
Handle sweep: which of a case's similar handles have an account, on sites that say so reliably.

The page lists handles close to the one being investigated. On one click this asks a short,
fixed list of sites whether an account exists under each of them, and answers with a state per
handle and site. It reads no profile: no name, bio or picture leaves this module. "found" means
an account exists under that handle, never that it belongs to the person of the case.

The sites, each with an answer of its own for "no such account":

  GitHub      GET https://github.com/{handle}.png, redirects not followed. Recorded 2026-12-20:
              302 to avatars.githubusercontent.com for an account, 404 for a free name and for
              GitHub's own pages (features.png, pricing.png). It does not spend the API
              allowance (60 an hour for the whole server without a token).
  Reddit      modules/platform_check.py. Reddit refuses most servers, so without the optional
              Reddit credentials this usually ends in "blocked", which is said and never read
              as absent. After two refusals in a row the site is left alone (see below).
  GitLab, Bluesky, Keybase, Codeberg, Docker Hub, dev.to, Lichess, Chess.com
              the profile sources in modules/profiles, whose states come from recorded answers
              (tests/fixtures/profiles). Only the state is kept here.

Left out on purpose: Instagram, X, TikTok, Facebook and Threads answer a server with a login
wall or the same page for every name, and Twitch has no keyless answer for a missing channel.
The per-handle "Check" (modules/handle_probe.py) still asks the first five and labels them.
None of the sites is an adult or dating site (tests/test_handle_sweep.py asks core.adult_sites).

Limits, so a sweep cannot become a burst at any one site:

  per call       at most MAX_HANDLES handles, TOTAL_TIMEOUT seconds in all
  everywhere     at most GLOBAL_CONCURRENCY requests in flight
  per site       at most SITE_CONCURRENCY in flight and one new request every SITE_INTERVAL
                 seconds, for all visitors together
  after a 429    the site is left alone for everyone until its Retry-After has passed (five
                 minutes when it names none, an hour at most); the profile sources share the
                 wait modules/profiles keeps
  after refusals two "blocked" or "rate_limited" answers in a row from one site and it is not
                 asked again for BLOCK_WAIT seconds; the handles not asked carry that state

States: found, not_found, blocked, rate_limited, unknown, failed, not_asked (a name the site
cannot hold). found and not_found are kept for CACHE_TTL_OK, blocked for CACHE_TTL_BLOCKED,
nothing else. Who may ask how much is core/sweep_quota.py.

Nothing about a handle is logged: only site IDs, states and counts.
"""

import asyncio
import time
import weakref
from collections import OrderedDict
from dataclasses import dataclass
from typing import Awaitable, Callable

import httpx

from core.errors import classify
from core.logging import get_logger
from modules import github, platform_check
from modules import profiles as profile_sources
from modules.profiles import base, bluesky, chesscom, codeberg, devto, dockerhub, gitlab, keybase, lichess

log = get_logger(__name__)

MAX_HANDLES = 16
STATES = ("found", "not_found", "blocked", "rate_limited", "unknown", "failed", "not_asked")
REFUSED = ("blocked", "rate_limited")

CHECK_TIMEOUT = 8.0           # seconds for one handle on one site
TOTAL_TIMEOUT = 25.0          # seconds for a whole sweep
GLOBAL_CONCURRENCY = 12
SITE_CONCURRENCY = 2
SITE_INTERVAL = 0.25          # seconds between two requests to one site
BREAKER = 2                   # refusals in a row before a site is left alone
BLOCK_WAIT = 600

CACHE_TTL_OK = 6 * 3600
CACHE_TTL_BLOCKED = 600
CACHE_MAX = 50_000
_cache: "OrderedDict[tuple[str, str], tuple[float, str]]" = OrderedDict()   # (site id, handle) -> (expires_at, state)
_resting: dict[str, tuple[float, str]] = {}      # site id -> (the time before which it is not asked, the state to report)

GITHUB_AVATAR = "https://github.com/{}.png"
GITHUB_AVATAR_HOST = "avatars.githubusercontent.com"


@dataclass(frozen=True)
class Site:
    id: str
    label: str
    fits: Callable[[str], bool]                                   # can the site hold this name at all
    ask: Callable[[httpx.AsyncClient, str], Awaitable[tuple[str, int | None]]]   # (state, Retry-After)
    source: object = None                                         # the profile source behind it, when there is one


async def _github(client: httpx.AsyncClient, handle: str) -> tuple[str, int | None]:
    async with client.stream("GET", GITHUB_AVATAR.format(handle), headers={"User-Agent": base.USER_AGENT}, follow_redirects=False) as resp:
        status, location = resp.status_code, resp.headers.get("location", "")
        wait = resp.headers.get("retry-after", "").strip()
    if status == 404:
        return "not_found", None
    if status in (301, 302, 303, 307, 308):
        # Only GitHub's own avatar host counts. A redirect anywhere else (a sign-in page) says nothing.
        return ("found" if httpx.URL(location).host == GITHUB_AVATAR_HOST else "unknown"), None
    if status == 429:
        return "rate_limited", int(wait) if wait.isascii() and wait.isdigit() and len(wait) <= 6 else None
    if status in (401, 403):
        return "blocked", None
    return ("failed" if status >= 500 else "unknown"), None


async def _reddit(client: httpx.AsyncClient, handle: str) -> tuple[str, int | None]:
    # Reddit's own client settings (redirects followed), as in run_platform_check.
    async with httpx.AsyncClient(timeout=CHECK_TIMEOUT, follow_redirects=True, max_redirects=5) as own:
        row = await platform_check._reddit(own, handle, CHECK_TIMEOUT)
    if row.get("error_code") == "rate_limited":
        return "rate_limited", None
    state = row.get("state")
    return (state if state in ("found", "not_found", "blocked") else "unknown"), None


def _source(src) -> Callable[[httpx.AsyncClient, str], Awaitable[tuple[str, int | None]]]:
    async def ask(client: httpx.AsyncClient, handle: str) -> tuple[str, int | None]:
        try:
            res = await src.read(client, handle)
        except base.SourceError:
            return "failed", None
        state = res.state if res.state in STATES else "unknown"
        return ("rate_limited" if res.limited and state != "found" else state), res.retry_after
    return ask


def _of(src) -> Site:
    return Site(src.ID, src.SITE, lambda h: bool(src.HANDLE_RE.fullmatch(h)), _source(src), src)


SITES: tuple[Site, ...] = (
    Site("github", "GitHub", lambda h: bool(github.LOGIN_RE.fullmatch(h)) and "--" not in h and not h.endswith("-"), _github),
    _of(gitlab),
    Site("reddit", "Reddit", lambda h: bool(platform_check.REDDIT_HANDLE_RE.fullmatch(h)), _reddit),
    _of(bluesky), _of(keybase), _of(codeberg), _of(dockerhub), _of(devto), _of(lichess), _of(chesscom),
)


def clear_cache_for_tests() -> None:
    _cache.clear()
    _resting.clear()
    _gates.clear()


def _cache_get(key: tuple[str, str]) -> str | None:
    hit = _cache.get(key)
    if not hit:
        return None
    if time.time() > hit[0]:
        _cache.pop(key, None)
        return None
    _cache.move_to_end(key)
    return hit[1]


def _cache_put(key: tuple[str, str], state: str, ttl: int) -> None:
    _cache[key] = (time.time() + ttl, state)
    _cache.move_to_end(key)
    while len(_cache) > CACHE_MAX:
        _cache.popitem(last=False)


def _rest(site: Site, state: str, seconds: int | None) -> None:
    """Leave a site alone for everyone. A profile source's 429 goes on the wait its package keeps."""
    if state == "rate_limited" and site.source is not None:
        profile_sources._back_off(site.id, seconds)
        return
    wait = BLOCK_WAIT if state == "blocked" else min(profile_sources.BACKOFF_MAX, max(1, seconds)) if seconds else profile_sources.BACKOFF_DEFAULT
    _resting[site.id] = (time.time() + wait, state)


def _is_resting(site: Site) -> str:
    """The state to report without a request while the site is left alone, or ""."""
    if site.source is not None and profile_sources._backing_off(site.id):
        return "rate_limited"
    hit = _resting.get(site.id)
    if not hit:
        return ""
    if time.time() >= hit[0]:
        _resting.pop(site.id, None)
        return ""
    return hit[1]


class _Gate:
    """One site's pace: a few requests in flight and a pause between two starts."""

    def __init__(self):
        self.slots = asyncio.Semaphore(SITE_CONCURRENCY)
        self.turn = asyncio.Lock()
        self.next_start = 0.0

    async def __aenter__(self):
        await self.slots.acquire()
        try:
            async with self.turn:
                now = time.monotonic()
                wait = self.next_start - now
                self.next_start = max(now, self.next_start) + SITE_INTERVAL
            if wait > 0:
                await asyncio.sleep(wait)
        except BaseException:
            self.slots.release()
            raise

    async def __aexit__(self, *exc):
        self.slots.release()


# The gates belong to the event loop they were made on (one in production).
_gates: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict]" = weakref.WeakKeyDictionary()


def _gate(name: str):
    mine = _gates.setdefault(asyncio.get_running_loop(), {})
    if name not in mine:
        mine[name] = asyncio.Semaphore(GLOBAL_CONCURRENCY) if name == "*" else _Gate()
    return mine[name]


def needs_request(handles: list[str]) -> list[str]:
    """The handles a sweep would send at least one request for, in the order given."""
    return [h for h in handles if any(s.fits(h) and _cache_get((s.id, h)) is None and not _is_resting(s) for s in SITES)]


async def _one(client: httpx.AsyncClient, site: Site, handle: str, strikes: dict[str, int], asked: list[str]) -> str:
    """One handle on one site, never raising."""
    async with _gate(site.id):
        resting = _is_resting(site)
        if resting:
            return resting
        async with _gate("*"):
            asked.append(site.id)
            try:
                state, retry = await asyncio.wait_for(site.ask(client, handle), CHECK_TIMEOUT)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                # The site and an error code only: an exception message can carry the request
                # URL, and the URL carries the handle.
                log.warning("handle sweep site did not answer", extra={"site": site.id, "error_code": classify(e)})
                return "failed"
    if state in REFUSED:
        strikes[site.id] = strikes.get(site.id, 0) + 1
        if state == "rate_limited" or strikes[site.id] >= BREAKER:
            _rest(site, state, retry)
    elif state in ("found", "not_found"):
        strikes[site.id] = 0
    if state in ("found", "not_found"):
        _cache_put((site.id, handle), state, CACHE_TTL_OK)
    elif state == "blocked":
        _cache_put((site.id, handle), state, CACHE_TTL_BLOCKED)
    return state


async def run_handle_sweep(handles: list[str]) -> dict:
    """{sites: [{id, label}], handles: [{handle, sites: {id: state}}], requests, cached}.
    The caller validates every handle (core.validate.username), lowercases it and removes
    duplicates; at most MAX_HANDLES are looked at."""
    handles = handles[:MAX_HANDLES]
    states: dict[str, dict[str, str]] = {h: {} for h in handles}
    todo: list[tuple[str, Site]] = []
    for h in handles:
        for site in SITES:
            kept = None if not site.fits(h) else _cache_get((site.id, h))
            if not site.fits(h):
                states[h][site.id] = "not_asked"
            elif kept is not None:
                states[h][site.id] = kept
            else:
                todo.append((h, site))

    asked: list[str] = []
    if todo:
        strikes: dict[str, int] = {}
        async with httpx.AsyncClient(timeout=httpx.Timeout(CHECK_TIMEOUT, connect=5.0), follow_redirects=False) as client:
            tasks = [asyncio.ensure_future(_one(client, site, h, strikes, asked)) for h, site in todo]
            _done, pending = await asyncio.wait(tasks, timeout=TOTAL_TIMEOUT)
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        for (h, site), t in zip(todo, tasks):
            # Out of time is a failure of the check, never an absent account.
            states[h][site.id] = t.result() if not t.cancelled() and t.exception() is None else "failed"

    tally = {s: sum(1 for row in states.values() for v in row.values() if v == s) for s in STATES}
    log.info("handle sweep answered", extra={"handles": len(handles), "requests": len(asked), **{k: v for k, v in tally.items() if v}})
    return {"sites": [{"id": s.id, "label": s.label} for s in SITES],
            "handles": [{"handle": h, "sites": {s.id: states[h][s.id] for s in SITES}} for h in handles],
            "requests": len(asked), "cached": not todo}
