"""
Per-IP rate limiting for the API.

Every POST under /api is counted against a sliding window for the caller's IP and the
most specific matching path group. Over the limit, the request is rejected with 429 and
a Retry-After header.

The client IP comes from middleware.observability.client_ip, which reads the hop that
the platform proxy appended rather than a value the caller can set.

Counters live in memory, which is right for a single instance. The table is swept and
capped so a flood of distinct addresses cannot grow it without bound.
"""

import time

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from core.logging import get_logger
from middleware.observability import client_ip

log = get_logger(__name__)

# path prefix -> (max requests per window, window seconds). The longest matching prefix wins.
RATE_LIMITS = {
    # subprocess tools: each run fans out hundreds of outbound requests
    "/api/recon/sherlock": (6, 60),
    "/api/recon/maigret": (6, 60),
    "/api/recon/holehe": (6, 60),
    "/api/recon/harvester": (6, 60),
    # active techniques
    "/api/recon/scrape-profiles": (4, 60),
    "/api/infra/portscan": (6, 60),
    "/api/infra/lookalikes": (4, 60),     # a few hundred DNS queries per call
    "/api/infra/takeover": (6, 60),
    "/api/infra/subdomains": (6, 60),     # wordlist and CT lookups, plus a recheck of up to 60 names
    # fan-out lookups: up to 8 GitHub API calls, or up to 30 image downloads, per request
    "/api/recon/github-deep": (10, 60),
    "/api/recon/avatar-hash": (10, 60),
    "/api/recon/platform-check": (10, 60),   # up to 6 page fetches plus canaries, and one request each to Reddit and Discord
    # One similar handle per click, or six on their own for a name or text with a space: about 9
    # requests each plus canaries and up to 3 pictures, cached for a day. 20 a minute lets three
    # such cases in a row finish; at 10 the second one lost two of its six checks.
    "/api/recon/handle-probe": (20, 60),
    # Up to 16 handles on 10 sites per call, on a click: at most 160 requests, paced per site
    # and cached for six hours. core/sweep_quota.py holds each visitor to an hourly and a daily
    # number of handles on top of this.
    "/api/recon/handle-sweep": (4, 60),
    "/api/recon/profiles": (10, 60),         # 30 keyless profile sources at once (8 of them Mastodon instances, 5 link-in-bio pages): up to 34 requests and one picture per profile, cached for a day
    "/api/recon/link-pages": (10, 60),       # up to 4 link-in-bio pages named in a case's bios: a request each, plus up to 3 to a shortener and 3 to the archive; found pages are cached for a day
    "/api/recon/bluesky-history": (10, 60),  # on a click: one handle, 2 requests (Bluesky's resolver, plc.directory) and at most one DNS question, cached for six hours
    "/api/recon/link-hop": (6, 60),          # on a click: up to 8 accounts one link page lists, one reader each, each reader cached for a day
    "/api/recon/commit-emails": (10, 60),    # one account on GitLab, Codeberg or Gitea.com per click: at most 5 requests, cached for a day
    "/api/recon/adult-hubs": (4, 60),          # opt-in, on a click: up to 3 hub pages and 4 link pages, 600 KB each
    "/api/recon/adult-promo-search": (4, 60),  # opt-in, on a click: the caller's own Brave key, 1 request
    "/api/recon/adult-archive": (6, 60),       # opt-in, on a click: 2 requests to the Internet Archive
    "/api/recon/adult-check": (10, 60),      # opt-in: up to 7 fetches plus a canary per call, 300 KB each, cached for a day
    "/api/recon/verify-links": (12, 60),     # up to 25 page fetches per call, 300 KB each, cached for a day
    "/api/recon/web-search": (6, 60),        # the caller's own Brave key: 1 request per call, on a click only
    "/api/recon/social-search": (3, 60),     # the caller's own Brave key: 6 requests per call, on a click only. The page also stops at 10 a session
    "/api/recon/name-search": (6, 60),       # 6 requests to 5 public APIs per call; GitHub search allows 10 a minute
    # GitHub's keyless allowances belong to the whole server, not to one visitor: 10 searches a
    # minute and 60 other API calls an hour. One visitor at the limit may spend at most about
    # half of either, so one visitor alone cannot use it up for everyone. Past that, a spent
    # allowance is remembered from GitHub's headers (modules.github.note_quota) and answered
    # as rate_limited without another request.
    "/api/recon/email-accounts": (3, 60),    # 3 requests per call, 2 of them GitHub searches: at most 6 of the 10 a minute; cached for a day
    "/api/recon/github-activity": (10, 3600),  # 1 to 3 GitHub API calls per uncached account: at most 30 of the 60 an hour; cached for a day
    "/api/recon/profile-archive": (10, 60),  # 1 request to the Wayback CDX index per uncached profile URL, cached for a day
    "/api/recon/post-activity": (10, 60),    # one site per call: 1 or 2 requests to Hacker News, up to 6 to a Mastodon instance or 5 to Lobsters; cached for a day
    "/api/recon/archive-diff": (4, 60),      # 2 archived pages from web.archive.org per uncached pair, 2 MB each at most, each parsed on the one parse pool; cached for a day
    "/api/recon/tracker-ids": (10, 60),      # 1 page fetch from the typed domain, 1.5 MB at most, cached for an hour
    "/api/recon/doc-metadata": (2, 60),      # 1 request to the Wayback CDX index, then up to 8 documents from the typed domain, 8 MB each, each parsed on the one parse pool; cached for a day
    # AI (the free tier has its own daily quota on top of this)
    "/api/analyze": (20, 60),
    "/api/infra/summarize": (20, 60),
    # everything else, by area. One recon run is about a dozen /api/infra calls.
    "/api/recon": (60, 60),
    "/api/infra": (90, 60),
    "/api/email": (30, 60),
    "/api/hash": (30, 60),
    "/api/phone": (15, 60),               # one short-lived worker process (cached a day, two at once), one request to the NPA-NXX source (cached 7 days), one more with a NumLookup key
}
MAX_KEYS = 20_000
SWEEP_EVERY = 500      # requests between sweeps
LONGEST_WINDOW = max(w for _, w in RATE_LIMITS.values())


def match_limit(path: str):
    """Return (group, limit, window) for the most specific matching prefix, or None."""
    best = None
    for prefix, (limit, window) in RATE_LIMITS.items():
        if (path == prefix or path.startswith(prefix + "/")) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, limit, window)
    return best


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        # {(ip, group): [timestamp, ...]}
        self._requests: dict[tuple[str, str], list[float]] = {}
        self._since_sweep = 0

    # kept for callers and tests that used the old name
    def _match_limit(self, path: str):
        m = match_limit(path)
        return (m[1], m[2]) if m else None

    def _sweep(self, now: float) -> None:
        cutoff = now - LONGEST_WINDOW
        for key in [k for k, stamps in self._requests.items() if not stamps or stamps[-1] <= cutoff]:
            del self._requests[key]
        if len(self._requests) > MAX_KEYS:
            # Still too many live keys: drop the ones idle the longest.
            oldest = sorted(self._requests, key=lambda k: self._requests[k][-1])
            for key in oldest[: len(self._requests) - MAX_KEYS]:
                del self._requests[key]

    def check(self, ip: str, path: str, now: float | None = None) -> int | None:
        """Record a request. Returns None when allowed, or seconds to wait when over the limit."""
        m = match_limit(path)
        if m is None:
            return None
        group, limit, window = m
        now = time.monotonic() if now is None else now
        self._since_sweep += 1
        if self._since_sweep >= SWEEP_EVERY or len(self._requests) > MAX_KEYS:
            self._since_sweep = 0
            self._sweep(now)
        key = (ip, group)
        stamps = [t for t in self._requests.get(key, ()) if t > now - window]
        if len(stamps) >= limit:
            self._requests[key] = stamps
            return max(1, int(stamps[0] + window - now) + 1)
        stamps.append(now)
        self._requests[key] = stamps
        return None

    async def dispatch(self, request: Request, call_next):
        if request.method != "POST":
            return await call_next(request)
        ip = client_ip(request)
        wait = self.check(ip, request.url.path)
        if wait is not None:
            log.warning("rate limited", extra={"ip": ip, "path": request.url.path, "retry_after_s": wait})
            return JSONResponse(
                status_code=429,
                content={"detail": f"Too many requests. Try again in {wait} seconds.", "code": "rate_limited"},
                headers={"Retry-After": str(wait)},
            )
        return await call_next(request)


# Old name, still imported in places.
SoftRateLimitMiddleware = RateLimitMiddleware
