"""
Per-visitor allowance for the similar handle sweep (POST /api/recon/handle-sweep).

One sweep asks up to ten sites about up to sixteen handles, so the hosted site could be used
to send a lot of traffic to other people's servers. The per-minute limit in
middleware/rate_limit.py stops a burst; this stops a slow, steady one. The unit is one handle
that needs at least one outbound request. A handle answered from the cache costs nothing.

  SWEEP_QUOTA_HOUR     handles per visitor in any 60 minutes, default 64 (four full sweeps)
  SWEEP_QUOTA_DAY      handles per visitor per UTC day, default 240
  SWEEP_QUOTA_GLOBAL   handles for all visitors per UTC day, default 6000

A visitor is the client address middleware.observability.client_ip gives. Counters are in
memory, bounded, and reset on a restart, like the other counters of a single instance. The
address is never logged here.
"""

import os
import time

from core.logging import get_logger

log = get_logger(__name__)

HOUR = 3600
DAY = 86400
MAX_VISITORS = 20_000


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(os.getenv(name, "")))
    except ValueError:
        return default


def limit_hour() -> int:
    return _env_int("SWEEP_QUOTA_HOUR", 64)


def limit_day() -> int:
    return _env_int("SWEEP_QUOTA_DAY", 240)


def limit_global() -> int:
    return _env_int("SWEEP_QUOTA_GLOBAL", 6000)


class _Counters:
    def __init__(self):
        self.day = 0
        self.per_day: dict[str, int] = {}
        self.stamps: dict[str, list[tuple[float, int]]] = {}    # visitor -> [(time, handles)]
        self.total = 0

    def roll(self, now: float) -> None:
        day = int(now // DAY)
        if day != self.day:
            self.day, self.per_day, self.total = day, {}, 0
        if len(self.stamps) > MAX_VISITORS:
            # Drop visitors with nothing in the last hour, then the ones idle the longest.
            for k in [k for k, v in self.stamps.items() if not v or v[-1][0] <= now - HOUR]:
                del self.stamps[k]
            for k in sorted(self.stamps, key=lambda k: self.stamps[k][-1][0])[: max(0, len(self.stamps) - MAX_VISITORS)]:
                del self.stamps[k]

    def recent(self, visitor: str, now: float) -> list[tuple[float, int]]:
        rows = [r for r in self.stamps.get(visitor, ()) if r[0] > now - HOUR]
        if rows:
            self.stamps[visitor] = rows
        else:
            self.stamps.pop(visitor, None)
        return rows


_counters = _Counters()


def reset_for_tests() -> None:
    global _counters
    _counters = _Counters()


def status(visitor: str, now: float | None = None) -> dict:
    """What is left for this visitor: {remaining, limit_hour, limit_day, retry_after}.
    `retry_after` is the seconds until at least one handle is available again, 0 when one is."""
    now = time.time() if now is None else now
    _counters.roll(now)
    rows = _counters.recent(visitor, now)
    hour_left = limit_hour() - sum(n for _, n in rows)
    day_left = limit_day() - _counters.per_day.get(visitor, 0)
    global_left = limit_global() - _counters.total
    left = max(0, min(hour_left, day_left, global_left))
    wait = 0
    if left == 0:
        until_day = int(DAY - (now % DAY)) + 1
        # The hour frees up when its oldest sweep is an hour old. The day and the global
        # allowance free up at UTC midnight.
        wait = until_day if day_left <= 0 or global_left <= 0 or not rows else max(1, int(rows[0][0] + HOUR - now) + 1)
    return {"remaining": left, "limit_hour": limit_hour(), "limit_day": limit_day(), "retry_after": wait}


def take(visitor: str, wanted: int, now: float | None = None) -> int:
    """Spend up to `wanted` handles and return how many were granted (0 when none is left)."""
    now = time.time() if now is None else now
    granted = min(max(0, wanted), status(visitor, now)["remaining"])
    if granted:
        _counters.stamps.setdefault(visitor, []).append((now, granted))
        _counters.per_day[visitor] = _counters.per_day.get(visitor, 0) + granted
        _counters.total += granted
    if granted < wanted:
        log.warning("handle sweep quota reached", extra={"wanted": wanted, "granted": granted, "global": _counters.total})
    return granted
