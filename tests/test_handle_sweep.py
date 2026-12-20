"""Handle sweep (modules/handle_sweep.py) and its allowance (core/sweep_quota.py). No network.

The sites are answered by a mock transport from the recorded profile fixtures, or replaced by
a recorder where the test is about pacing, the cache or the allowance.
"""

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from core import sweep_quota as sq
from core.adult_sites import is_adult_site
from main import app
from middleware.rate_limit import RATE_LIMITS, match_limit
from modules import handle_sweep as hs
from modules import platform_check as pc
from modules import profiles as ps

FIX = Path(__file__).parent / "fixtures"
REAL_ASYNC_CLIENT = httpx.AsyncClient
HOSTS = {"github": "github.com", "gitlab": "gitlab.com", "reddit": "reddit.com", "bluesky": "bsky.app", "keybase": "keybase.io",
         "codeberg": "codeberg.org", "dockerhub": "hub.docker.com", "devto": "dev.to", "lichess": "lichess.org", "chesscom": "chess.com"}


def fx(*parts: str) -> str:
    return FIX.joinpath(*parts).read_text(encoding="utf-8")


def j(status, body):
    return httpx.Response(status, text=body if isinstance(body, str) else json.dumps(body), headers={"content-type": "application/json"})


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    def wipe():
        hs.clear_cache_for_tests()
        pc.clear_cache_for_tests()
        ps.clear_cache_for_tests()
        sq.reset_for_tests()
    wipe()
    for k in ("REDDIT_CLIENT_ID", "REDDIT_CLIENT_SECRET", "SWEEP_QUOTA_HOUR", "SWEEP_QUOTA_DAY", "SWEEP_QUOTA_GLOBAL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(hs, "SITE_INTERVAL", 0.0)
    yield
    wipe()


def world(monkeypatch, pages: dict, calls: list):
    """pages: {"url fragment": httpx.Response | Exception}. Anything else answers 404."""
    def handler(request: httpx.Request):
        calls.append(str(request.url))
        for needle, answer in pages.items():
            if needle in str(request.url):
                if isinstance(answer, Exception):
                    raise answer
                return answer
        return httpx.Response(404, text="{}", headers={"content-type": "application/json"})
    monkeypatch.setattr(hs.httpx, "AsyncClient", lambda *a, **k: REAL_ASYNC_CLIENT(transport=httpx.MockTransport(handler)))


def fake_sites(monkeypatch, answer, calls: list):
    """Every site answered by `answer(site_id, handle) -> state | (state, retry)`."""
    def make(site):
        async def ask(_client, handle):
            calls.append((site.id, handle))
            out = answer(site.id, handle)
            return out if isinstance(out, tuple) else (out, None)
        return hs.Site(site.id, site.label, lambda h: True, ask, site.source)
    monkeypatch.setattr(hs, "SITES", tuple(make(s) for s in hs.SITES))


def sweep(handles):
    return asyncio.run(hs.run_handle_sweep(handles))


def states(answer, handle):
    return next(r["sites"] for r in answer["handles"] if r["handle"] == handle)


# ---- the list of sites ---------------------------------------------------------------------

def test_the_sites_are_a_short_fixed_list_and_none_is_adult_or_low_confidence():
    ids = [s.id for s in hs.SITES]
    assert ids == list(HOSTS) and 8 <= len(ids) <= 10
    for host in HOSTS.values():
        assert not is_adult_site(url=f"https://{host}/x"), host
    # Sites that answer a server with a login wall or one page for every name are not swept.
    assert not {"instagram", "x", "twitter", "tiktok", "facebook", "threads", "twitch", "linkedin"} & set(ids)
    assert hs.MAX_HANDLES == 16
    assert match_limit("/api/recon/handle-sweep") == ("/api/recon/handle-sweep", 4, 60)


def test_a_name_a_site_cannot_hold_is_not_asked(monkeypatch):
    calls = []
    world(monkeypatch, {}, calls)
    got = states(sweep(["sam.example"]), "sam.example")
    # A dot: GitLab and Codeberg can hold it, GitHub, Reddit, Keybase and dev.to cannot.
    assert got["github"] == got["reddit"] == got["keybase"] == got["devto"] == "not_asked"
    assert got["gitlab"] == "not_found" or got["gitlab"] == "unknown"
    assert not any("github.com" in u or "reddit.com" in u or "keybase.io" in u for u in calls)


# ---- states from recorded answers ----------------------------------------------------------

def test_found_not_found_and_blocked_stay_apart(monkeypatch):
    calls = []
    world(monkeypatch, {
        "github.com/samexample.png": httpx.Response(302, headers={"location": "https://avatars.githubusercontent.com/u/1?v=4"}),
        "gitlab.com/api/v4/users?username=samexample": j(200, fx("profiles", "gitlab_found.json")),
        "gitlab.com/api/v4/users": j(200, fx("profiles", "gitlab_not_found.json")),
        "keybase.io/_/api/1.0/user/lookup.json?usernames=samexample": j(200, fx("profiles", "keybase_found.json")),
        "keybase.io": j(200, fx("profiles", "keybase_not_found.json")),
        "reddit.com": httpx.Response(403, text=fx("platform", "reddit_blocked.html"), headers={"content-type": "text/html"}),
        "lichess.org": httpx.ConnectTimeout("timed out"),
        "codeberg.org": j(429, "{}"),
    }, calls)
    answer = sweep(["samexample", "sam_example"])
    a, b = states(answer, "samexample"), states(answer, "sam_example")
    assert a["github"] == "found" and a["gitlab"] == "found" and a["keybase"] == "found"
    assert b["gitlab"] == "not_found" and b["keybase"] == "not_found"
    assert b["github"] == "not_asked"                       # GitHub cannot hold an underscore
    assert a["reddit"] == "blocked" and b["reddit"] == "blocked"
    assert a["lichess"] == "failed" and b["lichess"] == "failed"
    assert "rate_limited" in (a["codeberg"], b["codeberg"]) and "not_found" not in (a["codeberg"], b["codeberg"])
    assert a["dockerhub"] == "not_found"
    assert [s["id"] for s in answer["sites"]] == list(HOSTS) and answer["cached"] is False
    # Existence only: no name, bio, picture or address leaves the module.
    text = json.dumps(answer)
    assert "Sam Example" not in text and "avatar" not in text and "http" not in text


def test_github_counts_only_its_own_avatar_redirect(monkeypatch):
    calls = []
    world(monkeypatch, {"github.com/elsewhere.png": httpx.Response(302, headers={"location": "https://github.com/login"}),
                        "github.com/limited.png": httpx.Response(429, headers={"retry-after": "120"}),
                        "github.com/broken.png": httpx.Response(503)}, calls)
    assert states(sweep(["elsewhere"]), "elsewhere")["github"] == "unknown"
    assert states(sweep(["free-name"]), "free-name")["github"] == "not_found"
    assert states(sweep(["broken"]), "broken")["github"] == "failed"
    assert states(sweep(["limited"]), "limited")["github"] == "rate_limited"
    # After a 429 GitHub is left alone, and the next handle is not read as absent.
    before = len([u for u in calls if "github.com" in u])
    assert states(sweep(["another"]), "another")["github"] == "rate_limited"
    assert len([u for u in calls if "github.com" in u]) == before


# ---- cache, pacing and the breaker ---------------------------------------------------------

def test_settled_answers_are_cached_and_failures_are_not(monkeypatch):
    calls = []
    fake_sites(monkeypatch, lambda site, h: "failed" if site == "lichess" else "found" if h == "sam" else "not_found", calls)
    first = sweep(["sam", "sam_"])
    assert first["requests"] == 20 and hs.needs_request(["sam", "sam_"]) == ["sam", "sam_"]
    calls.clear()
    again = sweep(["sam", "sam_"])
    assert sorted(calls) == [("lichess", "sam"), ("lichess", "sam_")] and again["requests"] == 2
    assert states(again, "sam")["github"] == "found" and states(again, "sam_")["github"] == "not_found"


def test_two_refusals_in_a_row_and_a_site_is_left_alone(monkeypatch):
    calls = []
    fake_sites(monkeypatch, lambda site, h: "blocked" if site == "reddit" else "not_found", calls)
    monkeypatch.setattr(hs, "SITE_CONCURRENCY", 1)
    handles = [f"sam{i}" for i in range(8)]
    answer = sweep(handles)
    assert all(states(answer, h)["reddit"] == "blocked" for h in handles)
    assert len([c for c in calls if c[0] == "reddit"]) == hs.BREAKER
    # The next sweep does not ask it either, and nothing about it is "not found".
    calls.clear()
    assert states(sweep(["other"]), "other")["reddit"] == "blocked" and not [c for c in calls if c[0] == "reddit"]
    assert hs.needs_request(["other"]) == []


def test_a_429_rests_the_site_for_everyone(monkeypatch):
    calls = []
    fake_sites(monkeypatch, lambda site, h: ("rate_limited", 90) if site == "gitlab" else "not_found", calls)
    monkeypatch.setattr(hs, "SITE_CONCURRENCY", 1)
    answer = sweep(["sam1", "sam2", "sam3"])
    assert [states(answer, h)["gitlab"] for h in ("sam1", "sam2", "sam3")] == ["rate_limited"] * 3
    assert len([c for c in calls if c[0] == "gitlab"]) == 1
    assert 0 < ps._backing_off("gitlab") <= 90              # the profile sources wait too


def test_requests_to_one_site_are_bounded_and_spaced(monkeypatch):
    live, peak, starts = {}, {}, {}

    def make(site):
        async def ask(_client, _handle):
            live[site.id] = live.get(site.id, 0) + 1
            peak[site.id] = max(peak.get(site.id, 0), live[site.id])
            starts.setdefault(site.id, []).append(asyncio.get_running_loop().time())
            await asyncio.sleep(0.01)
            live[site.id] -= 1
            return "not_found", None
        return hs.Site(site.id, site.label, lambda h: True, ask, site.source)
    monkeypatch.setattr(hs, "SITES", tuple(make(s) for s in hs.SITES[:2]))
    monkeypatch.setattr(hs, "SITE_INTERVAL", 0.02)
    sweep([f"sam{i}" for i in range(6)])
    assert max(peak.values()) <= hs.SITE_CONCURRENCY
    for times in starts.values():
        assert len(times) == 6 and all(b - a >= 0.015 for a, b in zip(times, times[1:]))


def test_at_most_max_handles_and_out_of_time_is_failed(monkeypatch):
    calls = []
    fake_sites(monkeypatch, lambda site, h: "not_found", calls)
    assert len(sweep([f"sam{i}" for i in range(40)])["handles"]) == hs.MAX_HANDLES

    async def slow(_client, _handle):
        await asyncio.sleep(5)
        return "found", None
    monkeypatch.setattr(hs, "SITES", (hs.Site("github", "GitHub", lambda h: True, slow),))
    monkeypatch.setattr(hs, "TOTAL_TIMEOUT", 0.05)
    assert states(sweep(["slowone"]), "slowone") == {"github": "failed"}


# ---- the allowance -------------------------------------------------------------------------

def test_quota_hour_day_and_global(monkeypatch):
    monkeypatch.setenv("SWEEP_QUOTA_HOUR", "20")
    monkeypatch.setenv("SWEEP_QUOTA_DAY", "30")
    t = 86400 * 1000 + 100.0
    assert sq.take("1.1.1.1", 16, now=t) == 16
    assert sq.take("1.1.1.1", 16, now=t + 1) == 4                 # the rest of the hour
    st = sq.status("1.1.1.1", now=t + 2)
    assert st["remaining"] == 0 and 3500 < st["retry_after"] <= 3601
    assert sq.take("2.2.2.2", 16, now=t + 2) == 16                # another visitor is unaffected
    assert sq.take("1.1.1.1", 16, now=t + 3700) == 10             # a new hour, and the day's last ten
    day = sq.status("1.1.1.1", now=t + 7400)
    assert day["remaining"] == 0 and day["retry_after"] > 3600    # until UTC midnight
    assert sq.take("1.1.1.1", 16, now=t + 86400) == 16            # the next day
    monkeypatch.setenv("SWEEP_QUOTA_GLOBAL", "40")
    sq.reset_for_tests()
    assert [sq.take(f"3.3.3.{i}", 16, now=t) for i in range(4)] == [16, 16, 8, 0]


def test_endpoint_validates_spends_only_uncached_handles_and_stops_at_the_allowance(monkeypatch):
    calls = []
    fake_sites(monkeypatch, lambda site, h: "found" if h == "sam_" else "not_found", calls)
    monkeypatch.setenv("SWEEP_QUOTA_HOUR", "5")
    monkeypatch.setitem(RATE_LIMITS, "/api/recon/handle-sweep", (1000, 60))
    with TestClient(app) as c:
        post = lambda body: c.post("/api/recon/handle-sweep", json=body)
        assert post({"username": "sam"}).status_code == 422
        assert post({"username": "sam", "variants": []}).status_code == 422
        assert post({"username": "sam", "variants": [f"s{i}x" for i in range(17)]}).status_code == 422
        assert post({"username": "sam", "variants": ["bad handle"]}).status_code == 400
        assert post({"username": "sam", "variants": ["SAM", "@sam"]}).status_code == 400      # only the handle of the case
        assert not calls

        r = post({"username": "sam", "variants": ["sam_", "Sam_", "_sam", "sam"]}).json()
        assert [h["handle"] for h in r["handles"]] == ["sam_", "_sam"] and r["skipped"] == []
        assert r["handles"][0]["sites"]["github"] == "found" and r["quota"]["remaining"] == 3

        # The same handles again come from the cache and cost nothing.
        assert post({"username": "sam", "variants": ["sam_", "_sam"]}).json()["quota"]["remaining"] == 3

        # Five new handles with three left: the first three are checked, in the order sent.
        r = post({"username": "sam", "variants": ["sam_", "a1", "a2", "a3", "a4", "a5"]}).json()
        assert [h["handle"] for h in r["handles"]] == ["sam_", "a1", "a2", "a3"] and r["skipped"] == ["a4", "a5"]
        assert r["quota"]["remaining"] == 0

        before = len(calls)
        r = post({"username": "sam", "variants": ["a4"]})
        assert r.status_code == 429 and int(r.headers["retry-after"]) > 0 and "Try again" in r.json()["detail"]
        assert len(calls) == before
        # With nothing left, what is cached is still answered.
        assert post({"username": "sam", "variants": ["sam_"]}).status_code == 200
