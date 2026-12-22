"""Link-in-bio pages named in a bio (modules/link_pages.py, POST /api/recon/link-pages)."""

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

import modules.profiles as pf
from core import pinned
from modules import archive_diff as ad
from modules import link_pages as lp
from modules import profile_archive as pa
from tests.test_profiles import REAL_ASYNC_CLIENT, fx, page, world

REAL_ARCHIVED_COPY = lp.archived_copy


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    pf.clear_cache_for_tests()
    pa.clear_cache_for_tests()

    async def no_copy(src, handle):   # by default the archive is not asked: archive() turns it on
        return None
    monkeypatch.setattr(lp, "archived_copy", no_copy)
    yield
    pf.clear_cache_for_tests()
    pa.clear_cache_for_tests()


def archive(monkeypatch, index: dict | None = None, captures: dict | None = None, calls: list | None = None):
    """index: {page address: [14 digit times] | status}; captures: {time: (status, body)}.
    Call it after world(): the archive's own clients keep their transports, every other
    client stays world()'s."""
    monkeypatch.setattr(lp, "archived_copy", REAL_ARCHIVED_COPY)
    other = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: REAL_ASYNC_CLIENT(*a, **k) if k.get("transport") is not None else other(*a, **k))
    async def public(host, port=443):
        assert host == "web.archive.org"
        return ["203.0.113.20"]

    def cdx(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "web.archive.org" and request.url.path == "/cdx/search/cdx"
        asked = request.url.params["url"]
        if calls is not None:
            calls.append(("list", asked))
        got = (index or {}).get(asked, [])
        if isinstance(got, int):
            return httpx.Response(got)
        return httpx.Response(200, json=[["timestamp", "digest"], *[[t, f"D{t}"] for t in got]] if got else [])

    def capture(request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode()
        assert request.headers["host"] == "web.archive.org" and path.startswith("/web/") and path[19:23] == "id_/"
        if calls is not None:
            calls.append(("copy", path[5:19], path[23:]))
        status, body = (captures or {}).get(path[5:19], (404, ""))
        return httpx.Response(status, content=body.encode(), headers={"content-type": "text/html; charset=utf-8"})

    monkeypatch.setattr(pinned, "resolve_public", public)
    monkeypatch.setattr(pa, "_transport", lambda: httpx.MockTransport(cdx))
    monkeypatch.setattr(ad, "_transport", lambda: httpx.MockTransport(capture))


def test_only_the_five_services_own_pages_are_pages():
    ids = lambda u: (lambda hit: (hit[0].ID, hit[1]) if hit else None)(lp.page_of(u))
    assert ids("https://linktr.ee/SamDraws") == ("linktree", "samdraws")
    assert ids("linktr.ee/@samdraws") == ("linktree", "samdraws")
    assert ids("https://www.beacons.ai/samdraws/") == ("beacons", "samdraws")
    assert ids("https://samexample.carrd.co/") == ("carrd", "samexample")
    assert ids("https://bio.link/samdraws") == ("biolink", "samdraws") and ids("https://lnk.bio/samdraws") == ("lnkbio", "samdraws")
    for other in ("https://github.com/samexample", "https://linktr.ee/", "https://linktr.ee/a/b", "https://evil.example/linktr.ee/sam",
                  "https://linktr.ee.evil.example/sam", "https://samexample.carrd.co/page", "https://carrd.co/samexample", "javascript:alert(1)", "", None, 7):
        assert lp.page_of(other) is None


def test_a_page_is_read_by_its_own_handle_and_its_links_come_back(monkeypatch):
    calls = []
    world(monkeypatch, {"samexample.carrd.co/": page(200, fx("carrd_found.html")), "beacons.ai/": page(403, "")}, calls)
    out = asyncio.run(lp.run_link_pages(["https://samexample.carrd.co", "https://beacons.ai/samdraws", "https://github.com/samexample", "https://samexample.carrd.co/"]))
    rows = out["pages"]
    assert [(r["source"], r["state"]) for r in rows] == [("carrd", "found"), ("beacons", "blocked"), ("", "not_asked")]
    assert rows[0]["url"] == "https://samexample.carrd.co/" and rows[0]["profile"]["links"]
    assert "profile" not in rows[1]
    # one request per page, and none for an address that is not a page
    assert sorted(c.url.host for c in calls) == ["beacons.ai", "samexample.carrd.co"]


def test_no_more_than_the_cap_is_requested(monkeypatch):
    calls = []
    world(monkeypatch, {"beacons.ai/": page(404, "")}, calls)
    out = asyncio.run(lp.run_link_pages([f"https://beacons.ai/sam{i}" for i in range(6)]))
    assert len(calls) == lp.MAX_PAGES
    assert [r["state"] for r in out["pages"]] == ["not_found"] * lp.MAX_PAGES + ["not_asked"] * 2


def test_the_endpoint_validates_and_is_rate_limited(monkeypatch):
    from main import app
    from middleware.rate_limit import RATE_LIMITS
    assert "/api/recon/link-pages" in RATE_LIMITS
    world(monkeypatch, {"samexample.carrd.co/": page(200, fx("carrd_found.html"))})
    c = TestClient(app)
    r = c.post("/api/recon/link-pages", json={"username": "samexample", "urls": ["https://samexample.carrd.co/"]})
    assert r.status_code == 200 and r.json()["pages"][0]["state"] == "found"
    assert c.post("/api/recon/link-pages", json={"username": "samexample", "urls": []}).status_code == 422
    assert c.post("/api/recon/link-pages", json={"username": "samexample", "urls": ["https://beacons.ai/a"] * 5}).status_code == 422
    assert c.post("/api/recon/link-pages", json={"username": "bad name!", "urls": ["https://beacons.ai/a"]}).status_code in (400, 422)


# ---- the archived copy of a page the service would not let this server read -----------------
LT = "https://linktr.ee/samexample"


def test_a_blocked_page_is_read_from_its_newest_archived_copy(monkeypatch):
    web, calls = [], []
    world(monkeypatch, {"linktr.ee/samexample": page(403, "")}, web)
    archive(monkeypatch, {LT: ["20240102030405", "20260607080910"]}, {"20260607080910": (200, fx("linktree_found.html"))}, calls)
    row = asyncio.run(lp.run_link_pages([LT]))["pages"][0]
    # the live answer stands: the page is blocked, and nothing says it was read
    assert row["state"] == "blocked" and "profile" not in row
    copy = row["archive"]
    assert copy["timestamp"] == "2026-06-07T08:09:10Z" and copy["url"] == "https://web.archive.org/web/20260607080910/" + LT
    assert copy["profile"]["links"] and copy["profile"]["accounts"] and copy["profile"]["url"] == LT
    assert not copy["profile"].get("_avatar")                    # no picture out of an old copy
    # one request to the service, one to the capture list, one for the newest capture and
    # one for the oldest, which is not there: nothing is compared
    assert len(web) == 1 and calls == [("list", LT), ("copy", "20260607080910", LT), ("copy", "20240102030405", LT)]
    assert "earlier" not in copy


def test_what_the_oldest_copy_listed_and_the_newest_does_not_comes_back(monkeypatch):
    world(monkeypatch, {"linktr.ee/samexample": page(403, "")})
    new = fx("linktree_found.html")
    old = new.replace("https://github.com/samexample", "https://gitlab.com/sam_old_example").replace("https://sam.example.org/blog", "https://old.example.org/journal")
    assert old != new
    archive(monkeypatch, {LT: ["20240102030405", "20260607080910"]}, {"20260607080910": (200, new), "20240102030405": (200, old)})
    copy = asyncio.run(lp.run_link_pages([LT]))["pages"][0]["archive"]
    earlier = copy["earlier"]
    assert earlier["timestamp"] == "2024-01-02T03:04:05Z" and earlier["url"] == "https://web.archive.org/web/20240102030405/" + LT
    # the account is listed once, as an account; the plain link as a link; nothing the newest copy still lists
    assert [a["handle"] for a in earlier["accounts"]] == ["sam_old_example"] and earlier["links"] == ["https://old.example.org/journal"]
    assert "https://github.com/samexample" in copy["profile"]["links"]

    # two copies that list the same, and an oldest copy that is somebody else's page: nothing to say
    for body in (new, new.replace('"username": "samexample"', '"username": "someoneelse"')):
        pf.clear_cache_for_tests(); pa.clear_cache_for_tests()
        archive(monkeypatch, {LT: ["20240102030405", "20260607080910"]}, {"20260607080910": (200, new), "20240102030405": (200, body)})
        assert "earlier" not in asyncio.run(lp.run_link_pages([LT]))["pages"][0]["archive"]


def test_the_new_services_pages_are_pages_too():
    ids = lambda u: (lambda hit: (hit[0].ID, hit[1]) if hit else None)(lp.page_of(u))
    assert ids("https://solo.to/SamDraws") == ("solo", "samdraws") and ids("taplink.cc/samdraws") == ("taplink", "samdraws")
    assert ids("https://campsite.bio/samdraws") == ("campsite", "samdraws") and ids("https://guns.lol/samdraws") == ("gunslol", "samdraws")
    assert lp.page_of("https://bento.me/samdraws") is None and lp.page_of("https://taplink.st/samdraws") is None


def test_no_copy_or_an_unreadable_copy_leaves_the_row_as_it_was(monkeypatch):
    world(monkeypatch, {"linktr.ee/samexample": page(403, "")})
    for index, captures in (({}, {}), ({LT: 503}, {}), ({LT: ["20260607080910"]}, {}),
                            ({LT: ["20260607080910"]}, {"20260607080910": (200, "<html><title>Just a moment...</title></html>")}),
                            ({LT: ["20260607080910"]}, {"20260607080910": (200, fx("linktree_found.html").replace('"username": "samexample"', '"username": "someoneelse"'))})):
        pf.clear_cache_for_tests(); pa.clear_cache_for_tests()
        archive(monkeypatch, index, captures)
        row = asyncio.run(lp.run_link_pages([LT]))["pages"][0]
        assert row["state"] == "blocked" and "archive" not in row


def test_a_page_that_was_read_or_does_not_exist_is_not_looked_up(monkeypatch):
    calls = []
    world(monkeypatch, {"samexample.carrd.co/": page(200, fx("carrd_found.html")), "linktr.ee/samexample": page(404, fx("linktree_not_found.html"))})
    archive(monkeypatch, {LT: ["20260607080910"]}, {"20260607080910": (200, fx("linktree_found.html"))}, calls)
    rows = asyncio.run(lp.run_link_pages(["https://samexample.carrd.co/", LT]))["pages"]
    assert [r["state"] for r in rows] == ["found", "not_found"] and calls == [] and not any("archive" in r for r in rows)


def test_a_failing_archive_never_fails_the_answer(monkeypatch):
    world(monkeypatch, {"linktr.ee/samexample": page(403, "")})

    async def boom(src, handle):
        raise RuntimeError("no")
    monkeypatch.setattr(lp, "archived_copy", boom)
    assert lp.archived_copy is boom
    row = asyncio.run(lp.run_link_pages([LT]))["pages"][0]
    assert row["state"] == "blocked" and "archive" not in row


def test_the_whole_call_ends_by_its_deadline_and_the_live_answers_stand(monkeypatch):
    import time
    world(monkeypatch, {"beacons.ai/": page(403, "")})
    started = []

    async def slow(src, handle):
        started.append(handle)
        await asyncio.sleep(30)
    monkeypatch.setattr(lp, "archived_copy", slow)
    monkeypatch.setattr(lp, "DEADLINE", 0.3)
    t = time.monotonic()
    rows = asyncio.run(lp.run_link_pages([f"https://beacons.ai/sam{i}" for i in range(4)]))["pages"]
    assert time.monotonic() - t < 5 and len(started) == lp.ARCHIVE_AT_ONCE
    assert [(r["handle"], r["state"]) for r in rows] == [(f"sam{i}", "blocked") for i in range(4)] and not any("archive" in r for r in rows)


def test_a_short_link_both_copies_list_is_not_a_link_taken_off_the_page(monkeypatch):
    world(monkeypatch, {"linktr.ee/samexample": page(403, "")})
    body = fx("linktree_found.html").replace("https://sam.example.org/blog", "https://bit.ly/blog")
    assert "https://bit.ly/blog" in body
    archive(monkeypatch, {LT: ["20240102030405", "20260607080910"]}, {"20260607080910": (200, body), "20240102030405": (200, body)})

    async def leads(client, links):
        return {"https://bit.ly/blog": "https://sam.example.org/blog"}
    monkeypatch.setattr(lp.linkinbio.short_links, "expand", leads)
    copy = asyncio.run(lp.run_link_pages([LT]))["pages"][0]["archive"]
    assert "https://sam.example.org/blog" in copy["profile"]["links"] and "earlier" not in copy
