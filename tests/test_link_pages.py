"""Link-in-bio pages named in a bio (modules/link_pages.py, POST /api/recon/link-pages)."""

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

import modules.profiles as pf
from modules import link_pages as lp
from tests.test_profiles import fx, page, world


@pytest.fixture(autouse=True)
def _clean():
    pf.clear_cache_for_tests()
    yield
    pf.clear_cache_for_tests()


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
