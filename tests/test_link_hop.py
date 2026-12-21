"""Second hop from a link page (modules/link_hop.py, POST /api/recon/link-hop). No network:
the three readers and the picture hashing are replaced, so the test sees who was asked."""

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from main import app
from middleware.rate_limit import match_limit
from modules import link_hop as lh
from modules import profiles as pf

c = TestClient(app)
PAGE = "https://linktr.ee/samdraws"
THUMB = "data:image/webp;base64,UklGRhIAAABXRUJQVlA4TAYAAAAvQWxvAGs="


@pytest.fixture
def world(monkeypatch):
    asked, pictures = [], []
    gh = {"samexample2": {"found": True, "name": "Sam Example", "bio": "Maps and bread. linktr.ee/samdraws", "blog": "https://sam.example.org",
                          "avatar_url": "https://avatars.githubusercontent.com/u/1?v=4"},
          "otherperson": {"found": True, "name": "Other", "bio": "Nothing to see", "blog": "https://linktr.ee/somebodyelse", "avatar_url": ""},
          "gone": {"found": False}, "limited": {"error": "x", "error_code": "rate_limited"}}
    rows = {("Instagram", "sam.draws"): {"platform": "Instagram", "state": "found", "display_name": "Sam", "bio": "art", "links": ["https://linktr.ee/SamDraws/"]},
            ("TikTok", "samdraws"): {"platform": "TikTok", "state": "blocked"},
            ("Reddit", "sam_draws"): {"platform": "Reddit", "state": "not_found"}}
    profiles = {("gitlab", "samexample2"): {"site": "GitLab", "url": "https://gitlab.com/samexample2", "display_name": "Sam", "bio": "short", "website": "",
                                             "links": [], "guard": {"bio": "a long bio whose end names https://linktr.ee/samdraws"},
                                             "avatar_hash": "0f1e2d3c4b5a6978", "thumb": THUMB, "avatar_state": "ok", "avatar_default": False}}

    async def run_github(handle):
        asked.append(("github", handle))
        return gh.get(handle, {"found": False})

    async def run_platform_check(handle, only=None, **_):
        asked.append(("platform", only, handle))
        row = rows.get((only[0], handle))
        return {"results": [row] if row else []}

    async def run_profiles(handle, only=None):
        asked.append(("profiles", only, handle))
        p = profiles.get((only[0], handle))
        return {"sources": {only[0]: {"state": "found" if p else "not_found"}}, "profiles": [dict(p)] if p else []}

    async def run_avatar_hash(images):
        pictures.extend(i["url"] for i in images)
        return {"results": [{"id": i["id"], "hash": "0f1e2d3c4b5a6978", "default": False, "thumb": THUMB} for i in images]}

    monkeypatch.setattr(lh, "run_github", run_github)
    monkeypatch.setattr(lh, "run_platform_check", run_platform_check)
    monkeypatch.setattr(lh, "run_profiles", run_profiles)
    monkeypatch.setattr(lh, "run_avatar_hash", run_avatar_hash)
    pf.clear_cache_for_tests()
    yield asked, pictures
    pf.clear_cache_for_tests()


def hop(accounts, page=PAGE):
    return asyncio.run(lh.run_link_hop(page, accounts))


def test_an_account_that_names_the_page_links_back_and_one_that_does_not_does_not(world):
    asked, pictures = world
    out = hop(["https://github.com/samexample2", "https://github.com/otherperson", "https://www.instagram.com/sam.draws/", "https://gitlab.com/samexample2"])
    by = {c_["url"]: c_ for c_ in out["checks"]}
    assert out["state"] == "ok" and out["page"] == {"url": PAGE, "source": "linktree", "handle": "samdraws", "avatar_hash": "", "avatar_default": False}
    # typed bare in a bio, as a bio link whatever its case, and in the part of a bio a row does not show
    assert by["https://github.com/samexample2"]["back"] and by["https://www.instagram.com/sam.draws/"]["back"] and by["https://gitlab.com/samexample2"]["back"]
    # another person's link page is not this page
    assert by["https://github.com/otherperson"]["state"] == "found" and by["https://github.com/otherperson"]["back"] is False
    # each account read once, by its own reader
    assert sorted(asked, key=str) == sorted([("github", "samexample2"), ("github", "otherperson"), ("platform", ("Instagram",), "sam.draws"), ("profiles", ("gitlab",), "samexample2")], key=str)
    # a picture is hashed here and its address never leaves
    assert pictures == ["https://avatars.githubusercontent.com/u/1?v=4"] and "avatars.githubusercontent" not in json.dumps(out) and "_avatar" not in json.dumps(out)
    p = by["https://github.com/samexample2"]["profile"]
    assert (p["avatar_hash"], p["avatar_state"], p["thumb"]) == ("0f1e2d3c4b5a6978", "ok", THUMB) and by["https://github.com/otherperson"]["profile"]["avatar_state"] == "none"
    assert by["https://gitlab.com/samexample2"]["profile"]["avatar_hash"] == "0f1e2d3c4b5a6978"


def test_an_account_that_did_not_answer_is_unknown_and_never_no_link_back(world):
    out = hop(["https://github.com/gone", "https://github.com/limited", "https://tiktok.com/@samdraws", "https://www.reddit.com/user/sam_draws", "https://lichess.org/@/nobodyhere"])
    assert [c_["state"] for c_ in out["checks"]] == ["not_found", "rate_limited", "blocked", "not_found", "not_found"]
    assert not any(c_["back"] or "profile" in c_ for c_ in out["checks"])


def test_only_known_readers_are_asked_and_never_an_adult_site(world):
    asked, _ = world
    out = hop(["https://x.com/sam_draws", "https://www.facebook.com/sam.draws", "https://sam.example.org/about", "https://onlyfans.com/samdraws",
               "https://bsky.app/profile/sam.example.org", "javascript:alert(1)", "https://www.youtube.com/@samdraws"])
    assert all(c_["state"] == "not_asked" and not c_["back"] for c_ in out["checks"]) and asked == []
    assert "onlyfans" not in json.dumps(out)


def test_eight_accounts_at_most_once_each_and_one_failure_fails_only_itself(world, monkeypatch):
    asked, _ = world
    out = hop([f"https://github.com/user{i}" for i in range(12)] + ["https://github.com/user0"])
    assert len(out["checks"]) == lh.MAX_CHECKS == 8 and len(asked) == 8

    async def boom(handle):
        raise RuntimeError("no")
    monkeypatch.setattr(lh, "run_github", boom)
    out = hop(["https://github.com/samexample2", "https://www.instagram.com/sam.draws/"])
    assert [c_["state"] for c_ in out["checks"]] == ["failed", "found"] and out["checks"][1]["back"]


def test_the_page_must_be_a_link_page(world):
    asked, _ = world
    for page in ("https://github.com/samexample2", "https://evil.example/linktr.ee/samdraws", "", "https://onlyfans.com/x"):
        assert hop(["https://github.com/samexample2"], page) == {"state": "refused", "reason": "not_a_link_page", "checks": []}
    assert asked == []


def test_the_pages_own_picture_comes_from_the_cache_and_is_never_fetched(world):
    pf._cache_put(("carrd", "samexample"), {"site": "Carrd", "state": "found"}, {"avatar_hash": "ffff0000ffff0000", "avatar_default": False}, 600)
    out = hop(["https://github.com/samexample2"], "https://samexample.carrd.co/")
    assert out["page"]["avatar_hash"] == "ffff0000ffff0000" and out["page"]["source"] == "carrd"
    # the same account does not name the Carrd page
    assert out["checks"][0]["back"] is False


def test_names_page_reads_links_website_and_bio_only():
    src, handle = lh.link_pages.page_of(PAGE)
    yes = [{"links": ["https://linktr.ee/samdraws"]}, {"website": "linktr.ee/samdraws"}, {"bio": "all links at https://linktr.ee/samdraws."}, {"bio": "see linktr.ee/SamDraws!"}]
    no = [{}, {"bio": "linktr.ee/samdraws2"}, {"bio": "notlinktr.ee/samdraws"}, {"links": ["https://beacons.ai/samdraws"]}, {"bio": 7, "links": "x"}, {"name": "linktr.ee/samdraws"}]
    assert all(lh.names_page(p, src, handle) for p in yes) and not any(lh.names_page(p, src, handle) for p in no)


def test_endpoint_shape_validation_and_limit(world):
    r = c.post("/api/recon/link-hop", json={"username": "samexample", "page": PAGE, "accounts": ["https://github.com/samexample2"]})
    assert r.status_code == 200 and r.json()["checks"][0]["back"] is True
    assert c.post("/api/recon/link-hop", json={"username": "samexample", "page": PAGE, "accounts": []}).status_code == 422
    assert c.post("/api/recon/link-hop", json={"username": "samexample", "page": PAGE, "accounts": ["https://github.com/a"] * 9}).status_code == 422
    assert c.post("/api/recon/link-hop", json={"username": "bad name!", "page": PAGE, "accounts": ["https://github.com/a"]}).status_code in (400, 422)
    assert match_limit("/api/recon/link-hop")[1:] == (6, 60)
