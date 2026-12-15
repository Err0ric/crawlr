"""The social site search: profile pages for a name, through Brave Search with the caller's key.

Brave's API is replaced by a transport that answers from tests/fixtures/brave_web_search.json.
Nothing leaves the process, and every name and handle is invented."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest

import modules.social_search as ss

FX = json.loads((Path(__file__).parent / "fixtures" / "brave_web_search.json").read_text(encoding="utf-8"))
NAME, KEY = "Sam Example", "test-key-123"
REAL_CLIENT = httpx.AsyncClient


def site_of(request):
    q = request.url.params["q"]
    return next(s["site"] for s in ss.SITES if q.endswith(f"site:{s['search']}"))


def replay(monkeypatch, handler=None, calls=None):
    """handler(site, request, nth call for that site) -> httpx.Response or None for the fixture."""
    seen = {}

    def answer(request):
        site = site_of(request)
        seen[site] = seen.get(site, 0) + 1
        if calls is not None:
            calls.append(request)
        made = handler(site, request, seen[site]) if handler else None
        return made if made is not None else httpx.Response(200, json=FX[site])

    monkeypatch.setattr(ss.httpx, "AsyncClient", lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(answer), **kw))

    async def no_wait(_):
        return None
    monkeypatch.setattr(ss.asyncio, "sleep", no_wait)


def run():
    return asyncio.run(ss.run_social_search(NAME, KEY))


def test_the_request_is_the_exact_name_held_to_one_site_with_the_key_in_a_header(monkeypatch):
    calls = []
    replay(monkeypatch, calls=calls)
    out = run()
    assert out["requests"] == len(calls) == len(ss.SITES) == 6
    assert sorted(r.url.params["q"] for r in calls) == sorted(f'"Sam Example" site:{s["search"]}' for s in ss.SITES)
    for r in calls:
        assert str(r.url).startswith("https://api.search.brave.com/res/v1/web/search?")
        assert r.headers["x-subscription-token"] == KEY and KEY not in str(r.url)
        assert r.url.params["result_filter"] == "web" and r.url.params["spellcheck"] == "false" and r.url.params["extra_snippets"] == "false"
        assert r.url.params["count"] == str(ss.PER_SITE)


def test_only_profile_pages_come_back_and_only_site_handle_address_and_title(monkeypatch):
    replay(monkeypatch)
    out = run()
    assert "error" not in out and out["source"] == "Brave Search"
    assert [(p["site"], p["handle"], p["url"]) for p in out["profiles"]] == [
        ("Instagram", "sam.example", "https://www.instagram.com/sam.example/"),
        ("Instagram", "samexample_", "https://www.instagram.com/samexample_/"),      # query and fragment gone
        ("X", "sam_ex", "https://x.com/sam_ex"),
        ("Reddit", "sam-ex", "https://www.reddit.com/user/sam-ex/"),
        ("LinkedIn", "sam-example-1a2b3c", "https://www.linkedin.com/in/sam-example-1a2b3c/"),
    ]
    assert all(set(p) == {"site", "handle", "url", "title"} for p in out["profiles"])
    assert out["profiles"][1]["title"] == "Sam Example second line"                      # tags and line breaks out
    # Nothing of a snippet, a picture or a date is passed on, anywhere in the answer.
    text = json.dumps(out)
    for leaked in ("Followers", "Springfield. Call", "555-0100", "imgs.search.brave.com", "2 days ago", "bio text", KEY):
        assert leaked not in text


def test_found_none_and_failed_stay_three_states(monkeypatch):
    def handler(site, request, nth):
        if site == "Reddit":
            raise httpx.ConnectError("no route to api.search.brave.com for Sam Example")
        if site == "LinkedIn":
            return httpx.Response(500, text="oops")
    replay(monkeypatch, handler)
    out = run()
    states = {k: v["state"] for k, v in out["sites"].items()}
    assert states == {"Instagram": "ok", "X": "ok", "TikTok": "none", "YouTube": "none", "Reddit": "failed", "LinkedIn": "failed"}
    assert out["sites"]["Instagram"]["count"] == 2 and "rows" not in out["sites"]["Instagram"]
    assert out["sites"]["Reddit"]["error_code"] == "unreachable" and out["sites"]["LinkedIn"]["error_code"] == "upstream"
    assert "error" not in out and NAME not in json.dumps(out["sites"])                  # no target in an error detail


def test_a_wrong_key_stops_after_one_request(monkeypatch):
    calls = []
    replay(monkeypatch, lambda site, request, nth: httpx.Response(422, json=FX["bad_key"]), calls)
    out = run()
    assert len(calls) == 1 and out["requests"] == 1 and out["error_code"] == "auth" and out["profiles"] == [] and out["sites"] == {}
    assert out["error"] == ss.KEY_MESSAGE and KEY not in json.dumps(out)


def test_a_key_with_no_credit_left_says_so(monkeypatch):
    replay(monkeypatch, lambda site, request, nth: httpx.Response(402, json=FX["spent"]))
    out = run()
    assert out["error_code"] == "rate_limited" and out["error"] == ss.SPENT_MESSAGE and out["profiles"] == []


def test_the_per_second_limit_is_tried_once_more(monkeypatch):
    calls = []
    replay(monkeypatch, lambda site, request, nth: httpx.Response(429, json=FX["rate_limited"]) if site == "X" and nth == 1 else None, calls)
    out = run()
    assert len(calls) == 7 and out["sites"]["X"]["state"] == "ok"
    calls.clear()
    replay(monkeypatch, lambda site, request, nth: httpx.Response(429, json=FX["rate_limited"]) if site == "X" else None, calls)
    out = run()
    assert len(calls) == 7 and out["sites"]["X"] == {"state": "failed", **{k: out["sites"]["X"][k] for k in ("error", "error_code", "error_detail")}}
    assert out["sites"]["X"]["error_code"] == "rate_limited" and out["sites"]["Instagram"]["state"] == "ok"


def test_an_answer_that_is_not_json_is_a_failed_site(monkeypatch):
    replay(monkeypatch, lambda site, request, nth: httpx.Response(200, text="<html>") if site == "TikTok" else None)
    assert run()["sites"]["TikTok"]["error_code"] == "bad_response"


@pytest.mark.parametrize("url, site, handle", [
    ("https://www.instagram.com/sam.example/", "Instagram", "sam.example"),
    ("http://m.instagram.com/sam.example", "Instagram", "sam.example"),
    ("https://www.instagram.com/reel/abc/", "Instagram", None),
    ("https://www.instagram.com/sam.example/tagged/", "Instagram", None),
    ("https://x.com/home", "X", None),
    ("https://x.com/sam_ex/with_replies", "X", None),
    ("https://www.tiktok.com/@sam.ex", "TikTok", "sam.ex"),
    ("https://www.tiktok.com/@sam.ex/video/1", "TikTok", None),
    ("https://www.tiktok.com/tag/sam", "TikTok", None),
    ("https://www.youtube.com/@SamEx", "YouTube", "SamEx"),
    ("https://www.youtube.com/watch?v=abc", "YouTube", None),
    ("https://www.reddit.com/u/sam-ex", "Reddit", "sam-ex"),
    ("https://www.reddit.com/r/sam/comments/1/x/", "Reddit", None),
    ("https://www.linkedin.com/in/sam-example/", "LinkedIn", "sam-example"),
    ("https://www.linkedin.com/company/sam-example/", "LinkedIn", None),
    ("https://www.linkedin.com/pub/dir/Sam/Example", "LinkedIn", None),
    ("https://instagram.com.evil.example/sam", "Instagram", None),
    ("https://user:pw@instagram.com/sam", "Instagram", None),
    ("https://instagram.com:8443/sam", "Instagram", None),
    ("https://instagram.com/%3Cscript%3E", "Instagram", None),
    ("ftp://instagram.com/sam", "Instagram", None),
    ("https://instagram.com/" + "a" * 400, "Instagram", None),
    (None, "Instagram", None), (7, "X", None), ("", "X", None),
])
def test_what_counts_as_a_profile_address(url, site, handle):
    got = ss.profile_of(url, next(s for s in ss.SITES if s["site"] == site))
    assert (got or {}).get("handle") == handle
    if got:
        assert got["url"].startswith("https://") and "?" not in got["url"] and "#" not in got["url"]


def test_a_quote_or_an_operator_in_the_name_stays_inside_the_phrase():
    site = ss.SITES[0]
    assert ss.query_for('Sam "Q" Example', site) == '"Sam Q Example" site:instagram.com'
    assert ss.query_for("Sam OR Example", site) == '"Sam OR Example" site:instagram.com'
    assert ss.query_for("  Sam “Example” ", site) == '"Sam Example" site:instagram.com'


def test_the_sites_are_the_ones_the_page_reads_addresses_for():
    core = (Path(__file__).parent.parent / "static" / "v2" / "js" / "core.js").read_text(encoding="utf-8")
    social = (Path(__file__).parent.parent / "static" / "v2" / "js" / "social.js").read_text(encoding="utf-8")
    assert json.dumps(ss.SITE_NAMES) in social.replace("'", '"')
    for s in ss.SITES:
        assert f'site: "{s["site"]}"' in core


def test_nothing_is_cached_or_kept(monkeypatch):
    calls = []
    replay(monkeypatch, calls=calls)
    run()
    run()
    assert len(calls) == 12
    source = Path(ss.__file__).read_text(encoding="utf-8")
    assert "_cache" not in source and "log" not in source.split('"""', 2)[2].lower().replace("linkedin", "").replace("login", "")


def client(monkeypatch, addr):
    from fastapi.testclient import TestClient
    import middleware.rate_limit as rl
    from main import app
    monkeypatch.setitem(rl.RATE_LIMITS, "/api/recon/social-search", (1000, 60))
    return TestClient(app, client=(addr, 50000))


def test_the_route_needs_a_key_and_a_usable_name(monkeypatch):
    import routers.recon_people as people

    async def never(*a, **kw):
        raise AssertionError("the source was asked")
    monkeypatch.setattr(people, "run_social_search", never)
    c = client(monkeypatch, "203.0.113.91")
    assert c.post("/api/recon/social-search", json={"name": NAME}).status_code == 422                       # no key header
    assert c.post("/api/recon/social-search", json={"name": NAME}, headers={"X-Brave-Key": "  "}).status_code == 401
    assert c.post("/api/recon/social-search", json={"name": NAME}, headers={"X-Brave-Key": "a b"}).status_code == 401
    for bad in ("sam@example.com", "https://example.com/x", "samexample99", "", "x" * 201):
        assert c.post("/api/recon/social-search", json={"name": bad}, headers={"X-Brave-Key": KEY}).status_code in (400, 422), bad


def test_the_route_passes_the_name_and_the_key_through(monkeypatch):
    import routers.recon_people as people
    seen = []

    async def fake(name, key):
        seen.append((name, key))
        return {"name": name, "profiles": [], "sites": {}}
    monkeypatch.setattr(people, "run_social_search", fake)
    c = client(monkeypatch, "203.0.113.92")
    assert c.post("/api/recon/social-search", json={"name": "  Sam   Example "}, headers={"X-Brave-Key": f" {KEY} "}).status_code == 200
    assert seen == [(NAME, KEY)]


def test_the_route_is_limited_to_three_a_minute():
    from middleware.rate_limit import match_limit
    assert match_limit("/api/recon/social-search") == ("/api/recon/social-search", 3, 60)
