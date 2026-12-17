"""The web search of a name case: pages for a name, through Brave Search with the caller's key.

Brave's API is replaced by a transport that answers from tests/fixtures/brave_web_search_name.json.
Nothing leaves the process, and every name, handle, address and number is invented."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest

import modules.web_search as ws

FX = json.loads((Path(__file__).parent / "fixtures" / "brave_web_search_name.json").read_text(encoding="utf-8"))
NAME, KEY = "Sam Example", "test-key-123"
REAL_CLIENT = httpx.AsyncClient


def replay(monkeypatch, handler=None, calls=None):
    def answer(request):
        if calls is not None:
            calls.append(request)
        made = handler(request) if handler else None
        return made if made is not None else httpx.Response(200, json=FX)
    monkeypatch.setattr(ws.httpx, "AsyncClient", lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(answer), **kw))


def run(**terms):
    return asyncio.run(ws.run_web_search(NAME, KEY, **terms))


def refused(status, code):
    return lambda request: httpx.Response(status, json={"type": "ErrorResponse", "error": {"code": code, "status": status, "detail": "x"}})


def test_one_request_with_the_exact_name_and_the_key_in_a_header(monkeypatch):
    calls = []
    replay(monkeypatch, calls=calls)
    out = run()
    assert len(calls) == out["requests"] == 1 and out["sent"] == [] and out["source"] == "Brave Search"
    r = calls[0]
    assert str(r.url).startswith("https://api.search.brave.com/res/v1/web/search?")
    assert r.url.params["q"] == '"Sam Example"' and r.url.params["count"] == "20"
    assert r.headers["x-subscription-token"] == KEY and KEY not in str(r.url)
    assert r.url.params["result_filter"] == "web" and r.url.params["safesearch"] == "strict" and r.url.params["extra_snippets"] == "false"


def test_each_detail_given_is_a_phrase_of_its_own_and_is_named(monkeypatch):
    calls = []
    replay(monkeypatch, calls=calls)
    out = run(location="Springfield", keyword="err0r example", employer="  ")
    assert calls[0].url.params["q"] == '"Sam Example" "Springfield" "err0r example"'
    assert out["sent"] == ["location", "keyword"]


@pytest.mark.parametrize("typed, phrase", [
    ('Sam "Example"', '"Sam Example"'),
    ("site:x.com OR -sam", '"site:x.com OR -sam"'),          # inside the quotes these are only words
    ("  spaced \t out \n", '"spaced out"'),
    ("“curly” «marks»", '"curly marks"'),
    ("", ""), ('""', ""), (None, ""), (7, ""),
    ("x" * 200, '"' + "x" * 80 + '"'),
])
def test_a_quote_or_an_operator_stays_inside_its_phrase(typed, phrase):
    assert ws.phrase(typed) == phrase


def test_a_row_is_address_host_title_and_snippet_and_nothing_else(monkeypatch):
    replay(monkeypatch)
    out = run()
    assert out["state"] == "ok"
    assert all(sorted(r) == ["broker", "host", "snippet", "title", "url"] for r in out["results"])
    assert [r["url"] for r in out["results"]] == [
        "https://www.widgets.example/staff/sam-example",          # the fragment is gone
        "https://github.com/samexample",                          # once, though listed twice
        "https://www.truepeoplesearch.com/find/person/abc123",
        "https://samexample.example/",                            # a person's own site is a page
        "https://news.example/2024/05/sam-example-wins",
    ]
    first = out["results"][0]
    assert first["host"] == "widgets.example" and first["title"] == "Sam Example - Staff - Example Widgets Ltd"
    assert first["snippet"] == "Sam Example joined Example Widgets in 2019 & leads the tools team. Call [number not shown] or [number not shown]."
    text = json.dumps(out)
    for gone in ("imgs.search.brave.com", "2 days ago", "thumbnail", "<strong>", "cdn.example", "555-01", "pornhub", "javascript:", "203.0.113.9", "old.example", "8443", "sam:pw"):
        assert gone not in text, gone
    assert out["results"][4]["title"] == "" and out["results"][4]["snippet"] == ""


def test_a_people_search_site_keeps_its_address_and_loses_its_snippet(monkeypatch):
    replay(monkeypatch)
    row = next(r for r in run()["results"] if "truepeoplesearch" in r["url"])
    assert row["broker"] is True and row["snippet"] == "" and row["title"] == "Sam Example, age 41, Springfield"
    assert "Invented Road" not in json.dumps(run()) and "Relatives" not in json.dumps(run())
    assert ws.broker("spokeo.com") and ws.broker("www2.spokeo.com") and not ws.broker("notspokeo.com") and not ws.broker("github.com")
    assert all(b == b.lower() and "/" not in b and not b.startswith("www.") for b in ws.BROKERS)


@pytest.mark.parametrize("text, kept", [
    ("Call 555-0100 now", "Call [number not shown] now"),
    ("+44 20 7946 0958", "[number not shown]"),
    ("(303) 555-0199.", "[number not shown]."),
    ("born 1984-05-06", "born 1984-05-06"),
    ("on 06/05/2024", "on 06/05/2024"),
    ("worked there 1999-2004", "worked there 1999-2004"),
    ("in 2019 with 12 others", "in 2019 with 12 others"),
    ("version 1.2.3", "version 1.2.3"),
    ("&lt;script&gt;x&lt;/script&gt; <b>bold</b> &amp; plain", "x bold & plain"),
    ("pic https://cdn.example/a.png here", "pic here"),
])
def test_text_is_plain_and_carries_no_phone_number(text, kept):
    assert ws.plain(text, 300) == kept


@pytest.mark.parametrize("url", [
    "http://example.com/a", "https://203.0.113.9/a", "https://[2001:db8::1]/a", "https://u@example.com/a", "https://example.com:444/a",
    "ftp://example.com/a", "javascript:alert(1)", "//example.com/a", "example.com/a", "https://localhost/a", "https://exa mple.com/a",
    "https://example.com/" + "a" * 600, "", None, 7, ["https://example.com/"],
])
def test_what_is_not_a_page(url):
    assert ws.page_of(url) is None


def test_found_none_and_failed_stay_three_states(monkeypatch):
    replay(monkeypatch)
    assert run()["state"] == "ok"
    replay(monkeypatch, lambda r: httpx.Response(200, json={"type": "search", "web": {"results": []}}))
    none = run()
    assert none["state"] == "none" and none["results"] == [] and "error" not in none
    replay(monkeypatch, lambda r: httpx.Response(200, json={"type": "search"}))
    assert run()["state"] == "none"
    replay(monkeypatch, lambda r: httpx.Response(503, text="down"))
    down = run()
    assert down["state"] == "failed" and down["error_code"] == "upstream" and down["results"] == [] and down["error"]
    replay(monkeypatch, lambda r: httpx.Response(200, text="<html>"))
    assert run()["error_code"] == "bad_response"

    def broken(request):
        raise httpx.ConnectError(f"cannot reach {request.url}")
    replay(monkeypatch, broken)
    lost = run()
    assert lost["state"] == "failed" and lost["error_detail"] == "ConnectError" and "Sam" not in json.dumps({k: v for k, v in lost.items() if k != "name"})


def test_a_wrong_key_and_a_spent_key_say_so(monkeypatch):
    replay(monkeypatch, refused(422, "SUBSCRIPTION_TOKEN_INVALID"))
    wrong = run()
    assert wrong["state"] == "failed" and wrong["error_code"] == "auth" and wrong["error"] == ws.KEY_MESSAGE
    replay(monkeypatch, refused(402, "CREDIT_EXHAUSTED"))
    assert run()["error"] == ws.SPENT_MESSAGE
    replay(monkeypatch, refused(429, "RATE_LIMITED"))
    assert run()["error_code"] == "rate_limited"
    assert KEY not in json.dumps(wrong)


def test_nothing_is_cached_or_kept(monkeypatch):
    calls = []
    replay(monkeypatch, calls=calls)
    run()
    run()
    assert len(calls) == 2
    source = Path(ws.__file__).read_text(encoding="utf-8").split('"""', 2)[2]
    assert "_cache" not in source and "logging" not in source and "logger" not in source and "print(" not in source


def client(monkeypatch, addr):
    from fastapi.testclient import TestClient
    import middleware.rate_limit as rl
    from main import app
    monkeypatch.setitem(rl.RATE_LIMITS, "/api/recon/web-search", (1000, 60))
    return TestClient(app, client=(addr, 50000))


def test_the_route_needs_a_key_and_a_usable_name(monkeypatch):
    import routers.recon_people as people

    async def never(*a, **kw):
        raise AssertionError("the source was asked")
    monkeypatch.setattr(people, "run_web_search", never)
    c = client(monkeypatch, "203.0.113.94")
    assert c.post("/api/recon/web-search", json={"name": NAME}).status_code == 422                          # no key header
    assert c.post("/api/recon/web-search", json={"name": NAME}, headers={"X-Brave-Key": "  "}).status_code == 401
    assert c.post("/api/recon/web-search", json={"name": NAME}, headers={"X-Brave-Key": "a b"}).status_code == 401
    for bad in ("https://example.com", "sam@example.com", "x", "12345"):
        assert c.post("/api/recon/web-search", json={"name": bad}, headers={"X-Brave-Key": KEY}).status_code in (400, 422), bad
    assert c.post("/api/recon/web-search", json={"name": NAME, "keyword": "k" * 81}, headers={"X-Brave-Key": KEY}).status_code == 422


def test_the_route_passes_the_name_the_details_and_the_key_through(monkeypatch):
    import routers.recon_people as people
    got = {}

    async def fake(name, key, location="", employer="", keyword=""):
        got.update(name=name, key=key, location=location, employer=employer, keyword=keyword)
        return {"name": name, "state": "none", "results": [], "sent": [], "source": "Brave Search", "requests": 1}
    monkeypatch.setattr(people, "run_web_search", fake)
    c = client(monkeypatch, "203.0.113.95")
    r = c.post("/api/recon/web-search", json={"name": "  Sam   Example ", "location": "Springfield", "keyword": "tools"}, headers={"X-Brave-Key": f" {KEY} "})
    assert r.status_code == 200 and r.json()["state"] == "none"
    assert got == {"name": "Sam Example", "key": KEY, "location": "Springfield", "employer": "", "keyword": "tools"}


def test_the_route_is_limited_and_the_social_search_shares_the_key_check():
    import middleware.rate_limit as rl
    assert rl.RATE_LIMITS["/api/recon/web-search"] == (6, 60)
    source = (Path(__file__).parent.parent / "routers" / "recon_people.py").read_text(encoding="utf-8")
    assert source.count("_brave_key(x_brave_key)") == 2
