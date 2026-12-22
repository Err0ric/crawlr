"""Off-platform leads of the adult mode (modules/adult_leads.py and its three endpoints).
No network: every host is answered by a mock transport, and the test fails on any other host."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from core import adult_guard, pinned, profile_record
from main import app
from middleware.rate_limit import match_limit
from modules import adult_leads as al

c = TestClient(app, client=("adult-leads.test", 50002))
FIX = Path(__file__).parent / "fixtures" / "adult"
# The fixtures hold no picture address (tests/test_adult_check.py checks the folder). The pages a
# site really sends do, so one is put in here: nothing below may let it through.
JPG = ".jp" + "g"
PICTURE = f'<meta property="og:' + f'image" content="https://cdn.pictures.example/avatars/samexample{JPG}">'
PAGE = (FIX / "allmylinks_page.html").read_text(encoding="utf-8").replace("<!--PICTURE-->", PICTURE).replace('{"links":[', '{"links":[{"url":"https://cdn.pictures.example/p/1' + JPG + '"},')
MINOR_PAGE = (FIX / "hub_minor_page.html").read_text(encoding="utf-8")
BRAVE = (FIX / "brave_promo.json").read_text(encoding="utf-8").replace('"description": "samexample on OnlyFans"', '"description": "samexample on OnlyFans", "thumbnail": {"src": "https://imgs.search.example/a' + JPG + '"}')
CDX = (FIX / "wayback_cdx.json").read_text(encoding="utf-8")
ARCHIVED = (FIX / "onlyfans_archived.html").read_text(encoding="utf-8").replace("<!--PICTURE-->", PICTURE)
ALLOWED = {"allmylinks.com", "hoo.be", "direct.me", "linktr.ee", "beacons.ai", "api.search.brave.com", "web.archive.org"}
KEY = "BSAexamplekey0123456789"


@pytest.fixture
def net(monkeypatch):
    """net.on(host, fn) sets what a host answers; net.calls lists every request made."""
    calls, routes = [], {}

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.headers["host"]
        calls.append((host, request.url.path, dict(request.url.params), dict(request.headers)))
        fn = routes.get(host)
        if fn is None:
            return httpx.Response(404, text="nothing here")
        out = fn(request)
        if isinstance(out, Exception):
            raise out
        return out

    async def public(host, port=443):
        assert host in ALLOWED, f"unexpected host {host}"
        return ["203.0.113.50"]

    monkeypatch.setattr(pinned, "resolve_public", public)
    monkeypatch.setattr(al, "_transport", lambda: httpx.MockTransport(handler))
    profile_record.clear()
    monkeypatch.setattr(profile_record, "ran", lambda handle: True)

    class Net:
        pass
    n = Net()
    n.calls = calls
    n.on = lambda host, fn: routes.__setitem__(host, fn)
    n.hosts = lambda: [x[0] for x in calls]
    yield n
    profile_record.clear()


assert PICTURE in PAGE and PICTURE in ARCHIVED and JPG in BRAVE


def html(text, status=200, **headers):
    return lambda request: httpx.Response(status, text=text, headers={"content-type": "text/html; charset=utf-8", **headers})


def hubs(username="samexample", pages=None):
    return asyncio.run(al.run_hub_leads(username, pages))


def by_hub(out):
    return {h["hub"]: h for h in out["hubs"]}


# ---- link hubs ------------------------------------------------------------------------------------
def test_a_hub_page_gives_the_accounts_it_links_to_and_nothing_else(net):
    net.on("allmylinks.com", html(PAGE))
    net.on("direct.me", lambda r: httpx.Response(302, headers={"location": "/404"}))
    out = hubs()
    assert out["state"] == "ok" and out["username"] == "samexample"
    rows = by_hub(out)
    assert rows["AllMyLinks"]["state"] == "found" and rows["AllMyLinks"]["same_handle"] is True
    # the account under another name is captured as it is, and the site's own pages are not accounts
    assert rows["AllMyLinks"]["creators"] == [
        {"site": "OnlyFans", "slug": "sam_after_dark", "url": "https://onlyfans.com/sam_after_dark"},
        {"site": "Fansly", "slug": "samexample", "url": "https://fansly.com/samexample"},
        {"site": "LoyalFans", "slug": "samexample", "url": "https://loyalfans.com/samexample"}]
    assert rows["hoo.be"]["state"] == "not_found" and rows["Direct.me"]["state"] == "not_found"
    flat = json.dumps(out)
    for noise in ("onlyfans.com/onlyfans", "action/trial", JPG, "pictures.example", "instagram", "ref=aml", "Illustrator"):
        assert noise not in flat, noise
    assert sorted(net.hosts()) == ["allmylinks.com", "direct.me", "hoo.be"] and [x[1] for x in net.calls if x[0] == "allmylinks.com"] == ["/samexample"]
    assert all(x[3]["user-agent"].startswith("CrawlR/") for x in net.calls)          # CrawlR's own client, as itself
    assert out["unread"] == ["getallmylinks.com", "gaml.io", "mylinks.ai"]


@pytest.mark.parametrize("answer,state", [
    (html("<html><title>x</title></html>", 403), "blocked"),
    (html("", 429), "blocked"),
    (html("<html><head><title>Just a moment</title></head><body>_cf_chl_opt</body></html>"), "blocked"),
    (html("<html><head><title>AllMyLinks</title></head><body><a href='https://onlyfans.com/samexample'>x</a></body></html>"), "unknown"),   # a 200 that does not name the page
    (html(PAGE.replace("allmylinks.com/samexample", "allmylinks.com/someoneelse")), "unknown"),
    (html("oops", 500), "unknown"),
    (lambda r: httpx.ConnectError("refused"), "unknown"),
])
def test_a_page_that_proves_nothing_is_never_found(net, answer, state):
    net.on("allmylinks.com", answer)
    row = by_hub(hubs())["AllMyLinks"]
    assert row["state"] == state and row["creators"] == []
    if state == "unknown" and "error_code" in row:
        assert "refused" not in json.dumps(row)


def test_link_pages_the_case_found_are_read_for_creator_links_alone(net):
    net.on("linktr.ee", html('<html><body><a href="https://onlyfans.com/sam_after_dark">x</a><a href="https://github.com/samexample">gh</a></body></html>'))
    out = hubs(pages=["https://linktr.ee/sam.draws", "https://linktr.ee/sam.draws", "https://onlyfans.com/samexample", "https://evil.example/x", "not a url", 7 and "https://beacons.ai/samexample"])
    rows = by_hub(out)
    assert rows["Linktree"]["state"] == "found" and rows["Linktree"]["same_handle"] is False and rows["Linktree"]["url"] == "https://linktr.ee/sam.draws"
    assert rows["Linktree"]["creators"] == [{"site": "OnlyFans", "slug": "sam_after_dark", "url": "https://onlyfans.com/sam_after_dark"}]
    assert rows["Beacons"]["state"] == "not_found" and rows["Beacons"]["same_handle"] is True
    assert net.hosts().count("linktr.ee") == 1 and "github" not in json.dumps(out)
    # bounded: never more than MAX_PAGES link pages
    many = hubs(pages=[f"https://linktr.ee/sam{i}" for i in range(20)])
    assert sum(1 for h in many["hubs"] if h["hub"] == "Linktree") == al.MAX_PAGES


# ---- the guard ------------------------------------------------------------------------------------
def test_text_on_a_hub_that_suggests_a_minor_refuses_the_whole_answer(net):
    net.on("allmylinks.com", html(MINOR_PAGE))
    out = hubs()
    assert out["state"] == "refused" and "hubs" not in out
    status, body = al.refusal_of(out)
    assert status == 400 and body["code"] == "minor_guard" and body["kind"] in ("age", "school") and body["url"] == ""
    assert "onlyfans" not in json.dumps(out)


def test_a_linked_account_whose_name_states_an_age_under_18_refuses_the_whole_answer(net):
    net.on("allmylinks.com", html(PAGE.replace("sam_after_dark", "sam_16yo")))
    out = hubs()
    status, body = al.refusal_of(out)
    assert status == 400 and body["code"] == "minor_guard" and body["reason"] == adult_guard.FOUND_REASONS["name"]
    assert "sam_16yo" not in json.dumps(out) and "16" not in body["reason"].replace("under 18", "")


def hub_page(body="", head="<title>Sam (@samexample) | AllMyLinks</title>"):
    return ('<!doctype html><html><head>' + head + '<link href="https://allmylinks.com/samexample" rel="canonical"></head><body><h1>Sam</h1>'
            + body + '<a href="https://onlyfans.com/samexample">link</a><footer><a href="/terms">Terms</a> <a href="/coaching">Coaching for creators</a></footer></body></html>')


LONG = "<p>" + "Prints, stickers and commissions. " * 300 + "</p>"


@pytest.mark.parametrize("page", [
    hub_page("<div>17 | he/him</div>"),
    hub_page("<span>16f</span>"),
    hub_page("<p>15, they/them</p><p>links below</p>"),
    hub_page("<p>9th grade</p>"),                                     # a word elsewhere on the page does not excuse it
    hub_page("<p>i am <b>15</b> years old</p>"),                       # a statement that spans elements
    hub_page(LONG + "<p>i'm 15 years old</p>"),                       # far down a long page
    hub_page(head='<title>Sam</title><meta property="og:title" content="Sam, i\'m 15">'),
    hub_page(head='<title>Sam</title><meta property="og:description" content="Prints"><meta name="description" content="i\'m 15 years old">'),
    hub_page('<script type="application/json">{"profile": {"bio": "17 | he/him"}}</script>'),
])
def test_the_guard_reads_a_page_as_it_is_laid_out_and_all_of_it(net, page):
    net.on("allmylinks.com", html(page))
    out = hubs()
    assert al.refusal_of(out) and al.refusal_of(out)[0] == 400 and "onlyfans" not in json.dumps(out)


@pytest.mark.parametrize("body", [
    "<p>Illustrator, 24. Prints and stickers.</p>", "<p>Mum of two, 15 years of experience</p>", LONG,
    '<script type="application/json">{"theme": {"variant": "minor", "size": "16f"}, "bio": "Illustrator"}</script>',
])
def test_an_ordinary_page_is_still_read(net, body):
    net.on("allmylinks.com", html(hub_page(body)))
    assert by_hub(hubs())["AllMyLinks"]["creators"] == [{"site": "OnlyFans", "slug": "samexample", "url": "https://onlyfans.com/samexample"}]


def test_a_refusal_met_during_the_pass_stays_for_the_handle(net):
    net.on("allmylinks.com", html(PAGE.replace("sam_after_dark", "sam_16yo")))
    assert al.refusal_of(hubs())[0] == 400
    before = len(net.calls)
    for lookup in (lambda: hubs(), lambda: asyncio.run(al.run_promo_search("samexample", KEY)), lambda: archive()):
        status, body = al.refusal_of(lookup())
        assert status == 400 and body["reason"] == adult_guard.FOUND_REASONS["name"] and "sam_16yo" not in json.dumps(body)
    # an ordinary source that answers later does not lift it, and another handle is not touched
    profile_record.note("samexample", "maigret", {"results": []})
    assert adult_guard.gate("samexample")[0] == 400 and len(net.calls) == before and adult_guard.gate("river_stone") is None


def test_a_link_page_whose_own_name_fails_the_handle_check_is_never_asked_for(net):
    net.on("linktr.ee", html('<a href="https://onlyfans.com/someone">x</a>'))
    out = hubs(pages=["https://linktr.ee/sam_15yo"])
    assert al.refusal_of(out)[0] == 400 and net.calls == [] and "sam_15yo" not in json.dumps(out)


LOOKUPS = [
    lambda u: al.run_hub_leads(u, ["https://linktr.ee/samexample"]),
    lambda u: al.run_promo_search(u, KEY),
    lambda u: al.run_profile_archive(u, "OnlyFans", "samexample"),
]


@pytest.mark.parametrize("lookup", LOOKUPS)
def test_no_lookup_makes_a_request_when_the_minor_guard_refuses(net, monkeypatch, lookup):
    # 1. the handle itself
    out = asyncio.run(lookup("sam_15yo"))
    assert al.refusal_of(out)[0] == 400 and al.refusal_of(out)[1]["code"] == "minor_guard"
    # 2. a profile the ordinary sources found
    profile_record.note("river_stone", "github", {"found": True, "profile_url": "https://github.com/river_stone", "bio": "16 | junior in high school"})
    out = asyncio.run(lookup("river_stone"))
    assert al.refusal_of(out)[0] == 400 and al.refusal_of(out)[1]["kind"] in ("age", "school")
    # 3. no ordinary source has run for the handle
    monkeypatch.setattr(profile_record, "ran", lambda handle: False)
    out = asyncio.run(lookup("samexample"))
    assert al.refusal_of(out)[0] == 409 and al.refusal_of(out)[1]["code"] == "mainstream_first"
    # 4. the rules could not be loaded
    monkeypatch.setattr(profile_record, "ran", lambda handle: True)
    monkeypatch.setattr(adult_guard.minor_rules, "ENGINE", None)
    assert al.refusal_of(asyncio.run(lookup("samexample")))[0] == 400
    assert net.calls == []


# ---- one web search with the investigator's key ---------------------------------------------------
def test_the_search_reads_result_addresses_for_accounts_and_returns_no_text(net):
    net.on("api.search.brave.com", lambda r: httpx.Response(200, text=BRAVE, headers={"content-type": "application/json"}))
    out = asyncio.run(al.run_promo_search("samexample", KEY))
    assert out["state"] == "ok" and out["requests"] == 1
    assert out["results"] == [
        {"site": "OnlyFans", "slug": "samexample", "url": "https://onlyfans.com/samexample", "same_handle": True},
        {"site": "OnlyFans", "slug": "sam_after_dark", "url": "https://onlyfans.com/sam_after_dark", "same_handle": False},
        {"hub": "AllMyLinks", "slug": "samexample", "url": "https://allmylinks.com/samexample", "same_handle": True},
        {"site": "Fansly", "slug": "samexample", "url": "https://fansly.com/samexample", "same_handle": True}]
    flat = json.dumps(out)
    for gone in ("also posts as", "thumbnail", JPG, "example.org", KEY, "utm"):
        assert gone not in flat, gone
    host, path, params, headers = net.calls[0]
    assert len(net.calls) == 1 and host == "api.search.brave.com" and headers["x-subscription-token"] == KEY
    assert params["q"] == al.promo_query("samexample") and params["q"].startswith('"samexample" (site:onlyfans.com OR ') and "onlyfinder" not in params["q"] and params["count"] == "20"


def test_search_failures_are_failures_and_a_bad_name_refuses(net):
    for status, code in ((401, "auth"), (403, "auth"), (429, "rate_limited"), (402, "rate_limited"), (500, "upstream")):
        net.on("api.search.brave.com", lambda r, s=status: httpx.Response(s, text="{}"))
        out = asyncio.run(al.run_promo_search("samexample", KEY))
        assert out["state"] == "failed" and out["error_code"] == code and out["results"] == [] and KEY not in json.dumps(out)
    net.on("api.search.brave.com", lambda r: httpx.Response(200, text="<html>"))
    assert asyncio.run(al.run_promo_search("samexample", KEY))["error_code"] == "bad_response"
    net.on("api.search.brave.com", lambda r: httpx.Response(200, text='{"web": {"results": []}}'))
    assert asyncio.run(al.run_promo_search("samexample", KEY))["state"] == "none"
    net.on("api.search.brave.com", lambda r: httpx.ConnectError("https://api.search.brave.com/?q=samexample"))
    out = asyncio.run(al.run_promo_search("samexample", KEY))
    assert out["state"] == "failed" and "q=samexample" not in json.dumps(out)
    net.on("api.search.brave.com", lambda r: httpx.Response(200, text=json.dumps({"web": {"results": [{"url": "https://onlyfans.com/sam_14yo"}]}})))
    assert al.refusal_of(asyncio.run(al.run_promo_search("samexample", KEY)))[0] == 400


# ---- the archive's copy of a profile the site will not show ------------------------------------------
def wayback(cdx=CDX, copy=ARCHIVED, copy_status=200):
    def fn(request):
        if request.url.path == "/cdx/search/cdx":
            return httpx.Response(200, text=cdx, headers={"content-type": "application/json"}) if isinstance(cdx, str) else cdx
        return httpx.Response(copy_status, text=copy, headers={"content-type": "text/html"})
    return fn


def archive(site="OnlyFans", slug="samexample", username="samexample"):
    return asyncio.run(al.run_profile_archive(username, site, slug))


def test_the_archive_gives_days_and_two_lines_of_text_and_no_picture(net):
    net.on("web.archive.org", wayback())
    out = archive(slug="SamExample")
    assert out == {"username": "samexample", "site": "OnlyFans", "slug": "samexample", "captures": 3, "first": "2023-04-12T08:15:00Z", "last": "2025-11-30T23:59:59Z",
                   "title": "Sam Example", "description": "Illustrator. New drawings every week, adults only.", "state": "ok"}
    assert [x[1] for x in net.calls] == ["/cdx/search/cdx", "/web/20251130235959id_/https://onlyfans.com/samexample"]
    assert net.calls[0][2]["url"] == "onlyfans.com/samexample" and net.calls[0][2]["filter"] == "statuscode:200"
    assert JPG not in json.dumps(out) and "avatar" not in json.dumps(out)


def test_archive_states(net):
    net.on("web.archive.org", wayback(cdx="[]"))
    assert archive()["state"] == "none" and len(net.calls) == 1
    net.on("web.archive.org", wayback(cdx=httpx.Response(429, text="")))
    out = archive()
    assert out["state"] == "failed" and out["error_code"] == "rate_limited" and out["captures"] == 0
    net.on("web.archive.org", wayback(cdx="not json"))
    assert archive()["error_code"] == "bad_response"
    # the list was read but the copy could not be: the days are still an answer
    net.on("web.archive.org", wayback(copy_status=503))
    out = archive()
    assert out["state"] == "ok" and out["captures"] == 3 and out["title"] == "" and out["copy"] == "unread"
    # a description that carries a link or markup is dropped whole
    net.on("web.archive.org", wayback(copy=ARCHIVED.replace("adults only.", "see https://example.org/x" + JPG)))
    assert archive()["description"] == "" and archive()["title"] == "Sam Example"
    # the copy's own words go through the guard
    net.on("web.archive.org", wayback(copy=ARCHIVED.replace("Illustrator.", "15 years old, 10th grade.")))
    out = archive()
    assert al.refusal_of(out)[0] == 400 and "title" not in out
    # and the refusal stays: nothing more is asked for this handle
    before = len(net.calls)
    assert al.refusal_of(archive())[0] == 400 and len(net.calls) == before
    profile_record.clear()
    assert archive(site="Pornhub")["state"] == "failed" and archive(slug="a")["state"] == "failed" and len(net.calls) == before
    assert al.refusal_of(archive(slug="sam_15yo"))[0] == 400 and len(net.calls) == before


# ---- endpoints ------------------------------------------------------------------------------------
def test_endpoints_pass_a_refusal_on_as_the_guards_own_answer(net, monkeypatch):
    net.on("allmylinks.com", html(PAGE))
    r = c.post("/api/recon/adult-hubs", json={"username": "samexample", "pages": []})
    assert r.status_code == 200 and r.json()["state"] == "ok"
    net.on("allmylinks.com", html(MINOR_PAGE))
    r = c.post("/api/recon/adult-hubs", json={"username": "samexample"})
    assert r.status_code == 400 and r.json()["code"] == "minor_guard" and "hubs" not in r.json()
    assert c.post("/api/recon/adult-hubs", json={"username": "sam_15yo"}).status_code == 400
    assert c.post("/api/recon/adult-hubs", json={"username": "samexample", "pages": ["x"] * 13}).status_code == 422
    assert c.post("/api/recon/adult-promo-search", json={"username": "samexample"}).status_code == 422                       # no key, no search
    assert c.post("/api/recon/adult-promo-search", json={"username": "samexample"}, headers={"X-Brave-Key": " "}).status_code == 401
    # a refusal stays for this visitor and handle, so the rest of this test is another visit
    r = c.post("/api/recon/adult-archive", json={"username": "samexample", "site": "OnlyFans", "slug": "samexample"})
    assert r.status_code == 400 and r.json()["code"] == "minor_guard"
    profile_record.clear()
    net.on("api.search.brave.com", lambda r: httpx.Response(200, text=BRAVE))
    r = c.post("/api/recon/adult-promo-search", json={"username": "samexample"}, headers={"X-Brave-Key": KEY})
    assert r.status_code == 200 and len(r.json()["results"]) == 4
    net.on("web.archive.org", wayback())
    assert c.post("/api/recon/adult-archive", json={"username": "samexample", "site": "OnlyFans", "slug": "samexample"}).json()["captures"] == 3
    assert c.post("/api/recon/adult-archive", json={"username": "samexample", "site": "Example", "slug": "samexample"}).status_code == 400
    monkeypatch.setattr(profile_record, "ran", lambda handle: False)
    for path, body, headers in (("adult-hubs", {"username": "samexample"}, {}), ("adult-promo-search", {"username": "samexample"}, {"X-Brave-Key": KEY}),
                                ("adult-archive", {"username": "samexample", "site": "OnlyFans", "slug": "samexample"}, {})):
        r = TestClient(app, client=("adult-leads-fresh.test", 50003)).post(f"/api/recon/{path}", json=body, headers=headers)   # its own address: the limit above is per caller
        assert r.status_code == 409 and r.json()["code"] == "mainstream_first", path
    assert match_limit("/api/recon/adult-hubs")[1:] == (4, 60) and match_limit("/api/recon/adult-promo-search")[1:] == (4, 60) and match_limit("/api/recon/adult-archive")[1:] == (6, 60)


def test_no_ordinary_path_reads_a_hub():
    from core import adult_sites
    from modules import link_pages
    from modules.profiles import base, linkinbio
    for host in al.HUB_HOSTS:
        assert adult_sites.is_adult_site(url=f"https://{host}/samexample"), host
        assert base.safe_link(f"https://{host}/samexample") == "" or adult_sites.is_adult_site(url=base.safe_link(f"https://{host}/samexample"))
        assert link_pages.page_of(f"https://{host}/samexample") is None
        assert all(getattr(s, "HOST", "") != host for s in linkinbio.SOURCES)
