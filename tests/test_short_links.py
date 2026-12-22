"""Short links (modules/short_links.py): only the shortener is asked, and only for where it leads."""

import asyncio

import httpx
import pytest

from core import pinned
from modules import short_links as sl
from modules.profiles import base, linkinbio


def client(routes: dict, calls: list):
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.headers["host"]
        calls.append(f"{host}{request.url.path}")
        answer = routes.get(f"{host}{request.url.path}")
        if answer is None:
            return httpx.Response(404, text="nothing here")
        if isinstance(answer, Exception):
            raise answer
        status, location = answer if isinstance(answer, tuple) else (301, answer)
        return httpx.Response(status, headers={"location": location} if location else {}, text="<html>body that is never read</html>")
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
def _dns(monkeypatch):
    async def public(host, port=443):
        assert host in sl.SHORTENERS, host          # no other host is ever looked up
        return ["203.0.113.30"]
    monkeypatch.setattr(pinned, "resolve_public", public)


def unwrap(routes, url, calls=None):
    calls = [] if calls is None else calls

    async def go():
        async with client(routes, calls) as c:
            return await sl.unwrap(c, url)
    return asyncio.run(go())


def test_which_addresses_are_short():
    assert sl.is_short("https://bit.ly/3abcDEF") and sl.is_short("tinyurl.com/sam-links") and sl.is_short("https://www.t.co/x")
    for other in ("https://bit.ly/", "https://bit.ly", "https://github.com/samexample", "https://bit.ly.evil.example/x", "javascript:alert(1)", "", None, 7):
        assert not sl.is_short(other)


def test_a_short_address_is_read_from_the_shortener_alone():
    calls = []
    assert unwrap({"bit.ly/3abcDEF": "https://github.com/samexample"}, "https://bit.ly/3abcDEF", calls) == "https://github.com/samexample"
    assert calls == ["bit.ly/3abcDEF"]                 # github.com is named in the answer and never asked
    # a relative Location, and a 302
    assert unwrap({"is.gd/abc": (302, "https://sam.example.org/about")}, "https://is.gd/abc") == "https://sam.example.org/about"


def test_a_chain_is_followed_through_shorteners_only_and_three_requests_at_most():
    calls = []
    routes = {"bit.ly/a": "https://tinyurl.com/b", "tinyurl.com/b": "https://t.co/c", "t.co/c": "https://sam.example.org/"}
    assert unwrap(routes, "https://bit.ly/a", calls) == "https://sam.example.org/" and calls == ["bit.ly/a", "tinyurl.com/b", "t.co/c"]
    calls.clear()
    routes["t.co/c"] = "https://is.gd/d"
    routes["is.gd/d"] = "https://sam.example.org/"
    assert unwrap(routes, "https://bit.ly/a", calls) == "" and len(calls) == sl.MAX_HOPS      # a fourth hop is not made
    calls.clear()
    assert unwrap({"bit.ly/a": "https://bit.ly/a"}, "https://bit.ly/a", calls) == "" and len(calls) == sl.MAX_HOPS


@pytest.mark.parametrize("answer", [
    (200, ""), (404, ""), (403, ""), (429, ""), (301, ""), (302, "javascript:alert(1)"), (302, "http://user:pw@host.example/"),
    (302, "https://onlyfans.com/samexample"), (302, "https://sam.example.org/me.png"), (302, "http://169.254.169.254/latest/"),
    httpx.ConnectError("refused"), httpx.ReadTimeout("slow"),
])
def test_what_cannot_be_read_or_is_not_shown_is_nothing(answer):
    assert unwrap({"bit.ly/x": answer}, "https://bit.ly/x") == ""


def test_an_address_that_is_not_short_is_never_requested():
    calls = []
    assert unwrap({}, "https://github.com/samexample", calls) == "" and unwrap({}, "", calls) == "" and calls == []


def test_only_the_first_three_short_addresses_on_a_page_are_asked():
    calls = []
    links = [f"https://bit.ly/l{i}" for i in range(5)] + ["https://github.com/samexample"]
    routes = {f"bit.ly/l{i}": f"https://site{i}.example.org/" for i in range(5)}
    routes["bit.ly/l1"] = (404, "")

    async def go():
        async with client(routes, calls) as c:
            return await sl.expand(c, links)
    assert asyncio.run(go()) == {"https://bit.ly/l0": "https://site0.example.org/", "https://bit.ly/l2": "https://site2.example.org/"}
    assert sorted(calls) == ["bit.ly/l0", "bit.ly/l1", "bit.ly/l2"]


def test_a_found_page_gets_the_address_a_short_link_leads_to():
    row = base.profile("solo", "Solo.to", "samexample", "https://solo.to/samexample",
                       links=["https://bit.ly/sam-code", "https://sam.example.org/", "https://tinyurl.com/dead", "https://is.gd/dup"], accounts=[])
    routes = {"bit.ly/sam-code": "https://github.com/samexample", "is.gd/dup": "https://sam.example.org/"}

    async def go():
        async with client(routes, []) as c:
            return await linkinbio.expanded(c, base.Result("found", row))
    out = asyncio.run(go()).profile
    # the short address is replaced where it stood, one that led nowhere stays, and a destination already listed is not listed twice
    assert out["links"] == ["https://github.com/samexample", "https://sam.example.org/", "https://tinyurl.com/dead"]
    assert [(a["handle"], a["proof"]) for a in out["accounts"]] == [("samexample", "listed")]

    async def other():
        async with client(routes, []) as c:
            return await linkinbio.expanded(c, base.BLOCKED)
    assert asyncio.run(other()) is base.BLOCKED


def test_a_short_address_that_leads_to_an_adult_site_leaves_the_row():
    row = base.profile("solo", "Solo.to", "samexample", "https://solo.to/samexample",
                       links=["https://bit.ly/more", "https://tinyurl.com/two", "https://is.gd/dead", "https://sam.example.org/"], accounts=[])
    calls = []
    routes = {"bit.ly/more": "https://onlyfans.com/samexample", "tinyurl.com/two": "https://t.co/x", "t.co/x": "https://allmylinks.com/samexample"}

    async def go():
        async with client(routes, calls) as c:
            return await linkinbio.expanded(c, base.Result("found", row))
    out = asyncio.run(go()).profile
    assert out["links"] == ["https://is.gd/dead", "https://sam.example.org/"] and out["accounts"] == []
    assert not any("onlyfans" in x or "allmylinks" in x for x in calls)
