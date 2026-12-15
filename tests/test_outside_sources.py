"""Outside sources that fail: one more try when the request was never sent, a WHOIS chain that
does not wait ten seconds on a silent registrar, and a crt.sh failure that reaches the answer.
Nothing here uses the network."""

import asyncio

import httpx
import pytest

import core.retry as retry
import modules.asn_lookup as asn
import modules.gravatar as gravatar
import modules.hibp as hibp
import modules.internetdb as idb
import modules.subdomain_enum as se
import modules.whois_lookup as wl


class Client:
    """Replays a list of outcomes, one per request: an exception to raise or a response."""
    def __init__(self, outcomes):
        self.outcomes, self.asked = list(outcomes), []

    async def get(self, url, **kwargs):
        self.asked.append((url, kwargs))
        got = self.outcomes.pop(0)
        if isinstance(got, BaseException):
            raise got
        return got


def ok(url="https://source.example/x"):
    return httpx.Response(200, json={}, request=httpx.Request("GET", url))


@pytest.mark.parametrize("blip", [httpx.ConnectError("All connection attempts failed"), httpx.ConnectTimeout("connect timed out"),
                                  httpx.ConnectError("[Errno 8] nodename nor servname provided, or not known")])
def test_a_request_that_was_never_sent_is_tried_once_more(blip):
    client = Client([blip, ok()])
    out = asyncio.run(retry.get_retry(client, "https://source.example/x", pause=0, headers={"User-Agent": "t"}))
    assert out.status_code == 200 and len(client.asked) == 2
    assert client.asked[0] == client.asked[1] == ("https://source.example/x", {"headers": {"User-Agent": "t"}})


def test_only_once():
    client = Client([httpx.ConnectError("down"), httpx.ConnectError("still down"), ok()])
    with pytest.raises(httpx.ConnectError):
        asyncio.run(retry.get_retry(client, "https://source.example/x", pause=0))
    assert len(client.asked) == 2


@pytest.mark.parametrize("answer", [httpx.ReadTimeout("slow"), httpx.RemoteProtocolError("cut off"), httpx.ReadError("reset")])
def test_a_source_that_was_reached_is_not_asked_again(answer):
    client = Client([answer, ok()])
    with pytest.raises(type(answer)):
        asyncio.run(retry.get_retry(client, "https://source.example/x", pause=0))
    assert len(client.asked) == 1


@pytest.mark.parametrize("status", [429, 403, 500, 404])
def test_a_status_is_an_answer_and_is_not_retried(status):
    client = Client([httpx.Response(status, request=httpx.Request("GET", "https://source.example/x")), ok()])
    assert asyncio.run(retry.get_retry(client, "https://source.example/x", pause=0)).status_code == status
    assert len(client.asked) == 1


def test_the_pause_is_short_and_the_four_sources_use_it():
    assert 0 < retry.PAUSE <= 2
    for module in (gravatar, hibp, idb, asn):
        assert module.get_retry is retry.get_retry, module.__name__


def test_whois_does_not_wait_ten_seconds_on_a_silent_registrar(monkeypatch):
    seen = []

    class Record(dict):
        registrar = "R"; domain_name = "EXAMPLE.COM"; creation_date = "2001-01-01"; expiration_date = updated_date = ""; name_servers = []; status = []

    def fake(domain, **options):
        seen.append(options)
        return Record()

    monkeypatch.setattr(wl.whois, "whois", fake)
    assert asyncio.run(wl.run_whois("example.com"))["found"] is True
    assert seen == [{"timeout": wl.HOP_TIMEOUT}] and 2 <= wl.HOP_TIMEOUT <= 5


def subdomains_with_crtsh(monkeypatch, fetch):
    """run_subdomains with DNS answering nothing and crt.sh replaced."""
    class Quiet:
        nameservers, timeout, lifetime = [], 1, 1
        def resolve(self, name, rtype="A", **kwargs):
            raise se.dns.resolver.NXDOMAIN()

    async def inline(fn, *args):
        return fn(*args)

    monkeypatch.setattr(se, "dns_thread", inline)
    monkeypatch.setattr(se, "_make_resolver", lambda: Quiet())
    monkeypatch.setattr(se, "fetch_crtsh", fetch)
    return asyncio.run(se.run_subdomains("example.com"))


def test_a_crtsh_failure_is_in_the_answer(monkeypatch):
    async def down(domain):
        raise httpx.ReadTimeout("slow")
    out = subdomains_with_crtsh(monkeypatch, down)
    assert out["ct_failed"] is True and out["ct_summary"] is None and out["ct_entries"] == []
    assert "error" not in out            # the DNS pass still answered: the source did not fail as a whole


def test_an_empty_crtsh_answer_is_not_a_failure(monkeypatch):
    async def empty(domain):
        return []
    out = subdomains_with_crtsh(monkeypatch, empty)
    assert out["ct_failed"] is False
