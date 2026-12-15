"""Private and reserved addresses are refused in one place, before any source is asked.

tests/fixtures/ip_scope.json is asserted here and by tests/js/detect.test.mjs, so the page
refuses exactly the addresses the server refuses. Nothing here uses the network."""

import asyncio
import json
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import middleware.rate_limit as rl
import modules.asn_lookup as asn
import modules.internetdb as idb
from core import normalize, validate
from core.netguard import is_public_ip
from main import app

CASES = json.loads((Path(__file__).parent / "fixtures" / "ip_scope.json").read_text(encoding="utf-8"))["cases"]
ADDRESSES = [c for c in CASES if c["ip"]]
REFUSED = [c for c in ADDRESSES if c["scope"]]


@pytest.mark.parametrize("case", CASES, ids=[c["in"] for c in CASES])
def test_scope_of_every_address_in_the_fixture(case):
    found = normalize.target(case["in"])
    assert (found["value"] if found["kind"] == "ip" else "") == case["ip"]
    assert (validate.ip_scope(found["value"]) if found["kind"] == "ip" else "") == case["scope"]
    if case["ip"]:
        # The words never decide: an address is refused exactly when the outbound guard refuses it.
        assert bool(case["scope"]) == (not is_public_ip(case["ip"]))


def test_the_fixture_covers_every_kind_in_both_families():
    for label in ("private network", "loopback", "link-local", "carrier NAT", "documentation", "multicast", "reserved"):
        hits = [c["ip"] for c in REFUSED if label in c["scope"]]
        assert hits, label
        if label != "carrier NAT":
            assert any(":" in ip for ip in hits) and any("." in ip for ip in hits), label
    assert sum(not c["scope"] for c in ADDRESSES) >= 12
    assert validate.ip_scope("example.com") == "" and validate.ip_scope("") == ""


@pytest.mark.parametrize("case", REFUSED, ids=[c["in"] for c in REFUSED])
def test_host_refuses_it_with_one_sentence(case):
    with pytest.raises(HTTPException) as refused:
        validate.host(case["in"])
    assert refused.value.status_code == 400
    assert refused.value.detail == f"This is {case['scope']}. CrawlR only looks up public addresses, so nothing was asked."
    assert case["ip"] not in refused.value.detail


def test_host_still_takes_a_public_address():
    assert validate.host("8.8.8.8") == "8.8.8.8" and validate.host("[2606:4700:4700::1111]:443") == "2606:4700:4700::1111"
    assert validate.host("::ffff:8.8.8.8") == "::ffff:808:808"
    with pytest.raises(HTTPException) as refused:
        validate.host("8.8.8.8", allow_ip=False)
    assert refused.value.detail == "Enter a domain name, not an IP address."


def test_no_route_asks_a_source_about_such_an_address(monkeypatch):
    import routers.recon as recon
    import routers.recon_infra as infra

    def never(*a, **k):
        raise AssertionError("a source was asked")

    for mod in (recon, infra):
        for name in dir(mod):
            if name.startswith("run_"):
                monkeypatch.setattr(mod, name, never)
    paths = [("/api/infra/ssl", "domain"), ("/api/infra/headers", "domain"), ("/api/infra/asn", "domain"), ("/api/infra/portscan", "domain"),
             ("/api/infra/techfingerprint", "domain"), ("/api/infra/wellknown", "domain"), ("/api/infra/redirects", "target"),
             ("/api/recon/internetdb", "target"), ("/api/recon/shodan", "target")]
    for path, _ in paths:
        monkeypatch.setitem(rl.RATE_LIMITS, path, (1000, 60))
    client = TestClient(app, client=("203.0.113.83", 50000))
    for typed in ("10.0.0.1", "127.0.0.1", "192.0.2.1", "169.254.169.254", "[fe80::1]", "http://192.168.1.1:8080/admin", "::ffff:10.0.0.1"):
        for path, field in paths:
            r = client.post(path, json={field: typed}, headers={"x-shodan-key": "k"})
            assert r.status_code == 400, (path, typed, r.status_code)
            assert "CrawlR only looks up public addresses" in r.json()["detail"], (path, typed)


class Never:
    def __init__(self, *a, **k):
        raise AssertionError("an outside source was asked")


@pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "fd00::1"])
def test_a_name_that_points_at_a_private_address_is_not_looked_up_elsewhere(monkeypatch, ip):
    async def resolves(name):
        return ip
    for mod in (asn, idb):
        monkeypatch.setattr(mod, "resolve_domain", resolves)
        monkeypatch.setattr(mod.httpx, "AsyncClient", Never)
    for out in (asyncio.run(asn.run_asn("intranet.example")), asyncio.run(idb.run_internetdb("intranet.example"))):
        assert out["found"] is False and out["error_code"] == "blocked_target"
        assert ip not in json.dumps(out)


def test_ip_asn_batch_drops_private_addresses(monkeypatch):
    import routers.recon_infra as infra
    asked = []

    class Client:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def get(self, url, **k):
            asked.append(f"{url} {k.get('params')}")
            raise infra.httpx.ConnectError("no network in tests")

    monkeypatch.setattr(infra.httpx, "AsyncClient", Client)
    monkeypatch.setitem(rl.RATE_LIMITS, "/api/infra/ip-asn", (1000, 60))
    client = TestClient(app, client=("203.0.113.84", 50000))
    r = client.post("/api/infra/ip-asn", json={"ips": ["10.0.0.1", "192.168.1.1", "8.8.8.8", "fe80::1"]})
    assert r.status_code == 200
    assert asked and all("8.8.8.8" in u for u in asked) and not any("10.0.0.1" in u or "192.168" in u or "fe80" in u for u in asked)


BGP_PAGE = "<html><head><title>{ip} - bgp.he.net</title></head><body>{body}</body></html>"


def run_asn_with(monkeypatch, body):
    """RIPE stat has no network for the address, so the bgp.he.net fallback is read."""
    class Resp:
        def __init__(self, status, text="", data=None):
            self.status_code, self.text, self._data = status, text, data or {}
        def json(self): return self._data

    class Client:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def get(self, url, **k):
            if "bgp.he.net" in url:
                return Resp(200, BGP_PAGE.format(ip="8.8.8.8", body=body))
            return Resp(200, data={"data": {"asns": [], "prefixes": []}})

    async def resolves(name):
        return "8.8.8.8"
    monkeypatch.setattr(asn, "resolve_domain", resolves)
    monkeypatch.setattr(asn.httpx, "AsyncClient", Client)
    return asyncio.run(asn.run_asn("8.8.8.8"))


def test_the_page_title_is_never_the_owner(monkeypatch):
    out = run_asn_with(monkeypatch, "<p>No announcement found.</p>")
    assert out["found"] is False and out["asn"] == "" and out["org"] == ""
    out = run_asn_with(monkeypatch, '<a href="/AS15169">AS15169</a> 8.8.8.0/24')
    assert out["found"] is True and out["asn"] == "AS15169" and out["prefixes"] == ["8.8.8.0/24"]
    assert out["org"] == "" and "bgp.he.net" not in json.dumps(out)
