"""core.normalize.target and the validators built on it. The fixture is shared with the page:
tests/js/detect.test.mjs asserts the same cases against normalizeTarget in core.js."""

import json
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from core import normalize, validate
from main import app

CASES = json.loads((Path(__file__).parent / "fixtures" / "target_text.json").read_text())["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["in"].encode("unicode_escape").decode()[:40] or "empty" for c in CASES])
def test_target_matches_the_shared_fixture(case):
    got = normalize.target(case["in"])
    assert got == {k: case[k] for k in ("kind", "value", "display", "explicit")}


def test_the_fixture_covers_every_kind():
    assert {c["kind"] for c in CASES} == {"", "email", "ip", "asn", "host"}
    assert len(CASES) > 100


@pytest.mark.parametrize("raw", [None, 0, "", " \t\n"])
def test_target_never_raises_on_empty_input(raw):
    assert normalize.target(raw)["kind"] == ""


@pytest.mark.parametrize("raw,want", [
    ("https://www.example.com/path?x=1#f", "www.example.com"), ("example.com/", "example.com"), ("example.com?x=1", "example.com"),
    ("example.com#frag", "example.com"), ("//example.com", "example.com"), ("example.com:443", "example.com"), ("EXAMPLE.COM.", "example.com"),
    ("https://user:pw@example.com/", "example.com"), ("bücher.example", "xn--bcher-kva.example"), ("BÜCHER.example", "xn--bcher-kva.example"),
    ("пример.рф", "xn--e1afmkfd.xn--p1ai"), ("‎example.com‏", "example.com"),
])
def test_host_is_one_form_for_every_spelling(raw, want):
    assert validate.host(raw) == want
    assert validate.host(raw, allow_ip=False) == want


@pytest.mark.parametrize("raw,want", [
    ("2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111"), ("[2606:4700:4700::1111]", "2606:4700:4700::1111"), ("[2606:4700:4700::1111]:443", "2606:4700:4700::1111"),
    ("http://[2606:4700:4700::1111]/", "2606:4700:4700::1111"), ("8.8.8.8:8080", "8.8.8.8"), ("http://8.8.8.8/", "8.8.8.8"),
])
def test_host_spells_an_ip_address_canonically(raw, want):
    assert validate.host(raw) == want
    with pytest.raises(HTTPException):
        validate.host(raw, allow_ip=False)


@pytest.mark.parametrize("bad", ["fe80::1%eth0", "2001:db8::g", "256.1.1.1", "192.0.2.01", "0x7f.1", "2130706433", "user@example.com",
                                 "user:pw@example.com", "example.com:port", "a b.example", "Jane Doe", "nodots"])
def test_host_refuses_what_is_not_a_host(bad):
    with pytest.raises(HTTPException) as e:
        validate.host(bad)
    assert e.value.status_code == 400


@pytest.mark.parametrize("raw,want", [
    ("<test@example.com>", "test@example.com"), ("Test User <test@example.com>", "test@example.com"), ("mailto:test@example.com", "test@example.com"),
    ("mailto:test@example.com?subject=hi", "test@example.com"), ("Test@EXAMPLE.COM", "Test@example.com"), ("test@example.com.", "test@example.com"),
    ("test+tag@example.com", "test+tag@example.com"), ("test@bücher.example", "test@xn--bcher-kva.example"),
])
def test_email_is_cleaned_not_refused(raw, want):
    assert validate.email(raw) == want


@pytest.mark.parametrize("bad", ["<--output=x@example.com>", "mailto:--output=x@example.com", "Name <a@b.com> --proxy x", "<a@b.com>; id",
                                 "a@b.com\n--proxy", "mailto:a@b.com --proxy x", "<a b@example.com>", "https://a@example.com/"])
def test_email_cleaning_lets_nothing_unsafe_through(bad):
    """The address goes to a command line (holehe). Whatever is taken off, what is left must
    still pass the strict pattern and must not start like an option."""
    with pytest.raises(HTTPException):
        validate.email(bad)


@pytest.mark.parametrize("raw,want", [
    ("example.com", "https://example.com"), ("2606:4700:4700::1111", "https://[2606:4700:4700::1111]"), ("[2606:4700:4700::1111]", "https://[2606:4700:4700::1111]"),
    ("http://[2606:4700:4700::1111]:8080/x", "http://[2606:4700:4700::1111]:8080/x"), ("bücher.example", "https://xn--bcher-kva.example"),
    ("https://bücher.example:8443/pfad?x=1", "https://xn--bcher-kva.example:8443/pfad?x=1"), ("http://8.8.8.8/", "http://8.8.8.8/"),
])
def test_http_url_carries_the_normalized_host(raw, want):
    assert validate.http_url(raw) == want


@pytest.mark.parametrize("bad", ["https://user:pw@example.com/", "Jane Doe", "http://", "http://[2001:db8::g]/", "http://[::1"])
def test_http_url_refuses(bad):
    with pytest.raises(HTTPException):
        validate.http_url(bad)


def test_routes_answer_400_with_a_sentence_for_text_that_is_no_host():
    """No source is asked: the validator answers before any module runs."""
    client = TestClient(app)
    for path, body in [("/api/infra/dns", {"domain": "Jane Doe"}), ("/api/infra/asn", {"domain": "fe80::1%eth0"}),
                       ("/api/recon/internetdb", {"target": "256.1.1.1"}), ("/api/infra/redirects", {"target": "exa mple.com"}),
                       ("/api/recon/hibp", {"email": "test@"})]:
        r = client.post(path, json=body)
        assert r.status_code == 400, path
        assert r.json()["detail"].startswith("Enter a valid"), path


def test_routes_hand_every_module_the_same_host(monkeypatch):
    """A pasted URL, an internationalized name and a bracketed IPv6 address reach the modules
    in one form. The modules are replaced, so nothing leaves the process."""
    import routers.recon as recon
    import routers.recon_infra as infra
    seen = []

    def spy(name):
        async def run(value, *a, **k):
            seen.append((name, value))
            return {"found": False}
        return run

    for mod, names in ((infra, ["run_dns", "run_whois", "run_ssl", "run_headers", "run_asn", "run_wayback", "run_email_posture", "run_dns_depth",
                                "run_lookalikes", "run_wellknown", "run_tech_fingerprint", "run_redirect_chain"]),
                       (recon, ["run_internetdb", "run_harvester", "run_hibp", "run_gravatar"])):
        for name in names:
            monkeypatch.setattr(mod, name, spy(name))
    client = TestClient(app)
    typed = "https://BÜCHER.example:8443/pfad?x=1#f"
    for path in ("dns", "whois", "ssl", "headers", "asn", "wayback", "email-posture", "dns-depth", "lookalikes", "wellknown", "techfingerprint"):
        assert client.post(f"/api/infra/{path}", json={"domain": typed}).status_code == 200, path
    assert client.post("/api/recon/internetdb", json={"target": typed}).status_code == 200
    assert client.post("/api/recon/harvester", json={"domain": typed}).status_code == 200
    assert client.post("/api/infra/redirects", json={"target": typed}).status_code == 200
    hosts = {v for n, v in seen if n != "run_redirect_chain"}
    assert hosts == {"xn--bcher-kva.example"}
    assert ("run_redirect_chain", "https://xn--bcher-kva.example:8443/pfad?x=1#f") in seen
    assert len(seen) == 14

    seen.clear()
    for path in ("ssl", "headers", "asn"):
        assert client.post(f"/api/infra/{path}", json={"domain": "[2606:4700:4700:0::1111]:443"}).status_code == 200
    assert {v for _, v in seen} == {"2606:4700:4700::1111"}

    seen.clear()
    for path in ("hibp", "gravatar"):
        assert client.post(f"/api/recon/{path}", json={"email": "Test User <Test@EXAMPLE.com>"}).status_code == 200
    assert {v for _, v in seen} == {"Test@example.com"}
