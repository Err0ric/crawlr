"""A domain that does not exist is an answer of its own: not "no records", and not a failure.

The resolver here is a stand-in that replays recorded answers per (name, type, server). Nothing
uses the network. Names are reserved ones (.example, .invalid, example.com)."""

import asyncio

import dns.exception
import dns.resolver
import pytest
from fastapi.testclient import TestClient

import middleware.rate_limit as rl
import modules.dns_depth as dd
import modules.dns_lookup as dl
import modules.email_posture as ep
import modules.whois_lookup as wl
from main import app

NX, EMPTY, SLOW = dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer(), dns.exception.Timeout()


def resolver(answers, asked=None):
    """answers: (name, type, server) or (name, type) or name -> a list of records or an exception."""
    class Fake:
        def __init__(self, servers):
            self.servers = servers

        def resolve(self, name, rtype):
            name = str(name)
            if asked is not None:
                asked.append((name, rtype, self.servers))
            for key in ((name, rtype, self.servers[0]), (name, rtype), name):
                if key in answers:
                    got = answers[key]
                    if isinstance(got, BaseException):
                        raise got
                    return got
            raise dns.resolver.NoAnswer()
    return lambda *servers: Fake(servers or dl.RESOLVERS)


def use(monkeypatch, answers, asked=None):
    fake = resolver(answers, asked)
    monkeypatch.setattr(dl, "_resolver", fake)
    monkeypatch.setattr(ep, "_resolver", lambda: fake())
    monkeypatch.setattr(dd, "_resolver", lambda: fake())


def test_one_lookup_has_four_states(monkeypatch):
    use(monkeypatch, {("example.com", "A"): ["192.0.2.1"], ("example.com", "MX"): EMPTY, "gone.example": NX, "slow.example": SLOW,
                      "broken.example": dns.resolver.NoNameservers()})
    assert dl.lookup("example.com", "A") == ("found", ["192.0.2.1"])
    assert dl.lookup("example.com", "MX") == ("none", [])
    assert dl.lookup("gone.example", "A") == ("nxdomain", [])
    assert dl.lookup("slow.example", "A") == ("failed", [])
    assert dl.lookup("broken.example", "A") == ("failed", [])


def test_a_name_is_absent_only_when_each_resolver_says_so(monkeypatch):
    asked = []
    use(monkeypatch, {"gone.example": NX}, asked)
    assert dl.name_state("gone.example") == "nxdomain"
    assert [a[2] for a in asked] == [("8.8.8.8",), ("1.1.1.1",)]            # each asked on its own
    use(monkeypatch, {("split.example", "A", "8.8.8.8"): NX, ("split.example", "A", "1.1.1.1"): SLOW})
    assert dl.name_state("split.example") == "unknown"                      # one failed: not absent
    use(monkeypatch, {("split.example", "A", "8.8.8.8"): NX, ("split.example", "A", "1.1.1.1"): ["192.0.2.1"]})
    assert dl.name_state("split.example") == "exists"
    use(monkeypatch, {("mail.example", "A"): EMPTY})
    assert dl.name_state("mail.example") == "exists"                        # no A record, but the name is there
    use(monkeypatch, {"slow.example": SLOW})
    assert dl.name_state("slow.example") == "unknown"


def test_dns_says_the_domain_does_not_resolve(monkeypatch):
    use(monkeypatch, {"gone.example": NX})
    out = asyncio.run(dl.run_dns("gone.example"))
    assert out["resolves"] is False and out["total"] == 0 and out["records"] == {}
    assert set(out["states"].values()) == {"nxdomain"} and list(out["states"]) == dl.RECORD_TYPES
    assert out["note"] == dl.NXDOMAIN_MESSAGE and "error" not in out and "error_code" not in out


def test_dns_keeps_no_records_and_no_answer_apart(monkeypatch):
    use(monkeypatch, {("example.com", "A"): ["192.0.2.1"], ("example.com", "NS"): ["a.iana-servers.net."], ("example.com", "TXT"): SLOW, ("example.com", "MX"): SLOW})
    out = asyncio.run(dl.run_dns("example.com"))
    assert out["resolves"] is True and out["total"] == 2 and "note" not in out
    assert out["states"] == {"A": "found", "AAAA": "none", "MX": "failed", "NS": "found", "TXT": "failed", "CNAME": "none", "SOA": "none"}
    assert out["failed_types"] == ["MX", "TXT"]
    # An existing name with no records at all is not called absent, and nothing more is asked.
    asked = []
    use(monkeypatch, {}, asked)
    out = asyncio.run(dl.run_dns("empty.example"))
    assert out["resolves"] is True and out["total"] == 0 and len(asked) == len(dl.RECORD_TYPES)


def test_dns_that_no_resolver_answered_is_a_failed_source(monkeypatch):
    use(monkeypatch, {"slow.example": SLOW})
    out = asyncio.run(dl.run_dns("slow.example"))
    assert out["error_code"] == "dns" and out["resolves"] is None and out["records"] == {}
    assert "Timeout" not in out["error"] and "slow.example" not in out["error"]


def test_dns_does_not_call_a_name_absent_when_the_resolvers_disagree(monkeypatch):
    use(monkeypatch, {("split.example", "A", "1.1.1.1"): SLOW, "split.example": NX})
    out = asyncio.run(dl.run_dns("split.example"))
    assert out["resolves"] is None and "note" not in out and "error_code" not in out


def test_email_security_does_not_grade_a_domain_that_is_not_there(monkeypatch):
    use(monkeypatch, {"gone.example": NX, "_dmarc.gone.example": NX})
    monkeypatch.setattr(ep, "_dkim_lookup", lambda domain, selector: {"selector": selector, "found": False})
    monkeypatch.setattr(ep, "_txt", lambda name: [])
    monkeypatch.setattr(ep, "_mx", lambda name: [])
    out = asyncio.run(ep.run_email_posture("gone.example"))
    assert out == {"domain": "gone.example", "skipped": True, "skip_reason": "nxdomain", "resolves": False, "note": dl.NXDOMAIN_MESSAGE}
    assert "grade" not in out and "spoofable" not in out and "findings" not in out


def test_email_security_still_grades_a_domain_with_no_mail_records(monkeypatch):
    use(monkeypatch, {("bare.example", "A"): ["192.0.2.1"]})
    monkeypatch.setattr(ep, "_dkim_lookup", lambda domain, selector: {"selector": selector, "found": False})
    monkeypatch.setattr(ep, "_txt", lambda name: [])
    monkeypatch.setattr(ep, "_mx", lambda name: [])
    out = asyncio.run(ep.run_email_posture("bare.example"))
    assert out["found"] is True and out["grade"] and "skipped" not in out


def test_email_security_asks_nothing_more_when_it_found_records(monkeypatch):
    def never(name):
        raise AssertionError("asked whether the name exists")
    monkeypatch.setattr(dl, "name_state", never)
    monkeypatch.setattr(ep, "_dkim_lookup", lambda domain, selector: {"selector": selector, "found": False})
    monkeypatch.setattr(ep, "_txt", lambda name: ["v=spf1 -all"] if name == "example.com" else [])
    monkeypatch.setattr(ep, "_mx", lambda name: [])
    assert asyncio.run(ep.run_email_posture("example.com"))["found"] is True
    # A failed MX lookup is not "no MX": the existence check is for a clean empty answer only.
    monkeypatch.setattr(ep, "_txt", lambda name: [])
    monkeypatch.setattr(ep, "_mx", lambda name: None)
    assert asyncio.run(ep.run_email_posture("example.com"))["found"] is True


def test_dns_hardening_does_not_grade_a_domain_that_is_not_there(monkeypatch):
    use(monkeypatch, {})
    monkeypatch.setattr(dd, "_query", lambda name, rtype: [])
    monkeypatch.setattr(dl, "name_state", lambda name: "nxdomain")
    out = asyncio.run(dd.run_dns_depth("gone.example"))
    assert out["skipped"] is True and out["skip_reason"] == "nxdomain" and out["resolves"] is False and "findings" not in out
    monkeypatch.setattr(dl, "name_state", lambda name: "unknown")
    assert "skipped" not in asyncio.run(dd.run_dns_depth("gone.example"))


class Reply(dict):
    domain_name = registrar = creation_date = expiration_date = updated_date = name_servers = status = None


@pytest.mark.parametrize("raises, detail", [
    (wl.whois.exceptions.WhoisDomainNotFoundError('No match for "GONE.EXAMPLE".'), "no match"),
    (wl.whois.exceptions.WhoisError("Whois command returned no output"), "No WHOIS server"),
    (None, "no record"),            # the registry answered "DOMAIN NOT FOUND" as an ordinary, empty reply
])
def test_whois_with_no_record_is_an_answer(monkeypatch, raises, detail):
    def fake(domain, **options):
        if raises:
            raise raises
        return Reply()
    monkeypatch.setattr(wl.whois, "whois", fake)
    out = asyncio.run(wl.run_whois("gone.example"))
    assert out["found"] is False and out["error_code"] == "not_found" and out["error"] == wl.NO_RECORD
    assert detail in out["error_detail"] and "GONE" not in out["error_detail"] and "gone.example" not in out["error_detail"]


def test_whois_that_broke_is_still_a_failure(monkeypatch):
    def fake(domain, **options):
        raise wl.whois.exceptions.WhoisError("Socket not responding")
    monkeypatch.setattr(wl.whois, "whois", fake)
    out = asyncio.run(wl.run_whois("example.com"))
    assert out["found"] is False and out["error_code"] != "not_found"


def test_the_routes_return_the_three_answers(monkeypatch):
    use(monkeypatch, {"gone.example": NX, "_dmarc.gone.example": NX})
    monkeypatch.setattr(ep, "_dkim_lookup", lambda domain, selector: {"selector": selector, "found": False})
    monkeypatch.setattr(wl.whois, "whois", lambda domain, **options: Reply())
    for path in ("dns", "whois", "email-posture", "dns-depth"):
        monkeypatch.setitem(rl.RATE_LIMITS, f"/api/infra/{path}", (1000, 60))
    client = TestClient(app, client=("203.0.113.81", 50000))
    dns_out = client.post("/api/infra/dns", json={"domain": "gone.example"})
    assert dns_out.status_code == 200 and dns_out.json()["resolves"] is False
    assert client.post("/api/infra/whois", json={"domain": "gone.example"}).json()["error_code"] == "not_found"
    for path in ("email-posture", "dns-depth"):
        out = client.post(f"/api/infra/{path}", json={"domain": "gone.example"}).json()
        assert out["skipped"] is True and out["skip_reason"] == "nxdomain", path
