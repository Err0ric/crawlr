import asyncio

from modules import harvester as hv


D = "example.com"


def test_parsers_keep_only_in_scope_hosts():
    assert hv.parse_crtsh([{"name_value": "*.example.com\nwww.example.com\nevil.com"}], D) == {"example.com", "www.example.com"}
    assert hv.parse_certspotter([{"dns_names": ["api.example.com", "example.com.evil.net"]}], D) == {"api.example.com"}
    assert hv.parse_hackertarget("mail.example.com,1.2.3.4\nvpn.example.com,5.6.7.8", D) == {"mail.example.com", "vpn.example.com"}
    assert hv.parse_hackertarget("API count exceeded - Increase Quota", D) == set()
    assert hv.parse_rapiddns("<td>dev.example.com</td><td>x.other.org</td>", D) == {"dev.example.com"}
    assert hv.parse_urlscan({"results": [{"page": {"domain": "shop.example.com"}, "task": {"domain": "example.com"}}]}, D) == {"shop.example.com", "example.com"}
    assert hv.parse_anubis(["a.example.com", "b.example.com", 5], D) == {"a.example.com", "b.example.com"}


def test_wayback_extracts_hosts_and_in_domain_emails():
    rows = [["original"], ["https://blog.example.com/post?contact=jane.doe%40example.com"], ["http://x.example.com/mailto:bob@gmail.com"]]
    hosts, emails = hv.parse_wayback(rows, D)
    assert hosts == {"blog.example.com", "x.example.com"}
    assert emails == {"jane.doe@example.com"}


def test_shared_mail_domains_are_skipped():
    r = asyncio.run(hv._run_harvester_impl("someone@gmail.com"))
    assert r["skipped"] and r["hosts"] == [] and "gmail.com" in r["message"]


def test_impl_merges_sources_and_survives_failures(monkeypatch):
    async def good(c, d): return {"www.example.com", "api.example.com"}, {"a@example.com"}
    async def also(c, d): return {"api.example.com"}, set()
    async def bad(c, d): raise RuntimeError("rate limited")
    async def slow(c, d):
        await asyncio.sleep(5)
        return {"late.example.com"}, set()
    monkeypatch.setattr(hv, "SOURCES", {"One": good, "Two": also, "Broken": bad, "Slow": slow})
    r = asyncio.run(hv._run_harvester_impl("jane@example.com", timeout=0.3))
    assert r["domain"] == "example.com"
    assert r["hosts"][0] == "api.example.com"  # seen by two sources ranks first
    assert r["host_sources"]["api.example.com"] == ["One", "Two"]
    assert r["emails"] == ["a@example.com"]
    # Each failure says what it was. (A missing import once made every one of these read "timed out".)
    assert r["sources"]["Broken"]["error_code"] == "unknown" and r["sources"]["Broken"]["error_detail"] == "RuntimeError"
    assert r["sources"]["Slow"]["error_code"] == "timeout" and r["sources"]["Slow"]["error"] == "The source took too long to answer."
    assert r["total_hosts"] == 2


def status_error(status):
    request = hv.httpx.Request("GET", "https://source.example/lookup?q=example.com")
    return hv.httpx.HTTPStatusError("boom", request=request, response=hv.httpx.Response(status, request=request))


def test_each_failure_is_reported_as_what_it_was(monkeypatch):
    async def limited(c, d): raise status_error(429)
    async def refused(c, d): raise status_error(403)
    async def broken(c, d): raise status_error(502)
    async def garbled(c, d): raise ValueError("non-JSON response")
    async def down(c, d): raise hv.httpx.ConnectError("All connection attempts failed")
    async def slow(c, d): raise hv.httpx.ReadTimeout("slow")
    async def good(c, d): return {"www.example.com"}, set()
    monkeypatch.setattr(hv, "SOURCES", {"Limited": limited, "Refused": refused, "Broken": broken, "Garbled": garbled, "Down": down, "Slow": slow, "Good": good})
    r = asyncio.run(hv._run_harvester_impl("example.com", timeout=2))
    codes = {n: s.get("error_code") for n, s in r["sources"].items()}
    assert codes == {"Limited": "rate_limited", "Refused": "rate_limited", "Broken": "upstream", "Garbled": "bad_response", "Down": "unreachable", "Slow": "timeout", "Good": None}
    assert r["sources"]["Limited"]["error_detail"] == "HTTPStatusError: HTTP 429"
    # The request URL, which carries the domain, is in no failure text.
    assert "source.example" not in str(r["sources"]) and "example.com" not in str(r["sources"])
    assert r["hosts"] == ["www.example.com"]


def test_a_source_that_ran_out_of_time_is_cancelled_and_awaited(monkeypatch):
    state = {}

    async def slow(c, d):
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            await asyncio.sleep(0)            # a cancelled request still has cleanup to run
            state["unwound"] = True
            raise
        return set(), set()

    monkeypatch.setattr(hv, "SOURCES", {"Slow": slow})
    r = asyncio.run(hv._run_harvester_impl("example.com", timeout=0.1))
    assert state == {"unwound": True}
    assert r["sources"]["Slow"]["error_code"] == "timeout" and r["sources"]["Slow"]["error_detail"] == "No answer within 0.1 s"


def test_the_source_list_and_what_was_removed():
    assert list(hv.SOURCES) == ["crt.sh", "CertSpotter", "HackerTarget", "RapidDNS", "URLScan", "Anubis", "Wayback"]
    assert "AlienVault OTX" in hv.REMOVED_SOURCES and "account key" in hv.REMOVED_SOURCES["AlienVault OTX"]
    assert not hasattr(hv, "parse_otx") and not hasattr(hv, "_src_otx")


def test_anubis_is_asked_at_its_documented_host():
    asked = []

    class Client:
        async def get(self, url, timeout=None):
            asked.append(url)
            return hv.httpx.Response(200, json=["a.example.com", "www.example.com", "other.example.net"], request=hv.httpx.Request("GET", url))

    hosts, emails = asyncio.run(hv._src_anubis(Client(), "example.com"))
    assert asked == ["https://anubisdb.com/anubis/subdomains/example.com"]
    assert hosts == {"a.example.com", "www.example.com"} and emails == set()


def test_the_answer_says_which_source_was_removed(monkeypatch):
    async def good(c, d): return set(), set()
    monkeypatch.setattr(hv, "SOURCES", {"One": good})
    r = asyncio.run(hv._run_harvester_impl("example.com", timeout=1))
    assert r["removed_sources"] == hv.REMOVED_SOURCES and "AlienVault OTX" not in r["sources"]
