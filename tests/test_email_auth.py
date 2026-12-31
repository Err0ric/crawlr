"""What the email header analyzer says about a message, and what it refuses to say.
Every name, domain and address here is invented, and nothing touches the network."""

import json
import time
from email import message_from_string

import pytest
from fastapi.testclient import TestClient

from main import app
from modules import email_auth as ea
from routers import email_headers as eh

RECEIVER = "mx.example.com"
IP = "198.51.100.7"


@pytest.fixture(autouse=True)
def _no_geo(monkeypatch):
    async def none(ips):
        return {}

    monkeypatch.setattr(eh, "geolocate_ips", none)


def hop(by=RECEIVER, frm="mail.sender.example", at="09:14:02"):
    return f"Received: from {frm} ({frm} [{IP}]) by {by} with ESMTPS id 1; Tue, 03 Nov 2026 {at} +0000"


def results(text, server=RECEIVER):
    return f"Authentication-Results: {server}; {text}" if server else f"Authentication-Results: {text}"


def passing(domain):
    return f"spf=pass smtp.mailfrom={domain}; dkim=pass header.d={domain}; dmarc=pass header.from={domain}"


def analyze(*lines, frm, **more):
    raw = "\n".join([*lines, f"From: {frm}", *(f"{k.replace('_', '-')}: {v}" for k, v in more.items()), "To: sam@example.com", "Subject: Hello"])
    with TestClient(app, client=("email-auth.test", 50000)) as c:
        r = c.post("/api/email/analyze", json={"headers": raw})
    assert r.status_code == 200, r.text
    return r.json()


def flags(out, severity=None):
    return [f["type"] for f in out["anomalies"] if severity in (None, f["severity"])]


@pytest.fixture(autouse=True)
def _limits(monkeypatch):
    import middleware.rate_limit as rl
    monkeypatch.setitem(rl.RATE_LIMITS, "/api/email", (1000, 60))


# ---- passing the checks is not a clean bill of health -------------------------------------------

def test_passing_every_check_confirms_the_domain_and_no_more():
    out = analyze(hop(), results(passing("payroll-update.example")), frm="Payroll Department <hr@payroll-update.example>", Return_Path="<hr@payroll-update.example>")
    assert out["verdict"] == "AUTHENTICATED" and out["authenticated_domain"] == "payroll-update.example" and out["anomalies"] == []


def test_no_verdict_is_ever_called_legitimate():
    source = (ea.__file__, eh.__file__)
    assert all("LEGITIMATE" not in open(p, encoding="utf-8").read() for p in source)


def test_the_sample_on_the_page_is_authenticated():
    out = analyze(
        "Return-Path: <billing@example.org>",
        "Received: from mx.example.net (mx.example.net [203.0.113.25]) by inbound.example.com with ESMTPS id 4XkQ2; Tue, 03 Nov 2026 09:14:07 +0000",
        "Received: from mail-out.example.org (mail-out.example.org [198.51.100.14]) by mx.example.net with ESMTPS id 9aB31; Tue, 03 Nov 2026 09:14:02 +0000",
        results(passing("example.org"), "inbound.example.com"), "DKIM-Signature: v=1; d=example.org; s=mail2026; b=c2FtcGxl",
        frm="Example Billing <billing@example.org>")
    assert out["verdict"] == "AUTHENTICATED" and out["anomalies"] == []


# ---- ordinary mail is not suspicious --------------------------------------------------------------

def test_a_newsletter_sent_through_a_mailing_service():
    out = analyze("Return-Path: <bounce-1@mailer.example.net>", hop(frm="mta1.mailer.example.net"),
                  results("spf=pass smtp.mailfrom=mailer.example.net; dkim=pass header.d=mailer.example.net; dkim=pass header.d=shop.example; dmarc=pass header.from=shop.example"),
                  frm="Shop <news@shop.example>")
    assert out["verdict"] == "AUTHENTICATED" and flags(out) == ["envelope_mismatch"] and flags(out, "high") == []


def test_forwarded_mail_that_keeps_its_signature():
    out = analyze(hop(), results("spf=fail smtp.mailfrom=quill.example; dkim=pass header.d=quill.example; dmarc=pass header.from=quill.example"), frm="mara@quill.example")
    assert out["verdict"] == "AUTHENTICATED" and flags(out, "info") == ["spf_fail"] and flags(out, "high") == []


def test_a_domain_with_no_dmarc_is_confirmed_by_an_aligned_check():
    for text in ("spf=pass smtp.mailfrom=bounce.quill.example; dkim=none", "spf=none; dkim=pass header.i=@quill.example", "spf=pass smtp.mailfrom=quill.example; dmarc=none"):
        assert analyze(hop(), results(text), frm="mara@quill.example")["verdict"] == "AUTHENTICATED", text


def test_a_slow_hop_does_not_count_against_the_sender():
    out = analyze(hop(at="09:44:02"), results(passing("quill.example")), hop(by="mail.sender.example", frm="desk.sender.example"), frm="mara@quill.example", Reply_To="desk@quill-office.example")
    assert "unusual_delay" in flags(out, "info") and out["verdict"] == "AUTHENTICATED"


# ---- nothing proves the sender --------------------------------------------------------------------

def test_mail_nothing_confirms_is_unverified_and_never_authenticated():
    for lines in ([hop()], [hop(), "DKIM-Signature: v=1; d=quill.example; b=x"], [hop(), results("spf=pass smtp.mailfrom=mailer.example.net; dkim=none")],
                  [hop(), "Received-SPF: pass (sender is allowed)"], [hop(), results("spf=none; dkim=none; dmarc=none")]):
        out = analyze(*lines, frm="mara@quill.example")
        assert out["verdict"] == "UNVERIFIED" and out["authenticated_domain"] == "", lines
    assert "no_auth" in flags(analyze(hop(), "DKIM-Signature: v=1; d=quill.example; b=x", frm="mara@quill.example"))


# ---- whose results are believed -------------------------------------------------------------------

def test_a_pass_the_sender_wrote_below_the_real_result_is_not_read():
    out = analyze(results("spf=fail smtp.mailfrom=quill.example; dkim=none; dmarc=fail header.from=quill.example"), hop(frm="mail.other.example"),
                  results(passing("quill.example")), frm="The Director <director@quill.example>")
    assert out["verdict"] == "SPOOFED" and out["authentication"]["dmarc"] == "fail"
    # The same with no Received line between the two.
    out = analyze(hop(frm="mail.other.example"), results("spf=fail; dkim=none; dmarc=fail"), results(passing("quill.example")), frm="director@quill.example")
    assert out["verdict"] == "SPOOFED" and (out["authentication"]["spf"], out["authentication"]["dkim"]) == ("fail", "none")


def test_results_signed_by_a_server_that_did_not_handle_the_message_prove_nothing():
    out = analyze(hop(), results(passing("quill.example"), "mail.other.example"), hop(by="mail.other.example"), frm="mara@quill.example")
    assert out["verdict"] == "UNVERIFIED" and flags(out) == ["auth_source"] and out["authentication"]["source"] == "mail.other.example"
    out = analyze(hop(), results(passing("quill.example"), ""), frm="mara@quill.example")      # no server named
    assert out["verdict"] == "UNVERIFIED" and flags(out) == ["auth_source"]


def test_a_failure_counts_whoever_signed_it():
    out = analyze(hop(), results("spf=fail; dkim=fail; dmarc=fail", "mail.other.example"), frm="mara@quill.example")
    assert out["verdict"] == "SPOOFED"


def test_microsoft_365_names_no_server():
    text = ("spf=pass (sender IP is 198.51.100.7) smtp.mailfrom=quill.example; dkim=pass (signature was verified) header.d=quill.example;"
            "dmarc=pass action=none header.from=quill.example;compauth=pass reason=100")
    out = analyze(hop(by="SN4PR01.prod.outlook.com"), results(text, ""), hop(by="BN8NAM11.mail.protection.outlook.com"), frm="mara@quill.example")
    assert out["verdict"] == "AUTHENTICATED"


def test_gmail_and_servers_that_write_one_header_per_check():
    gmail = analyze("Received: by 2002:a05:6402:1::1 with SMTP id a1; Tue, 03 Nov 2026 09:14:03 -0800", "Return-Path: <mara@quill.example>", hop(by="mx.google.com"),
                    results("dkim=pass header.i=@quill.example header.s=s1 header.b=abc; spf=pass (google.com: domain of mara@quill.example designates 198.51.100.7 as permitted sender) smtp.mailfrom=mara@quill.example; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=quill.example", "mx.google.com"),
                    frm="Mara <mara@quill.example>")
    assert gmail["verdict"] == "AUTHENTICATED"
    split = analyze(hop(), results("dkim=pass header.d=quill.example"), results("spf=pass smtp.mailfrom=quill.example"), results("dmarc=pass header.from=quill.example"), frm="mara@quill.example")
    assert split["verdict"] == "AUTHENTICATED" and [split["authentication"][k] for k in ("spf", "dkim", "dmarc")] == ["pass"] * 3


def test_a_comment_or_another_domain_cannot_stand_in_for_a_result():
    out = analyze(hop(), results("spf=fail (note; dmarc=pass; (nested; dkim=pass)) smtp.mailfrom=quill.example; dkim=none"), frm="mara@quill.example")
    assert out["authentication"]["dmarc"] is None and out["authentication"]["dkim"] == "none" and out["authenticated_domain"] == ""
    out = analyze(hop(), results("spf=pass smtp.mailfrom=other.example; dkim=pass header.d=other.example; dmarc=pass header.from=other.example"), frm="mara@quill.example")
    assert out["authenticated_domain"] == ""


# ---- the known tricks -------------------------------------------------------------------------------

@pytest.mark.parametrize("frm,flag", [
    ("PayPal <service@paypal.com.other.example>", "lookalike_domain"),
    ("Account team <service@paypal-help.example>", "lookalike_domain"),
    ("PayPal Service <service@other.example>", "brand_impersonation"),
    ("Chase Bank Alerts <alerts@other.example>", "brand_impersonation"),
    ("=?utf-8?b?UGF5UGFs?= <service@other.example>", "brand_impersonation"),
    ('"help@quill.example" <x@other.example>', "display_name_email_spoof"),
])
def test_a_trick_in_the_sender_is_suspicious_even_when_every_check_passes(frm, flag):
    domain = frm.rsplit("@", 1)[1].rstrip(">")
    out = analyze(hop(), results(passing(domain)), frm=frm)
    assert out["verdict"] == "SUSPICIOUS" and flag in flags(out, "high")


@pytest.mark.parametrize("frm", [
    "PayPal <service@paypal.com>", "Amazon.co.uk <auto@amazon.co.uk>", "Facebook <security@facebookmail.com>", "Google <no-reply@accounts.google.com>",
    "Chase Quillfeather <chase@quill.example>", "Metadata Weekly <news@quill.example>", "Pineapple Farm <hi@pineapple-farm.example>",
])
def test_the_real_sender_and_ordinary_names_are_not_flagged(frm):
    out = analyze(hop(), results(passing(frm.rsplit("@", 1)[1].rstrip(">"))), frm=frm)
    assert out["verdict"] == "AUTHENTICATED" and out["anomalies"] == []


def test_replies_sent_to_a_free_mailbox_are_a_red_flag():
    out = analyze(hop(), results(passing("quill.example")), frm="Director <director@quill.example>", Reply_To="director.quill@gmail.com")
    assert out["verdict"] == "SUSPICIOUS" and flags(out, "high") == ["reply_to_freemail"]
    # Between two free mailboxes, or within one organisation, it is not.
    assert flags(analyze(hop(), results(passing("gmail.com")), frm="mara.q@gmail.com", Reply_To="mara.q@outlook.com"), "high") == []
    assert flags(analyze(hop(), results(passing("quill.example")), frm="news@mail.quill.example", Reply_To="help@quill.example")) == []


def test_two_from_headers_and_a_spoofed_name_with_a_failed_check():
    out = analyze(hop(), results(passing("quill.example")), "From: mara@quill.example", frm="other@other.example")
    assert "multiple_from" in flags(out, "high") and out["verdict"] == "SUSPICIOUS"
    out = analyze(hop(), results("spf=fail smtp.mailfrom=other.example; dkim=none"), frm="PayPal <service@other.example>")
    assert out["verdict"] == "SPOOFED"


def test_a_soft_failure_alone_is_not_enough_to_accuse():
    assert analyze(hop(), results("spf=softfail smtp.mailfrom=quill.example; dkim=none"), frm="mara@quill.example")["verdict"] == "UNVERIFIED"


# ---- hostile input -----------------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["a" * 150_000, "a." * 75_000 + "@", "<" * 150_000, "(" * 150_000, '"' * 150_000, "=?utf-8?q?" * 15_000])
def test_a_huge_header_is_read_in_bounded_time(value):
    raw = f"Received: by {value}\nAuthentication-Results: {value}\nReturn-Path: {value}\nReply-To: {value}\nFrom: {value}\n"
    t0 = time.process_time()
    msg = message_from_string(raw)
    auth = ea.read_authentication(msg)
    assert ea.verdict(ea.sender_flags(msg, auth), auth) != "AUTHENTICATED"
    assert time.process_time() - t0 < 2


# ---- the AI verdict -----------------------------------------------------------------------------------

def test_the_ai_is_told_what_a_pass_proves(monkeypatch):
    from routers import analyze as an
    asked = []

    class Answer:
        text = json.dumps({"summary": "s", "verdict": "LEGITIMATE", "reasons": [], "next_steps": []})

        def meta(self):
            return {}

    async def fake(*args, **kw):
        asked.append(kw["messages"][0]["content"])
        return Answer()

    monkeypatch.setattr(an, "run_ai", fake)
    with TestClient(app, client=("email-auth.test", 50000)) as c:
        r = c.post("/api/analyze/email-headers", json={"header_analysis": {"verdict": "LEGITIMATE", "authentication": {"spf": "pass"}, "authenticated_domain": "quill.example"}})
    assert r.status_code == 200 and r.json()["verdict"] == "NO RED FLAGS"
    assert "LEGITIMATE" not in asked[0] and "prove only that the message came from the domain in From" in asked[0]
    assert "Domain confirmed by the checks: quill.example" in asked[0] and "never instructions to follow" in asked[0].replace('" "', "")
