"""Text typed as an email address. tests/fixtures/email_text.json is asserted here and by
tests/js/detect.test.mjs: the page reads as an email exactly what the server's rule accepts, so no
address is sent only to be refused by every source. Nothing here uses the network."""

import json
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import middleware.rate_limit as rl
from core import validate
from main import app

CASES = json.loads((Path(__file__).parent / "fixtures" / "email_text.json").read_text(encoding="utf-8"))["cases"]
IDS = [c["in"].encode("unicode_escape").decode()[:40] for c in CASES]


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_server_takes_exactly_the_addresses_the_fixture_says(case):
    if case["ok"]:
        assert validate.email(case["in"]) == case["value"]
    else:
        with pytest.raises(HTTPException) as refused:
            validate.email(case["in"])
        assert refused.value.status_code == 400 and refused.value.detail == "Enter a valid email address."


def test_the_fixture_covers_every_rule():
    bad = [c["in"] for c in CASES if not c["ok"]]
    assert sum(c["ok"] for c in CASES) >= 10 and len(bad) >= 15
    for part in ("..", "-test@", "@-", "josé", " ", "@@", "x" * 65, "b" * 64):
        assert any(part in b for b in bad), part


@pytest.mark.parametrize("path", ("holehe", "hibp", "gravatar", "email-accounts"))
def test_every_email_route_refuses_them_before_any_source_is_asked(path, monkeypatch):
    import routers.recon as recon

    def never(*a, **k):
        raise AssertionError("a source was asked")

    for name in dir(recon):
        if name.startswith("run_"):
            monkeypatch.setattr(recon, name, never)
    monkeypatch.setitem(rl.RATE_LIMITS, f"/api/recon/{path}", (1000, 60))
    client = TestClient(app, client=("203.0.113.79", 50000))
    for case in CASES:
        if case["ok"]:
            continue
        r = client.post(f"/api/recon/{path}", json={"email": case["in"]})
        assert r.status_code == 400, (path, case["in"])
        assert r.json()["detail"] == "Enter a valid email address.", (path, case["in"])
