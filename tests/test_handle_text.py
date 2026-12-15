"""Text typed as a username. tests/fixtures/handle_text.json is asserted here and by
tests/js/detect.test.mjs: the page searches exactly what the server's username rule takes, and
says why for the rest instead of sending it. Nothing here uses the network."""

import json
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from core import validate
from main import app

CASES = json.loads((Path(__file__).parent / "fixtures" / "handle_text.json").read_text(encoding="utf-8"))["cases"]
IDS = [c["in"].encode("unicode_escape").decode()[:30] for c in CASES]
USERNAME_ROUTES = ("sherlock", "maigret", "github", "profiles", "platform-check", "enrich", "github-deep", "github-activity")


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_server_takes_what_the_page_calls_usable_and_nothing_else(case):
    if case["usable"]:
        assert validate.username(case["in"]) == case["in"].lstrip("@")
    else:
        with pytest.raises(HTTPException) as refused:
            validate.username(case["in"])
        assert refused.value.status_code == 400
        assert refused.value.detail.startswith("Enter a username of 1 to 64")


def test_the_fixture_covers_both_answers_and_every_kind_of_refusal():
    assert sum(c["usable"] for c in CASES) >= 5
    said = {c["says"] for c in CASES if not c["usable"]}
    for part in ("no spaces", "not a complete one", "cannot start with a hyphen", "at most 64"):
        assert any(part in s for s in said), part


@pytest.mark.parametrize("path", USERNAME_ROUTES)
def test_every_username_route_answers_400_with_a_sentence_before_any_source_is_asked(path, monkeypatch):
    """If a refused handle ever reached a module, the module would be called: none may be."""
    import middleware.rate_limit as rl
    import routers.recon as recon

    monkeypatch.setitem(rl.RATE_LIMITS, f"/api/recon/{path}", (1000, 60))

    def never(*a, **k):
        raise AssertionError("a source was asked")

    for name in dir(recon):
        if name.startswith("run_"):
            monkeypatch.setattr(recon, name, never)
    # An address of its own (a documentation one), so the requests counted here are not counted
    # against the other tests' client.
    client = TestClient(app, client=("203.0.113.77", 50000))
    for case in CASES:
        if case["usable"]:
            continue
        r = client.post(f"/api/recon/{path}", json={"username": case["in"], "sherlock_sites": []})
        assert r.status_code == 400, (path, case["in"])
        assert r.json()["detail"].startswith("Enter a username of 1 to 64"), (path, case["in"])
