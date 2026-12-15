"""Spellings of a name as handles. tests/fixtures/handle_variants.json is asserted here against
the server's patterns and by tests/js/variants.test.mjs against the page's, so the handles a name
case checks on its own are the same six whichever side builds them. Nothing here uses the network."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import middleware.rate_limit as rl
from core import validate
from main import app
from modules.name_search import handle_patterns, parse_name

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "handle_variants.json").read_text(encoding="utf-8"))
# The page's order (ORDER in static/v2/js/variants.js): most likely spelling first.
ORDER = ["name", "givenfamily", "given.family", "given_family", "given-family", "gfamily", "givenmiddlefamily", "givenf"]
MAX_SPELLINGS = 6


def picks(name: str) -> list[str]:
    rows = [h for h in handle_patterns(parse_name(name)) if h["pattern"] in ORDER]
    return [h["value"] for h in sorted(rows, key=lambda h: ORDER.index(h["pattern"]))][:MAX_SPELLINGS]


@pytest.mark.parametrize("case", FIXTURE["names"], ids=[c["in"] for c in FIXTURE["names"]])
def test_the_server_spells_a_name_as_the_page_does(case):
    assert picks(case["in"]) == case["spellings"]


@pytest.mark.parametrize("case", FIXTURE["names"] + FIXTURE["texts"], ids=[c["in"].encode("unicode_escape").decode() for c in FIXTURE["names"] + FIXTURE["texts"]])
def test_every_spelling_is_a_handle_the_server_takes_and_there_are_at_most_six(case):
    assert len(case["spellings"]) <= MAX_SPELLINGS
    assert len(set(case["spellings"])) == len(case["spellings"])
    for value in case["spellings"]:
        assert validate.username(value) == value and len(value) >= 2 and value == value.lower()


def test_one_case_of_checks_fits_inside_the_probe_rate_limit():
    """Six light checks start on their own. The route allows three such cases a minute: at one
    and a half, a second case soon after the first lost two of its six checks (seen on
    production). A fourth is refused, not queued."""
    limit, window = rl.RATE_LIMITS["/api/recon/handle-probe"]
    assert 3 * MAX_SPELLINGS <= limit < 4 * MAX_SPELLINGS and window == 60


def test_the_probe_route_takes_every_spelling_and_runs_nothing_else(monkeypatch):
    """The automatic check is the light probe and only that: one call per spelling, with the
    handle as spelled. Sherlock and Maigret are replaced by functions that fail the test."""
    import routers.recon as recon
    import routers.recon_identity as identity

    seen = []

    async def fake_probe(username):
        seen.append(username)
        return {"username": username, "sources": {"GitHub": "not_found"}, "profiles": []}

    def never(*a, **k):
        raise AssertionError("a full search ran")

    monkeypatch.setattr(identity, "run_handle_probe", fake_probe)
    for name in ("run_sherlock", "run_maigret"):
        if hasattr(recon, name):
            monkeypatch.setattr(recon, name, never)
    monkeypatch.setitem(rl.RATE_LIMITS, "/api/recon/handle-probe", (1000, 60))
    client = TestClient(app, client=("203.0.113.78", 50000))
    for case in FIXTURE["texts"] + FIXTURE["names"][:2]:
        for value in case["spellings"]:
            r = client.post("/api/recon/handle-probe", json={"username": value})
            assert r.status_code == 200 and r.json()["username"] == value
    assert seen == [v for case in FIXTURE["texts"] + FIXTURE["names"][:2] for v in case["spellings"]]
    # Text with a space is never a handle for the probe either.
    assert client.post("/api/recon/handle-probe", json={"username": "Err 0ric"}).status_code == 400
