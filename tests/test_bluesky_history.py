"""Bluesky handle history (modules/bluesky_history.py, POST /api/recon/bluesky-history).
No network: both hosts are answered by a mock transport and the DNS question is replaced."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from core import pinned
from main import app
from middleware.rate_limit import match_limit
from modules import bluesky_history as bh

c = TestClient(app)
FIX = Path(__file__).parent / "fixtures" / "bluesky"
DID = "did:plc:abcdefghijklmnopqrstuvwx"
LOG = (FIX / "plc_audit.json").read_text(encoding="utf-8")
UNRESOLVED = (400, json.dumps({"error": "InvalidRequest", "message": "Unable to resolve handle"}))


@pytest.fixture
def world(monkeypatch):
    """world(resolve, log, txt) sets what each of the three answers; `calls` records what was asked."""
    calls = []
    state = {"resolve": (200, json.dumps({"did": DID})), "log": (200, LOG), "txt": ""}

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.headers["host"]
        calls.append((host, request.url.path, dict(request.url.params)))
        answer = state["resolve"] if host == "public.api.bsky.app" else state["log"]
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer[0], text=answer[1], headers={"content-type": "application/json"})

    async def public(host, port=443):
        assert host in ("public.api.bsky.app", "plc.directory"), host        # no other host is ever looked up
        return ["203.0.113.40"]

    def txt(handle):
        calls.append(("dns", f"_atproto.{handle}", {}))
        return state["txt"]

    monkeypatch.setattr(pinned, "resolve_public", public)
    monkeypatch.setattr(bh, "_transport", lambda: httpx.MockTransport(handler))
    monkeypatch.setattr(bh, "_txt_did", txt)
    bh.clear_cache_for_tests()

    def set_(**kw):
        # each call starts again from the answers that work, then changes the ones named
        state.update({"resolve": (200, json.dumps({"did": DID})), "log": (200, LOG), "txt": ""})
        state.update(kw)
        bh.clear_cache_for_tests()
        calls.clear()
        return calls
    set_.calls = calls
    yield set_
    bh.clear_cache_for_tests()


def run(handle="sam.example.org"):
    return asyncio.run(bh.run_bluesky_history(handle))


def test_the_handles_an_account_has_gone_by_oldest_first(world):
    out = run("@Sam.Example.org")
    assert out["state"] == "ok" and out["handle"] == "sam.example.org" and out["did"] == DID
    assert out["handles"] == [
        {"handle": "samexample.bsky.social", "from": "2023-05-02", "until": "2024-01-15", "current": False},
        {"handle": "sam-draws.bsky.social", "from": "2024-01-15", "until": "2025-06-20", "current": False},
        {"handle": "sam.example.org", "from": "2025-06-20", "until": "", "current": True}]
    # a change the directory rejected is not a handle the account had
    assert "stolen.example.net" not in json.dumps(out)
    assert out["servers"] == ["bsky.social", "pds.sam.example.org"]
    # one request to Bluesky's resolver, one to the directory, and the person's own domain is never asked
    assert [(h, p) for h, p, _q in world.calls] == [("public.api.bsky.app", "/xrpc/com.atproto.identity.resolveHandle"), ("plc.directory", f"/{DID}/log/audit")]
    assert world.calls[0][2] == {"handle": "sam.example.org"}
    run("sam.example.org")
    assert len(world.calls) == 2                                        # the second answer came from the cache


def test_a_handle_bluesky_cannot_resolve_is_asked_of_dns_once(world):
    calls = world(resolve=UNRESOLVED, txt=DID)
    out = run()
    assert out["state"] == "ok" and len(out["handles"]) == 3
    assert [c_[0] for c_ in calls] == ["public.api.bsky.app", "dns", "plc.directory"] and calls[1][1] == "_atproto.sam.example.org"
    world(resolve=UNRESOLVED, txt="")
    assert run() == {"handle": "sam.example.org", "state": "not_found"}
    # a DNS lookup that failed is unknown, never "no such account"
    world(resolve=UNRESOLVED, txt=None)
    assert run()["state"] == "failed"
    world(resolve=(503, ""), txt="")
    assert run()["state"] == "failed"


def test_states_that_are_not_a_log(world):
    world(resolve=(200, json.dumps({"did": "did:web:sam.example.org"})))
    assert run() == {"handle": "sam.example.org", "state": "no_log", "did": "did:web:sam.example.org"}
    world(log=(404, json.dumps({"message": "DID not registered"})))
    assert run()["state"] == "no_log"
    world(resolve=(429, ""))
    assert run()["state"] == "rate_limited" and run()["error_code"] == "rate_limited"
    world(log=(429, ""))
    assert run()["state"] == "rate_limited"
    for body in ("{}", "[]", "not json", json.dumps([{"operation": {"type": "plc_tombstone"}, "createdAt": "2024-01-01T00:00:00Z"}]), json.dumps([1, "x", None])):
        world(log=(200, body))
        out = run()
        assert out["state"] == "failed" and out["error_code"] == "bad_response" and "handles" not in out
    world(log=(500, ""))
    assert run()["state"] == "failed"
    world(resolve=httpx.ConnectError("refused"))
    out = run()
    assert out["state"] == "failed" and "refused" not in json.dumps(out)
    world(resolve=(200, json.dumps({"did": "did:plc:NOT-A-DID"})), txt="")
    assert run()["state"] == "failed"                                   # an answer that is not a DID proves nothing


def test_only_a_handle_is_looked_up(world):
    for bad in ("", "sam", "sam example.org", "https://sam.example.org/x", "sam@example.org", "a" * 300 + ".org", "-sam.example.org", "sam..org", "127.0.0.1", "onlyfans.com", None, 7):
        out = run(bad)
        assert out["state"] == "refused" and out["reason"] == "not_a_handle", bad
    assert world.calls == []


def test_the_legacy_first_operation_and_odd_entries_are_read(world):
    log = [{"operation": {"type": "create", "handle": "samexample.bsky.social", "service": "https://bsky.social"}, "nullified": False, "createdAt": "2023-01-02T03:04:05.000Z"},
           {"operation": {"type": "plc_operation", "alsoKnownAs": ["at://samexample.bsky.social", "https://not-a-handle.example/x", 7, "at://UPPER.Example.ORG"],
                          "services": {"atproto_pds": {"endpoint": "http://plain.example.org"}}}, "nullified": False, "createdAt": "2023-02-02T03:04:05Z"},
           {"operation": {"type": "plc_operation", "alsoKnownAs": ["at://upper.example.org"]}, "createdAt": "yesterday"}, "junk"]
    world(log=(200, json.dumps(log)))
    out = run()
    assert [(h["handle"], h["from"], h["until"], h["current"]) for h in out["handles"]] == [
        ("samexample.bsky.social", "2023-01-02", "", True), ("upper.example.org", "2023-02-02", "", True)]
    assert out["servers"] == ["bsky.social"]                            # only an https server is listed


def test_endpoint_and_limit(world):
    r = c.post("/api/recon/bluesky-history", json={"handle": "sam.example.org"})
    assert r.status_code == 200 and r.json()["state"] == "ok" and len(r.json()["handles"]) == 3
    assert c.post("/api/recon/bluesky-history", json={"handle": ""}).status_code == 422
    assert c.post("/api/recon/bluesky-history", json={"handle": "x" * 300}).status_code == 422
    assert c.post("/api/recon/bluesky-history", json={"handle": "not a handle"}).json()["state"] == "refused"
    assert match_limit("/api/recon/bluesky-history")[1:] == (10, 60)
