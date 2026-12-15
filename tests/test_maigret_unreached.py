"""A Maigret run that never reached most of its sites is a failed source, not "0 accounts".

The lines are Maigret 0.6.7's own summary, recorded from a run in which the resolver refused
nearly every lookup. Nothing here runs Maigret or uses the network."""

import asyncio

import modules.maigret_mod as mm

START = "[-] Starting a search on top 509 sites from the Maigret database...\n"
DNS_DOWN = START + (
    '[!] Too many errors of type "Connecting failure (DNS)" (87.43%). Dns resolution failed for most sites\n'
    '[!] Too many errors of type "Connecting failure" (12.38%). Check your internet connection\n'
    "[*] Short text report:\nSearch by username samexample returned 0 accounts.\n")
SOME_DOWN = START + '[!] Too many errors of type "Connecting failure (DNS)" (26.9%). Dns resolution failed\n'
BLOCKED = START + '[!] Too many errors of type "Access denied" (71%). Try a proxy\n'
CLEAN = START + "[*] Short text report:\nSearch by username samexample returned 0 accounts.\n"


def test_reading_maigrets_own_summary():
    assert mm.unreached(CLEAN) is None and mm.unreached("") is None and mm.unreached(None) is None
    gap = mm.unreached(DNS_DOWN)
    assert gap == {"percent": 99.8, "dns": 87.4, "kinds": ["Connecting failure", "Connecting failure (DNS)"]}
    assert mm.unreached(SOME_DOWN)["percent"] == 26.9
    # The same line printed twice is counted once, and the total never passes 100.
    assert mm.unreached(DNS_DOWN + DNS_DOWN)["percent"] == 99.8
    assert mm.unreached(START + '[!] Too many errors of type "A" (90%).\n[!] Too many errors of type "B" (90%).\n')["percent"] == 100.0


def run_with(monkeypatch, stdout, report=None):
    async def one_pass(cmd, tmpdir, timeout):
        return report or {}, stdout, None
    monkeypatch.setattr(mm, "MAIGRET_AVAILABLE", True)
    monkeypatch.setattr(mm, "normal_db_file", lambda: "/tmp/db.json")
    monkeypatch.setattr(mm, "_run_pass", one_pass)
    return asyncio.run(mm._run_maigret_impl("samexample"))


def test_a_run_that_reached_almost_nothing_is_a_failure(monkeypatch):
    out = run_with(monkeypatch, DNS_DOWN)
    assert out["error_code"] == "dns" and out["total"] == 0 and out["results"] == []
    assert out["unreached_percent"] == 99.8 and out["sites_checked"] == 509
    assert "99.8% of its sites" in out["error"] and "name lookup failed" in out["error"] and "says nothing about this handle" in out["error"]
    assert "samexample" not in out["error"] and "samexample" not in out["error_detail"]


def test_sites_that_refused_are_a_failure_of_another_kind(monkeypatch):
    out = run_with(monkeypatch, BLOCKED)
    assert out["error_code"] == "unreachable" and "name lookup" not in out["error"] and out["unreached_percent"] == 71.0


def test_a_run_that_missed_some_sites_answers_and_says_how_many(monkeypatch):
    out = run_with(monkeypatch, SOME_DOWN)
    assert "error" not in out and out["unreached_percent"] == 26.9 and out["sites_checked"] == 509


def test_a_clean_run_with_nothing_found_is_still_nothing_found(monkeypatch):
    out = run_with(monkeypatch, CLEAN)
    assert "error" not in out and "unreached_percent" not in out and out["total"] == 0 and out["sites_checked"] == 509


def test_the_connection_count_is_in_the_command(monkeypatch):
    monkeypatch.setattr(mm, "CONNECTIONS", 30)
    cmd = mm._base_command("/tmp/x", "/tmp/db.json")
    assert cmd[cmd.index("-n") + 1] == "30"
    assert 1 <= mm.CONNECTIONS <= 100
