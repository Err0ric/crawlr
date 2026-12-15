"""A Sherlock run that never reached most of its sites is a failed source, not "0 accounts".

Sherlock's CSV says how each site answered: Claimed, Available, Illegal, Unknown (not reached)
or WAF (a bot check in the way). The subprocess is replaced, so nothing leaves the process."""

import asyncio
import csv
import io
import json
from pathlib import Path

from modules import sherlock as sh


def fake_sherlock(monkeypatch, answer):
    """answer(index, site name) -> the "exists" value Sherlock writes for that site."""
    class Proc:
        returncode = 0

        async def communicate(self):
            return b"", b""

    async def fake_exec(*argv, cwd=None, **kw):
        assert "--print-all" in argv and "--print-found" not in argv
        spelling = argv[-1]
        sites = json.loads(Path(argv[argv.index("--json") + 1]).read_text(encoding="utf-8"))
        names = [n for n, entry in sites.items() if isinstance(entry, dict)]
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["username", "name", "url_main", "url_user", "exists", "http_status", "response_time_s"])
        for i, name in enumerate(names):
            w.writerow([spelling, name, "", sites[name]["url"].replace("{}", spelling), answer(i, name), "200", "0.5"])
        Path(cwd, f"{spelling}.csv").write_text(out.getvalue())
        return Proc()

    monkeypatch.setattr(sh.asyncio, "create_subprocess_exec", fake_exec)


def run(username="samexample"):
    return asyncio.run(sh._run_sherlock_impl(username))


def test_a_run_that_reached_nothing_is_a_failure(monkeypatch):
    fake_sherlock(monkeypatch, lambda i, name: "Unknown")
    out = run()
    assert out["error_code"] == "unreachable" and out["total"] == 0 and out["results"] == []
    assert out["unreached_percent"] == 100.0 and out["sites_checked"] > 100
    assert "100% of its sites" in out["error"] and "says nothing about this handle" in out["error"] and "samexample" not in out["error"]


def test_a_blocked_site_counts_as_not_reached_and_the_few_rows_found_go_with_the_run(monkeypatch):
    fake_sherlock(monkeypatch, lambda i, name: "Claimed" if name == "GitHub" else "WAF" if i % 3 else "Unknown")
    out = run()
    assert out["error_code"] == "unreachable" and out["results"] == [] and out["unreached_percent"] > 99


def test_half_is_the_line(monkeypatch):
    fake_sherlock(monkeypatch, lambda i, name: "Unknown" if i % 2 == 0 else "Available")
    assert run()["error_code"] == "unreachable"
    fake_sherlock(monkeypatch, lambda i, name: "Unknown" if i % 3 == 0 else "Available")
    out = run()
    assert "error" not in out and 33 <= out["unreached_percent"] <= 34 and out["total"] == 0


def test_a_run_that_missed_some_sites_answers_and_says_how_many(monkeypatch):
    fake_sherlock(monkeypatch, lambda i, name: "Claimed" if name == "GitHub" else "Unknown" if i % 10 == 0 else "Available")
    out = run()
    assert "error" not in out and [r["site"] for r in out["results"]] == ["GitHub"]
    assert 9 <= out["unreached_percent"] <= 11 and out["sites_checked"] > 100


def test_a_clean_run_with_nothing_found_is_still_nothing_found(monkeypatch):
    fake_sherlock(monkeypatch, lambda i, name: "Illegal" if i % 50 == 0 else "Available")
    out = run()
    assert "error" not in out and "unreached_percent" not in out and out["total"] == 0 and out["sites_checked"] > 100


def test_the_second_lower_case_run_is_too_small_to_fail_the_source(monkeypatch):
    # Typed with a capital: the sweep answers, then the lower-case run for the few listed sites
    # reaches none of them. The sweep's answer stands.
    def answer(i, name):
        return "Available"
    calls = []

    class Proc:
        returncode = 0

        async def communicate(self):
            return b"", b""

    async def fake_exec(*argv, cwd=None, **kw):
        spelling = argv[-1]
        calls.append(spelling)
        sites = json.loads(Path(argv[argv.index("--json") + 1]).read_text(encoding="utf-8"))
        names = [n for n, entry in sites.items() if isinstance(entry, dict)]
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["username", "name", "url_main", "url_user", "exists", "http_status", "response_time_s"])
        for name in names:
            w.writerow([spelling, name, "", "", "Unknown" if spelling == "samexample" else "Available", "200", "0.5"])
        Path(cwd, f"{spelling}.csv").write_text(out.getvalue())
        return Proc()

    monkeypatch.setattr(sh.asyncio, "create_subprocess_exec", fake_exec)
    out = run("SamExample")
    assert calls == ["SamExample", "samexample"] and "error" not in out and "unreached_percent" not in out
