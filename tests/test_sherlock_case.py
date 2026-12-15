"""Letter case in a Sherlock run. The sweep asks every site with the handle as typed; the few
sites that only have lower-case names are asked once more with the lower-case spelling.
The subprocess is replaced, so nothing leaves the process."""

import asyncio
import csv
import io
import json
from pathlib import Path

import pytest

from modules import sherlock as sh


def fake_sherlock(monkeypatch, claims, fail_on=None):
    """claims: {spelling: [site names it is "Claimed" on]}. Returns the list of runs made:
    (spelling, site names in the site file, argv)."""
    runs = []

    class Proc:
        returncode = 0

        async def communicate(self):
            return b"", b""

    async def fake_exec(*argv, cwd=None, **kw):
        spelling = argv[-1]
        sites = json.loads(Path(argv[argv.index("--json") + 1]).read_text(encoding="utf-8"))
        sites = {name: entry for name, entry in sites.items() if isinstance(entry, dict)}  # not the "$schema" line
        runs.append((spelling, sorted(sites), list(argv)))
        if fail_on == spelling:
            raise FileNotFoundError("sherlock")
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["username", "name", "url_main", "url_user", "exists", "http_status", "response_time_s"])
        for name in sites:
            claimed = name in claims.get(spelling, [])
            w.writerow([spelling, name, "", sites[name]["url"].replace("{}", spelling), "Claimed" if claimed else "Available", "200", "0.5"])
        Path(cwd, f"{spelling}.csv").write_text(out.getvalue())
        return Proc()

    monkeypatch.setattr(sh.asyncio, "create_subprocess_exec", fake_exec)
    return runs


def run(username):
    return asyncio.run(sh._run_sherlock_impl(username))


def sites_of(out):
    return {r["site"]: r for r in out["results"]}


def test_the_listed_sites_are_in_the_installed_data_and_are_ordinary_sites():
    names = {n.strip().lower() for n in sh.site_data(False)}
    assert sh.LOWER_CASE_SITES and sh.LOWER_CASE_SITES <= names
    assert not sh.LOWER_CASE_SITES & sh.NSFW_SITES


def test_a_handle_with_a_capital_gets_one_short_lower_case_run(monkeypatch):
    runs = fake_sherlock(monkeypatch, {"JDoe": ["GitHub", "OpenStreetMap"], "jdoe": ["Docker Hub", "GitHub"]})
    out = run("JDoe")
    assert [r[0] for r in runs] == ["JDoe", "jdoe"]
    # The sweep is the whole ordinary list, with the handle as typed. The second run holds
    # the lower-case-only sites and nothing else.
    assert len(runs[0][1]) > 100 and runs[1][1] == ["Docker Hub"]
    assert runs[1][2][-2:] == ["--", "jdoe"] and "--nsfw" not in runs[1][2]
    found = sites_of(out)
    assert set(found) == {"GitHub", "OpenStreetMap", "Docker Hub"}
    assert found["Docker Hub"]["searched_as"] == "jdoe" and found["Docker Hub"]["url"] == "https://hub.docker.com/u/jdoe/"
    # Rows from the sweep are for the handle as typed and say nothing more.
    assert "searched_as" not in found["GitHub"] and "searched_as" not in found["OpenStreetMap"]
    assert out["total"] == 3 and out["username"] == "JDoe" and "error" not in out


def test_a_lower_case_handle_is_one_run(monkeypatch):
    runs = fake_sherlock(monkeypatch, {"jdoe": ["Docker Hub", "GitHub"]})
    out = run("jdoe")
    assert [r[0] for r in runs] == ["jdoe"]
    assert set(sites_of(out)) == {"Docker Hub", "GitHub"} and "searched_as" not in sites_of(out)["Docker Hub"]


@pytest.mark.parametrize("handle", ["12345", "j.doe_1-x"])
def test_a_handle_with_no_capital_to_lower_is_one_run(monkeypatch, handle):
    runs = fake_sherlock(monkeypatch, {})
    run(handle)
    assert len(runs) == 1


def test_a_site_the_sweep_already_found_is_not_asked_again(monkeypatch):
    runs = fake_sherlock(monkeypatch, {"JDoe": ["Docker Hub"], "jdoe": ["Docker Hub"]})
    out = run("JDoe")
    assert [r[0] for r in runs] == ["JDoe"]
    assert out["total"] == 1 and "searched_as" not in out["results"][0]


def test_nothing_is_added_when_the_lower_case_spelling_is_not_there_either(monkeypatch):
    runs = fake_sherlock(monkeypatch, {"JDoe": ["GitHub"]})
    out = run("JDoe")
    assert len(runs) == 2 and set(sites_of(out)) == {"GitHub"}


def test_a_failed_second_run_leaves_the_sweep_as_it_is(monkeypatch):
    runs = fake_sherlock(monkeypatch, {"JDoe": ["GitHub"], "jdoe": ["Docker Hub"]}, fail_on="jdoe")
    out = run("JDoe")
    assert len(runs) == 2
    assert set(sites_of(out)) == {"GitHub"} and "error" not in out and "error_code" not in out


def test_a_failed_sweep_is_a_failed_source_and_makes_no_second_run(monkeypatch):
    runs = fake_sherlock(monkeypatch, {}, fail_on="JDoe")
    out = run("JDoe")
    assert len(runs) == 1
    assert out["error_code"] == "not_installed" and out["results"] == [] and out["total"] == 0


def test_the_second_run_only_reports_the_sites_it_was_for(monkeypatch):
    """Whatever the tool prints, a row from the lower-case run is kept only for a listed site."""
    runs = fake_sherlock(monkeypatch, {"JDoe": [], "jdoe": ["Docker Hub"]})
    real = sh._sweep

    async def chatty(username, nsfw, sites, timeout, tally=None):
        rows, err = await real(username, nsfw, sites, timeout, tally)
        if sites is not None:
            rows.append({"site": "GitHub", "url": "https://github.com/jdoe", "response_time": 0.1, "confidence": "major_platform"})
        return rows, err

    monkeypatch.setattr(sh, "_sweep", chatty)
    assert set(sites_of(run("JDoe"))) == {"Docker Hub"}
    assert len(runs) == 2


def test_lower_case_sites_helper():
    assert sh.lower_case_sites("jdoe", set()) == {}
    assert list(sh.lower_case_sites("JDoe", set())) == ["Docker Hub"]
    assert sh.lower_case_sites("JDoe", {"docker hub"}) == {}
