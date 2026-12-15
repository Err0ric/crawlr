import asyncio
import csv
import io
import glob
import json
import tempfile
import os

from core import adult_guard, adult_sites
from core.errors import error_fields
from core.subprocess_guard import tool_slot, ToolBusy, busy_result, log_result, log_process

# Sites known to return 200 for any username (false positives)
FALSE_POSITIVE_SITES = {
    "roblox", "chess", "chess.com", "nitrotype", "runescape",
    "scratch", "wikipedia", "geocaching", "periscope",
    "livejournal", "hudsonrock", "envato", "freelancer",
    "disqus", "trakt", "vsco", "minds",
    # Adult sites (only reached with the opt-in). RocketTube answered 404 and was still
    # reported as claimed for every handle tried on 2026-11-14.
    "rockettube",
}

# Well-known platforms. Being on this list says the SITE matters to an investigator, not that
# the hit is verified: several of these (Facebook, PayPal, Instagram) answer 200 for any name.
# The UI only calls an account "confirmed" when a profile signal backs it up.
MAJOR_PLATFORMS = {
    "github", "reddit", "steam", "tiktok", "linkedin", "twitter",
    "x", "instagram", "facebook", "youtube", "twitch", "pinterest",
    "snapchat", "telegram", "discord", "spotify", "soundcloud",
    "medium", "deviantart", "flickr", "vimeo", "tumblr",
    "substack", "patreon", "cashapp", "venmo", "paypal",
    "keybase", "mastodon", "bluesky", "kick", "rumble", "threads",
}

URL_FALLBACKS = {
    "bluesky": "https://bsky.app/profile/{username}",
    "kick": "https://kick.com/{username}",
    "rumble": "https://rumble.com/user/{username}",
    "threads": "https://www.threads.net/@{username}",
    "mastodon.social": "https://mastodon.social/@{username}",
    "hackerone": "https://hackerone.com/{username}",
    "huggingface": "https://huggingface.co/{username}",
    "hugging face": "https://huggingface.co/{username}",
    "itch.io": "https://{username}.itch.io",
    "odysee": "https://odysee.com/@{username}",
    "trovo": "https://trovo.live/{username}",
    "virustotal": "https://www.virustotal.com/gui/user/{username}",
    "buymeacoffee": "https://buymeacoffee.com/{username}",
    "codecademy": "https://www.codecademy.com/profiles/{username}",
    "coderwall": "https://coderwall.com/{username}",
    "crowdin": "https://crowdin.com/profile/{username}",
    "dev.to": "https://dev.to/{username}",
    "devto": "https://dev.to/{username}",
    "f3.cool": "https://f3.cool/{username}",
    "gitee": "https://gitee.com/{username}",
    "hackthebox": "https://app.hackthebox.com/users/{username}",
    "icq": "https://icq.im/{username}",
    "linktree": "https://linktr.ee/{username}",
    "monkeytype": "https://monkeytype.com/profile/{username}",
    "npm": "https://www.npmjs.com/~{username}",
    "pypi": "https://pypi.org/user/{username}",
    "replit": "https://replit.com/@{username}",
    "slides": "https://slides.com/{username}",
    "slideshare": "https://www.slideshare.net/{username}",
    "smule": "https://www.smule.com/{username}",
    "tryhackme": "https://tryhackme.com/p/{username}",
    "unity": "https://discussions.unity.com/u/{username}",
    "unsplash": "https://unsplash.com/@{username}",
    "wattpad": "https://www.wattpad.com/user/{username}",
}


SORT_ORDER = {"major_platform": 0, "normal": 1, "false_positive": 2}

# Sites whose account names are lower case only, so a handle typed with a capital is answered
# "not found" although the account exists. Almost every site ignores case, and a few keep it
# (OpenStreetMap, VirusTotal), so the sweep runs once with the handle as typed. For the sites
# listed here, and only when the handle has a capital, one more short run asks the lower-case
# spelling; a row it finds says which spelling was asked (`searched_as`).
# Evidence, 2026-12-14, two runs per spelling with a stable resolver: Docker Hub reported the
# account for the lower-case spelling only. Add a site only on evidence like that.
LOWER_CASE_SITES = frozenset({"docker hub"})
LOWER_CASE_TIMEOUT = 30


# --------------------------------------------------------------------------------------
# Adult and dating sites, and the site file Sherlock is given.
#
# Left alone, Sherlock downloads its site list at run time and skips only the entries it marks
# isNSFW. That leaves two gaps: the list that is queried is not the installed one the filter
# was built from, and unflagged adult sites (RoyalCams, datingRU) are queried on every run.
# So CrawlR hands Sherlock a site file of its own, written from the installed data:
#
#   the ordinary run   every site core.adult_sites lists is left out of the file
#   the adult pass     only the sites core.adult_sites lists, plus --nsfw so Sherlock keeps
#                      its flagged ones. It is its own run, made after the ordinary sources
#                      (core.adult_guard.gate): the two are never mixed, so no site is asked twice
#
# The price: site definitions change only when the sherlock-project package is upgraded.
# --------------------------------------------------------------------------------------
def _sherlock_data_path() -> str:
    return adult_sites.SHERLOCK_DATA


def _installed_sites(path: str | None = None) -> dict:
    try:
        with open(path or _sherlock_data_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _entry_is_adult(name: str, entry) -> bool:
    if not isinstance(entry, dict):
        return False
    return bool(entry.get("isNSFW")) or any(adult_sites.is_adult_site(name, str(entry.get(k) or "")) for k in ("url", "urlMain", "urlProbe"))


def load_nsfw_sites(path: str | None = None) -> tuple[frozenset, frozenset]:
    """(site names in lowercase, hosts) of every site in Sherlock's installed data that is an
    adult or dating site: flagged isNSFW, or on CrawlR's own list."""
    names, hosts = set(), set()
    for name, entry in _installed_sites(path).items():
        if _entry_is_adult(name, entry):
            names.add(name.strip().lower())
            hosts.update(h for h in (adult_sites.host_of(str(entry.get(k) or "")) for k in ("url", "urlMain")) if h)
    return frozenset(names), frozenset(hosts)


NSFW_SITES, NSFW_HOSTS = load_nsfw_sites()


def is_adult_site(site: str, url: str = "") -> bool:
    """Is this row from an adult or dating site? Decided by core.adult_sites, by name or by the
    host of the row's URL, not only by Sherlock's own flag."""
    return (site or "").strip().lower() in NSFW_SITES or adult_sites.is_adult_site(site, url)


def site_data(nsfw: bool = False, path: str | None = None) -> dict:
    """The site list Sherlock is run against. The ordinary run holds no adult or dating site;
    the adult pass (nsfw exactly True) holds nothing else."""
    data = _installed_sites(path)
    adult_pass = nsfw is True
    return {name: entry for name, entry in data.items() if _entry_is_adult(name, entry) == adult_pass}


def write_site_file(directory: str, nsfw: bool = False, sites: dict | None = None) -> str:
    """Write the site list for one run into `directory` and return its path. `sites` is a
    part of site_data(nsfw) for a run that asks only some of them."""
    path = os.path.join(directory, "crawlr_sites.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(site_data(nsfw) if sites is None else sites, fh)
    return path


def lower_case_sites(username: str, found: set[str]) -> dict:
    """The ordinary sites to ask again with the handle in lower case: the ones that only have
    lower-case names, when the handle was typed with a capital and the sweep did not find it there."""
    if username == username.lower():
        return {}
    return {name: entry for name, entry in site_data(False).items()
            if name.strip().lower() in LOWER_CASE_SITES and name.strip().lower() not in found}


def build_command(username: str, nsfw: bool = False, site_file: str = "") -> list[str]:
    # --print-all writes every site's answer to the CSV, not only the accounts found, so a run
    # can be told from one that reached nothing (see _tally).
    cmd = ["sherlock", "--csv", "--timeout", "15", "--no-color", "--print-all"]
    if site_file:
        cmd.extend(["--json", site_file])
    if nsfw:
        cmd.append("--nsfw")
    # "--" ends option parsing, so a value like "--proxy" can never be read as a flag.
    cmd.extend(["--", username])
    return cmd


def _classify_site(site_name: str) -> str:
    """Return 'false_positive', 'major_platform', or 'normal'."""
    name_lower = site_name.lower().strip()
    if any(fp in name_lower for fp in FALSE_POSITIVE_SITES):
        return "false_positive"
    if name_lower in MAJOR_PLATFORMS or any(name_lower.startswith(hc + " ") or name_lower.startswith(hc + ".") for hc in MAJOR_PLATFORMS):
        return "major_platform"
    return "normal"


async def _run_sherlock_impl(username: str, nsfw: bool = False, adult_only: bool = False, timeout: int = 300) -> dict:
    nsfw, adult_only = nsfw is True, adult_only is True
    off = {"username": username, "results": [], "total": 0, "possible": 0, "nsfw": False, "adult_checked": 0}
    if nsfw != adult_only:
        # Adult and dating sites are only ever their own pass. Mixing them into an ordinary run
        # would ask them before any profile has been read.
        return {**off, **error_fields(code="adult_pass", message=adult_guard.PASS_MESSAGE)}
    # What every answer says about the adult mode, failures included.
    mode = {"nsfw": nsfw, "adult_checked": len(NSFW_SITES) if nsfw else 0}
    if nsfw:
        refused = adult_guard.gate(username)
        if refused:
            # The router answers before this point. This is the second lock on the door.
            return {**off, **adult_guard.gate_fields(refused)}
    if not site_data(nsfw):
        # Without the installed site list there is no way to know what would be queried.
        return {"username": username, "results": [], "total": 0, "possible": 0, **mode, **error_fields(code="not_installed")}
    failed = {"username": username, "results": [], "total": 0, "possible": 0, **mode}
    tally: dict = {}
    results, error = await _sweep(username, nsfw, None, timeout, tally)
    if error:
        return {**failed, **error}
    sites, missed = tally.get("sites", 0), tally.get("unreached", 0)
    percent = round(100 * missed / sites, 1) if sites else 0.0
    reach = {"sites_checked": sites, **({"unreached_percent": percent} if missed else {})} if sites else {}
    if sites >= UNREACHED_MIN_SITES and percent >= UNREACHED_FAILS:
        # Most sites were never reached. "0 accounts" from such a run would be a guess, and the
        # few rows it did find are dropped with it, as for a run that timed out.
        return {**failed, **reach, **unreached_failure(percent)}
    # One more short run for the sites that only have lower-case names. If it fails, the
    # sweep's answer stands as it is: those sites then say what they said for the typed spelling.
    again = {} if nsfw else lower_case_sites(username, {r["site"].strip().lower() for r in results})
    if again:
        lowered = username.lower()
        more, error = await _sweep(lowered, False, again, LOWER_CASE_TIMEOUT)
        if not error:
            results.extend({**r, "searched_as": lowered} for r in more if r["site"].strip().lower() in LOWER_CASE_SITES)

    # Sort: major platforms first, then the rest, then known false positives
    results.sort(key=lambda r: SORT_ORDER.get(r["confidence"], 1))
    possible = sum(1 for r in results if r["confidence"] != "false_positive")

    return {
        "username": username,
        "total": len(results),
        "possible": possible,
        "results": results,
        **reach,
        **mode,
    }


# Sherlock's answers that are neither "account" nor "no account": the site could not be reached
# (Unknown) or put a bot check in the way (WAF). "Illegal" is a handle the site's own rules
# rule out, which is an answer.
_NOT_REACHED = frozenset({"Unknown", "WAF"})
# From this share of sites up, the run says nothing about the handle: it is a failed source.
UNREACHED_FAILS = 50.0
# A run over a handful of sites (the lower-case second run) is too small to judge this way.
UNREACHED_MIN_SITES = 20


def unreached_failure(percent: float) -> dict:
    return error_fields(code="unreachable", message=f"Sherlock could not reach {percent:g}% of its sites. That says nothing about this handle. Try again in a few minutes.")


async def _sweep(username: str, nsfw: bool, sites: dict | None, timeout: int, tally: dict | None = None) -> tuple[list[dict], dict | None]:
    """One Sherlock process for one spelling of the handle: (rows, None), or ([], error fields).
    `sites` narrows the run to part of the site list. `tally`, when given, is filled with
    {"sites": rows in the report, "unreached": how many of them were not reached}."""
    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            proc = await asyncio.create_subprocess_exec(
                *build_command(username, nsfw, write_site_file(tmpdir, nsfw, sites)),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=tmpdir,
            )
        except FileNotFoundError:
            return [], error_fields(code="not_installed")
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return [], error_fields(code="timeout", message="Sherlock ran out of time. Partial results were discarded.")
        log_process("sherlock", proc.returncode, stderr)

        results = []
        # Read whatever CSV sherlock wrote rather than building a path from user input.
        for csv_path in sorted(glob.glob(os.path.join(tmpdir, "*.csv")))[:1]:
            with open(csv_path, newline="") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    if tally is not None:
                        tally["sites"] = tally.get("sites", 0) + 1
                        tally["unreached"] = tally.get("unreached", 0) + (row.get("exists") in _NOT_REACHED)
                    if row.get("exists") == "Claimed":
                        site = row.get("name", "")
                        url = row.get("url_user", "")
                        if not url:
                            fallback_key = site.lower().strip()
                            if fallback_key in URL_FALLBACKS:
                                url = URL_FALLBACKS[fallback_key].format(username=username)
                        adult = is_adult_site(site, url)
                        if adult != nsfw:
                            # The ordinary run reports no adult site and the adult pass
                            # reports nothing else, whatever the tool printed.
                            continue
                        confidence = _classify_site(site)
                        item = {
                            "site": site,
                            "url": url,
                            "response_time": round(float(row.get("response_time_s") or 0), 2),
                            "confidence": confidence,
                        }
                        if adult:
                            item["adult"] = True
                        results.append(item)
        return results, None


async def run_sherlock(username: str, nsfw: bool = False, adult_only: bool = False, timeout: int = 300) -> dict:
    """Guarded entry point: bounded by the global tool concurrency limit.

    `nsfw` with `adult_only` (both exactly True) is the adult pass: only the adult and dating
    sites, and only when core.adult_guard.gate allows it for this handle. Anything else is the
    ordinary run, which holds no such site."""
    try:
        async with tool_slot("sherlock"):
            return log_result("sherlock", await _run_sherlock_impl(username=username, nsfw=nsfw, adult_only=adult_only, timeout=timeout))
    except ToolBusy:
        return busy_result(username=username, results=[], nsfw=nsfw is True, adult_checked=0)
