"""
Link-in-bio pages a bio names.

A profile's bio often carries the address of a link-in-bio page (linktr.ee/name, name.carrd.co
and the like), and that page lists the holder's other accounts. The handle on that page is the
holder's choice and need not be the handle of the case, so the case's own profile sources run
does not find it. This reads such a page by its address, through the same readers
(modules/profiles/linkinbio.py), the same cache and the same waits after a 429.

Only the link-in-bio services' own hosts are read: any other address is answered "not_asked" and
nothing is requested. At most MAX_PAGES pages per call, read side by side: one request to the
service for each, and up to three to a link shortener (modules/short_links.py). The links on a
page are returned and never followed here. The whole call ends within DEADLINE: an archived copy
that is not in by then is left out, and the live answers stand.

When a service will not let this server read a page (blocked, rate limited, failed or a page
that proves nothing), the Internet Archive is asked for its newest copy of that one address:
one request to its capture list and one for the capture, through modules/profile_archive.py
and modules/archive_diff.py, which hold the limits and the pinned host. The copy is read by the
same reader. What it lists is what the page listed on the day of the capture, so it is returned
beside the live answer as `archive` and never changes the live `state`. No picture is taken
from a copy. A page the service says does not exist is not looked up.

When the archive holds more than one copy, its oldest is read too (one more request) and what
that copy listed and the newest does not is returned as `archive.earlier`: links a holder has
taken off the page since. Both copies are read by the same reader, so this compares what the
two list, not their markup.

Answer: {"pages": [{"url", "source", "site", "handle", "state", "profile"?, "note"?,
"retry_after"?, error fields?, "archive"?: {"timestamp", "url", "profile",
"earlier"?: {"timestamp", "url", "links", "accounts"}}}]}, in the order
asked, one row per distinct page.
"""

import asyncio
from urllib.parse import urlsplit

import httpx

from core.logging import get_logger
from modules import archive_diff, profile_archive
from modules.profiles import base, linkinbio, run_profiles
from modules.profiles.base import safe_link

log = get_logger(__name__)

MAX_PAGES = 4
DEADLINE = 45.0               # seconds for the whole call, archived copies included
ARCHIVE_AT_ONCE = 2           # archive lookups in flight for one call
ARCHIVE_WHEN = ("blocked", "rate_limited", "failed", "unknown")


def page_of(url) -> tuple[object, str] | None:
    """(source, handle) for the address of a link-in-bio page, or None for any other address."""
    address = safe_link(url)
    if not address:
        return None
    parts = urlsplit(address)
    host = (parts.hostname or "").lower().removeprefix("www.")
    segments = [s for s in parts.path.split("/") if s]
    for src in linkinbio.SOURCES:
        if getattr(src, "subdomain", False):
            if host.endswith("." + src.HOST) and not segments:
                handle = host[: -len(src.HOST) - 1]
            else:
                continue
        elif host == src.HOST and len(segments) == 1:
            handle = segments[0].lstrip("@")
        else:
            continue
        handle = handle.lower()
        return (src, handle) if src.HANDLE_RE.fullmatch(handle) else None
    return None


def page_address(src, handle: str) -> str:
    return src.address(handle) if hasattr(src, "address") else f"https://{src.HOST}/{handle}"


async def _read_copy(client, src, handle: str, address: str, timestamp: str) -> tuple[str, dict] | None:
    """(capture time, profile) for one archived copy that reads as this handle's page."""
    asked = archive_diff.stamp(timestamp)
    if not asked:
        return None
    capture = await archive_diff._fetch(client, address, asked)
    if capture["state"] != "ok":
        return None
    result = src.parse(capture["body"].decode("utf-8", "replace"), handle)
    if result.state != "found" or not result.profile:
        return None
    profile = dict(result.profile)
    if "_avatar" in profile:
        profile["_avatar"] = ""          # a picture address in an old copy is not fetched or shown
    return capture["timestamp"], profile


def _gone(older: dict, newer: dict) -> tuple[list[str], list[dict]]:
    """(links, accounts) the older copy listed and the newer one does not."""
    kept = {u.lower() for u in [*newer["links"], *(a["url"] for a in newer["accounts"])]}
    accounts = [a for a in older["accounts"] if a["url"].lower() not in kept]
    named = {a["url"].lower() for a in accounts}
    return [u for u in older["links"] if u.lower() not in kept and u.lower() not in named], accounts


async def archived_copy(src, handle: str) -> dict | None:
    """{timestamp, url, profile, earlier?} from the archived copies of a page, or None when
    there is no copy, it could not be fetched, or it does not read as this handle's page."""
    address = page_address(src, handle)
    index = await profile_archive.run_profile_archive(address)
    if index.get("state") != "ok" or not index.get("snapshots"):
        return None
    shots = index["snapshots"]
    async with httpx.AsyncClient(timeout=archive_diff.TIMEOUT, transport=archive_diff._transport()) as client:
        newest = await _read_copy(client, src, handle, address, shots[-1]["timestamp"])
        if not newest:
            return None
        oldest = await _read_copy(client, src, handle, address, shots[0]["timestamp"]) if len(shots) > 1 else None
        when, profile = newest
        # Compared as the two copies wrote their links, before a short address is replaced below.
        links, accounts = _gone(oldest[1], profile) if oldest and oldest[0] != when else ([], [])
        profile = (await linkinbio.expanded(client, base.Result("found", profile))).profile     # short addresses on the copy: the shortener alone is asked
    out = {"timestamp": profile_archive.iso(when), "url": profile_archive.snapshot_url(when, address), "profile": profile}
    if links or accounts:
        out["earlier"] = {"timestamp": profile_archive.iso(oldest[0]), "url": profile_archive.snapshot_url(oldest[0], address),
                          "links": links, "accounts": accounts}
    return out


async def run_link_pages(urls: list[str]) -> dict:
    pages, seen, jobs = [], set(), []
    ends = asyncio.get_running_loop().time() + DEADLINE
    archive = asyncio.Semaphore(ARCHIVE_AT_ONCE)

    async def copy_of(src, handle: str) -> dict | None:
        async with archive:
            return await archived_copy(src, handle)

    async def read(src, handle: str, row: dict) -> None:
        answer = await run_profiles(handle, only=(src.ID,))
        entry = answer["sources"][src.ID]
        row.update({k: v for k, v in entry.items() if k != "site"})
        if answer["profiles"]:
            row["profile"] = answer["profiles"][0]
        elif row.get("state") in ARCHIVE_WHEN:
            try:
                copy = await asyncio.wait_for(copy_of(src, handle), max(0.0, ends - asyncio.get_running_loop().time()))
            except Exception as e:  # noqa: BLE001 - the archive is extra: the live answer stands without it
                log.info("link page archive", extra={"state": "failed", "error_type": type(e).__name__})
                copy = None
            if copy:
                row["archive"] = copy

    for url in urls:
        hit = page_of(url)
        if hit is None:
            pages.append({"url": safe_link(url), "source": "", "site": "", "handle": "", "state": "not_asked"})
            continue
        src, handle = hit
        if (src.ID, handle) in seen:
            continue
        seen.add((src.ID, handle))
        row = {"url": page_address(src, handle), "source": src.ID, "site": src.SITE, "handle": handle}
        if len(seen) > MAX_PAGES:
            pages.append({**row, "state": "not_asked"})
            continue
        pages.append(row)
        jobs.append(read(src, handle, row))
    await asyncio.gather(*jobs)
    return {"pages": pages}
