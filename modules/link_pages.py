"""
Link-in-bio pages a bio names.

A profile's bio often carries the address of a link-in-bio page (linktr.ee/name, name.carrd.co
and the like), and that page lists the holder's other accounts. The handle on that page is the
holder's choice and need not be the handle of the case, so the case's own profile sources run
does not find it. This reads such a page by its address, through the same readers
(modules/profiles/linkinbio.py), the same cache and the same waits after a 429.

Only the five services' own hosts are read: any other address is answered "not_asked" and
nothing is requested. One request per page, at most MAX_PAGES pages per call. The links on a
page are returned and never followed here.

When a service will not let this server read a page (blocked, rate limited, failed or a page
that proves nothing), the Internet Archive is asked for its newest copy of that one address:
one request to its capture list and one for the capture, through modules/profile_archive.py
and modules/archive_diff.py, which hold the limits and the pinned host. The copy is read by the
same reader. What it lists is what the page listed on the day of the capture, so it is returned
beside the live answer as `archive` and never changes the live `state`. No picture is taken
from a copy. A page the service says does not exist is not looked up.

Answer: {"pages": [{"url", "source", "site", "handle", "state", "profile"?, "note"?,
"retry_after"?, error fields?, "archive"?: {"timestamp", "url", "profile"}}]}, in the order
asked, one row per distinct page.
"""

from urllib.parse import urlsplit

import httpx

from core.logging import get_logger
from modules import archive_diff, profile_archive
from modules.profiles import linkinbio, run_profiles
from modules.profiles.base import safe_link

log = get_logger(__name__)

MAX_PAGES = 4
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


async def archived_copy(src, handle: str) -> dict | None:
    """{timestamp, url, profile} from the newest archived copy of a page, or None when there
    is no copy, it could not be fetched, or it does not read as this handle's page."""
    address = page_address(src, handle)
    index = await profile_archive.run_profile_archive(address)
    if index.get("state") != "ok" or not index.get("snapshots"):
        return None
    asked = archive_diff.stamp(index["snapshots"][-1]["timestamp"])
    if not asked:
        return None
    async with httpx.AsyncClient(timeout=archive_diff.TIMEOUT, transport=archive_diff._transport()) as client:
        capture = await archive_diff._fetch(client, address, asked)
    if capture["state"] != "ok":
        return None
    result = src.parse(capture["body"].decode("utf-8", "replace"), handle)
    if result.state != "found" or not result.profile:
        return None
    profile = dict(result.profile)
    for key in ("_avatar",):
        if key in profile:
            profile[key] = ""            # a picture address in an old copy is not fetched or shown
    when = capture["timestamp"]
    return {"timestamp": profile_archive.iso(when), "url": profile_archive.snapshot_url(when, address), "profile": profile}


async def run_link_pages(urls: list[str]) -> dict:
    pages, seen = [], set()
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
        answer = await run_profiles(handle, only=(src.ID,))
        entry = answer["sources"][src.ID]
        row.update({k: v for k, v in entry.items() if k != "site"})
        if answer["profiles"]:
            row["profile"] = answer["profiles"][0]
        elif row.get("state") in ARCHIVE_WHEN:
            try:
                copy = await archived_copy(src, handle)
            except Exception as e:  # noqa: BLE001 - the archive is extra: the live answer stands without it
                log.info("link page archive", extra={"state": "failed", "error_type": type(e).__name__})
                copy = None
            if copy:
                row["archive"] = copy
        pages.append(row)
    return {"pages": pages}
