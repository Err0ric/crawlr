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

Answer: {"pages": [{"url", "source", "site", "handle", "state", "profile"?, "note"?,
"retry_after"?, error fields?}]}, in the order asked, one row per distinct page.
"""

from urllib.parse import urlsplit

from modules.profiles import linkinbio, run_profiles
from modules.profiles.base import safe_link

MAX_PAGES = 4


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
        pages.append(row)
    return {"pages": pages}
