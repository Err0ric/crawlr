"""Link-in-bio pages: Linktree, Carrd, Beacons, bio.link and lnk.bio.

A link-in-bio page is where a person lists their other accounts, so a page under the handle
is a list of leads. Each service is a source of its own. What is read is the page a browser
would get, once, with CrawlR's own User-Agent and no redirect followed; there is no API.

  Linktree   GET https://linktr.ee/{handle}
             Recorded 2026-12-20 with curl: 200 with the page's data as JSON in the
             __NEXT_DATA__ script (props.pageProps: account.username, pageTitle, description,
             links[].url, socialLinks[].url, account.profilePictureUrl, account.createdAt in
             milliseconds), or 404 ("Linktree | Page Not Found"). The same request sent by
             httpx, which is what this app uses, was answered 403 with an empty body on that
             day. That is "blocked", and until Linktree answers this client it is what a
             Linktree row will usually say.
  Carrd      GET https://{handle}.carrd.co/
             Recorded 2026-12-20. 200 with a plain page whose links are anchors, or 404
             ("Page not found"). A Carrd site is any one-page site, not only a list of links.
  Beacons    GET https://beacons.ai/{handle}
  bio.link   GET https://bio.link/{handle}
             Recorded 2026-12-20 with httpx: 200 with a canonical link and og:url that are
             the page's own address, or 404. Beacons lists its links as anchors. The one
             bio.link page that was read had no link in its markup but share buttons, which
             are left out, so such a page is "unknown". curl was answered 403 by both.
  lnk.bio    GET https://lnk.bio/{handle}
             Recorded 2026-12-20: 403 with a challenge page to every client, for a page that
             exists and for one that does not. That is "blocked". Its layout could not be
             recorded.

For Beacons, bio.link and lnk.bio a page counts as found only when it names its own address
(a canonical link or og:url that ends in the handle) and carries at least one link out;
anything else that is not a 404 is "unknown". Who gets through depends on the service's edge,
so "blocked" from these services is ordinary and is never read as "not found".

A found row is a profile like any other: the links out are `links`, and the ones that are an
account on a known site are `accounts` with `proof: "listed"`. Links to the service itself and
to its own social accounts are left out, and base.safe_link drops adult and dating sites. An
account that exists under a handle is not shown to be the target's: the page's identity rules
decide that, as for every profile.
"""

import json
import re
from html import unescape
from urllib.parse import urlsplit

from . import base

_NEXT_DATA_RE = re.compile(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.S)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.S | re.I)
_OWN_ADDRESS_RE = re.compile(r'<(?:link[^>]+rel="canonical"[^>]+href|meta[^>]+property="og:url"[^>]+content)="([^"]{1,300})"', re.I)
_PLACEHOLDER_HOSTS = frozenset({"domain.tld", "example.com", "example.org"})
MAX_PAGE_LINKS = 40


def _outbound(links, own_hosts: tuple[str, ...], brand: str) -> tuple[list[str], list[dict]]:
    """(links out of the page, the ones that are an account on a known site)."""
    out, accounts, seen = [], [], set()
    for raw in links:
        address = base.safe_link(unescape(raw) if isinstance(raw, str) else raw)
        if not address or address.lower() in seen:
            continue
        seen.add(address.lower())
        host = (urlsplit(address).hostname or "").lower().removeprefix("www.")
        if host in own_hosts or host in _PLACEHOLDER_HOSTS:
            continue
        if any(own in urlsplit(address).query.lower() for own in own_hosts):
            continue                    # a share button: another site's address with this page in its query
        account = base.account_from_url(address, "listed")
        if account and str(account.get("handle") or "").lower().lstrip("@") == brand:
            continue                    # the service's own account, in the page's footer
        out.append(address)
        if account:
            accounts.append(account)
        if len(out) >= MAX_PAGE_LINKS:
            break
    return out, accounts


def _stop(reply: base.Reply) -> base.Result | None:
    """What a reply means when it is not a page to read."""
    s = reply.status
    if s in (404, 410):
        return base.NOT_FOUND
    if s in (401, 403):
        return base.BLOCKED
    if s == 429:
        return base.Result("rate_limited", error=base.error_fields(code="rate_limited", detail="HTTP 429"), retry_after=reply.retry_after, limited=True)
    if s >= 500:
        return base.failed("upstream", f"HTTP {s}")
    return None if s == 200 else base.UNKNOWN


class Linktree:
    ID, SITE, HOST = "linktree", "Linktree", "linktr.ee"
    HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._]{0,29}$")
    OWN = ("linktr.ee",)

    async def read(self, client, username: str) -> base.Result:
        name = username.lower()
        reply = await base.get_page(client, f"https://linktr.ee/{name}")
        stop = _stop(reply)
        if stop:
            return stop
        return self.parse(reply.text, name)

    def parse(self, page: str, name: str) -> base.Result:
        """What a Linktree page says, live or an archived copy of one."""
        found = _NEXT_DATA_RE.search(page)
        try:
            props = json.loads(found.group(1))["props"]["pageProps"] if found else None
        except (ValueError, KeyError, TypeError):
            props = None
        account = props.get("account") if isinstance(props, dict) else None
        if not isinstance(account, dict) or str(account.get("username") or "").lower() != name:
            return base.UNKNOWN
        rows = [r for key in ("socialLinks", "links") for r in (props.get(key) if isinstance(props.get(key), list) else []) if isinstance(r, dict)]
        links, accounts = _outbound([r.get("url") for r in rows], self.OWN, "linktree")
        picture = account.get("profilePictureUrl")
        title = props.get("pageTitle") or account.get("pageTitle")
        return base.Result("found", base.profile(
            self.ID, self.SITE, name, f"https://linktr.ee/{name}",
            # A page with no title of its own shows "@handle", which is not a name.
            display_name="" if isinstance(title, str) and title.lstrip("@").lower() == name else title,
            bio=props.get("description") or account.get("description"), links=links, accounts=accounts,
            created=account.get("createdAt"), stats={"links": len(links)},
            note="sensitive content" if account.get("isSensitive") or props.get("hasSensitiveContent") else "",
            avatar=picture if isinstance(picture, str) else ""))


class Page:
    """A service whose page is read as plain markup: every anchor that leads off the site."""

    def __init__(self, source_id: str, site: str, host: str, handle_re: str, *, subdomain: bool = False, verified: bool = False):
        self.ID, self.SITE, self.HOST = source_id, site, host
        self.HANDLE_RE = re.compile(handle_re)
        self.subdomain = subdomain
        self.verified = verified        # the found and missing answers were recorded from the service

    def address(self, name: str) -> str:
        return f"https://{name}.{self.HOST}/" if self.subdomain else f"https://{self.HOST}/{name}"

    def _names_itself(self, page: str, name: str) -> bool:
        own = self.address(name).rstrip("/").lower()
        return any(unescape(m).rstrip("/").lower().replace("://www.", "://") == own for m in _OWN_ADDRESS_RE.findall(page))

    async def read(self, client, username: str) -> base.Result:
        name = username.lower()
        reply = await base.get_page(client, self.address(name))
        stop = _stop(reply)
        if stop:
            return stop
        return self.parse(reply.text, name)

    def parse(self, page: str, name: str) -> base.Result:
        _text, hrefs = base.html_text(page)
        links, accounts = _outbound(hrefs, (self.HOST,), self.HOST.split(".")[0])
        if not links or not (self.verified or self._names_itself(page, name)):
            # A page with nothing on it to follow, or one that does not say it is this handle's.
            return base.UNKNOWN
        title = _TITLE_RE.search(page)
        return base.Result("found", base.profile(
            self.ID, self.SITE, name, self.address(name), display_name=unescape(title.group(1)) if title else "",
            links=links, accounts=accounts, stats={"links": len(links)}))


linktree = Linktree()
carrd = Page("carrd", "Carrd", "carrd.co", r"^[A-Za-z0-9](?:[A-Za-z0-9-]{1,61}[A-Za-z0-9])$", subdomain=True, verified=True)
beacons = Page("beacons", "Beacons", "beacons.ai", r"^[A-Za-z0-9][A-Za-z0-9._]{1,29}$")
biolink = Page("biolink", "bio.link", "bio.link", r"^[A-Za-z0-9][A-Za-z0-9._]{1,29}$")
lnkbio = Page("lnkbio", "lnk.bio", "lnk.bio", r"^[A-Za-z0-9][A-Za-z0-9._-]{1,29}$")

SOURCES = (linktree, carrd, beacons, biolink, lnkbio)
