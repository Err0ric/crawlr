"""Link-in-bio pages: Linktree, Carrd, Beacons, bio.link, lnk.bio, Solo.to, Taplink,
Campsite.bio and guns.lol.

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

  Solo.to    GET https://solo.to/{handle}
             Recorded 2026-12-20 with httpx: 200 with a canonical link and its links as
             anchors, or 404.
  Taplink    GET https://taplink.cc/{handle}
             Recorded 2026-12-20 with httpx: 200 with a canonical link, og:url and the page's
             blocks as JSON assigned to window.data (a link block's address is
             options.value). A second request minutes later was sent to a challenge page with
             a 301. That is "blocked".
  Campsite   GET https://campsite.bio/{handle}
             Recorded 2026-12-20 with httpx: 200 with a canonical link and the page's data as
             JSON in the __NUXT_DATA__ script (a flat list of values), or 404.
  guns.lol   GET https://guns.lol/{handle}
             Recorded 2026-12-20: a 307 back to the same address for a page that exists, for
             httpx and curl alike, which is a check this client does not pass. That is
             "blocked". A handle nobody holds was answered 200 with a page whose canonical
             link is not the handle's, which reads "unknown". Its layout could not be recorded.
  Bento      is not asked. On 2026-12-20 every bento.me address was a 301 to linktr.ee: the
             service has closed.

For every service but Linktree and Carrd a page counts as found only when it names its own address
(a canonical link or og:url that ends in the handle) and carries at least one link out;
anything else that is not a 404 is "unknown". Who gets through depends on the service's edge,
so "blocked" from these services is ordinary and is never read as "not found".

Links are read from the page's anchors and from the data a page carries for its own script
(page_data_links): JSON in a script of type application/json or application/ld+json, and a
JSON value assigned to a window property. Every string in it that is a whole http or https
address is a candidate; pictures, asset hosts and the service's own hosts are dropped like
any other. Nothing is run and no second request is made for it.

A short address on a found page (bit.ly and the like, modules/short_links.py) is asked where
it leads, three per page at most and only the shortener itself, and is replaced by that
address. One that cannot be read stays as it was.

A found row is a profile like any other: the links out are `links`, and the ones that are an
account on a known site are `accounts` with `proof: "listed"`. Links to the service itself and
to its own social accounts are left out, and base.safe_link drops adult and dating sites. An
account that exists under a handle is not shown to be the target's: the page's identity rules
decide that, as for every profile.
"""

import json
import re
from html import unescape
from urllib.parse import urljoin, urlsplit

from modules import short_links

from . import base

_NEXT_DATA_RE = re.compile(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.S)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.S | re.I)
_HEAD_TAG_RE = re.compile(r"<(link|meta)\b([^>]{1,600})>", re.I)
_ATTR_RE = re.compile(r'([a-z:-]{1,20})\s*=\s*"([^"]{0,300})"', re.I)
_JSON_SCRIPT_RE = re.compile(r'<script\b[^>]*\btype="application/(?:ld\+)?json"[^>]*>(.*?)</script>', re.S | re.I)
_ASSIGNED_RE = re.compile(r"\bwindow\.[A-Za-z_$][\w$]{0,40}\s*=\s*(?=[\[{])")
_WHOLE_ADDRESS_RE = re.compile(r"https?://[^\s\"'<>\\]{4,300}", re.I)
_ASSET_HOST_RE = re.compile(r"^(?:avatars?|images?|imgs?|media|cdn|static|assets|fonts?|api)\d*[.-]", re.I)
_DATA_HOSTS = frozenset({"schema.org", "w3.org", "fonts.googleapis.com", "fonts.gstatic.com", "googletagmanager.com", "google-analytics.com"})
MAX_DATA_NODES = 20_000       # values looked at in one page's data
MAX_DATA_LINKS = 200
MAX_DATA_TEXTS = 1000
_TEXT_KEY_RE = re.compile(r"bio|desc|title|name$|text$|about|headline|tagline|pronoun|caption", re.I)
_PLACEHOLDER_HOSTS = frozenset({"domain.tld", "example.com", "example.org"})
MAX_PAGE_LINKS = 40


def own_addresses(page: str) -> list[str]:
    """The addresses a page gives as its own: its canonical link and its og:url."""
    out = []
    for tag, rest in _HEAD_TAG_RE.findall(page[:200_000]):
        attrs = {k.lower(): v for k, v in _ATTR_RE.findall(rest)}
        if tag.lower() == "link" and attrs.get("rel", "").lower() == "canonical" and attrs.get("href"):
            out.append(unescape(attrs["href"]))
        elif tag.lower() == "meta" and attrs.get("property", "").lower() == "og:url" and attrs.get("content"):
            out.append(unescape(attrs["content"]))
    return out


def _page_data(page: str) -> list:
    """The JSON values a page carries for its own script, decoded. Nothing is run."""
    blobs = []
    for body in _JSON_SCRIPT_RE.findall(page):
        try:
            blobs.append(json.loads(body))
        except ValueError:
            continue
    decoder = json.JSONDecoder()
    for found in _ASSIGNED_RE.finditer(page):
        try:
            blobs.append(decoder.raw_decode(page, found.end())[0])
        except ValueError:
            continue
    return blobs


def page_data_texts(page: str) -> list[str]:
    """The words a holder wrote in the page data: the strings under a key such as `bio`, `title`
    or `description`, in the order met. For the minor guard, which reads and never shows them."""
    out, seen, looked = [], set(), 0
    stack = [("", blob) for blob in reversed(_page_data(page))]
    while stack and looked < MAX_DATA_NODES and len(out) < MAX_DATA_TEXTS:
        key, node = stack.pop()
        looked += 1
        if isinstance(node, dict):
            stack.extend((str(k), v) for k, v in reversed(list(node.items())))
        elif isinstance(node, list):
            stack.extend((key, v) for v in reversed(node))
        elif isinstance(node, str) and node.strip() and node not in seen and _TEXT_KEY_RE.search(key) and not _WHOLE_ADDRESS_RE.fullmatch(node):
            seen.add(node)
            out.append(node)
    return out


def page_data_links(page: str) -> list[str]:
    """Every whole http or https address in the data a page carries for its own script, in
    the order met. Asset hosts are left out; the caller drops the rest it does not want."""
    out, seen, looked = [], set(), 0
    stack = list(reversed(_page_data(page)))
    while stack and looked < MAX_DATA_NODES and len(out) < MAX_DATA_LINKS:
        node = stack.pop()
        looked += 1
        if isinstance(node, dict):
            stack.extend(reversed(list(node.values())))
        elif isinstance(node, list):
            stack.extend(reversed(node))
        elif isinstance(node, str) and _WHOLE_ADDRESS_RE.fullmatch(node) and node.lower() not in seen:
            host = (urlsplit(node).hostname or "").lower().removeprefix("www.")
            if _ASSET_HOST_RE.match(host) or host in _DATA_HOSTS or any(host.endswith("." + h) for h in _DATA_HOSTS):
                continue
            seen.add(node.lower())
            out.append(node)
    return out


async def expanded(client, result: base.Result) -> base.Result:
    """The same result with each short address on a found page replaced by where it leads.
    One that leads to an adult or dating site is dropped, like a plain link to one."""
    row = result.profile
    if result.state != "found" or not row:
        return result
    leads = await short_links.expand(client, row["links"])
    if not leads:
        return result
    links, accounts = [], list(row["accounts"])
    for address in row["links"]:
        address = leads.get(address, address)
        if address and address not in links:
            links.append(address)
    for address in leads.values():
        account = base.account_from_url(address, "listed") if address else None
        if account and all(a["url"].lower() != account["url"].lower() for a in accounts):
            accounts.append(account)
    row["links"], row["accounts"] = links, accounts[: base.MAX_ACCOUNTS]
    return result


def _outbound(links, own_hosts: tuple[str, ...], brand: str) -> tuple[list[str], list[dict]]:
    """(links out of the page, the ones that are an account on a known site)."""
    out, accounts, seen = [], [], set()
    for raw in links:
        address = base.safe_link(unescape(raw) if isinstance(raw, str) else raw)
        if not address or address.lower() in seen:
            continue
        seen.add(address.lower())
        host = (urlsplit(address).hostname or "").lower().removeprefix("www.")
        if host in own_hosts or host in _PLACEHOLDER_HOSTS or any(host.endswith("." + own) for own in own_hosts if own != "carrd.co"):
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
        return await expanded(client, self.parse(reply.text, name))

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

    def __init__(self, source_id: str, site: str, host: str, handle_re: str, *, subdomain: bool = False, verified: bool = False, own: tuple[str, ...] = ()):
        self.ID, self.SITE, self.HOST = source_id, site, host
        self.OWN = (host, *own)         # the service's own hosts: a link to one is not a link out
        self.HANDLE_RE = re.compile(handle_re)
        self.subdomain = subdomain
        self.verified = verified        # the found and missing answers were recorded from the service

    def address(self, name: str) -> str:
        return f"https://{name}.{self.HOST}/" if self.subdomain else f"https://{self.HOST}/{name}"

    def _names_itself(self, page: str, name: str) -> bool:
        own = self.address(name).rstrip("/").lower()
        return any(m.rstrip("/").lower().replace("://www.", "://") == own for m in own_addresses(page))

    def _turned_away(self, reply: base.Reply, name: str) -> bool:
        """A redirect back to the page itself or to a challenge: a check this client did not pass."""
        if reply.status not in (301, 302, 303, 307, 308) or not reply.location:
            return False
        to = urlsplit(urljoin(self.address(name), reply.location.strip()))
        if (to.hostname or "").lower().removeprefix("www.") not in self.OWN and not (to.hostname or "").lower().endswith("." + self.HOST):
            return False
        return to.path.rstrip("/").lower() == urlsplit(self.address(name)).path.rstrip("/").lower() or "challenge" in to.path.lower()

    async def read(self, client, username: str) -> base.Result:
        name = username.lower()
        reply = await base.get_page(client, self.address(name))
        if self._turned_away(reply, name):
            return base.BLOCKED
        stop = _stop(reply)
        if stop:
            return stop
        return await expanded(client, self.parse(reply.text, name))

    def parse(self, page: str, name: str) -> base.Result:
        _text, hrefs = base.html_text(page)
        links, accounts = _outbound([*hrefs, *page_data_links(page)], self.OWN, self.HOST.split(".")[0])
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
solo = Page("solo", "Solo.to", "solo.to", r"^[A-Za-z0-9][A-Za-z0-9._-]{1,29}$")
taplink = Page("taplink", "Taplink", "taplink.cc", r"^[A-Za-z0-9][A-Za-z0-9._-]{1,29}$", own=("taplink.st", "taplink.at", "taplink.ws"))
campsite = Page("campsite", "Campsite.bio", "campsite.bio", r"^[A-Za-z0-9][A-Za-z0-9._-]{1,29}$")
gunslol = Page("gunslol", "guns.lol", "guns.lol", r"^[A-Za-z0-9][A-Za-z0-9._-]{0,29}$")

SOURCES = (linktree, carrd, beacons, biolink, lnkbio, solo, taplink, campsite, gunslol)
