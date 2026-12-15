"""
Input validation shared by the routers.

Usernames and emails are passed to command-line tools (sherlock, maigret,
holehe) and used in upstream URLs, so they are checked against a strict
allow-list before anything else touches them. Hostnames are normalized once
here so every module sees the same value.
"""

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

from fastapi import HTTPException

from core import normalize
from core.netguard import is_public_ip

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,63}$")
# A host name as other modules check one they were handed. `host` below does not use it: a typed
# host is read by core.normalize, which holds the same pattern for the lower-case form.
HOSTNAME_RE = re.compile(normalize.HOSTNAME_RE.pattern, re.I)

# Second-level public suffixes that are common enough to matter for "same site" checks.
# This is deliberately small; it only has to stop a.co.uk and b.co.uk from looking related.
_TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "net.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "co.kr", "or.kr", "co.in", "net.in", "org.in",
    "com.br", "net.br", "org.br", "com.mx", "com.ar", "com.co", "com.tr", "com.cn", "net.cn", "org.cn",
    "com.hk", "com.sg", "com.tw", "com.my", "com.ph", "co.za", "co.il", "co.id", "co.th", "com.vn",
    "com.ua", "com.pl", "com.ru", "com.eg", "com.ng", "co.ke", "com.pk", "com.bd", "com.sa", "com.es",
}


def _bad(detail: str) -> HTTPException:
    return HTTPException(status_code=400, detail=detail)


def username(value: str) -> str:
    v = (value or "").strip().lstrip("@")
    if not USERNAME_RE.fullmatch(v) or v.startswith("-"):
        raise _bad("Enter a username of 1 to 64 letters, digits, dots, dashes or underscores.")
    return v


def email(value: str) -> str:
    """An address as core.normalize reads it: "mailto:", angle brackets and a display name
    taken off, the domain in lower case and in its ASCII form. The local part is kept as typed."""
    found = normalize.target(value)
    v = found["value"] if found["kind"] == "email" else ""
    if not v or len(v) > 254 or not EMAIL_RE.fullmatch(v) or v.startswith("-") or ".." in v:
        raise _bad("Enter a valid email address.")
    return v


# "example.com" and "first.last" are made of name characters but are not names.
_DOTTED_RE = re.compile(r"\w{2,}\.\w{2,}")
_NAME_PUNCT = "-'.\u00b7"          # hyphen, apostrophe, period, middle dot (Gil·les)
PERSON_NAME_MAX = 80
PERSON_NAME_MAX_MARKS = 4          # combining marks on one base letter; real names use fewer
PERSON_NAME_MSG = ("Enter a person's name: 2 to 80 characters, letters from any script, with spaces, hyphens, "
                   "apostrophes, periods or a middle dot. Digits, commas, quotes, @, slashes and web addresses "
                   "are not accepted.")
_ZW_JOINERS = "\u200c\u200d"
# Scripts whose spelling uses the zero width joiner or non-joiner inside a word.
_JOINER_SCRIPTS = ("ARABIC", "SYRIAC", "DEVANAGARI", "BENGALI", "GURMUKHI", "GUJARATI", "ORIYA", "TAMIL", "TELUGU",
                   "KANNADA", "MALAYALAM", "SINHALA")


def _joiner_script(ch: str) -> bool:
    return unicodedata.name(ch, "").startswith(_JOINER_SCRIPTS)


def _strip_joiners(v: str) -> str:
    """Keeps a zero width joiner or non-joiner only between two letters or marks of a script
    that spells with them. Anywhere else it is invisible padding and is dropped."""
    out = []
    for i, ch in enumerate(v):
        if ch in _ZW_JOINERS and not (0 < i < len(v) - 1 and _joiner_script(v[i - 1]) and _joiner_script(v[i + 1])):
            continue
        out.append(ch)
    return "".join(out)


def person_name(value: str) -> str:
    """A person's name as typed: letters from any script, spaces, hyphens, apostrophes,
    periods and the middle dot. Returned NFC-normalized, trimmed, with runs of spaces collapsed.
    Anything that looks like a URL, an email address, a handle or a number is refused. A word
    that is a search operator in capitals (OR, AND, NOT) is a real name for some people, so it is
    accepted here and made harmless where a query is built (modules/name_search.py)."""
    msg = PERSON_NAME_MSG
    # Trim first: a tab or line break pasted after the name is not part of it. Inside it is refused.
    v = unicodedata.normalize("NFC", (value or "").strip())
    v = v.replace("\u2019", "'").replace("\u02bc", "'")
    if any(unicodedata.category(ch) == "Cc" for ch in v):
        raise _bad(msg)
    v = _strip_joiners(v)
    v = " ".join("".join(" " if unicodedata.category(ch) == "Zs" else ch for ch in v).split())
    if not 2 <= len(v) <= PERSON_NAME_MAX:
        raise _bad(msg)
    # Marks are counted on the decomposed form, so stacking them on a letter that also has a
    # composed spelling does not get one free.
    marks = 0
    for ch in unicodedata.normalize("NFD", v):
        marks = marks + 1 if unicodedata.category(ch) in ("Mn", "Mc") else 0
        if marks > PERSON_NAME_MAX_MARKS:
            raise _bad(msg)
    for ch in v:
        # Combining marks are part of the letters in many scripts (Devanagari, Thai, Arabic).
        mark = unicodedata.category(ch) in ("Mn", "Mc")
        if not (ch == " " or ch in _NAME_PUNCT or ch in _ZW_JOINERS or ch.isalpha() or mark):
            raise _bad(msg)
    if sum(ch.isalpha() for ch in v) < 2:
        raise _bad(msg)
    for token in v.split(" "):
        if token.startswith("-") or not any(ch.isalpha() for ch in token) or _DOTTED_RE.search(token):
            raise _bad(msg)
    return v


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# What kind of address a non-public one is, for the sentence that refuses it. The decision itself
# is netguard's is_public_ip; an address it refuses that is in no range below is "reserved".
# scopeOf in static/v2/js/core.js carries the same table, and tests/fixtures/ip_scope.json is
# asserted by both suites.
_SCOPES = [(ipaddress.ip_network(net), label) for label, nets in (
    ("a private network address", ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")),
    ("a loopback address", ("127.0.0.0/8", "::1/128")),
    ("a link-local address", ("169.254.0.0/16", "fe80::/10")),
    ("a carrier NAT address", ("100.64.0.0/10",)),
    ("a documentation address", ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")),
    ("a multicast address", ("224.0.0.0/4", "ff00::/8")),
) for net in nets]


def ip_scope(value: str) -> str:
    """"" for a public address (or text that is no address), else what kind of address it is."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return ""
    if is_public_ip(value):
        return ""
    if isinstance(ip, ipaddress.IPv6Address):
        # An IPv4 address carried inside an IPv6 one is judged, and named, as the IPv4 address.
        ip = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None) or ip
    return next((label for net, label in _SCOPES if ip.version == net.version and ip in net), "a reserved address")


def not_public(scope: str) -> str:
    return f"This is {scope}. CrawlR only looks up public addresses, so nothing was asked."


def host(value: str, *, allow_ip: bool = True) -> str:
    """A domain or IP typed by a user, in the one form every lookup uses. core.normalize
    takes off a scheme, credentials, a port, a path and a trailing dot, lower-cases the name,
    turns an internationalized name into its ASCII form and spells an IP address canonically."""
    found = normalize.target(value)
    if found["kind"] == "ip":
        if not allow_ip:
            raise _bad("Enter a domain name, not an IP address.")
        # Refused here, once, before any source is asked: the ones that connect would refuse it
        # anyway, and the ones that ask a third party would return that site's guess about it.
        scope = ip_scope(found["value"])
        if scope:
            raise _bad(not_public(scope))
        return found["value"]
    if found["kind"] != "host":
        raise _bad("Enter a valid domain name or IP address." if allow_ip else "Enter a valid domain name.")
    return found["value"]


def http_url(value: str) -> str:
    """A URL or bare host for the redirect tracer. Returns an absolute http(s) URL whose host
    is in the form `host` returns: ASCII for an internationalized name, brackets for IPv6."""
    v = (value or "").strip()
    if not re.match(r"^https?://", v, re.I):
        bare = normalize.target(v)
        v = "https://" + (f"[{bare['value']}]" if bare["kind"] == "ip" and ":" in bare["value"] and "/" not in v else v)
    try:
        parts = urlsplit(v)
        name, port = parts.hostname or "", parts.port
    except ValueError:
        raise _bad("Enter a valid domain name or IP address.")
    if parts.username or parts.password:
        raise _bad("URLs with credentials are not supported.")
    clean = host(name)
    if clean != name.rstrip("."):
        # The host was typed in its Unicode spelling: the request goes to the ASCII one.
        netloc = (f"[{clean}]" if ":" in clean else clean) + (f":{port}" if port else "")
        v = parts._replace(netloc=netloc).geturl()
    return v


def registrable_domain(hostname: str) -> str:
    """Best-effort eTLD+1: 'a.b.example.co.uk' -> 'example.co.uk'. IPs are returned unchanged."""
    h = (hostname or "").strip().lower().rstrip(".")
    if not h or is_ip(h):
        return h
    labels = h.split(".")
    if len(labels) <= 2:
        return h
    if ".".join(labels[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_public_suffix(hostname: str) -> bool:
    """Best effort: is this name a suffix that many unrelated sites share ("com", "co.uk"),
    not a site of its own? A single label always is. The two-level list is the small one
    above, so a False is not proof."""
    h = (hostname or "").strip().lower().rstrip(".")
    return "." not in h or h in _TWO_LEVEL_SUFFIXES


def same_site(a: str, b: str) -> bool:
    ra, rb = registrable_domain(a), registrable_domain(b)
    return bool(ra) and ra == rb


# A phone number as people write it: digits with spaces, dashes, dots, slashes and parentheses,
# an optional leading +, an extension ("ext. 22", "x22", ";ext=22", "#22") and letters for a
# vanity number (1-800-FLOWERS). It must start like a number and carry at least two digits.
PHONE_MAX = 40
PHONE_MSG = ("Enter a phone number: digits with an optional + and country code, for example +1 202 456 1111. "
             "Spaces, dashes, dots, parentheses, an extension and vanity letters are accepted.")
_PHONE_RE = re.compile(r"^[+(]?[0-9(][0-9A-Za-z()\-. /,;=#*]*$")
_REGION_RE = re.compile(r"^[A-Za-z]{2}$")


def phone_text(value: str) -> str:
    """A pasted phone number as plain text. Phones and contact apps wrap a number in invisible
    direction marks and write it with non-breaking spaces and typographic dashes. Format
    characters (Unicode category Cf) are dropped, every Unicode dash becomes "-", every Unicode
    space becomes " ", and runs of whitespace collapse. normalizePhoneText in
    static/v2/js/core.js does the same; tests/fixtures/phone_text.json holds the pairs both
    suites assert."""
    out = []
    for ch in unicodedata.normalize("NFKC", value or ""):
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        out.append("-" if cat == "Pd" or ch == "\u2212" else " " if cat == "Zs" else ch)
    return " ".join("".join(out).split())


def phone(value: str) -> str:
    """The number as typed, cleaned by phone_text. Refuses text that is not written like a
    phone number. Whether it is a possible or a valid number is decided later, by
    modules/phone_plan.py."""
    v = phone_text(value)
    if not v or len(v) > PHONE_MAX or not _PHONE_RE.fullmatch(v) or sum(ch.isdigit() for ch in v) < 2:
        raise _bad(PHONE_MSG)
    return v


def phone_region(value: str | None, default: str = "US") -> str:
    """The two-letter country a number written without a country code is read as."""
    v = (value or "").strip().upper()
    if not v:
        return default
    if not _REGION_RE.fullmatch(v):
        raise _bad("The region must be a two-letter country code, for example US or GB.")
    return v
