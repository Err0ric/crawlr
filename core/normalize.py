"""
What a typed or pasted target is, before anything validates it.

People paste a target as they found it: a URL with a scheme, a path and a port, an address in
angle brackets or after "mailto:", a domain with a trailing dot or in its Unicode spelling, an
IPv6 address in brackets. `target` reads that text once and says what it is and what its
plain form is. `core.validate` builds its host, email and URL checks on it, so every route
sees one form.

`normalizeTarget` in static/v2/js/core.js is the same function for the page.
tests/fixtures/target_text.json holds the input and output pairs both suites assert; change
the two together.

This module refuses nothing. It returns kind "" for text it does not recognise, and the
validators decide what a route accepts.
"""

import ipaddress
import re
import unicodedata

import idna

# kind: "email", "ip", "asn", "host" or "" (anything else: a handle, a name, a phone number, a hash).
# value: the plain form (ASCII for a host, lower case; the local part of an address as typed).
# display: the Unicode spelling of an internationalized name, when it differs from value.
# explicit: the text had a scheme ("https://" or "//"), so the host is a host whatever its last label is.
_NOTHING = {"kind": "", "display": "", "explicit": False}

_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.I)
_MAILTO_RE = re.compile(r"^mailto:", re.I)
_BRACKETED_RE = re.compile(r"^(?:.*\s)?<([^<>\s]+)>$", re.S)
_EMAIL_RE = re.compile(r"^([^\s@<>:/,]+)@([^\s@<>:/?#,]+)$")
_ASN_RE = re.compile(r"^as\s*(\d{1,10})$", re.I)
_IPV4_RE = re.compile(r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")
_PORT_RE = re.compile(r"^\d{1,5}$")
_V6_BRACKET_RE = re.compile(r"^\[([^\[\]]+)\](?::(\d{1,5}))?$")
# ASCII that never appears in a host name. Non-ASCII is left for the IDNA step to judge.
_BAD_ASCII_RE = re.compile(r"[\x00-\x2c\x2f\x3a-\x40\x5b-\x5e\x60\x7b-\x7f]")
# The last label is letters, or the ASCII form of an internationalized top-level domain.
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")


def _other(text: str) -> dict:
    return {**_NOTHING, "value": text}


def ipv6(text: str) -> str:
    """The canonical spelling of an IPv6 address (RFC 5952), or "" when the text is not one.
    A zone ("%eth0") is refused: it names an interface of the machine that typed it. An address
    that carries an IPv4 one is written in hex groups, as a browser's URL parser writes it, so
    the page and the server spell every address alike."""
    if "%" in text or ":" not in text:
        return ""
    try:
        n = int(ipaddress.IPv6Address(text))
    except ValueError:
        return ""
    groups = [(n >> shift) & 0xFFFF for shift in range(112, -1, -16)]
    # The longest run of two or more zero groups becomes "::"; the first one on a tie.
    best_start, best_len, i = -1, 0, 0
    while i < 8:
        if groups[i] == 0:
            j = i
            while j < 8 and groups[j] == 0:
                j += 1
            if j - i > best_len:
                best_start, best_len = i, j - i
            i = j
        else:
            i += 1
    if best_len < 2:
        return ":".join(f"{g:x}" for g in groups)
    head = ":".join(f"{g:x}" for g in groups[:best_start])
    tail = ":".join(f"{g:x}" for g in groups[best_start + best_len:])
    return f"{head}::{tail}"


def _ascii_label(label: str) -> str:
    """One label in its ASCII form, or "" when it cannot be a label."""
    if label.isascii():
        return label
    try:
        out = idna.encode(label, uts46=True, transitional=False).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        return ""
    return "" if "." in out else out


def _host(text: str) -> tuple[str, str]:
    """(ASCII form, Unicode form) of a dotted host name, or ("", "") when it is not one."""
    host = text.lower()
    if "." not in host or _BAD_ASCII_RE.search(host) or any(ch.isspace() for ch in host):
        return "", ""
    labels = [_ascii_label(label) for label in host.split(".")]
    if not all(labels):
        return "", ""
    ascii_host = ".".join(labels)
    if not HOSTNAME_RE.fullmatch(ascii_host):
        return "", ""
    return ascii_host, host


def _email(text: str) -> dict | None:
    """An address, with "mailto:", angle brackets and a display name taken off."""
    candidate = text
    if _MAILTO_RE.match(candidate):
        candidate = _MAILTO_RE.sub("", candidate, count=1).split("?", 1)[0]
    else:
        m = _BRACKETED_RE.match(candidate)
        if m and "@" in m.group(1):
            candidate = m.group(1)
    m = _EMAIL_RE.match(candidate)
    if not m:
        return None
    local, domain = m.group(1), m.group(2)
    if domain.endswith(".") and not domain.endswith(".."):
        domain = domain[:-1]
    ascii_host, unicode_host = _host(domain)
    if not ascii_host:
        # Not a domain this module can spell. The address is still an address: the validator
        # refuses it with the message for an email, not the one for a username.
        return {"kind": "email", "value": f"{local}@{domain.lower()}", "display": "", "explicit": False}
    return {"kind": "email", "value": f"{local}@{ascii_host}",
            "display": f"{local}@{unicode_host}" if unicode_host != ascii_host else "", "explicit": False}


def target(value: str) -> dict:
    """{kind, value, display, explicit} for a typed target. See the module docstring."""
    raw = (value or "").strip()
    # Invisible format characters (direction marks around a pasted address) are not part of it.
    text = "".join(ch for ch in raw if unicodedata.category(ch) != "Cf").strip()
    if not text or "," in text:
        return _other(raw)

    explicit = bool(_SCHEME_RE.match(text)) or text.startswith("//")
    if not explicit or _MAILTO_RE.match(text):
        found = _email(text)
        if found:
            return found
    m = _ASN_RE.match(text)
    if m:
        return {"kind": "asn", "value": "AS" + (m.group(1).lstrip("0") or "0"), "display": "", "explicit": False}
    if any(ch.isspace() for ch in text):
        return _other(raw)

    # A host, with whatever a URL puts around it: scheme, credentials, port, path, query, fragment.
    rest = _SCHEME_RE.sub("", text, count=1) if _SCHEME_RE.match(text) else text[2:] if explicit else text
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if "@" in authority:
        if not explicit:
            return _other(raw)
        authority = authority.rsplit("@", 1)[1]
    host = authority
    bracketed = _V6_BRACKET_RE.match(authority)
    if bracketed:
        addr = ipv6(bracketed.group(1))
        return {"kind": "ip", "value": addr, "display": "", "explicit": explicit} if addr else _other(raw)
    if authority.count(":") >= 2:
        addr = ipv6(authority)
        return {"kind": "ip", "value": addr, "display": "", "explicit": explicit} if addr else _other(raw)
    if authority.count(":") == 1:
        host, port = authority.split(":")
        if not _PORT_RE.fullmatch(port):
            return _other(raw)
    if host.endswith(".") and not host.endswith(".."):
        host = host[:-1]
    if _IPV4_RE.fullmatch(host):
        return {"kind": "ip", "value": host, "display": "", "explicit": explicit}
    ascii_host, unicode_host = _host(host)
    if not ascii_host:
        return _other(raw)
    return {"kind": "host", "value": ascii_host, "display": unicode_host if unicode_host != ascii_host else "",
            "explicit": explicit}
