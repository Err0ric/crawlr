"""
What an email's headers prove about its sender, and what they do not.

SPF, DKIM and DMARC say which domain a message came from. They never say that the domain
belongs to who the message claims to be from: anyone can register a domain and pass all three
on it. So the best verdict here is AUTHENTICATED, which names the domain and nothing more.

Whose word is taken (RFC 8601):

  * a server puts its Authentication-Results above everything that was in the message when it
    arrived, so only the topmost one is believed. A sender can write any number of its own,
    but those end up lower down;
  * servers that write one header per check are read together: a further header counts only for
    a check the first one is silent on, only from the same server, and only with no Received
    line in between. Once a DMARC result has been read, nothing more is taken;
  * the server that is named must be one that handled the message: the host of a Received line
    above the header, or of the first one below it when none is above. Otherwise the results are
    shown and flagged, and a pass in them proves nothing. A failure still counts.

Verdicts:

  SPOOFED        the checks failed and the sender does not line up
  SUSPICIOUS     something here is wrong or is a known trick; read the flags
  AUTHENTICATED  the message did come from the domain in From
  UNVERIFIED     nothing proves which domain it came from, and nothing contradicts it

Everything is read from the pasted text. No network.
"""

import re
from email.header import decode_header, make_header
from email.message import Message

from core.validate import is_ip, registrable_domain, same_site

MAX_VALUE = 5000              # characters read of one header
MAX_RESULTS = 20              # Authentication-Results headers looked at
METHODS = ("spf", "dkim", "dmarc")

_METHOD = re.compile(r"\s*(spf|dkim|dmarc)(?:/\d{1,3})?\s*=\s*([a-z]{1,20})", re.I)
_PROPERTY = re.compile(r"(?<![\w.])(smtp\.mailfrom|header\.(?:from|d|i))\s*=\s*\"?([^\s;\"]{1,320})", re.I)
_ADDRESS = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@([\w.-]{1,253})")
_BY = re.compile(r"(?<![\w.-])by\s+([\w.-]{1,253})", re.I)
_RECEIVED_SPF = re.compile(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)

# Names one mail system uses for itself: the first in its results, the others in its Received lines.
_ONE_SYSTEM = (
    frozenset({"ppops.net", "pphosted.com"}),
    frozenset({"amazonses.com", "amazonaws.com"}),
    frozenset({"icloud.com", "me.com", "apple.com"}),
)
# Microsoft 365 writes its results without naming the server.
_UNNAMED_SOURCES = ("outlook.com",)

FREEMAIL = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
    "aol.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.net", "gmx.de",
    "mail.com", "zoho.com", "zohomail.com", "yandex.com", "yandex.ru", "mail.ru", "tutanota.com", "tuta.com", "fastmail.com",
    "yahoo.co.uk", "hotmail.co.uk", "163.com", "qq.com", "web.de",
})

# brand -> (how a display name says it, the domains it sends from)
BRANDS = {
    "PayPal": (r"pay\s?pal", {"paypal.com", "paypal.co.uk", "paypal.de"}),
    "Google": (r"google", {"google.com", "googlemail.com", "youtube.com", "withgoogle.com"}),
    "Apple": (r"apple", {"apple.com", "icloud.com"}),
    "Microsoft": (r"microsoft", {"microsoft.com", "microsoftonline.com", "office.com", "office365.com", "sharepointonline.com",
                                "windowsazure.com", "azure.com", "xbox.com", "skype.com"}),
    "Amazon": (r"amazon", {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.it", "amazon.es", "amazon.nl", "amazon.se",
                          "amazon.pl", "amazon.ca", "amazon.in", "amazon.co.jp", "amazon.com.au", "amazon.com.br", "amazon.com.mx",
                          "amazonaws.com", "aws.com", "amazonpay.com", "amazonbusiness.com"}),
    "Netflix": (r"netflix", {"netflix.com"}),
    "Facebook": (r"facebook", {"facebook.com", "facebookmail.com", "meta.com", "metamail.com", "fb.com"}),
    "Meta": (r"meta", {"meta.com", "metamail.com", "facebook.com", "facebookmail.com", "fb.com"}),
    "Instagram": (r"instagram", {"instagram.com", "facebookmail.com", "metamail.com"}),
    "Twitter": (r"twitter", {"twitter.com", "x.com"}),
    "LinkedIn": (r"linked\s?in", {"linkedin.com"}),
    "Wells Fargo": (r"wells\s?fargo", {"wellsfargo.com", "wellsfargoadvisors.com"}),
    # A first name too, so the word alone counts only when it is the whole name.
    "Chase": (r"(?:jp\s?morgan\s+)?chase\s+(?:bank|online|alerts?|fraud|support|security|card|account)|jp\s?morgan(?:\s+chase)?|^chase$",
              {"chase.com", "jpmorgan.com", "jpmchase.com"}),
}
_BRAND_NAMES = {brand: re.compile(rf"(?<!\w)(?:{rx})(?!\w)" if "^" not in rx else rx, re.I) for brand, (rx, _) in BRANDS.items()}
# Words distinctive enough to count when they are part of a registered name ("paypal-help.example").
_DISTINCT = {"paypal": "PayPal", "google": "Google", "microsoft": "Microsoft", "netflix": "Netflix", "facebook": "Facebook",
             "instagram": "Instagram", "linkedin": "LinkedIn", "wellsfargo": "Wells Fargo"}

SPOOF_FLAGS = {"envelope_mismatch", "display_name_email_spoof", "brand_impersonation", "lookalike_domain", "multiple_from"}


# ---- small readers ----------------------------------------------------------------------------

def _value(msg: Message, name: str) -> str:
    return " ".join(str(msg.get(name) or "")[:MAX_VALUE].split())


def _host(text: str) -> str:
    """The domain of an address, or a bare domain, lower case."""
    return text.strip("<>\"' ").rsplit("@", 1)[-1].strip(".").lower()


def _decoded(text: str) -> str:
    """Encoded words ("=?utf-8?b?...?=") as the reader of the mail sees them."""
    try:
        return str(make_header(decode_header(text)))
    except Exception:  # noqa: BLE001 - a broken encoded word is read as it stands
        return text


def split_sender(value: str) -> tuple[str, str]:
    """(display name, address) of a From or Reply-To. The address is the one in the last angle
    brackets, as mail programs read it: `"help@bank.example" <x@other.example>` is from
    other.example, whatever the name says."""
    value = " ".join((value or "")[:MAX_VALUE].split())
    open_at = value.rfind("<")
    if open_at >= 0:
        m = _ADDRESS.search(value, open_at)
        if m:
            return _decoded(value[:open_at].strip().strip('"').strip()), m.group(0).lower().rstrip(".")
    m = _ADDRESS.search(value)
    return "", m.group(0).lower().rstrip(".") if m else ""


def _without_comments(text: str) -> str:
    """The text with everything in (parentheses) removed, nested ones too. A quoted string is kept."""
    out, depth, quoted = [], 0, False
    for ch in text:
        if ch == '"' and not depth:
            quoted = not quoted
        elif not quoted and ch == "(":
            depth += 1
            continue
        elif not quoted and ch == ")" and depth:
            depth -= 1
            out.append(" ")
            continue
        if not depth:
            out.append(ch)
    return "".join(out)


# ---- Authentication-Results -------------------------------------------------------------------

def _parse_results(value: str) -> dict:
    """One Authentication-Results header: {"source": server or "", "checks": [(method, result, properties)]}."""
    parts = _without_comments(" ".join(value[:MAX_VALUE].split())).split(";")
    first = parts[0].strip()
    source = "" if "=" in first else (first.split() or [""])[0].lower()
    checks = []
    for part in parts:
        m = _METHOD.match(part)
        if m:
            props: dict[str, str] = {}
            for p in _PROPERTY.finditer(part, m.end()):
                props.setdefault(p.group(1).lower(), _host(p.group(2)))
            checks.append((m.group(1).lower(), m.group(2).lower(), props))
    return {"source": source, "checks": checks}


def _one_system(a: str, b: str) -> bool:
    if a == b or same_site(a, b):
        return True
    ra, rb = registrable_domain(a), registrable_domain(b)
    return any(ra in names and rb in names for names in _ONE_SYSTEM)


def _handled(source: str, above: list[str], below: str) -> bool:
    """Did the server that signed these results handle the message? `above` and `below` are the
    hosts of the Received lines around it."""
    hosts = above or ([below] if below else [])
    if not hosts:
        return True             # no route was pasted, so there is nothing to compare with
    if not source:
        return any(registrable_domain(h) in _UNNAMED_SOURCES for h in [*above, below])
    return any(_one_system(source, h) for h in hosts)


def read_authentication(msg: Message) -> dict:
    """The results to go by. `spf`, `dkim` and `dmarc` are result words or None; `source` is the
    server that wrote them, `source_ok` whether it handled the message, `proven` the domain in
    From when the checks confirm it, else ""."""
    from_domain = _host(split_sender(_value(msg, "From"))[1])
    above: list[str] = []
    below = ""
    first: dict | None = None
    checks: list[tuple[str, str, dict]] = []
    block_open = False
    seen = 0
    for name, value in msg.items():
        low = name.lower()
        if low == "received":
            by = _BY.search(_without_comments(" ".join(str(value)[:MAX_VALUE].split())))
            block_open = False
            if first is None:
                if by:
                    above.append(by.group(1).lower())
            elif by and not below:
                below = by.group(1).lower()
        elif low == "authentication-results" and seen < MAX_RESULTS:
            seen += 1
            got = _parse_results(str(value))
            if first is None:
                first, checks, block_open = got, list(got["checks"]), True
            elif block_open:
                have = {c[0] for c in checks}
                if "dmarc" not in have and got["source"] and first["source"] and _one_system(got["source"], first["source"]):
                    checks += [c for c in got["checks"] if c[0] not in have]

    out: dict = {"spf": None, "dkim": None, "dmarc": None, "source": first["source"] if first else "",
                 "source_ok": bool(first) and _handled(first["source"], above, below), "proven": ""}

    spf = next((c for c in checks if c[0] == "spf"), None)
    dmarc = next((c for c in checks if c[0] == "dmarc"), None)
    dkims = [c for c in checks if c[0] == "dkim"]
    signer = lambda c: c[2].get("header.d") or c[2].get("header.i") or ""       # noqa: E731
    passed = [c for c in dkims if c[1] == "pass"]
    aligned = next((c for c in passed if same_site(signer(c), from_domain)), None)
    dkim = aligned or next(iter(passed), None) or next(iter(dkims), None)
    mail_from = (spf[2].get("smtp.mailfrom") if spf else "") or _host(_value(msg, "Return-Path"))
    if spf:
        out["spf"] = spf[1]
    if dkim:
        out["dkim"] = dkim[1]
    if dmarc:
        out["dmarc"] = dmarc[1]

    if out["source_ok"] and from_domain and not is_ip(from_domain):
        named = dmarc[2].get("header.from", "") if dmarc else ""
        if out["dmarc"] == "pass":
            ok = not named or same_site(named, from_domain)
        elif out["dmarc"] == "fail":
            ok = False
        else:                   # no DMARC result: the same alignment, checked here
            ok = bool(aligned) or (out["spf"] == "pass" and same_site(mail_from, from_domain))
        out["proven"] = from_domain if ok else ""

    # What the message says about itself is shown, and proves nothing.
    if not out["spf"]:
        m = _RECEIVED_SPF.match(_value(msg, "Received-SPF"))
        if m:
            out["spf"] = m.group(1).lower()
            out["spf_from_header"] = True
    if not out["dkim"] and msg.get("DKIM-Signature"):
        out["dkim"] = "present"
    out["checked"] = bool(first and checks) or bool(out.get("spf_from_header"))
    return out


# ---- flags ------------------------------------------------------------------------------------

def _flag(severity: str, kind: str, detail: str) -> dict:
    return {"severity": severity, "type": kind, "detail": detail}


def _brand_flags(display: str, domain: str) -> list[dict]:
    out = []
    owner = registrable_domain(domain)
    for brand, rx in _BRAND_NAMES.items():
        if rx.search(display) and owner not in BRANDS[brand][1]:
            out.append(_flag("high", "brand_impersonation", f"The sender's name says '{brand}', but the address is at '{domain}', which is not a domain {brand} is known to send from."))
            break
    padded = f".{domain}."
    for brand, (_, domains) in BRANDS.items():
        if owner in domains:
            continue
        inside = next((d for d in sorted(domains) if f".{d}." in padded or f".{d}-" in padded), None)
        words = set(owner.split(".")[0].split("-"))
        if inside or any(w in words and b == brand for w, b in _DISTINCT.items()):
            shown = f"holds '{inside}'" if inside else f"uses the name {brand}"
            out.append(_flag("high", "lookalike_domain", f"The address {shown}, but the domain that sent it is '{owner}', which is not one {brand} is known to send from."))
            break
    return out


def sender_flags(msg: Message, auth: dict) -> list[dict]:
    """Every flag about who the message says it is from and what the checks said."""
    flags: list[dict] = []
    display, address = split_sender(_value(msg, "From"))
    domain = _host(address)
    proven = bool(auth["proven"])
    failed = auth["spf"] in ("fail", "softfail") or auth["dmarc"] == "fail"

    if len(msg.get_all("From", [])) > 1:
        flags.append(_flag("high", "multiple_from", "The message has more than one From header. Mail programs may show a different sender from the one that was checked."))
    inner = _ADDRESS.search(display)
    if inner and address and inner.group(0).lower() != address:
        flags.append(_flag("high", "display_name_email_spoof", f"The sender's name holds the address '{inner.group(0).lower()}', but the message is from '{address}'. This is a common trick."))
    if domain:
        flags += _brand_flags(display, domain)

    bounce = _host(_value(msg, "Return-Path"))
    if "@" in _value(msg, "Return-Path") and bounce and domain and not same_site(bounce, domain):
        if proven:
            flags.append(_flag("info", "envelope_mismatch", f"Bounces go to {bounce}, not {domain}. That is normal for mail sent through a mailing service, and the checks confirm {domain}."))
        else:
            flags.append(_flag("high" if failed else "medium", "envelope_mismatch", f"The Return-Path domain ({bounce}) differs from the From domain ({domain}), and no check confirms {domain}."))

    reply = split_sender(_value(msg, "Reply-To"))[1]
    reply_domain = _host(reply)
    if reply and domain and not same_site(reply_domain, domain):
        if reply_domain in FREEMAIL and domain not in FREEMAIL:
            flags.append(_flag("high", "reply_to_freemail", f"Replies go to a free mailbox ({reply}), not to {domain}. Fraud that asks for a reply often works this way."))
        else:
            flags.append(_flag("medium", "reply_to_mismatch", f"Replies go to {reply}, at a different domain from the sender ({address})."))

    if auth["spf"] in ("fail", "softfail"):
        if proven:
            flags.append(_flag("info", "spf_fail", f"SPF gave {auth['spf']}, but another check confirms {domain}. Forwarded mail often looks like this."))
        else:
            flags.append(_flag("high" if auth["spf"] == "fail" else "medium", "spf_fail", f"SPF gave {auth['spf']}: the sending server is not one the domain lists."))
    if auth["dkim"] == "fail":
        if proven:
            flags.append(_flag("info", "dkim_fail", f"A DKIM signature did not verify, but another check confirms {domain}."))
        else:
            flags.append(_flag("high", "dkim_fail", "The DKIM signature did not verify. The message was changed on the way, or the signature is not genuine."))
    if auth["dmarc"] == "fail":
        flags.append(_flag("high", "dmarc_fail", f"DMARC failed: neither SPF nor DKIM confirms {domain or 'the domain in From'}."))

    if not auth["checked"]:
        flags.append(_flag("medium", "no_auth", "No SPF, DKIM or DMARC result is in these headers, so nothing here verifies the sender."))
    elif auth["source"] and not auth["source_ok"]:
        flags.append(_flag("medium", "auth_source", f"The check results are signed by '{auth['source']}', which is not a server that handled this message in the route shown. A sender can write such a line, so a pass in it is not counted."))
    elif not auth["source_ok"] and not auth.get("spf_from_header"):
        flags.append(_flag("medium", "auth_source", "The check results do not say which server made them, so a pass in them is not counted."))
    return flags


def verdict(flags: list[dict], auth: dict) -> str:
    high = [f for f in flags if f["severity"] == "high"]
    medium = [f for f in flags if f["severity"] == "medium"]
    failed = auth["spf"] == "fail" or auth["dmarc"] == "fail"
    if not auth["proven"]:
        if auth["dmarc"] == "fail" and auth["spf"] in ("fail", "softfail") and auth["dkim"] != "pass":
            return "SPOOFED"
        if (failed and any(f["type"] in SPOOF_FLAGS for f in high)) or len(high) >= 3:
            return "SPOOFED"
    if high or len(medium) >= 2:
        return "SUSPICIOUS"
    return "AUTHENTICATED" if auth["proven"] else "UNVERIFIED"
