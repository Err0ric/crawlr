import asyncio
import socket

import whois
import whois.exceptions

from core.errors import error_fields

RETRY_PAUSE = 1.5
# Seconds for each WHOIS server in the chain. The registry answers in well under a second; the
# registrar it refers to is the slow hop, and some never answer (the library's default of 10 s
# made every lookup of such a domain take 10 s). When that hop gives up, the registry's record
# is still returned.
HOP_TIMEOUT = 4


PRIVACY_KEYWORDS = [
    "privacy", "redacted", "whoisguard", "withheld", "protected",
    "domains by proxy", "contact privacy", "identity protect",
    "whois privacy", "private registration", "data protected",
    "not disclosed", "gdpr", "statutory masking",
]


def _detect_privacy(w) -> bool:
    """Check if WHOIS data indicates privacy protection."""
    for field in ["name", "org", "registrant_name", "emails"]:
        val = w.get(field, "")
        if isinstance(val, list):
            val = " ".join(str(v) for v in val)
        val = str(val).lower()
        if any(kw in val for kw in PRIVACY_KEYWORDS):
            return True
    return False


NO_RECORD = "No WHOIS record. The domain is not registered, or its registry does not publish one."


def _no_record(domain: str, detail: str) -> dict:
    """An answer, not a failure: the registry was asked and has nothing."""
    return {"domain": domain, "found": False, **error_fields(code="not_found", message=NO_RECORD, detail=detail)}


async def run_whois(domain: str) -> dict:
    try:
        # python-whois opens a blocking socket; keep it off the event loop.
        try:
            w = await asyncio.wait_for(asyncio.to_thread(whois.whois, domain, timeout=HOP_TIMEOUT), timeout=20)
        except (socket.gaierror, ConnectionError, OSError):
            # A resolver or network blip, common right after a heavy scan. Try once more.
            await asyncio.sleep(RETRY_PAUSE)
            w = await asyncio.wait_for(asyncio.to_thread(whois.whois, domain, timeout=HOP_TIMEOUT), timeout=20)
        # Some registries answer "no such domain" as an ordinary reply, which parses to an empty record.
        if not any(getattr(w, field, None) for field in ("domain_name", "registrar", "creation_date", "name_servers")):
            return _no_record(domain, "The registry answered with no record for this name")
        def first(val):
            if isinstance(val, list):
                return str(val[0]) if val else ""
            return str(val) if val else ""

        privacy = _detect_privacy(w)

        return {
            "domain": domain,
            "found": True,
            "registrar": first(w.registrar),
            "creation_date": first(w.creation_date),
            "expiration_date": first(w.expiration_date),
            "updated_date": first(w.updated_date),
            "name_servers": [str(ns) for ns in (w.name_servers or [])],
            "registrant": first(w.get("name", "")),
            "org": first(w.get("org", "")),
            "country": first(w.get("country", "")),
            "status": [str(s) for s in (w.status or [])] if isinstance(w.status, list) else [str(w.status)] if w.status else [],
            "privacy_protected": privacy,
        }
    except whois.exceptions.WhoisDomainNotFoundError:
        return _no_record(domain, "The registry has no match for this name")
    except whois.exceptions.WhoisError as e:
        # python-whois raises this when no WHOIS server exists for the ending or the server said nothing.
        if "no output" in str(e).lower():
            return _no_record(domain, "No WHOIS server answered for this ending")
        return {"domain": domain, "found": False, **error_fields(e)}
    except Exception as e:
        return {"domain": domain, "found": False, **error_fields(e)}
