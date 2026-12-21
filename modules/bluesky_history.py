"""
Bluesky handle history: the handles one Bluesky account has gone by.

A Bluesky account is a DID, and its handle can change: from name.bsky.social to a domain the
holder owns, or from one name to another. The PLC directory keeps every signed change of a
did:plc account in public. On a click this reads that log for one handle and lists the handles
the same account has used, with the day each began and ended. An earlier handle is the same
account, not a lead about somebody else.

What this module touches, per uncached lookup:

  1. the handle to its DID:
       GET https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle=<handle>
     Bluesky's own resolver. Recorded 2026-12-20: 200 {"did": "did:plc:..."} for a handle that
     resolves, 400 {"error": "InvalidRequest", "message": "Unable to resolve handle"} for one
     that does not. When it cannot say, one DNS question is asked instead, through the shared
     DNS pool: the TXT record at _atproto.<handle>, which holds "did=<did>" for a handle that
     is a domain.
  2. the DID's log:
       GET https://plc.directory/<did>/log/audit
     Recorded 2026-12-20: 200 with a list of operations, oldest first, each {operation:
     {type, alsoKnownAs: ["at://<handle>"], services: {atproto_pds: {endpoint}}}, nullified,
     createdAt}; an old account's first operation has type "create" with `handle` and
     `service` instead. 404 {"message": "DID not registered: ..."} for a DID it does not hold.

The handle's own web server is never contacted. A handle that is a domain could also be
checked at https://<domain>/.well-known/atproto-did, but that request would land on a server
the person may run, so it is left to Bluesky's resolver, which makes it itself. Both hosts
above are fixed and every request goes through core.pinned, so through core.netguard.

A did:web account has no PLC log: the answer is "no_log". Nullified operations (changes the
directory later rejected) are left out. What the log says is what the account's keys signed:
a handle in it was claimed by the account, and Bluesky checked the claim when it was made.

States:
  ok            the log was read; `handles` is the list, oldest first
  not_found     the handle does not resolve to an account
  no_log        the account is not a did:plc account, so there is no log to read
  rate_limited  a host refused the request for now
  failed        a host could not be asked, or sent something that could not be read
  refused       no request was made: not a handle this looks up (see `reason`)

Answer: {"handle", "state", "did"?, "handles"?: [{"handle", "from", "until", "current"}],
"servers"?: [host], error fields?}. Nothing about a handle is logged.
"""

import json
import re
import time
from collections import OrderedDict
from urllib.parse import urlsplit

import dns.resolver
import httpx

from core import adult_sites, pinned
from core.dnspool import dns_thread
from core.errors import classify, error_fields
from core.logging import get_logger

log = get_logger(__name__)

RESOLVE_URL = "https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle"
PLC_HOST = "plc.directory"
MAX_BODY = 512 * 1024
MAX_OPERATIONS = 500
MAX_HANDLES = 30
MAX_SERVERS = 10
TIMEOUT = 10.0

HANDLE_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,22}[a-z0-9])$")
DID_PLC_RE = re.compile(r"^did:plc:[a-z2-7]{24}$")
DID_WEB_RE = re.compile(r"^did:web:[a-z0-9.%:-]{3,200}$")
_ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$")

CACHE_TTL = 6 * 3600          # ok, not_found, no_log: a handle change is rare
CACHE_TTL_SOFT = 120          # rate_limited, failed
CACHE_MAX = 500
_cache: "OrderedDict[str, tuple[float, dict]]" = OrderedDict()


def clear_cache_for_tests() -> None:
    _cache.clear()


def _transport() -> httpx.AsyncBaseTransport | None:
    """None for the real network. Tests replace this with a mock."""
    return None


def clean_handle(value) -> str:
    """A Bluesky handle in lower case without its @, or "" when it is not one this looks up."""
    v = str(value or "").strip().lower().lstrip("@").rstrip(".")
    if not HANDLE_RE.fullmatch(v) or adult_sites.is_adult_site(url=f"https://{v}/"):
        return ""
    return v


def _handle_of(entry) -> str:
    """The handle in an alsoKnownAs entry ("at://name") or a legacy `handle` field."""
    v = str(entry or "").strip().lower()
    v = v[5:] if v.startswith("at://") else v
    return v.split("/")[0] if HANDLE_RE.fullmatch(v.split("/")[0]) else ""


def read_log(body) -> dict | None:
    """{handles: [{handle, from, until, current}], servers: [host]} from a PLC audit log, or
    None when it is not one."""
    if not isinstance(body, list) or not body:
        return None
    spans, servers, live = [], [], {}
    last = ""
    for entry in body[:MAX_OPERATIONS]:
        if not isinstance(entry, dict) or entry.get("nullified") is True or not isinstance(entry.get("operation"), dict):
            continue
        op, when = entry["operation"], _ISO_RE.match(str(entry.get("createdAt") or ""))
        if not when or op.get("type") not in ("plc_operation", "create"):
            continue
        day = when.group(1)
        last = day
        raw = op.get("alsoKnownAs") if isinstance(op.get("alsoKnownAs"), list) else [op.get("handle")]
        now = [h for h in dict.fromkeys(_handle_of(x) for x in raw[:10]) if h]
        for handle in [h for h in live if h not in now]:
            live.pop(handle)["until"] = day
        for handle in now:
            if handle not in live:
                live[handle] = {"handle": handle, "from": day, "until": "", "current": False}
                spans.append(live[handle])
        service = op.get("services", {}).get("atproto_pds", {}).get("endpoint") if isinstance(op.get("services"), dict) and isinstance(op["services"].get("atproto_pds"), dict) else op.get("service")
        host = (urlsplit(service).hostname or "").lower() if isinstance(service, str) and service.startswith("https://") else ""
        if host and HANDLE_RE.fullmatch(host) and host not in servers:
            servers.append(host)
    if not last:
        return None
    for span in live.values():
        span["current"] = True
    return {"handles": spans[-MAX_HANDLES:], "servers": servers[-MAX_SERVERS:]}


def _txt_did(handle: str) -> str | None:
    """The DID in the TXT record at _atproto.<handle>: "" when there is none, None when the
    lookup itself failed."""
    resolver = dns.resolver.Resolver()
    resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
    resolver.timeout, resolver.lifetime = 3, 4
    try:
        records = ["".join(part.decode("utf-8", "replace") for part in r.strings) for r in resolver.resolve(f"_atproto.{handle}", "TXT")]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return ""
    except Exception:  # noqa: BLE001
        return None
    for text in records:
        value = text.strip()
        if value.startswith("did=") and (DID_PLC_RE.fullmatch(value[4:]) or DID_WEB_RE.fullmatch(value[4:])):
            return value[4:]
    return ""


def _json(got: pinned.Got):
    try:
        return json.loads(got.body.decode("utf-8"))
    except ValueError:
        return None


async def _did(client: httpx.AsyncClient, handle: str) -> tuple[str, dict | None]:
    """(did, None), or ("", the answer that ends the lookup)."""
    got = await pinned.get(client, RESOLVE_URL, params={"handle": handle}, max_bytes=4096, read_statuses=(200, 400), deadline=TIMEOUT)
    data = _json(got) if got.body else None
    did = str(data.get("did") or "") if isinstance(data, dict) else ""
    if got.status == 200 and (DID_PLC_RE.fullmatch(did) or DID_WEB_RE.fullmatch(did)):
        return did, None
    if got.status == 429:
        return "", {"state": "rate_limited", **error_fields(code="rate_limited", detail="HTTP 429 from public.api.bsky.app")}
    # Bluesky's resolver could not say. One DNS question, for a handle that is a domain.
    found = await dns_thread(_txt_did, handle)
    if found:
        return found, None
    if got.status == 400 and found == "":
        return "", {"state": "not_found"}
    return "", {"state": "failed", **error_fields(code="upstream", detail=f"HTTP {got.status} from public.api.bsky.app")}


async def _ask(handle: str) -> dict:
    async with httpx.AsyncClient(timeout=TIMEOUT, transport=_transport()) as client:
        did, stop = await _did(client, handle)
        if stop:
            return stop
        if not DID_PLC_RE.fullmatch(did):
            return {"state": "no_log", "did": did}
        got = await pinned.get(client, f"https://{PLC_HOST}/{did}/log/audit", max_bytes=MAX_BODY, read_statuses=(200,), deadline=TIMEOUT,
                               headers={"Accept": "application/json"})
    if got.status == 404:
        return {"state": "no_log", "did": did}
    if got.status == 429:
        return {"state": "rate_limited", "did": did, **error_fields(code="rate_limited", detail=f"HTTP 429 from {PLC_HOST}")}
    if got.status != 200:
        return {"state": "failed", "did": did, **error_fields(code="upstream", detail=f"HTTP {got.status} from {PLC_HOST}")}
    read = None if got.truncated else read_log(_json(got))
    if read is None:
        return {"state": "failed", "did": did, **error_fields(code="bad_response", detail=f"{PLC_HOST} sent a log that could not be read")}
    return {"state": "ok", "did": did, **read}


async def run_bluesky_history(handle: str) -> dict:
    name = clean_handle(handle)
    if not name:
        return {"handle": "", "state": "refused", "reason": "not_a_handle"}
    hit = _cache.get(name)
    if hit and hit[0] > time.time():
        return {**hit[1], "handles": [dict(h) for h in hit[1].get("handles", [])]} if "handles" in hit[1] else dict(hit[1])
    try:
        answer = {"handle": name, **(await _ask(name))}
    except Exception as e:  # noqa: BLE001 - every failure becomes a state with a code
        answer = {"handle": name, "state": "failed", **error_fields(code=classify(e), detail=type(e).__name__)}
    log.info("bluesky history", extra={"state": answer["state"], "handles": len(answer.get("handles", []))})
    _cache[name] = (time.time() + (CACHE_TTL if answer["state"] in ("ok", "not_found", "no_log") else CACHE_TTL_SOFT), answer)
    while len(_cache) > CACHE_MAX:
        _cache.popitem(last=False)
    return {**answer, "handles": [dict(h) for h in answer["handles"]]} if "handles" in answer else dict(answer)
