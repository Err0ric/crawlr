import asyncio
import ipaddress

import dns.resolver

from core.dnspool import dns_thread
from core.errors import error_fields

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

# Cloudflare IPv4 ranges (from https://www.cloudflare.com/ips-v4/)
CLOUDFLARE_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
_CF_NETS = [ipaddress.ip_network(r) for r in CLOUDFLARE_RANGES]


def _is_cloudflare_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _CF_NETS)
    except ValueError:
        return False


RESOLVERS = ("8.8.8.8", "1.1.1.1")

# What one lookup said. "found": records came back. "none": the name exists and has no record of
# this type. "nxdomain": the resolver says the name does not exist. "failed": no usable answer
# (a timeout, a refused query, a broken zone). Only the first three are answers.
FOUND, NONE, NXDOMAIN, FAILED = "found", "none", "nxdomain", "failed"

NXDOMAIN_MESSAGE = "This domain does not resolve. Two public resolvers say the name does not exist."


def _resolver(*servers: str) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(servers or RESOLVERS)
    resolver.timeout = 5
    resolver.lifetime = 5
    return resolver


def lookup(name: str, rtype: str, *servers: str) -> tuple[str, list[str]]:
    """One lookup as (state, records). Never raises."""
    try:
        return FOUND, [str(rdata) for rdata in _resolver(*servers).resolve(name, rtype)]
    except dns.resolver.NXDOMAIN:
        return NXDOMAIN, []
    except dns.resolver.NoAnswer:
        return NONE, []
    except Exception:
        return FAILED, []


def name_state(name: str) -> str:
    """Does this name exist? "exists", "nxdomain" or "unknown". Blocking: call it in a thread.

    A name is called absent only when each public resolver, asked on its own, says so. One
    resolver saying so while the other fails is "unknown", not absent."""
    seen = [lookup(name, "A", server)[0] for server in RESOLVERS]
    if all(state == NXDOMAIN for state in seen):
        return "nxdomain"
    if any(state in (FOUND, NONE) for state in seen):
        return "exists"
    return "unknown"


def absent(domain: str, **extra) -> dict:
    """The answer of a check that has nothing to grade because the domain does not exist."""
    return {"domain": domain, "skipped": True, "skip_reason": "nxdomain", "resolves": False, "note": NXDOMAIN_MESSAGE, **extra}


async def run_dns(domain: str) -> dict:
    # dnspython is blocking: run the seven lookups side by side in threads.
    answers = await asyncio.gather(*(dns_thread(lookup, domain, t) for t in RECORD_TYPES))
    states = {rtype: state for rtype, (state, _) in zip(RECORD_TYPES, answers)}
    results = {rtype: records for rtype, (_, records) in zip(RECORD_TYPES, answers) if records}

    # No type answered: nothing is known about this name. That is a failed source, not "no records".
    if all(state == FAILED for state in states.values()):
        return {"domain": domain, "total": 0, "records": {}, "states": states, "resolves": None,
                **error_fields(code="dns", message="No DNS resolver answered. Try again in a minute.", detail="Every record type timed out or was refused")}

    # The name does not exist. Ask each resolver on its own before saying so.
    resolves = True
    if NXDOMAIN in states.values() and not results:
        resolves = {"nxdomain": False, "exists": True, "unknown": None}[await dns_thread(name_state, domain)]

    a_records = results.get("A", [])
    return {
        "domain": domain,
        "total": sum(len(v) for v in results.values()),
        "records": results,
        "states": states,
        # True, False (does not exist) or None (the resolvers disagree or one failed).
        "resolves": resolves,
        **({"note": NXDOMAIN_MESSAGE} if resolves is False else {}),
        "failed_types": [t for t, state in states.items() if state == FAILED],
        "cloudflare_proxied": any(_is_cloudflare_ip(ip) for ip in a_records),
    }
