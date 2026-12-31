from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
import re
import email
import email.utils
from datetime import datetime, timezone
from typing import Optional
import httpx

from modules.email_auth import read_authentication, sender_flags, verdict

router = APIRouter()


class HeaderRequest(BaseModel):
    headers: str = Field(max_length=200_000)


def parse_received_chain(raw: str) -> list[dict]:
    """Parse Received headers into a hop chain with timestamps and IPs."""
    msg = email.message_from_string(raw)
    received_headers = msg.get_all("Received", [])
    hops = []

    ip_re = re.compile(
        r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]'
        r'|\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)'
        r'|from\s+\S+\s+\((?:\S+\s+)?\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?\)'
    )
    domain_from_re = re.compile(r'from\s+([\w.\-]+)', re.IGNORECASE)
    domain_by_re = re.compile(r'by\s+([\w.\-]+)', re.IGNORECASE)
    date_re = re.compile(r';\s*(.+)$')

    for i, hdr in enumerate(received_headers):
        hdr_clean = " ".join(hdr.split())
        hop = {"raw": hdr_clean, "hop": len(received_headers) - i}

        # Extract IPs
        ips = []
        for match in ip_re.finditer(hdr_clean):
            ip = match.group(1) or match.group(2) or match.group(3)
            if ip:
                ips.append(ip)
        hop["ips"] = ips

        # Extract from/by domains
        from_m = domain_from_re.search(hdr_clean)
        by_m = domain_by_re.search(hdr_clean)
        if from_m:
            hop["from"] = from_m.group(1)
        if by_m:
            hop["by"] = by_m.group(1)

        # Extract timestamp
        date_m = date_re.search(hdr_clean)
        if date_m:
            try:
                parsed = email.utils.parsedate_to_datetime(date_m.group(1).strip())
                hop["timestamp"] = parsed.isoformat()
                hop["_dt"] = parsed
            except Exception:
                pass

        hops.append(hop)

    # Calculate delays between hops
    hops.reverse()  # oldest first
    for i in range(1, len(hops)):
        if "_dt" in hops[i] and "_dt" in hops[i - 1]:
            delay = (hops[i]["_dt"] - hops[i - 1]["_dt"]).total_seconds()
            hops[i]["delay_seconds"] = round(delay, 1)

    # Clean internal _dt
    for h in hops:
        h.pop("_dt", None)

    return hops


def extract_key_headers(raw: str) -> dict:
    """Extract important headers for analysis."""
    msg = email.message_from_string(raw)
    headers = {}

    key_fields = [
        "From", "To", "Subject", "Date", "Reply-To", "Return-Path",
        "Message-ID", "X-Mailer", "User-Agent", "X-Originating-IP",
        "X-Sender-IP", "X-Source-IP", "X-Spam-Status", "X-Spam-Score",
        "X-Spam-Flag", "X-MS-Exchange-Organization-SCL",
        "X-Google-DKIM-Signature", "ARC-Authentication-Results",
        "Content-Type", "MIME-Version", "X-Priority",
        "X-Forefront-Antispam-Report", "X-Microsoft-Antispam",
    ]

    for field in key_fields:
        val = msg.get(field)
        if val:
            headers[field] = " ".join(val.split())

    return headers


def _is_private_ip(ip: str) -> bool:
    """Check if an IP is private/reserved."""
    if ip.startswith(("10.", "192.168.", "127.", "0.")):
        return True
    if ip.startswith("172."):
        parts = ip.split(".")
        if len(parts) == 4:
            try:
                if 16 <= int(parts[1]) <= 31:
                    return True
            except ValueError:
                pass
    return False


def detect_anomalies(raw: str, key_headers: dict, auth: dict, ip_geo: dict, hops: list) -> list[dict]:
    """Detect potential spoofing and suspicious indicators."""
    # 1. Who it says it is from, and what the checks said about that
    anomalies = sender_flags(email.message_from_string(raw), auth)

    # 2. X-Spam flags
    spam_status = key_headers.get("X-Spam-Status", "").lower()
    spam_flag = key_headers.get("X-Spam-Flag", "").lower()
    if "yes" in spam_status or "yes" in spam_flag:
        anomalies.append({
            "severity": "medium",
            "type": "spam_flagged",
            "detail": "Email was flagged as spam by the receiving server.",
        })

    # 3. X-Originating-IP present (webmail)
    orig_ip = key_headers.get("X-Originating-IP", "")
    if orig_ip:
        anomalies.append({
            "severity": "info",
            "type": "originating_ip",
            "detail": f"Sender's IP exposed via X-Originating-IP: {orig_ip}",
        })

    # 4. Annotate each hop with where its first public IP is, for the page
    if ip_geo:
        for hop in hops:
            for ip in hop.get("ips", []):
                if not _is_private_ip(ip) and ip in ip_geo:
                    geo = ip_geo[ip]
                    hop["geo"] = geo  # Annotate hop with geo for frontend
                    break

    # 5. Unusual hop delays (> 5 minutes between hops). Greylisting does this to honest mail
    #    all the time, so it is worth seeing and never counts against the sender.
    for hop in hops:
        delay = hop.get("delay_seconds")
        if delay is not None and delay > 300:
            anomalies.append({
                "severity": "info",
                "type": "unusual_delay",
                "detail": f"Hop {hop['hop']} had a {round(delay/60, 1)} minute delay. May indicate greylisting, spam filtering, or relay issues.",
            })

    # 6. Negative delay (time travel = clock skew or manipulation)
    for hop in hops:
        delay = hop.get("delay_seconds")
        if delay is not None and delay < -60:
            anomalies.append({
                "severity": "medium",
                "type": "time_anomaly",
                "detail": f"Hop {hop['hop']} shows negative delay ({round(delay)}s). Clock skew between servers or possible header manipulation.",
            })

    return anomalies


async def geolocate_ips(ips: list[str]) -> dict:
    """Geolocate IPs using free ip-api.com batch endpoint."""
    if not ips:
        return {}

    # Filter to public IPs only
    public_ips = [ip for ip in ips if not _is_private_ip(ip)]
    if not public_ips:
        return {}

    results = {}
    async with httpx.AsyncClient(timeout=10) as client:
        try:
            resp = await client.post(
                "http://ip-api.com/batch?fields=status,message,country,countryCode,regionName,city,isp,org,as,query",
                json=[{"query": ip} for ip in public_ips[:15]],
            )
            if resp.status_code == 200:
                for entry in resp.json():
                    if entry.get("status") == "success":
                        results[entry["query"]] = {
                            "country": entry.get("country"),
                            "country_code": entry.get("countryCode"),
                            "region": entry.get("regionName"),
                            "city": entry.get("city"),
                            "isp": entry.get("isp"),
                            "org": entry.get("org"),
                            "asn": entry.get("as"),
                        }
        except Exception:
            pass

    return results


@router.post("/analyze")
async def analyze_headers(req: HeaderRequest):
    raw = req.headers.strip()
    if len(raw) < 20:
        raise HTTPException(status_code=400, detail="Headers too short. Paste the full email headers.")

    # Parse everything
    hops = parse_received_chain(raw)
    auth = read_authentication(email.message_from_string(raw))
    key_headers = extract_key_headers(raw)

    # Collect all unique public IPs from hops
    all_ips = []
    for hop in hops:
        for ip in hop.get("ips", []):
            if ip not in all_ips:
                all_ips.append(ip)

    # Also check X-Originating-IP
    orig_ip = key_headers.get("X-Originating-IP", "").strip("[]")
    if orig_ip and re.match(r'\d+\.\d+\.\d+\.\d+', orig_ip) and orig_ip not in all_ips:
        all_ips.append(orig_ip)

    # Geolocate IPs first (anomalies need geo data)
    ip_geo = await geolocate_ips(all_ips)

    # Detect anomalies (now with geo and hop data)
    anomalies = detect_anomalies(raw, key_headers, auth, ip_geo, hops)

    # Calculate total transit time
    total_delay = None
    if len(hops) >= 2 and "timestamp" in hops[0] and "timestamp" in hops[-1]:
        try:
            first = datetime.fromisoformat(hops[0]["timestamp"])
            last = datetime.fromisoformat(hops[-1]["timestamp"])
            total_delay = round((last - first).total_seconds(), 1)
        except Exception:
            pass

    # Extract sender info
    sender_ip = orig_ip or None
    if not sender_ip:
        for hop in hops:
            for ip in hop.get("ips", []):
                if not _is_private_ip(ip):
                    sender_ip = ip
                    break
            if sender_ip:
                break

    return {
        "verdict": verdict(anomalies, auth),
        "authenticated_domain": auth["proven"],
        "hops": hops,
        "total_hops": len(hops),
        "total_delay_seconds": total_delay,
        "authentication": {k: auth[k] for k in ("spf", "dkim", "dmarc", "source")},
        "key_headers": key_headers,
        "anomalies": anomalies,
        "ip_geolocation": ip_geo,
        "sender_ip": sender_ip,
    }
