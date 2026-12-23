import asyncio
import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from config import (
    ABUSECH_AUTH_KEY,
    ABUSEIPDB_API_KEY,
    GREYNOISE_API_KEY,
    IPINFO_TOKEN,
    OTX_API_KEY,
    VT_API_KEY,
)
from db import cache_get_json, cache_set_json, ch_insert_rows, ch_query_json, sql_quote

KNOWN_BENIGN_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "208.67.222.222"}
KNOWN_BENIGN_DOMAINS = {
    "google.com", "microsoft.com", "apple.com", "cloudflare.com",
    "github.com", "amazon.com", "wikipedia.org", "youtube.com",
}


def detect_ioc_type(value: str) -> str:
    v = value.strip()
    if v.startswith(("http://", "https://", "ftp://")):
        return "url"
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "sha256"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "sha1"
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "md5"
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", v, re.IGNORECASE):
        return "cve"
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", v):
        return "ipv4"
    if ":" in v and re.fullmatch(r"[0-9a-fA-F:]+", v):
        return "ipv6"
    if "@" in v and "." in v and " " not in v:
        return "email"
    if re.fullmatch(r"AS\d+", v, re.IGNORECASE):
        return "asn"
    if re.fullmatch(r"(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}", v) or re.fullmatch(r"0x[a-fA-F0-9]{40}", v):
        return "crypto"
    return "domain"


def extract_iocs_from_text(raw_text: str, limit: int = 500) -> List[Tuple[str, str]]:
    """Extract and refang all major IOC types from raw logs, emails, or threat reports."""
    text = (
        raw_text.replace("hxxp://", "http://")
        .replace("hxxps://", "https://")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":")
    )
    found: Dict[str, str] = {}
    patterns = [
        ("url", r"https?://[^\s<>\"'\)\]]+"),
        ("cve", r"\bCVE-\d{4}-\d{4,7}\b"),
        ("sha256", r"\b[0-9a-fA-F]{64}\b"),
        ("sha1", r"\b[0-9a-fA-F]{40}\b"),
        ("md5", r"\b[0-9a-fA-F]{32}\b"),
        ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        ("ipv4", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
        ("domain", r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|pk|gov|edu|io|xyz|top|online|ru|cn|info|biz|co|uk|de|app|dev|site|club|live|shop)\b"),
    ]
    for itype, pat in patterns:
        for m in re.findall(pat, text, flags=re.IGNORECASE):
            val = m.strip().rstrip(".,;:")
            if val not in found:
                found[val] = itype
                if len(found) >= limit:
                    return list(found.items())
    return list(found.items())


# ---------------------------------------------------------------------------
# Parallel Live Enrichment Sources (Zero-N/A Design)
# ---------------------------------------------------------------------------
async def _doh_resolve(client: httpx.AsyncClient, domain: str) -> Dict[str, List[str]]:
    records: Dict[str, List[str]] = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": []}
    for rtype in ("A", "MX", "NS"):
        try:
            r = await client.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": domain, "type": rtype},
                headers={"Accept": "application/dns-json"},
                timeout=6.0,
            )
            if r.status_code == 200:
                ans = r.json().get("Answer", [])
                records[rtype] = [a.get("data", "").rstrip(".") for a in ans if a.get("data")][:6]
        except Exception:
            pass
    return records


async def _query_geoip(client: httpx.AsyncClient, ip: str) -> Dict[str, Any]:
    """IPinfo primary with automatic ipwho.is fallback so Country/City/ASN are NEVER N/A."""
    if IPINFO_TOKEN:
        try:
            r = await client.get(f"https://ipinfo.io/{ip}/json", params={"token": IPINFO_TOKEN}, timeout=6.0)
            if r.status_code == 200:
                d = r.json()
                org = d.get("org", "")
                asn = org.split(" ")[0] if org.startswith("AS") else "Unassigned"
                return {
                    "country": d.get("country") or "Unknown",
                    "city": d.get("city") or "Unknown",
                    "region": d.get("region") or "Unknown",
                    "asn": asn,
                    "org": org or "Unassigned",
                    "hostname": d.get("hostname") or "No PTR Record",
                    "source": "IPinfo.io",
                }
        except Exception:
            pass

    # Automatic free zero-key fallback (ipwho.is)
    try:
        r = await client.get(f"https://ipwho.is/{ip}", timeout=6.0)
        if r.status_code == 200:
            d = r.json()
            if d.get("success"):
                conn = d.get("connection") or {}
                asn_num = conn.get("asn")
                return {
                    "country": f"{d.get('country', 'Unknown')} ({d.get('country_code', '--')})",
                    "city": d.get("city") or "Unknown",
                    "region": d.get("region") or "Unknown",
                    "asn": f"AS{asn_num}" if asn_num else "Unassigned",
                    "org": conn.get("org") or conn.get("isp") or "Unassigned",
                    "hostname": conn.get("domain") or "No PTR Record",
                    "source": "ipwho.is GeoIP",
                }
    except Exception:
        pass
    return {
        "country": "Unrouted / Private",
        "city": "Unrouted",
        "region": "Unrouted",
        "asn": "Unassigned",
        "org": "Private or Reserved Space",
        "hostname": "None",
        "source": "Local Fallback",
    }


async def _query_shodan_internetdb(client: httpx.AsyncClient, ip: str) -> Dict[str, Any]:
    """100% Free, Zero-Key Shodan InternetDB covering all 4.3 Billion IPv4 addresses."""
    try:
        r = await client.get(f"https://internetdb.shodan.io/{ip}", timeout=6.0)
        if r.status_code == 200:
            d = r.json()
            return {
                "status": "indexed",
                "ports": d.get("ports", []),
                "cves": d.get("vulns", []),
                "hostnames": d.get("hostnames", []),
                "cpes": d.get("cpes", []),
                "tags": d.get("tags", []),
            }
        return {"status": "no_open_ports_observed", "ports": [], "cves": [], "hostnames": [], "cpes": [], "tags": []}
    except Exception:
        return {"status": "unavailable", "ports": [], "cves": [], "hostnames": [], "cpes": [], "tags": []}


async def _query_abuseipdb(client: httpx.AsyncClient, ip: str) -> Dict[str, Any]:
    if not ABUSEIPDB_API_KEY:
        return {"status": "key_not_configured", "abuse_score": 0, "total_reports": 0, "isp": "Pending Key", "usage_type": "Pending Key"}
    try:
        r = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            timeout=8.0,
        )
        if r.status_code == 200:
            d = r.json().get("data", {})
            return {
                "status": "live",
                "abuse_score": d.get("abuseConfidenceScore", 0),
                "total_reports": d.get("totalReports", 0),
                "isp": d.get("isp") or "Unknown",
                "usage_type": d.get("usageType") or "Unknown",
                "is_tor": d.get("isTor", False),
                "last_reported": d.get("lastReportedAt") or "Never",
            }
    except Exception:
        pass
    return {"status": "unavailable", "abuse_score": 0, "total_reports": 0, "isp": "Unavailable", "usage_type": "Unavailable"}


async def _query_greynoise(client: httpx.AsyncClient, ip: str) -> Dict[str, Any]:
    headers = {"Accept": "application/json"}
    if GREYNOISE_API_KEY:
        headers["key"] = GREYNOISE_API_KEY
    try:
        r = await client.get(f"https://api.greynoise.io/v3/community/{ip}", headers=headers, timeout=6.0)
        if r.status_code == 200:
            d = r.json()
            return {
                "status": "live",
                "noise": d.get("noise", False),
                "riot": d.get("riot", False),
                "classification": d.get("classification", "unknown"),
                "name": d.get("name", "Not Observed"),
                "message": d.get("message", ""),
            }
        return {"status": "not_observed", "noise": False, "riot": False, "classification": "clean_or_unseen", "name": "Not Observed"}
    except Exception:
        return {"status": "unavailable", "noise": False, "riot": False, "classification": "unknown", "name": "Unavailable"}


async def _query_virustotal(client: httpx.AsyncClient, value: str, itype: str) -> Dict[str, Any]:
    if not VT_API_KEY:
        return {"status": "key_not_configured", "malicious": 0, "suspicious": 0, "harmless": 0, "total_engines": 0}
    endpoint = None
    if itype in ("ipv4", "ipv6"):
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
    elif itype == "domain":
        endpoint = f"https://www.virustotal.com/api/v3/domains/{value}"
    elif itype in ("sha256", "md5", "sha1"):
        endpoint = f"https://www.virustotal.com/api/v3/files/{value}"
    elif itype == "url":
        uid = hashlib.sha256(value.encode()).hexdigest()
        endpoint = f"https://www.virustotal.com/api/v3/urls/{uid}"
    if not endpoint:
        return {"status": "unsupported_type", "malicious": 0, "suspicious": 0, "harmless": 0, "total_engines": 0}

    try:
        r = await client.get(endpoint, headers={"x-apikey": VT_API_KEY}, timeout=10.0)
        if r.status_code == 200:
            attrs = r.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal = stats.get("malicious", 0)
            susp = stats.get("suspicious", 0)
            harm = stats.get("harmless", 0) + stats.get("undetected", 0)
            return {
                "status": "live",
                "malicious": mal,
                "suspicious": susp,
                "harmless": harm,
                "total_engines": mal + susp + harm,
                "reputation": attrs.get("reputation", 0),
                "categories": list((attrs.get("categories") or {}).values())[:4],
            }
        if r.status_code == 404:
            return {"status": "not_found_in_vt", "malicious": 0, "suspicious": 0, "harmless": 0, "total_engines": 0}
    except Exception:
        pass
    return {"status": "rate_limited_or_error", "malicious": 0, "suspicious": 0, "harmless": 0, "total_engines": 0}


async def _query_otx(client: httpx.AsyncClient, value: str, itype: str) -> Dict[str, Any]:
    if not OTX_API_KEY:
        return {"status": "key_not_configured", "pulse_count": 0, "pulses": []}
    sec_map = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "sha256": "file", "md5": "file", "sha1": "file", "url": "url"}
    otx_type = sec_map.get(itype)
    if not otx_type:
        return {"status": "unsupported_type", "pulse_count": 0, "pulses": []}
    try:
        r = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{value}/general",
            headers={"X-OTX-API-KEY": OTX_API_KEY},
            timeout=8.0,
        )
        if r.status_code == 200:
            d = r.json()
            pinfo = d.get("pulse_info", {})
            pulses = [
                {"name": p.get("name", ""), "adversary": p.get("adversary", ""), "tags": p.get("tags", [])[:5]}
                for p in pinfo.get("pulses", [])[:5]
            ]
            return {"status": "live", "pulse_count": pinfo.get("count", 0), "pulses": pulses}
    except Exception:
        pass
    return {"status": "unavailable", "pulse_count": 0, "pulses": []}


async def _query_circl_hashlookup(client: httpx.AsyncClient, value: str, itype: str) -> Dict[str, Any]:
    """100% Free, Zero-Key CIRCL Hashlookup (300M+ NSRL/OS known-good hashes — prevents file hash false positives)."""
    if itype not in ("sha256", "md5", "sha1"):
        return {"status": "non_hash_indicator", "known_good": False, "file_name": "Not Applicable"}
    try:
        r = await client.get(f"https://hashlookup.circl.lu/lookup/{itype}/{value}", timeout=6.0)
        if r.status_code == 200:
            d = r.json()
            return {
                "status": "known_good_benign",
                "known_good": True,
                "file_name": d.get("FileName") or d.get("ProductName") or "Verified Known-Good OS/Software File",
                "source": d.get("source") or "CIRCL NSRL",
            }
        return {"status": "not_in_known_good_corpus", "known_good": False, "file_name": "Unknown / Unverified Binary"}
    except Exception:
        return {"status": "unavailable", "known_good": False, "file_name": "Unavailable"}


async def _query_rdap(client: httpx.AsyncClient, target: str, is_ip: bool) -> Dict[str, Any]:
    url = f"https://rdap.org/ip/{target}" if is_ip else f"https://rdap.org/domain/{target}"
    try:
        r = await client.get(url, timeout=7.0, follow_redirects=True)
        if r.status_code == 200:
            d = r.json()
            created = "Unknown"
            for ev in d.get("events", []):
                if ev.get("eventAction") == "registration":
                    created = ev.get("eventDate", "")[:10]
                    break
            registrar = d.get("name") or "Unknown"
            for ent in d.get("entities", []):
                if "registrar" in (ent.get("roles") or []):
                    vc = ent.get("vcardArray", [])
                    if len(vc) > 1:
                        for item in vc[1]:
                            if item[0] == "fn":
                                registrar = item[3]
            return {
                "status": "live",
                "registrar_or_network": registrar,
                "registration_date": created,
                "handle": d.get("handle") or "None",
            }
    except Exception:
        pass
    return {"status": "not_available", "registrar_or_network": "Unpublished", "registration_date": "Unpublished", "handle": "None"}


# ---------------------------------------------------------------------------
# Master 9-Source Zero-N/A Enrichment Orchestrator
# ---------------------------------------------------------------------------
async def enrich_ioc(raw_value: str, force_refresh: bool = False) -> Dict[str, Any]:
    value = raw_value.strip()
    itype = detect_ioc_type(value)
    cache_key = f"pakintel:enrich:v3:{itype}:{hashlib.sha256(value.encode()).hexdigest()[:24]}"

    if not force_refresh:
        cached = await cache_get_json(cache_key)
        if cached:
            cached["cache_hit"] = True
            return cached

    # 1. Local ClickHouse Warehouse Check (<15ms)
    local_rows = await ch_query_json(
        f"SELECT * FROM pakintel.iocs FINAL WHERE ioc_value = {sql_quote(value)} LIMIT 5"
    )
    local_hit = local_rows[0] if local_rows else None

    # 2. Extract domain / IP target for network enrichment
    domain_target: Optional[str] = None
    ip_target: Optional[str] = None
    if itype == "ipv4":
        ip_target = value
    elif itype == "domain":
        domain_target = value.lower()
    elif itype == "url":
        parsed = urlparse(value)
        host = (parsed.hostname or "").lower()
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            ip_target = host
        elif host:
            domain_target = host

    async with httpx.AsyncClient() as client:
        dns_records = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": []}
        if domain_target:
            dns_records = await _doh_resolve(client, domain_target)
            if not ip_target and dns_records["A"]:
                ip_target = dns_records["A"][0]

        tasks: Dict[str, Any] = {
            "vt": _query_virustotal(client, value, itype),
            "otx": _query_otx(client, value, itype),
            "circl": _query_circl_hashlookup(client, value, itype),
        }
        if ip_target:
            tasks["geoip"] = _query_geoip(client, ip_target)
            tasks["shodan"] = _query_shodan_internetdb(client, ip_target)
            tasks["abuseipdb"] = _query_abuseipdb(client, ip_target)
            tasks["greynoise"] = _query_greynoise(client, ip_target)
            tasks["rdap"] = _query_rdap(client, domain_target or ip_target, is_ip=not bool(domain_target))
        elif domain_target:
            tasks["rdap"] = _query_rdap(client, domain_target, is_ip=False)

        keys = list(tasks.keys())
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)
        res_map = {k: (r if not isinstance(r, Exception) else {"status": "error"}) for k, r in zip(keys, results)}

    vt = res_map.get("vt", {})
    otx = res_map.get("otx", {})
    geoip = res_map.get("geoip", {"country": "File / Non-Network Indicator", "city": "Not Applicable", "asn": "None", "org": "Hash / Advisory Artifact", "source": "Type Classifier"})
    shodan = res_map.get("shodan", {"status": "non_ip_indicator", "ports": [], "cves": [], "hostnames": [], "tags": []})
    abuseipdb = res_map.get("abuseipdb", {"status": "non_ip_indicator", "abuse_score": 0, "total_reports": 0, "isp": "Not Applicable", "usage_type": "Not Applicable"})
    greynoise = res_map.get("greynoise", {"status": "non_ip_indicator", "noise": False, "riot": False, "classification": "not_applicable", "name": "Not Applicable"})
    rdap = res_map.get("rdap", {"status": "non_network_indicator", "registrar_or_network": "Not Applicable", "registration_date": "Not Applicable", "handle": "None"})
    circl = res_map.get("circl", {"status": "non_hash_indicator", "known_good": False, "file_name": "Not Applicable"})

    # 3. Deterministic Risk & False-Positive Guard Scoring (0-100)
    score = 0
    reasons: List[str] = []
    if local_hit:
        score = max(score, int(local_hit.get("confidence", 75)))
        reasons.append(f"Matched ClickHouse warehouse feed: {local_hit.get('source')}")
    if vt.get("malicious", 0) > 0:
        score = max(score, min(100, 45 + vt["malicious"] * 5))
        reasons.append(f"VirusTotal flagged by {vt['malicious']}/{vt.get('total_engines', 0)} security vendors")
    if abuseipdb.get("abuse_score", 0) >= 25:
        score = max(score, int(abuseipdb["abuse_score"]))
        reasons.append(f"AbuseIPDB confidence {abuseipdb['abuse_score']}% ({abuseipdb.get('total_reports', 0)} reports)")
    if otx.get("pulse_count", 0) > 0:
        score = max(score, min(90, 40 + otx["pulse_count"] * 5))
        reasons.append(f"Referenced in {otx['pulse_count']} AlienVault OTX threat pulses")
    if shodan.get("cves"):
        score = max(score, 65)
        reasons.append(f"Shodan InternetDB exposes {len(shodan['cves'])} unpatched CVEs")

    fp_guard = "Clear"
    if (ip_target in KNOWN_BENIGN_IPS) or (domain_target in KNOWN_BENIGN_DOMAINS) or greynoise.get("riot") or circl.get("known_good"):
        fp_guard = "Protected Benign / Known-Good Artifact (False-Positive Guard Active)"
        score = min(score, 10)
        reasons.insert(0, f"Verified known benign/RIOT/NSRL artifact ({circl.get('file_name', 'Infrastructure')}) — blocking suppressed")

    verdict = "CRITICAL" if score >= 85 else "HIGH" if score >= 65 else "MEDIUM" if score >= 35 else "LOW SIGNAL" if score > 0 else "INCONCLUSIVE"

    dossier = {
        "ioc_value": value,
        "ioc_type": itype,
        "resolved_ip": ip_target or "Direct / Non-IP",
        "resolved_domain": domain_target or "Direct / Non-Domain",
        "risk_score": score,
        "verdict": verdict,
        "false_positive_guard": fp_guard,
        "reasons": reasons or ["No scored evidence returned. Source coverage may be incomplete. This does not establish safety."],
        "warehouse_match": local_hit,
        "dns": dns_records,
        "geoip": geoip,
        "shodan": shodan,
        "abuseipdb": abuseipdb,
        "greynoise": greynoise,
        "virustotal": vt,
        "otx": otx,
        "rdap": rdap,
        "circl_hashlookup": circl,
        "enriched_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "cache_hit": False,
    }

    # 4. Auto-Ingest newly confirmed malicious IOCs into ClickHouse Cloud!
    if score >= 65 and not local_hit:
        now_s = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        try:
            await ch_insert_rows(
                "pakintel.iocs",
                [
                    {
                        "ioc_value": value[:512],
                        "ioc_type": itype,
                        "source": "PakIntel Federated Live Mesh",
                        "malware_family": (otx.get("pulses", [{}])[0].get("adversary") if otx.get("pulses") else "") or "live_federated_hit",
                        "threat_type": "federated_enrichment",
                        "apt_group": "",
                        "sector": "Technology & Cloud",
                        "scope": "pakistan" if ".pk" in value.lower() or "PK" in str(geoip.get("country", "")) else "global",
                        "country": str(geoip.get("country", ""))[:32],
                        "asn": str(geoip.get("asn", ""))[:32],
                        "confidence": score,
                        "tlp": "TLP:AMBER",
                        "tags": "auto-ingested,federated",
                        "first_seen": now_s,
                        "last_seen": now_s,
                    }
                ],
            )
        except Exception:
            pass

    await cache_set_json(cache_key, dossier, ttl_seconds=86400)
    return dossier
