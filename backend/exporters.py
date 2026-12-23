import csv
import io
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple


def defang(val: str) -> str:
    return val.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def export_iocs(
    rows: List[Dict[str, Any]],
    fmt: str,
    sector: str = "All Sectors",
    scope: str = "all",
    tlp: str = "TLP:AMBER",
    should_defang: bool = False,
) -> Tuple[str, str, str]:
    """
    Organization Export Settings Engine — 10 Native Enterprise Security Formats.
    Returns (content, media_type, filename).
    """
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    slug = sector.lower().replace(" ", "_").replace("&", "and")
    f = fmt.lower()

    def val_of(r: Dict[str, Any]) -> str:
        v = str(r.get("ioc_value", ""))
        return defang(v) if should_defang else v

    if f == "paloalto":
        lines = [f"# PakIntel-CTI Palo Alto EDL | Sector: {sector} | Scope: {scope} | {tlp} | Generated: {now_iso}"]
        lines.extend(val_of(r) for r in rows)
        return "\n".join(lines), "text/plain", f"pakintel_{slug}_edl.txt"

    if f == "fortigate":
        lines = [f"# PakIntel-CTI FortiGate External Threat Feed | {sector} | {tlp} | {now_iso}"]
        lines.extend(val_of(r) for r in rows)
        return "\n".join(lines), "text/plain", f"pakintel_{slug}_fortigate.txt"

    if f == "splunk":
        ips = [r["ioc_value"] for r in rows if r.get("ioc_type") == "ipv4"][:100]
        doms = [r["ioc_value"] for r in rows if r.get("ioc_type") in ("domain", "url")][:100]
        hashes = [r["ioc_value"] for r in rows if r.get("ioc_type") in ("sha256", "md5", "sha1")][:100]
        parts = [f"// PakIntel-CTI Splunk SPL | Sector: {sector} | {tlp} | {now_iso}"]
        clauses = []
        if ips:
            clauses.append("dest_ip IN (" + ", ".join(f'"{x}"' for x in ips) + ")")
        if doms:
            clauses.append("query IN (" + ", ".join(f'"{x}"' for x in doms) + ")")
        if hashes:
            clauses.append("file_hash IN (" + ", ".join(f'"{x}"' for x in hashes) + ")")
        parts.append("index=* (" + (" OR ".join(clauses) if clauses else 'sourcetype="firewall"') + ")")
        parts.append("| stats count values(src_ip) values(dest_ip) values(query) by host, sourcetype | sort -count")
        return "\n".join(parts), "text/plain", f"pakintel_{slug}_splunk.spl"

    if f == "sentinel":
        vals = [r["ioc_value"] for r in rows[:200]]
        joined = ",\n    ".join(f'"{v}"' for v in vals)
        kql = (
            f"// PakIntel-CTI Microsoft Sentinel KQL | Sector: {sector} | {tlp} | {now_iso}\n"
            f"let PakIntelIOCs = dynamic([\n    {joined}\n]);\n"
            "union CommonSecurityLog, DnsEvents, DeviceNetworkEvents, DeviceFileEvents\n"
            "| where TimeGenerated > ago(7d)\n"
            "| where DestinationIP in (PakIntelIOCs) or Name in (PakIntelIOCs) or RemoteUrl in (PakIntelIOCs) or SHA256 in (PakIntelIOCs)\n"
            "| summarize Hits=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by DeviceName, DestinationIP, Name\n"
            "| sort by Hits desc\n"
        )
        return kql, "text/plain", f"pakintel_{slug}_sentinel.kql"

    if f == "sigma":
        sample_vals = [r["ioc_value"] for r in rows[:80]]
        items_yaml = "\n".join(f"      - '{v}'" for v in sample_vals)
        sigma = (
            f"title: PakIntel-CTI {sector} High-Confidence Threat Indicators\n"
            f"id: {uuid.uuid4()}\n"
            f"status: production\n"
            f"description: Automated Sigma detection bundle for {sector} ({scope.upper()}) — {tlp}\n"
            f"author: PakIntel-CTI Platform\n"
            f"date: {now_iso[:10]}\n"
            "logsource:\n"
            "  category: network_connection\n"
            "detection:\n"
            "  selection_ioc:\n"
            "    DestinationHostname|contains:\n"
            f"{items_yaml}\n"
            "  condition: selection_ioc\n"
            "level: high\n"
            "tags:\n"
            "  - attack.command_and_control\n"
            f"  - tlp.{tlp.split(':')[-1].lower()}\n"
        )
        return sigma, "application/x-yaml", f"pakintel_{slug}_sigma.yml"

    if f == "suricata":
        lines = [f"# PakIntel-CTI Suricata/Snort IDS Rules | Sector: {sector} | {tlp} | {now_iso}"]
        sid = 9100001
        for r in rows[:200]:
            itype = r.get("ioc_type", "")
            val = r.get("ioc_value", "").replace('"', "")
            fam = str(r.get("malware_family", "Threat")).replace('"', "")
            if itype == "ipv4":
                lines.append(f'alert ip any any -> {val} any (msg:"PakIntel-CTI {sector} {fam}"; classtype:trojan-activity; sid:{sid}; rev:1;)')
            elif itype in ("domain", "url"):
                lines.append(f'alert dns any any -> any any (msg:"PakIntel-CTI DNS {fam}"; dns.query; content:"{val[:120]}"; nocase; sid:{sid}; rev:1;)')
            sid += 1
        return "\n".join(lines), "text/plain", f"pakintel_{slug}_suricata.rules"

    if f == "stix21":
        objects = []
        for r in rows[:500]:
            itype = r.get("ioc_type", "domain")
            v = str(r.get("ioc_value", "")).replace("'", "")
            if itype == "ipv4":
                pat = f"[ipv4-addr:value = '{v}']"
            elif itype == "url":
                pat = f"[url:value = '{v}']"
            elif itype in ("sha256", "md5", "sha1"):
                pat = f"[file:hashes.'{itype.upper()}' = '{v}']"
            else:
                pat = f"[domain-name:value = '{v}']"
            objects.append(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, v)}",
                    "created": now_iso,
                    "modified": now_iso,
                    "name": f"{r.get('malware_family') or 'Threat'} ({itype})",
                    "pattern": pat,
                    "pattern_type": "stix",
                    "valid_from": now_iso,
                    "confidence": int(r.get("confidence", 80)),
                    "labels": [r.get("sector", sector), r.get("scope", scope), tlp],
                }
            )
        bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
        return json.dumps(bundle, indent=2), "application/json", f"pakintel_{slug}_stix21.json"

    if f == "misp":
        attrs = []
        type_map = {"ipv4": "ip-dst", "domain": "domain", "url": "url", "sha256": "sha256", "md5": "md5", "sha1": "sha1", "cve": "vulnerability", "email": "email-src"}
        for r in rows[:500]:
            attrs.append(
                {
                    "type": type_map.get(r.get("ioc_type", ""), "other"),
                    "category": "Network activity" if r.get("ioc_type") in ("ipv4", "domain", "url") else "Payload delivery",
                    "value": val_of(r),
                    "to_ids": True,
                    "comment": f"{r.get('source')} | {r.get('malware_family')} | {r.get('sector')}",
                }
            )
        event = {
            "Event": {
                "info": f"PakIntel-CTI {sector} ({scope.upper()}) Intelligence Feed",
                "threat_level_id": "1",
                "analysis": "2",
                "date": now_iso[:10],
                "Tag": [{"name": tlp.lower()}, {"name": f"sector:{slug}"}],
                "Attribute": attrs,
            }
        }
        return json.dumps(event, indent=2), "application/json", f"pakintel_{slug}_misp.json"

    if f == "markdown":
        lines = [
            f"# PakIntel-CTI Threat Intelligence Brief — {sector}",
            f"**Scope:** {scope.upper()} | **Classification:** {tlp} | **Generated:** {now_iso} | **Indicators:** {len(rows)}",
            "",
            "| Indicator | Type | Malware / Threat | Sector | Confidence | Source |",
            "| :--- | :--- | :--- | :--- | :---: | :--- |",
        ]
        for r in rows[:250]:
            lines.append(
                f"| `{val_of(r)}` | {r.get('ioc_type')} | {r.get('malware_family') or r.get('threat_type')} | {r.get('sector')} | {r.get('confidence')}% | {r.get('source')} |"
            )
        return "\n".join(lines), "text/markdown", f"pakintel_{slug}_brief.md"

    # Default: RFC-4180 CSV
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ioc_value", "ioc_type", "malware_family", "threat_type", "sector", "scope", "confidence", "tlp", "source", "last_seen"])
    for r in rows:
        writer.writerow([
            val_of(r), r.get("ioc_type"), r.get("malware_family"), r.get("threat_type"),
            r.get("sector"), r.get("scope"), r.get("confidence"), tlp, r.get("source"), r.get("last_seen"),
        ])
    return buf.getvalue(), "text/csv", f"pakintel_{slug}_iocs.csv"
