import asyncio
import json
import uuid
from quality import inventory_sql, summarize
from config import CLICKHOUSE_PASSWORD, CLICKHOUSE_URL
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from config import GROQ_API_KEY, IOC_TYPES, SECTORS
from db import cache_get_json, cache_set_json, ch_insert_rows, ch_query_json, redis_cmd, sql_quote
from enrichment import enrich_ioc, extract_iocs_from_text
from exporters import export_iocs
from pdf_generator import generate_advisory_pdf

app = FastAPI(
    title="PakIntel-CTI Enterprise Intelligence API",
    version="2.0.0",
    description="PakIntel advisory and inventory reporting",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class BulkTriageRequest(BaseModel):
    raw_text: str
    enrich_top: int = 5


class AdvisoryCreateRequest(BaseModel):
    title: str
    sector: str
    scope: str = "pakistan"
    severity: str = "HIGH"
    tlp: str = "TLP:AMBER"
    apt_group: str = ""
    executive_summary: str = ""
    technical_analysis: str = ""
    use_ai_summary: bool = False


class WebhookTestRequest(BaseModel):
    webhook_url: str
    sector: str = "Banking & Finance"
    scope: str = "pakistan"
    min_confidence: int = 85


@app.get("/api/health")
async def health():
    ch_ver = "offline"
    redis_ok = False
    try:
        res = await ch_query_json("SELECT version() AS v")
        ch_ver = res[0]["v"] if res else "unknown"
    except Exception as e:
        ch_ver = f"error: {e}"
    try:
        pong = await redis_cmd(["PING"])
        redis_ok = pong == "PONG"
    except Exception:
        pass
    return {
        "status": "operational",
        "clickhouse_version": ch_ver,
        "upstash_redis": "connected" if redis_ok else "degraded",
        "sectors_supported": len(SECTORS),
        "ioc_types_supported": len(IOC_TYPES),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/stats")
async def stats(scope: str = Query("all", pattern="^(all|global|pakistan)$")):
    if not CLICKHOUSE_URL or not CLICKHOUSE_PASSWORD:
        raise HTTPException(503, "Warehouse is not configured")
    ckey = f"pakintel:stats:v3:{scope}"
    cached = await cache_get_json(ckey)
    if cached:
        return cached

    where = "" if scope == "all" else f"WHERE scope = {sql_quote(scope)}"
    by_type, by_sector, by_source, by_scope, apt_cnt, cve_cnt, adv_cnt, feeds = await asyncio.gather(
        ch_query_json(inventory_sql(where)),
        ch_query_json(f"SELECT sector, count() AS c FROM pakintel.iocs {where} GROUP BY sector ORDER BY c DESC"),
        ch_query_json(f"SELECT source, count() AS c FROM pakintel.iocs {where} GROUP BY source ORDER BY c DESC LIMIT 12"),
        ch_query_json("SELECT scope, count() AS c FROM pakintel.iocs GROUP BY scope"),
        ch_query_json("SELECT uniq(apt_id) AS c FROM pakintel.apt_groups"),
        ch_query_json("SELECT uniq(cve_id) AS c FROM pakintel.cves"),
        ch_query_json("SELECT uniq(advisory_id) AS c FROM pakintel.advisories"),
        ch_query_json("SELECT feed_name, ioc_type_scope, records_loaded, duration_sec, status, run_at FROM pakintel.feed_runs ORDER BY run_at DESC LIMIT 15"),
    )
    inventory = summarize(by_type)

    data = {
        "scope": scope,
        **inventory,
        "total_iocs": inventory["distinct_candidates"],
        "counted_at": datetime.now(timezone.utc).isoformat(),
        "apt_groups_count": int(apt_cnt[0]["c"]) if apt_cnt else 0,
        "cves_count": int(cve_cnt[0]["c"]) if cve_cnt else 0,
        "advisories_count": int(adv_cnt[0]["c"]) if adv_cnt else 0,
        "by_type": [{"type": r["ioc_type"], "count": int(r["distinct_values"]),
                     "stored": int(r["stored"])} for r in by_type],
        "by_sector": [{"sector": r["sector"], "count": int(r["c"])} for r in by_sector],
        "by_source": [{"source": r["source"], "count": int(r["c"])} for r in by_source],
        "by_scope": [{"scope": r["scope"], "count": int(r["c"])} for r in by_scope],
        "recent_feed_runs": feeds,
        "sectors_list": SECTORS,
        "ioc_types_list": IOC_TYPES,
    }
    await cache_set_json(ckey, data, ttl_seconds=120)
    return data


@app.get("/api/iocs")
async def list_iocs(
    q: str = "",
    ioc_type: str = "all",
    sector: str = "all",
    scope: str = "all",
    source: str = "all",
    min_confidence: int = 0,
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
):
    conds = []
    if q.strip():
        qv = sql_quote(q.strip())
        conds.append(f"(positionCaseInsensitive(ioc_value, {qv}) > 0 OR positionCaseInsensitive(malware_family, {qv}) > 0 OR positionCaseInsensitive(tags, {qv}) > 0)")
    if ioc_type != "all":
        conds.append(f"ioc_type = {sql_quote(ioc_type)}")
    if sector != "all":
        conds.append(f"sector = {sql_quote(sector)}")
    if scope != "all":
        conds.append(f"scope = {sql_quote(scope)}")
    if source != "all":
        conds.append(f"source = {sql_quote(source)}")
    if min_confidence > 0:
        conds.append(f"confidence >= {int(min_confidence)}")

    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    offset = (page - 1) * limit

    count_rows, rows = await asyncio.gather(
        ch_query_json(f"SELECT count() AS c FROM pakintel.iocs {where}"),
        ch_query_json(
            f"SELECT ioc_value, ioc_type, source, malware_family, threat_type, apt_group, sector, scope, confidence, tlp, tags, first_seen, last_seen "
            f"FROM pakintel.iocs {where} ORDER BY (source != 'VirusShare Archive') DESC, confidence DESC, last_seen DESC LIMIT {limit} OFFSET {offset}"
        ),
    )
    total = int(count_rows[0]["c"]) if count_rows else 0
    return {"total": total, "page": page, "limit": limit, "items": rows}


@app.get("/api/enrich")
async def api_enrich(indicator: str = Query(..., min_length=2), refresh: bool = False):
    return await enrich_ioc(indicator, force_refresh=refresh)


@app.post("/api/bulk-triage")
async def bulk_triage(req: BulkTriageRequest):
    if not CLICKHOUSE_URL or not CLICKHOUSE_PASSWORD:
        raise HTTPException(503, "Warehouse is not configured")
    extracted = extract_iocs_from_text(req.raw_text, limit=500)
    if not extracted:
        return {"extracted_count": 0, "matched_count": 0, "results": []}

    values = [v for v, _ in extracted]
    quoted_list = ", ".join(sql_quote(v) for v in values)
    hits = await ch_query_json(
        f"SELECT ioc_value, ioc_type, source, malware_family, threat_type, sector, scope, confidence, last_seen "
        f"FROM pakintel.iocs WHERE ioc_value IN ({quoted_list}) LIMIT 500"
    )
    hit_map = {h["ioc_value"]: h for h in hits}

    results = []
    for val, itype in extracted:
        m = hit_map.get(val)
        results.append({
            "ioc_value": val,
            "ioc_type": itype,
            "matched_in_warehouse": bool(m),
            "confidence": int(m["confidence"]) if m and m.get("confidence") is not None else None,
            "source": m["source"] if m else "Not in Local Warehouse (Click to Live Enrich)",
            "malware_family": m["malware_family"] if m else "Unlisted",
            "sector": m["sector"] if m else "Unclassified",
        })

    results.sort(key=lambda x: x["confidence"] if x["confidence"] is not None else -1, reverse=True)
    return {
        "extracted_count": len(extracted),
        "matched_count": len(hit_map),
        "results": results,
    }


@app.get("/api/apts")
async def list_apts(scope: str = "all", q: str = ""):
    conds = []
    if scope != "all":
        conds.append(f"target_scope = {sql_quote(scope)}")
    if q.strip():
        qv = sql_quote(q.strip())
        conds.append(f"(positionCaseInsensitive(name, {qv}) > 0 OR positionCaseInsensitive(aliases, {qv}) > 0 OR positionCaseInsensitive(target_sectors, {qv}) > 0)")
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    rows = await ch_query_json(
        f"SELECT apt_id, name, aliases, origin_country, target_scope, target_sectors, techniques_json, substring(description, 1, 320) AS description, ioc_count, last_updated "
        f"FROM pakintel.apt_groups FINAL {where} ORDER BY target_scope DESC, ioc_count DESC LIMIT 120"
    )
    for r in rows:
        try:
            r["techniques"] = json.loads(r.get("techniques_json") or "[]")[:12]
        except Exception:
            r["techniques"] = []
        r.pop("techniques_json", None)
    return {"total": len(rows), "items": rows}


@app.get("/api/cves")
async def list_cves(sector: str = "all", ransomware: str = "all", q: str = "", limit: int = Query(100, le=300)):
    conds = []
    if sector != "all":
        conds.append(f"sector = {sql_quote(sector)}")
    if ransomware != "all":
        conds.append(f"ransomware_use = {sql_quote(ransomware)}")
    if q.strip():
        qv = sql_quote(q.strip())
        conds.append(f"(positionCaseInsensitive(cve_id, {qv}) > 0 OR positionCaseInsensitive(vendor, {qv}) > 0 OR positionCaseInsensitive(product, {qv}) > 0)")
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    rows = await ch_query_json(f"SELECT * FROM pakintel.cves FINAL {where} ORDER BY date_added DESC LIMIT {limit}")
    return {"total": len(rows), "items": rows}


@app.get("/api/sectors/{sector_name}")
async def sector_workspace(sector_name: str, scope: str = "all"):
    s_cond = f"sector = {sql_quote(sector_name)}"
    if scope != "all":
        s_cond += f" AND scope = {sql_quote(scope)}"
    cnt = await ch_query_json(f"SELECT count() AS c FROM pakintel.iocs WHERE {s_cond}")
    by_type = await ch_query_json(f"SELECT ioc_type, count() AS c FROM pakintel.iocs WHERE {s_cond} GROUP BY ioc_type ORDER BY c DESC")
    top_iocs = await ch_query_json(f"SELECT * FROM pakintel.iocs WHERE {s_cond} ORDER BY confidence DESC, last_seen DESC LIMIT 30")
    cves = await ch_query_json(f"SELECT * FROM pakintel.cves FINAL WHERE sector = {sql_quote(sector_name)} ORDER BY epss_score DESC LIMIT 15")
    apts = await ch_query_json(f"SELECT apt_id, name, aliases, target_scope, target_sectors, ioc_count FROM pakintel.apt_groups FINAL WHERE positionCaseInsensitive(target_sectors, {sql_quote(sector_name)}) > 0 LIMIT 15")
    return {
        "sector": sector_name,
        "scope": scope,
        "total_iocs": int(cnt[0]["c"]) if cnt else 0,
        "by_type": by_type,
        "top_iocs": top_iocs,
        "cves": cves,
        "apts": apts,
    }


@app.get("/api/advisories")
async def list_advisories(scope: str = "all"):
    where = "" if scope == "all" else f"WHERE scope = {sql_quote(scope)}"
    rows = await ch_query_json(f"SELECT * FROM pakintel.advisories FINAL {where} ORDER BY created_at DESC LIMIT 50")
    return {"items": rows}


@app.post("/api/advisories")
async def create_advisory(req: AdvisoryCreateRequest):
    adv_id = f"{'PKCERT' if req.scope == 'pakistan' else 'GLOBAL'}-ADV-{datetime.now(timezone.utc).strftime('%Y')}-{str(uuid.uuid4())[:4].upper()}"
    exec_sum = req.executive_summary
    tech = req.technical_analysis

    if req.use_ai_summary and GROQ_API_KEY and not exec_sum:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={"Authorization": f"Bearer {GROQ_API_KEY}"},
                    json={
                        "model": "llama-3.3-70b-versatile",
                        "messages": [
                            {"role": "system", "content": "You are a Principal CTI Analyst writing a concise, formal PKCERT/CISA executive advisory summary in 3 sentences without hype or emojis."},
                            {"role": "user", "content": f"Title: {req.title}. Sector: {req.sector}. Scope: {req.scope}. APT: {req.apt_group}. Severity: {req.severity}."},
                        ],
                    },
                )
                if r.status_code == 200:
                    exec_sum = r.json()["choices"][0]["message"]["content"].strip()
        except Exception:
            pass

    if not exec_sum:
        exec_sum = f"PakIntel-CTI telemetry has identified elevated {req.severity} threat activity targeting the {req.sector} sector ({req.scope.upper()} scope), attributed to {req.apt_group or 'tracked threat infrastructure'}."
    if not tech:
        tech = f"Live multi-source correlation across ClickHouse warehouse feeds (Abuse.ch, Hagezi TIF, FireHOL, AlienVault OTX, and CISA KEV) confirms active C2, phishing, and malware delivery targeting {req.sector} assets."

    row = {
        "advisory_id": adv_id,
        "title": req.title,
        "tlp": req.tlp,
        "severity": req.severity,
        "sector": req.sector,
        "scope": req.scope,
        "apt_group": req.apt_group or "Multi-Actor / Tracked Cluster",
        "executive_summary": exec_sum,
        "technical_analysis": tech,
        "mitre_json": json.dumps([
            {"id": "T1566", "name": "Phishing", "tactic": "initial-access"},
            {"id": "T1071", "name": "Application Layer Protocol C2", "tactic": "command-and-control"},
            {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "initial-access"},
        ]),
        "iocs_json": "[]",
        "mitigations_json": json.dumps([
            f"Deploy PakIntel-CTI live firewall feed (Palo Alto EDL / FortiGate) filtered for {req.sector}.",
            "Enforce MFA and inspect outbound DNS/TLS traffic against attached verified indicators.",
            "Patch CISA KEV vulnerabilities prioritized for this sector within 48 hours.",
        ]),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
    }
    await ch_insert_rows("pakintel.advisories", [row])
    return row


@app.get("/api/advisories/{advisory_id}/pdf")
async def download_advisory_pdf(advisory_id: str):
    rows = await ch_query_json(f"SELECT * FROM pakintel.advisories FINAL WHERE advisory_id = {sql_quote(advisory_id)} LIMIT 1")
    if not rows:
        raise HTTPException(status_code=404, detail="Advisory not found")
    adv = rows[0]
    live_iocs = await ch_query_json(
        f"SELECT ioc_value, ioc_type, malware_family, threat_type, confidence, source "
        f"FROM pakintel.iocs WHERE sector = {sql_quote(adv['sector'])} ORDER BY confidence DESC, last_seen DESC LIMIT 25"
    )
    pdf_bytes = generate_advisory_pdf(adv, live_iocs)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{advisory_id}.pdf"'},
    )


@app.get("/api/export")
async def export_settings_engine(
    fmt: str = Query("stix21"),
    sector: str = "all",
    scope: str = "all",
    ioc_type: str = "all",
    min_confidence: int = 75,
    tlp: str = "TLP:AMBER",
    defang: bool = False,
    limit: int = Query(500, ge=1, le=5000),
):
    conds = [f"confidence >= {int(min_confidence)}"]
    if sector != "all":
        conds.append(f"sector = {sql_quote(sector)}")
    if scope != "all":
        conds.append(f"scope = {sql_quote(scope)}")
    if ioc_type != "all":
        conds.append(f"ioc_type = {sql_quote(ioc_type)}")
    where = "WHERE " + " AND ".join(conds)
    rows = await ch_query_json(
        f"SELECT ioc_value, ioc_type, source, malware_family, threat_type, sector, scope, confidence, last_seen "
        f"FROM pakintel.iocs {where} ORDER BY confidence DESC, last_seen DESC LIMIT {limit}"
    )
    content, media_type, filename = export_iocs(
        rows, fmt=fmt, sector="All Sectors" if sector == "all" else sector, scope=scope, tlp=tlp, should_defang=defang
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/feed/{fmt}")
async def live_siem_pull_feed(
    fmt: str,
    sector: str = "all",
    scope: str = "all",
    min_confidence: int = 85,
    limit: int = Query(1000, ge=1, le=10000),
):
    """Live HTTP Pull Feed for Palo Alto EDL, FortiGate, Splunk, Sentinel, MISP, STIX 2.1."""
    conds = [f"confidence >= {int(min_confidence)}"]
    if sector != "all":
        conds.append(f"sector = {sql_quote(sector)}")
    if scope != "all":
        conds.append(f"scope = {sql_quote(scope)}")
    rows = await ch_query_json(
        f"SELECT ioc_value, ioc_type, source, malware_family, threat_type, sector, scope, confidence, last_seen "
        f"FROM pakintel.iocs WHERE {' AND '.join(conds)} ORDER BY last_seen DESC LIMIT {limit}"
    )
    content, media_type, _ = export_iocs(rows, fmt=fmt, sector=sector, scope=scope)
    return Response(content=content, media_type=media_type)


@app.post("/api/webhook/test")
async def webhook_push_test(req: WebhookTestRequest):
    rows = await ch_query_json(
        f"SELECT ioc_value, ioc_type, malware_family, confidence, source FROM pakintel.iocs "
        f"WHERE sector = {sql_quote(req.sector)} AND confidence >= {int(req.min_confidence)} ORDER BY last_seen DESC LIMIT 5"
    )
    payload = {
        "text": f"[PakIntel-CTI Alert] {len(rows)} High-Confidence IOCs for {req.sector} ({req.scope.upper()})",
        "sector": req.sector,
        "scope": req.scope,
        "indicators": rows,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post(req.webhook_url, json=payload)
        return {"delivered": 200 <= r.status_code < 300, "http_status": r.status_code, "payload_preview": payload}
    except Exception as e:
        return {"delivered": False, "error": str(e), "payload_preview": payload}
