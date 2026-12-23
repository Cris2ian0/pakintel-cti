import base64
import json
from typing import Any, Dict, List, Optional
import httpx
from config import (
    CLICKHOUSE_PASSWORD,
    CLICKHOUSE_URL,
    CLICKHOUSE_USER,
    UPSTASH_REDIS_REST_TOKEN,
    UPSTASH_REDIS_REST_URL,
)


def _ch_headers() -> Dict[str, str]:
    token = base64.b64encode(f"{CLICKHOUSE_USER}:{CLICKHOUSE_PASSWORD}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def sql_quote(val: str) -> str:
    """Safe single-quoted ClickHouse string literal."""
    escaped = val.replace("\\", "\\\\").replace("'", "\\'").replace("\x00", "")
    return f"'{escaped}'"


async def ch_query_json(sql: str, timeout: float = 30.0) -> List[Dict[str, Any]]:
    if not CLICKHOUSE_URL or not CLICKHOUSE_PASSWORD:
        return []
    q = sql.strip().rstrip(";") + " FORMAT JSON"
    async with httpx.AsyncClient(timeout=timeout) as client:
        r = await client.post(CLICKHOUSE_URL, content=q.encode("utf-8"), headers=_ch_headers())
        r.raise_for_status()
        payload = r.json()
        return payload.get("data", [])


async def ch_insert_rows(table: str, rows: List[Dict[str, Any]]) -> int:
    if not rows or not CLICKHOUSE_URL or not CLICKHOUSE_PASSWORD:
        return 0
    ndjson = "\n".join(json.dumps(row, ensure_ascii=False) for row in rows)
    async with httpx.AsyncClient(timeout=30.0) as client:
        r = await client.post(
            CLICKHOUSE_URL,
            params={"query": f"INSERT INTO {table} FORMAT JSONEachRow"},
            content=ndjson.encode("utf-8"),
            headers={**_ch_headers(), "Content-Type": "application/x-ndjson"},
        )
        r.raise_for_status()
    return len(rows)


# ---------------------------------------------------------------------------
# Upstash Redis REST Client (24h Enrichment Cache & Quota Shield)
# ---------------------------------------------------------------------------
async def redis_cmd(args: List[Any]) -> Any:
    if not UPSTASH_REDIS_REST_URL or not UPSTASH_REDIS_REST_TOKEN:
        return None
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.post(
                UPSTASH_REDIS_REST_URL,
                json=args,
                headers={"Authorization": f"Bearer {UPSTASH_REDIS_REST_TOKEN}"},
            )
            if r.status_code == 200:
                return r.json().get("result")
    except Exception:
        return None
    return None


async def cache_get_json(key: str) -> Optional[Any]:
    raw = await redis_cmd(["GET", key])
    if raw and isinstance(raw, str):
        try:
            return json.loads(raw)
        except Exception:
            return None
    return None


async def cache_set_json(key: str, value: Any, ttl_seconds: int = 86400) -> None:
    await redis_cmd(["SET", key, json.dumps(value, ensure_ascii=False), "EX", str(ttl_seconds)])
