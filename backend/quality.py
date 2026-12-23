"""Read-only inventory accounting. Does not assert maliciousness."""
TARGET = 5_000_000
TYPES = {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256",
         "email", "crypto", "ssl_hash", "ja3", "jarm"}


def inventory_sql(where=""):
    return f"""
    SELECT ioc_type, count() AS stored,
           uniqExactIf(clean, lower(clean) NOT IN ('','n/a','unknown','null','none','-')) AS distinct_values
    FROM (
      SELECT ioc_type, if(ioc_type IN ('domain','md5','sha1','sha256','ssl_hash'),
             lower(trimBoth(ioc_value)), trimBoth(ioc_value)) AS clean
      FROM pakintel.iocs {where}
    ) GROUP BY ioc_type ORDER BY distinct_values DESC
    """


def summarize(rows):
    stored = sum(int(r["stored"]) for r in rows)
    candidates = sum(int(r["distinct_values"]) for r in rows if r["ioc_type"] in TYPES)
    return dict(stored_rows=stored, distinct_candidates=candidates,
                candidate_target=TARGET, candidate_gap=max(0, TARGET-candidates))
