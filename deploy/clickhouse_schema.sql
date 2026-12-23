-- PakIntel-CTI Production ClickHouse Cloud Schema (Billion-Scale ZSTD + Bloom Filter)
-- Supports ALL 12 IOC types + 12 Industry Sectors (Global & Pakistan Dual-Scope)

CREATE DATABASE IF NOT EXISTS pakintel;

CREATE TABLE IF NOT EXISTS pakintel.iocs
(
    ioc_value       String CODEC(ZSTD(3)),
    ioc_type        LowCardinality(String),   -- ipv4, ipv6, domain, url, sha256, md5, sha1, cve, ssl_hash, email, crypto, asn
    source          LowCardinality(String),
    malware_family  LowCardinality(String),
    threat_type     LowCardinality(String),
    apt_group       LowCardinality(String),
    sector          LowCardinality(String),   -- 12 sectors
    scope           LowCardinality(String),   -- global, pakistan
    country         LowCardinality(String),
    asn             String CODEC(ZSTD(3)),
    confidence      UInt8,
    tlp             LowCardinality(String),
    tags            String CODEC(ZSTD(3)),
    first_seen      DateTime,
    last_seen       DateTime,
    INDEX idx_ioc_bf ioc_value TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_tags_tok tags TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,
    INDEX idx_malware_bf malware_family TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(last_seen)
PARTITION BY toYYYYMM(last_seen)
ORDER BY (ioc_type, ioc_value);

CREATE TABLE IF NOT EXISTS pakintel.apt_groups
(
    apt_id          String,
    name            String,
    aliases         String CODEC(ZSTD(3)),
    origin_country  LowCardinality(String),
    target_scope    LowCardinality(String),   -- pakistan, global
    target_sectors  String CODEC(ZSTD(3)),
    techniques_json String CODEC(ZSTD(3)),
    description     String CODEC(ZSTD(3)),
    ioc_count       UInt32,
    last_updated    DateTime
)
ENGINE = ReplacingMergeTree(last_updated)
ORDER BY (apt_id);

CREATE TABLE IF NOT EXISTS pakintel.cves
(
    cve_id              String,
    vendor              LowCardinality(String),
    product             String CODEC(ZSTD(3)),
    vulnerability_name  String CODEC(ZSTD(3)),
    short_description   String CODEC(ZSTD(3)),
    required_action     String CODEC(ZSTD(3)),
    ransomware_use      LowCardinality(String),
    epss_score          Float32,
    epss_percentile     Float32,
    sector              LowCardinality(String),
    scope               LowCardinality(String),
    date_added          Date,
    due_date            Date,
    last_updated        DateTime
)
ENGINE = ReplacingMergeTree(last_updated)
ORDER BY (cve_id);

CREATE TABLE IF NOT EXISTS pakintel.advisories
(
    advisory_id         String,
    title               String CODEC(ZSTD(3)),
    tlp                 LowCardinality(String),
    severity            LowCardinality(String),
    sector              LowCardinality(String),
    scope               LowCardinality(String),
    apt_group           LowCardinality(String),
    executive_summary   String CODEC(ZSTD(3)),
    technical_analysis  String CODEC(ZSTD(3)),
    mitre_json          String CODEC(ZSTD(3)),
    iocs_json           String CODEC(ZSTD(3)),
    mitigations_json    String CODEC(ZSTD(3)),
    created_at          DateTime
)
ENGINE = ReplacingMergeTree(created_at)
ORDER BY (advisory_id);

CREATE TABLE IF NOT EXISTS pakintel.feed_runs
(
    run_id          String,
    feed_name       LowCardinality(String),
    ioc_type_scope  LowCardinality(String),
    records_loaded  UInt64,
    duration_sec    Float32,
    status          LowCardinality(String),
    error_msg       String CODEC(ZSTD(3)),
    run_at          DateTime
)
ENGINE = MergeTree()
ORDER BY (run_at, feed_name);
