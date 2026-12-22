-- Billion-Scale Enterprise Archive Schema for ClickHouse (DigitalOcean / Azure Student VM)
-- ZSTD compression shrinks 1B IOCs from ~300 GB to ~35-50 GB with sub-10ms Bloom Filter lookups.

CREATE DATABASE IF NOT EXISTS pakintel;

CREATE TABLE IF NOT EXISTS pakintel.iocs
(
    ioc_value       String CODEC(ZSTD(3)),
    ioc_type        LowCardinality(String),
    source          LowCardinality(String),
    malware_family  LowCardinality(String),
    threat_type     LowCardinality(String),
    apt_group       LowCardinality(String),
    sector          LowCardinality(String),
    scope           LowCardinality(String),
    confidence      UInt8,
    tlp             LowCardinality(String),
    tags            String CODEC(ZSTD(3)),
    first_seen      DateTime,
    last_seen       DateTime,
    INDEX idx_ioc_bf ioc_value TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(last_seen)
PARTITION BY toYYYYMM(last_seen)
ORDER BY (ioc_type, ioc_value)
TTL last_seen + INTERVAL 180 DAY;
