# PakIntel-CTI

**Global & Pakistan 12-Sector Threat Intelligence, APT Tracking, Formal Advisory Generator & Organization Integration Platform.**

- **Live Cloud Platform:** https://pakintel.aegis-cti.workers.dev
- **Database:** Cloudflare D1 (`pakintel-cti-db`, indexed SQL) + Automated 6-hour Cloudflare Cron & GitHub Actions sync (zero laptop CPU/storage usage)
- **Billion-Scale VM Pack:** `deploy/docker-compose.yml` + `deploy/clickhouse_schema.sql` (ClickHouse ZSTD + DragonflyDB + Meilisearch for DigitalOcean/Azure Student VMs)

## Core Capabilities
1. **Dual-Scope Intelligence:** Switch instantaneously between **Pakistan Focus** and **Global Mode**.
2. **12 Industry Sectors:** Banking & Finance, Telecommunications, Education & Research, Government & Defense, Energy & Utilities, Healthcare & Pharma, Technology & Cloud, Retail & E-Commerce, Aviation & Transport, Manufacturing & ICS, Media & Civil Society, Legal & Enterprise.
3. **Official MITRE ATT&CK APT Dossiers:** SideWinder (G0121), Transparent Tribe / APT36 (G0134), Patchwork (G0040), Bitter (G0100), Donot Team (G0139), Lazarus Group (G0032), TA505 (G0092), MuddyWater (G0069), APT33, APT28, Volt Typhoon, FIN7.
4. **Live Threat Feeds:** Abuse.ch ThreatFox, OpenPhish, FireHOL Level 1, CISA KEV (Known Exploited Vulnerabilities), and optional AlienVault OTX.
5. **IOC Search & Raw Report Extractor:** Indexed SQL search + automatic defanging (`hxxp://`, `[.]`) and database cross-check.
6. **Formal Threat Advisory Builder:** Generates PKCERT/CISA-style sector advisories with TLP markings (`TLP:AMBER`, `TLP:GREEN`, `TLP:CLEAR`), print-to-PDF, and organization selection toggles.
7. **Export Settings Engine & Org Integration Hub:** Export or live-poll in **10 formats**: OASIS STIX 2.1, MISP Event, Sigma YAML, Splunk SPL, Microsoft Sentinel KQL, Palo Alto EDL, FortiGate Feed, CSV, Markdown, and JSON + Webhook Push payload.
