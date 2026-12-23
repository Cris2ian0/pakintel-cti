import os
from dotenv import load_dotenv

load_dotenv()

CLICKHOUSE_URL = os.getenv("CLICKHOUSE_URL", "").rstrip("/")
CLICKHOUSE_USER = os.getenv("CLICKHOUSE_USER", "default")
CLICKHOUSE_PASSWORD = os.getenv("CLICKHOUSE_PASSWORD", "")

UPSTASH_REDIS_REST_URL = os.getenv("UPSTASH_REDIS_REST_URL", "").rstrip("/")
UPSTASH_REDIS_REST_TOKEN = os.getenv("UPSTASH_REDIS_REST_TOKEN", "")

OTX_API_KEY = os.getenv("OTX_API_KEY", "")
VT_API_KEY = os.getenv("VT_API_KEY", "")
ABUSECH_AUTH_KEY = os.getenv("ABUSECH_AUTH_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
IPINFO_TOKEN = os.getenv("IPINFO_TOKEN", "")
GREYNOISE_API_KEY = os.getenv("GREYNOISE_API_KEY", "")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")

SECTORS = [
    "Banking & Finance",
    "Telecommunications",
    "Education & Research",
    "Government & Defense",
    "Energy & Utilities",
    "Healthcare & Pharma",
    "Technology & Cloud",
    "Retail & E-Commerce",
    "Aviation & Transport",
    "Manufacturing & ICS",
    "Media & Civil Society",
    "Legal & Enterprise",
]

IOC_TYPES = [
    "ipv4", "ipv6", "domain", "url", "sha256", "md5",
    "sha1", "cve", "ssl_hash", "email", "crypto", "asn",
]
