export const DEFAULT_API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "https://pakintel-api.vercel.app";

export function getApiBase(): string {
  if (typeof window !== "undefined") {
    const saved = window.localStorage.getItem("pakintel_api_base");
    if (saved) return saved.replace(/\/+$/, "");
  }
  return DEFAULT_API_BASE.replace(/\/+$/, "");
}

export function setApiBase(url: string): void {
  if (typeof window !== "undefined") {
    window.localStorage.setItem("pakintel_api_base", url.trim().replace(/\/+$/, ""));
  }
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const base = getApiBase();
  const res = await fetch(`${base}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    const text = await res.text().catch(() => res.statusText);
    throw new Error(`API ${res.status}: ${text}`);
  }
  return res.json();
}

export const SECTORS = [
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
] as const;

export const IOC_TYPES = [
  "ipv4",
  "ipv6",
  "domain",
  "url",
  "sha256",
  "md5",
  "sha1",
  "cve",
  "ssl_hash",
  "email",
  "crypto",
  "asn",
] as const;

export const EXPORT_FORMATS = [
  { id: "stix21", label: "STIX 2.1 Bundle (JSON)", ext: ".json" },
  { id: "misp", label: "MISP Event (JSON)", ext: ".json" },
  { id: "sigma", label: "Sigma Detection Rule (YAML)", ext: ".yml" },
  { id: "splunk", label: "Splunk SPL Query", ext: ".spl" },
  { id: "sentinel", label: "Microsoft Sentinel KQL", ext: ".kql" },
  { id: "paloalto", label: "Palo Alto Firewall EDL", ext: ".txt" },
  { id: "fortigate", label: "FortiGate Threat Feed", ext: ".txt" },
  { id: "suricata", label: "Suricata / Snort IDS Rules", ext: ".rules" },
  { id: "csv", label: "RFC-4180 CSV Table", ext: ".csv" },
  { id: "markdown", label: "Executive Markdown Brief", ext: ".md" },
] as const;
