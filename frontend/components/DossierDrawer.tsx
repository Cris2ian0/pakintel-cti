"use client";

import React from "react";
import { X, RefreshCw, ShieldAlert, ShieldCheck, Globe, Server, Cpu, FileCode2 } from "lucide-react";

export interface DossierData {
  ioc_value: string;
  ioc_type: string;
  resolved_ip: string;
  resolved_domain: string;
  risk_score: number;
  verdict: string;
  false_positive_guard: string;
  reasons: string[];
  warehouse_match: Record<string, any> | null;
  dns: Record<string, string[]>;
  geoip: Record<string, any>;
  shodan: Record<string, any>;
  abuseipdb: Record<string, any>;
  greynoise: Record<string, any>;
  virustotal: Record<string, any>;
  otx: Record<string, any>;
  rdap: Record<string, any>;
  enriched_at: string;
  cache_hit: boolean;
}

export function DossierDrawer({
  dossier,
  loading,
  error,
  onClose,
  onRefresh,
}: {
  dossier: DossierData | null;
  loading: boolean;
  error: string | null;
  onClose: () => void;
  onRefresh: () => void;
}) {
  if (!dossier && !loading && !error) return null;

  const badgeClass = (verdict: string) => {
    if (verdict.includes("CRITICAL")) return "bg-red-500/15 text-red-400 border-red-500/40";
    if (verdict.includes("HIGH")) return "bg-amber-500/15 text-amber-400 border-amber-500/40";
    if (verdict.includes("MEDIUM")) return "bg-yellow-500/15 text-yellow-300 border-yellow-500/40";
    return "bg-slate-700 text-slate-200 border-slate-500";
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
      <div className="w-full max-w-2xl bg-slate-950 border-l border-slate-800 h-full overflow-y-auto p-6 text-slate-100 shadow-2xl">
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="min-w-0">
            <div className="text-xs uppercase tracking-wider text-teal-400 font-semibold">
              Indicator evidence and sources
            </div>
            <h2 className="font-mono text-base font-semibold text-white break-all mt-1">
              {dossier?.ioc_value || "Querying federated intelligence mesh..."}
            </h2>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {dossier && (
              <button
                onClick={onRefresh}
                className="p-2 rounded border border-slate-700 hover:bg-slate-800 text-slate-300"
                title="Force live refresh (bypass 24h Redis cache)"
              >
                <RefreshCw className="w-4 h-4" />
              </button>
            )}
            <button
              onClick={onClose}
              className="p-2 rounded border border-slate-700 hover:bg-slate-800 text-slate-300"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {loading && (
          <div className="py-16 text-center space-y-3">
            <div className="w-8 h-8 border-2 border-teal-400 border-t-transparent rounded-full animate-spin mx-auto" />
            <p className="text-sm text-slate-400">
              Querying ClickHouse, DNS, Shodan InternetDB, GeoIP/ASN, AbuseIPDB, GreyNoise, VirusTotal, OTX & RDAP...
            </p>
          </div>
        )}

        {error && (
          <div className="mt-4 p-4 rounded border border-red-500/40 bg-red-500/10 text-red-300 text-sm">
            {error}
          </div>
        )}

        {dossier && !loading && (
          <div className="mt-5 space-y-5">
            {/* Verdict & Score Strip */}
            <div className="grid grid-cols-3 gap-3">
              <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-xs text-slate-400">Heuristic score</div>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="text-2xl font-display font-bold tabular-nums text-white">
                    {dossier.risk_score > 0 ? dossier.risk_score : "Unscored"}
                  </span>
                  <span className="text-xs text-slate-400">{dossier.risk_score > 0 ? "/ 100" : ""}</span>
                </div>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-xs text-slate-400">Verdict & Type</div>
                <div className="mt-1.5 flex items-center gap-2 flex-wrap">
                  <span className={`px-2 py-0.5 text-xs font-semibold rounded border ${badgeClass(dossier.verdict)}`}>
                    {dossier.risk_score > 0 ? dossier.verdict.replace("LOW / BENIGN","LOW SIGNAL") : "INCONCLUSIVE"}
                  </span>
                  <span className="px-2 py-0.5 text-xs font-mono uppercase rounded bg-slate-800 text-slate-300">
                    {dossier.ioc_type}
                  </span>
                </div>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-xs text-slate-400">Cache & Guard</div>
                <div className="mt-1.5 text-xs text-slate-200 font-medium">
                  {dossier.cache_hit ? "Upstash Redis 24h Hit" : "Live 9-Source Query"}
                </div>
                <div className="text-[11px] text-teal-400 mt-0.5 truncate" title={dossier.false_positive_guard}>
                  {dossier.false_positive_guard}
                </div>
              </div>
            </div>

            {/* Key Evidence Reasons */}
            <div className="p-4 rounded-lg bg-slate-900/70 border border-slate-800">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
                {dossier.risk_score >= 50 ? <ShieldAlert className="w-3.5 h-3.5 text-amber-400" /> : null}
                Analyst Triage Reasoning
              </div>
              <ul className="space-y-1 text-sm text-slate-200 list-disc pl-4">
                {dossier.reasons.map((r, i) => (
                  <li key={i}>{r.startsWith("No active malicious detections observed") ? "Coverage uncertain. No conclusion about safety." : r}</li>
                ))}
              </ul>
            </div>

            {/* GeoIP + ASN + Network Identity */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="p-4 rounded-lg bg-slate-900 border border-slate-800 space-y-2">
                <div className="text-xs font-semibold uppercase tracking-wider text-teal-400 flex items-center gap-1.5">
                  <Globe className="w-3.5 h-3.5" /> Network & GeoIP ({dossier.geoip.source})
                </div>
                <dl className="grid grid-cols-2 gap-y-1.5 text-xs">
                  <dt className="text-slate-400">Resolved IP</dt>
                  <dd className="font-mono text-slate-100">{dossier.resolved_ip}</dd>
                  <dt className="text-slate-400">Country</dt>
                  <dd className="text-slate-100">{dossier.geoip.country}</dd>
                  <dt className="text-slate-400">City / Region</dt>
                  <dd className="text-slate-100">{dossier.geoip.city}</dd>
                  <dt className="text-slate-400">ASN</dt>
                  <dd className="font-mono text-slate-100">{dossier.geoip.asn}</dd>
                  <dt className="text-slate-400">Organization</dt>
                  <dd className="text-slate-100 truncate" title={dossier.geoip.org}>{dossier.geoip.org}</dd>
                </dl>
              </div>

              <div className="p-4 rounded-lg bg-slate-900 border border-slate-800 space-y-2">
                <div className="text-xs font-semibold uppercase tracking-wider text-teal-400 flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5" /> Shodan InternetDB & RDAP
                </div>
                <dl className="grid grid-cols-2 gap-y-1.5 text-xs">
                  <dt className="text-slate-400">Open Ports</dt>
                  <dd className="font-mono text-slate-100">
                    {dossier.shodan.ports?.length ? dossier.shodan.ports.join(", ") : "None Observed"}
                  </dd>
                  <dt className="text-slate-400">Exposed CVEs</dt>
                  <dd className="font-mono text-amber-300">
                    {dossier.shodan.cves?.length ? dossier.shodan.cves.slice(0, 4).join(", ") : "None Observed"}
                  </dd>
                  <dt className="text-slate-400">Registrar / Net</dt>
                  <dd className="text-slate-100 truncate" title={dossier.rdap.registrar_or_network}>
                    {dossier.rdap.registrar_or_network}
                  </dd>
                  <dt className="text-slate-400">Registered</dt>
                  <dd className="font-mono text-slate-100">{dossier.rdap.registration_date}</dd>
                  <dt className="text-slate-400">DNS A / MX</dt>
                  <dd className="font-mono text-slate-100 truncate">
                    {dossier.dns.A?.length ? dossier.dns.A[0] : "Direct IP / None"}
                  </dd>
                </dl>
              </div>
            </div>

            {/* Reputation Engines Grid */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-[11px] text-slate-400">VirusTotal v3</div>
                <div className="text-lg font-mono font-semibold text-white mt-1 tabular-nums">
                  {dossier.virustotal.malicious ?? 0}
                  <span className="text-xs text-slate-400">/{dossier.virustotal.total_engines ?? 0}</span>
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">{dossier.virustotal.status}</div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-[11px] text-slate-400">AbuseIPDB</div>
                <div className="text-lg font-mono font-semibold text-white mt-1 tabular-nums">
                  {dossier.abuseipdb.abuse_score ?? 0}%
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  {dossier.abuseipdb.total_reports ?? 0} reports
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-[11px] text-slate-400">AlienVault OTX</div>
                <div className="text-lg font-mono font-semibold text-white mt-1 tabular-nums">
                  {dossier.otx.pulse_count ?? 0}
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">threat pulses</div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-[11px] text-slate-400">GreyNoise</div>
                <div className="text-sm font-semibold text-white mt-1.5 capitalize">
                  {dossier.greynoise.classification || "Unseen"}
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  {dossier.greynoise.riot ? "RIOT Benign" : dossier.greynoise.noise ? "Mass Scanner" : "Targeted / Clean"}
                </div>
              </div>
            </div>

            {/* Warehouse & OTX Pulses */}
            {dossier.warehouse_match && (
              <div className="p-4 rounded-lg bg-slate-900 border border-teal-500/30 space-y-1.5">
                <div className="text-xs font-semibold uppercase tracking-wider text-teal-400 flex items-center gap-1.5">
                  <Cpu className="w-3.5 h-3.5" /> ClickHouse Local Warehouse Match
                </div>
                <div className="grid grid-cols-2 gap-2 text-xs text-slate-200">
                  <div><span className="text-slate-400">Source:</span> {dossier.warehouse_match.source}</div>
                  <div><span className="text-slate-400">Malware:</span> {dossier.warehouse_match.malware_family}</div>
                  <div><span className="text-slate-400">Sector:</span> {dossier.warehouse_match.sector}</div>
                  <div><span className="text-slate-400">Scope:</span> {String(dossier.warehouse_match.scope).toUpperCase()}</div>
                </div>
              </div>
            )}

            {dossier.otx.pulses?.length > 0 && (
              <div className="p-4 rounded-lg bg-slate-900 border border-slate-800 space-y-2">
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                  <FileCode2 className="w-3.5 h-3.5" /> Correlated AlienVault OTX Campaigns
                </div>
                <div className="space-y-2">
                  {dossier.otx.pulses.map((p: any, idx: number) => (
                    <div key={idx} className="text-xs p-2.5 rounded bg-slate-950 border border-slate-800">
                      <div className="font-medium text-slate-100">{p.name}</div>
                      {p.adversary && <div className="text-amber-400 mt-0.5">Adversary: {p.adversary}</div>}
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="text-[11px] text-slate-500 text-right font-mono">
              Enriched at {dossier.enriched_at}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
