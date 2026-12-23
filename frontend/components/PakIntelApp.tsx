"use client";

import React, { useEffect, useState, useCallback } from "react";
import {
  Activity,
  Database,
  Search,
  Layers,
  ShieldAlert,
  Building2,
  Bug,
  FileText,
  Download,
  Webhook,
  Sun,
  Moon,
  RefreshCw,
  ExternalLink,
  Copy,
  Check,
  Settings,
} from "lucide-react";
import {
  apiFetch,
  EXPORT_FORMATS,
  getApiBase,
  IOC_TYPES,
  SECTORS,
  setApiBase,
} from "@/lib/api";
import { DossierData, DossierDrawer } from "./DossierDrawer";

type ModuleId =
  | "command"
  | "explorer"
  | "lookup"
  | "bulk"
  | "apts"
  | "sectors"
  | "cves"
  | "advisories"
  | "export"
  | "integrations";

const NAV_ITEMS: { id: ModuleId; label: string; icon: React.ComponentType<any> }[] = [
  { id: "command", label: "Command Center", icon: Activity },
  { id: "explorer", label: "IOC Explorer", icon: Database },
  { id: "lookup", label: "Live 9-Source Lookup", icon: Search },
  { id: "bulk", label: "Bulk Log Triage", icon: Layers },
  { id: "apts", label: "APT & MITRE Matrix", icon: ShieldAlert },
  { id: "sectors", label: "12-Sector Workspaces", icon: Building2 },
  { id: "cves", label: "CISA KEV & EPSS", icon: Bug },
  { id: "advisories", label: "Advisory Studio & PDF", icon: FileText },
  { id: "export", label: "Export Settings Engine", icon: Download },
  { id: "integrations", label: "SIEM & Firewall Hub", icon: Webhook },
];

export default function PakIntelApp() {
  const [activeMod, setActiveMod] = useState<ModuleId>("command");
  const [scope, setScope] = useState<"all" | "pakistan" | "global">("all");
  const [darkMode, setDarkMode] = useState(true);
  const [apiUrl, setApiUrl] = useState("");
  const [showSettings, setShowSettings] = useState(false);

  // Global telemetry state
  const [health, setHealth] = useState<any>(null);
  const [stats, setStats] = useState<any>(null);
  const [statsError, setStatsError] = useState<string | null>(null);

  // Explorer state
  const [iocs, setIocs] = useState<any[]>([]);
  const [iocsTotal, setIocsTotal] = useState(0);
  const [iocPage, setIocPage] = useState(1);
  const [iocQuery, setIocQuery] = useState("");
  const [iocType, setIocType] = useState("all");
  const [iocSector, setIocSector] = useState("all");
  const [iocMinConf, setIocMinConf] = useState(0);
  const [loadingIocs, setLoadingIocs] = useState(false);

  // Dossier Drawer state
  const [dossier, setDossier] = useState<DossierData | null>(null);
  const [dossierLoading, setDossierLoading] = useState(false);
  const [dossierError, setDossierError] = useState<string | null>(null);
  const [lookupInput, setLookupInput] = useState("");

  // Bulk triage state
  const [bulkText, setBulkText] = useState("");
  const [bulkResult, setBulkResult] = useState<any>(null);
  const [bulkLoading, setBulkLoading] = useState(false);

  // APTs & CVEs
  const [apts, setApts] = useState<any[]>([]);
  const [aptSearch, setAptSearch] = useState("");
  const [cves, setCves] = useState<any[]>([]);
  const [cveSearch, setCveSearch] = useState("");

  // Sector workspace
  const [selectedSector, setSelectedSector] = useState<string>(SECTORS[0]);
  const [sectorData, setSectorData] = useState<any>(null);

  // Advisories
  const [advisories, setAdvisories] = useState<any[]>([]);
  const [advTitle, setAdvTitle] = useState("");
  const [advSector, setAdvSector] = useState<string>(SECTORS[0]);
  const [advSeverity, setAdvSeverity] = useState("CRITICAL");
  const [advTlp, setAdvTlp] = useState("TLP:AMBER");
  const [advApt, setAdvApt] = useState("");
  const [advCreating, setAdvCreating] = useState(false);

  // Export Settings Engine
  const [expFmt, setExpFmt] = useState("stix21");
  const [expSector, setExpSector] = useState("all");
  const [expType, setExpType] = useState("all");
  const [expMinConf, setExpMinConf] = useState(80);
  const [expTlp, setExpTlp] = useState("TLP:AMBER");
  const [expDefang, setExpDefang] = useState(false);
  const [expLimit, setExpLimit] = useState(500);
  const [expPreview, setExpPreview] = useState("");

  // Webhook tester
  const [webhookUrl, setWebhookUrl] = useState("");
  const [webhookRes, setWebhookRes] = useState<any>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    setApiUrl(getApiBase());
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", darkMode);
  }, [darkMode]);

  const loadCore = useCallback(async () => {
    setStatsError(null);
    try {
      const [h, s] = await Promise.all([
        apiFetch<any>("/api/health"),
        apiFetch<any>(`/api/stats?scope=${scope}`),
      ]);
      setHealth(h);
      setStats(s);
    } catch (e: any) {
      setStats(null);
      setStatsError(e.message || "Failed to connect to FastAPI backend");
    }
  }, [scope]);

  useEffect(() => {
    loadCore();
  }, [loadCore]);

  const loadIocs = useCallback(async () => {
    setLoadingIocs(true);
    try {
      const params = new URLSearchParams({
        q: iocQuery,
        ioc_type: iocType,
        sector: iocSector,
        scope,
        min_confidence: String(iocMinConf),
        page: String(iocPage),
        limit: "50",
      });
      const res = await apiFetch<any>(`/api/iocs?${params.toString()}`);
      setIocs(res.items || []);
      setIocsTotal(res.total || 0);
    } catch {
      setIocs([]);
    } finally {
      setLoadingIocs(false);
    }
  }, [iocQuery, iocType, iocSector, scope, iocMinConf, iocPage]);

  useEffect(() => {
    if (activeMod === "explorer") loadIocs();
  }, [activeMod, loadIocs]);

  useEffect(() => {
    if (activeMod === "apts") {
      apiFetch<any>(`/api/apts?scope=${scope}&q=${encodeURIComponent(aptSearch)}`)
        .then((r) => setApts(r.items || []))
        .catch(() => setApts([]));
    }
  }, [activeMod, scope, aptSearch]);

  useEffect(() => {
    if (activeMod === "cves") {
      apiFetch<any>(`/api/cves?q=${encodeURIComponent(cveSearch)}&limit=150`)
        .then((r) => setCves(r.items || []))
        .catch(() => setCves([]));
    }
  }, [activeMod, cveSearch]);

  useEffect(() => {
    if (activeMod === "sectors") {
      apiFetch<any>(`/api/sectors/${encodeURIComponent(selectedSector)}?scope=${scope}`)
        .then(setSectorData)
        .catch(() => setSectorData(null));
    }
  }, [activeMod, selectedSector, scope]);

  useEffect(() => {
    if (activeMod === "advisories") {
      apiFetch<any>(`/api/advisories?scope=${scope}`)
        .then((r) => setAdvisories(r.items || []))
        .catch(() => setAdvisories([]));
    }
  }, [activeMod, scope]);

  const openEnrich = async (indicator: string, refresh = false) => {
    if (!indicator.trim()) return;
    setDossierLoading(true);
    setDossierError(null);
    if (!refresh) setDossier(null);
    try {
      const res = await apiFetch<DossierData>(
        `/api/enrich?indicator=${encodeURIComponent(indicator.trim())}&refresh=${refresh}`
      );
      setDossier(res);
    } catch (e: any) {
      setDossierError(e.message || "Enrichment failed");
    } finally {
      setDossierLoading(false);
    }
  };

  const runBulkTriage = async () => {
    if (!bulkText.trim()) return;
    setBulkLoading(true);
    try {
      const res = await apiFetch<any>("/api/bulk-triage", {
        method: "POST",
        body: JSON.stringify({ raw_text: bulkText, enrich_top: 5 }),
      });
      setBulkResult(res);
    } finally {
      setBulkLoading(false);
    }
  };

  const handleCreateAdvisory = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!advTitle.trim()) return;
    setAdvCreating(true);
    try {
      await apiFetch("/api/advisories", {
        method: "POST",
        body: JSON.stringify({
          title: advTitle,
          sector: advSector,
          scope: scope === "all" ? "pakistan" : scope,
          severity: advSeverity,
          tlp: advTlp,
          apt_group: advApt,
          use_ai_summary: true,
        }),
      });
      setAdvTitle("");
      setAdvApt("");
      const r = await apiFetch<any>(`/api/advisories?scope=${scope}`);
      setAdvisories(r.items || []);
    } finally {
      setAdvCreating(false);
    }
  };

  const previewExport = async () => {
    const base = getApiBase();
    const qs = new URLSearchParams({
      fmt: expFmt,
      sector: expSector,
      scope,
      ioc_type: expType,
      min_confidence: String(expMinConf),
      tlp: expTlp,
      defang: String(expDefang),
      limit: "25",
    });
    const r = await fetch(`${base}/api/export?${qs.toString()}`);
    setExpPreview(await r.text());
  };

  const downloadExportUrl = () => {
    const base = getApiBase();
    const qs = new URLSearchParams({
      fmt: expFmt,
      sector: expSector,
      scope,
      ioc_type: expType,
      min_confidence: String(expMinConf),
      tlp: expTlp,
      defang: String(expDefang),
      limit: String(expLimit),
    });
    return `${base}/api/export?${qs.toString()}`;
  };

  const copyText = (key: string, val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const surface = darkMode ? "bg-slate-950 text-slate-100" : "bg-stone-50 text-slate-900";
  const card = darkMode
    ? "bg-slate-900/90 border-slate-800"
    : "bg-white border-stone-200 shadow-xs";
  const inputCls = darkMode
    ? "bg-slate-950 border-slate-700 text-slate-100 placeholder:text-slate-500"
    : "bg-white border-stone-300 text-slate-900 placeholder:text-slate-400";

  return (
    <div className={`min-h-screen flex ${surface}`}>
      {/* Left Enterprise Navigation Rail */}
      <aside
        className={`w-64 shrink-0 border-r flex flex-col ${
          darkMode ? "bg-slate-950 border-slate-800" : "bg-white border-stone-200"
        }`}
      >
        <div className="p-5 border-b border-slate-800/70">
          <div className="flex items-center justify-between">
            <div>
              <div className="font-display font-bold text-lg tracking-tight text-teal-500">
                PakIntel-CTI
              </div>
              <div className="text-[11px] uppercase tracking-wider text-slate-400 mt-0.5">
                Enterprise Threat Intel v2
              </div>
            </div>
            <span
              className={`w-2.5 h-2.5 rounded-full ${
                health?.status === "operational" ? "bg-emerald-500" : "bg-amber-500"
              }`}
              title={health ? `ClickHouse ${health.clickhouse_version}` : "Connecting..."}
            />
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeMod === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveMod(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-sm font-medium transition ${
                  active
                    ? "bg-teal-600 text-white"
                    : darkMode
                    ? "text-slate-300 hover:bg-slate-900 hover:text-white"
                    : "text-slate-700 hover:bg-stone-100"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-800/70 space-y-2 text-xs">
          <div className="flex items-center justify-between text-slate-400">
            <span>ClickHouse Cloud</span>
            <span className="font-mono text-emerald-400">
              {health?.clickhouse_version?.split(".")[0] ? `v${health.clickhouse_version.slice(0, 4)}` : "..."}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>Upstash Redis</span>
            <span className="font-mono text-teal-400">{health?.upstash_redis || "..."}</span>
          </div>
          <button
            onClick={() => setShowSettings(!showSettings)}
            className="w-full flex items-center justify-center gap-1.5 py-1.5 rounded border border-slate-700 hover:bg-slate-800 text-slate-300"
          >
            <Settings className="w-3.5 h-3.5" /> API Endpoint Config
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Control Bar */}
        <header
          className={`h-16 px-6 border-b flex items-center justify-between gap-4 shrink-0 ${
            darkMode ? "bg-slate-950/90 border-slate-800" : "bg-white border-stone-200"
          }`}
        >
          <div className="flex items-center gap-3">
            <h1 className="font-display font-semibold text-base">
              {NAV_ITEMS.find((n) => n.id === activeMod)?.label}
            </h1>
            <div className="h-4 w-px bg-slate-700" />
            {/* Dual Scope Switcher */}
            <div className="flex items-center rounded-md border border-slate-700 p-0.5 text-xs">
              {(["all", "pakistan", "global"] as const).map((sc) => (
                <button
                  key={sc}
                  onClick={() => {
                    setScope(sc);
                    setIocPage(1);
                  }}
                  className={`px-2.5 py-1 rounded font-medium capitalize transition ${
                    scope === sc ? "bg-teal-600 text-white" : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {sc === "all" ? "Unified (All)" : sc === "pakistan" ? "Pakistan Focus" : "Global"}
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                openEnrich(lookupInput);
              }}
              className="hidden md:flex items-center gap-1.5"
            >
              <input
                value={lookupInput}
                onChange={(e) => setLookupInput(e.target.value)}
                placeholder="Quick 9-source IOC lookup (IP, domain, hash, CVE)..."
                className={`w-72 px-3 py-1.5 text-xs rounded border font-mono ${inputCls}`}
              />
              <button
                type="submit"
                className="px-3 py-1.5 text-xs font-semibold rounded bg-teal-600 hover:bg-teal-500 text-white"
              >
                Inspect
              </button>
            </form>
            <button
              onClick={loadCore}
              className="p-2 rounded border border-slate-700 hover:bg-slate-800 text-slate-300"
              title="Refresh telemetry"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
            <button
              onClick={() => setDarkMode(!darkMode)}
              className="p-2 rounded border border-slate-700 hover:bg-slate-800 text-slate-300"
              title="Toggle Dark / Light SOC Theme"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          </div>
        </header>

        {showSettings && (
          <div className="px-6 py-3 bg-slate-900 border-b border-slate-800 flex items-center gap-3 text-xs">
            <span className="text-slate-400 font-medium">FastAPI Backend URL:</span>
            <input
              value={apiUrl}
              onChange={(e) => setApiUrl(e.target.value)}
              className={`flex-1 max-w-md px-2.5 py-1 rounded border font-mono ${inputCls}`}
            />
            <button
              onClick={() => {
                setApiBase(apiUrl);
                setShowSettings(false);
                loadCore();
              }}
              className="px-3 py-1 rounded bg-teal-600 text-white font-semibold"
            >
              Save & Reconnect
            </button>
          </div>
        )}

        {statsError && (
          <div className="mx-6 mt-4 p-3.5 rounded border border-amber-500/40 bg-amber-500/10 text-amber-300 text-xs flex items-center justify-between">
            <span>
              Backend connection notice: {statsError}. Click <b>API Endpoint Config</b> in the sidebar to point to your live FastAPI URL.
            </span>
          </div>
        )}

        {/* Active Module Workspace */}
        <main className="flex-1 p-6 overflow-y-auto space-y-6">
          {/* MODULE 1: COMMAND CENTER */}
          {activeMod === "command" && (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className={`p-4 rounded-lg border ${card}`}>
                  <div className="text-xs text-slate-400 uppercase tracking-wider">Distinct IOC candidates</div>
                  <div className="text-3xl font-display font-bold tabular-nums mt-1.5 text-teal-400">
                    {stats?.scope === scope ? stats.distinct_candidates?.toLocaleString() ?? "Count pending" : "Checking…"}
                  </div>
                  <div className="text-xs text-slate-400 mt-1">Unique by type and value · CVEs excluded</div>
                </div>
                <div className={`p-4 rounded-lg border ${card}`}>
                  <div className="text-xs text-slate-400 uppercase tracking-wider">{scope === "all" ? "Remaining to 5 million" : "Stored rows in scope"}</div>
                  <div className="text-3xl font-display font-bold tabular-nums mt-1.5">{stats?.scope === scope ? (scope === "all" ? stats.candidate_gap : stats.stored_rows)?.toLocaleString() ?? "Count pending" : "Checking…"}</div>
                  <div className="text-xs text-slate-400 mt-1">Inventory size does not establish threat accuracy.</div>
                </div>
                <div className={`p-4 rounded-lg border ${card}`}>
                  <div className="text-xs text-slate-400 uppercase tracking-wider">MITRE ATT&CK APT Groups</div>
                  <div className="text-3xl font-display font-bold tabular-nums mt-1.5">
                    {(stats?.apt_groups_count ?? 0).toLocaleString()}
                  </div>
                  <div className="text-xs text-slate-400 mt-1">Pakistan & Global intrusion sets</div>
                </div>
                <div className={`p-4 rounded-lg border ${card}`}>
                  <div className="text-xs text-slate-400 uppercase tracking-wider">CISA KEV Exploited CVEs</div>
                  <div className="text-3xl font-display font-bold tabular-nums mt-1.5 text-amber-400">
                    {(stats?.cves_count ?? 0).toLocaleString()}
                  </div>
                  <div className="text-xs text-slate-400 mt-1">With live FIRST EPSS probability</div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* 12 IOC Types Distribution */}
                <div className={`p-5 rounded-lg border ${card}`}>
                  <h2 className="font-display font-semibold text-sm uppercase tracking-wider text-slate-400 mb-4">
                    Distinct values by type · CVEs tracked separately
                  </h2>
                  <div className="space-y-2.5">
                    {(stats?.by_type || []).map((row: any) => {
                      const maxVal = Math.max(1, ...(stats?.by_type || []).map((x: any) => x.count));
                      const pct = Math.max(2, Math.round((row.count / maxVal) * 100));
                      return (
                        <div key={row.type} className="space-y-1">
                          <div className="flex justify-between text-xs">
                            <span className="font-mono uppercase font-semibold">{row.type}</span>
                            <span className="font-mono tabular-nums text-slate-400">
                              {row.count.toLocaleString()}
                            </span>
                          </div>
                          <div className="h-2 rounded bg-slate-800 overflow-hidden">
                            <div className="h-full bg-teal-500 rounded" style={{ width: `${pct}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* 12 Industry Sectors Threat Pressure */}
                <div className={`p-5 rounded-lg border ${card}`}>
                  <h2 className="font-display font-semibold text-sm uppercase tracking-wider text-slate-400 mb-4">
                    Stored rows by assigned sector ({scope.toUpperCase()})
                  </h2>
                  <div className="grid grid-cols-2 gap-2.5">
                    {(stats?.by_sector || []).map((row: any) => (
                      <button
                        key={row.sector}
                        onClick={() => {
                          setSelectedSector(row.sector);
                          setActiveMod("sectors");
                        }}
                        className="p-3 rounded border border-slate-800 hover:border-teal-500/50 bg-slate-950/60 text-left transition"
                      >
                        <div className="text-xs font-medium truncate">{row.sector}</div>
                        <div className="text-lg font-mono font-semibold tabular-nums text-teal-400 mt-0.5">
                          {row.count.toLocaleString()}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Feed Ingestion Health Table */}
              <div className={`p-5 rounded-lg border ${card}`}>
                <h2 className="font-display font-semibold text-sm uppercase tracking-wider text-slate-400 mb-3">
                  Automated Cloud Ingestion Pipeline Telemetry (GitHub Actions → ClickHouse)
                </h2>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2 pr-4">Feed Source</th>
                        <th className="py-2 pr-4">IOC Types</th>
                        <th className="py-2 pr-4">Records Loaded</th>
                        <th className="py-2 pr-4">Duration</th>
                        <th className="py-2 pr-4">Status</th>
                        <th className="py-2">Timestamp (UTC)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {(stats?.recent_feed_runs || []).map((f: any, idx: number) => (
                        <tr key={idx}>
                          <td className="py-2 pr-4 font-medium">{f.feed_name}</td>
                          <td className="py-2 pr-4 font-mono text-slate-400">{f.ioc_type_scope}</td>
                          <td className="py-2 pr-4 font-mono tabular-nums">{Number(f.records_loaded).toLocaleString()}</td>
                          <td className="py-2 pr-4 font-mono tabular-nums">{f.duration_sec}s</td>
                          <td className="py-2 pr-4">
                            <span
                              className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                                f.status === "SUCCESS" && Number(f.records_loaded) === 0
                                  ? "bg-amber-500/15 text-amber-400"
                                  : f.status === "SUCCESS"
                                  ? "bg-emerald-500/15 text-emerald-400"
                                  : "bg-red-500/15 text-red-400"
                              }`}
                            >
                              {f.status === "SUCCESS" && Number(f.records_loaded) === 0 ? "NO NEW ROWS" : f.status}
                            </span>
                          </td>
                          <td className="py-2 font-mono text-slate-400">{f.run_at}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {/* MODULE 2: MULTI-TYPE IOC EXPLORER */}
          {activeMod === "explorer" && (
            <div className="space-y-4">
              <div className={`p-4 rounded-lg border grid grid-cols-1 md:grid-cols-6 gap-3 ${card}`}>
                <input
                  value={iocQuery}
                  onChange={(e) => {
                    setIocQuery(e.target.value);
                    setIocPage(1);
                  }}
                  placeholder="Search IP, domain, hash, malware, tag..."
                  className={`md:col-span-2 px-3 py-2 text-xs rounded border font-mono ${inputCls}`}
                />
                <select
                  value={iocType}
                  onChange={(e) => {
                    setIocType(e.target.value);
                    setIocPage(1);
                  }}
                  className={`px-3 py-2 text-xs rounded border ${inputCls}`}
                >
                  <option value="all">All 12 IOC Types</option>
                  {IOC_TYPES.map((t) => (
                    <option key={t} value={t}>{t.toUpperCase()}</option>
                  ))}
                </select>
                <select
                  value={iocSector}
                  onChange={(e) => {
                    setIocSector(e.target.value);
                    setIocPage(1);
                  }}
                  className={`px-3 py-2 text-xs rounded border ${inputCls}`}
                >
                  <option value="all">All 12 Sectors</option>
                  {SECTORS.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
                <div className="flex items-center gap-2 text-xs">
                  <span className="text-slate-400 shrink-0">Conf ≥ {iocMinConf}%</span>
                  <input
                    type="range"
                    min={0}
                    max={95}
                    step={5}
                    value={iocMinConf}
                    onChange={(e) => {
                      setIocMinConf(Number(e.target.value));
                      setIocPage(1);
                    }}
                    className="w-full accent-teal-500"
                  />
                </div>
                <button
                  onClick={loadIocs}
                  className="px-3 py-2 rounded bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
                >
                  Apply Filters ({iocsTotal.toLocaleString()})
                </button>
              </div>

              <div className={`rounded-lg border overflow-hidden ${card}`}>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-950/60 border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="p-3">Indicator (Click to Open 9-Source Dossier)</th>
                        <th className="p-3">Type</th>
                        <th className="p-3">Malware / Threat</th>
                        <th className="p-3">Sector</th>
                        <th className="p-3">Scope</th>
                        <th className="p-3">Conf.</th>
                        <th className="p-3">Source</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {loadingIocs ? (
                        <tr>
                          <td colSpan={7} className="p-8 text-center text-slate-400">
                            Querying ClickHouse Cloud warehouse...
                          </td>
                        </tr>
                      ) : iocs.length === 0 ? (
                        <tr>
                          <td colSpan={7} className="p-8 text-center text-slate-400">
                            No indicators matched your current filters.
                          </td>
                        </tr>
                      ) : (
                        iocs.map((r, idx) => (
                          <tr
                            key={idx}
                            onClick={() => openEnrich(r.ioc_value)}
                            className="hover:bg-teal-500/10 cursor-pointer transition"
                          >
                            <td className="p-3 font-mono text-teal-400 max-w-md truncate">{r.ioc_value}</td>
                            <td className="p-3 font-mono uppercase">{r.ioc_type}</td>
                            <td className="p-3 truncate max-w-[180px]">{r.malware_family || r.threat_type}</td>
                            <td className="p-3">{r.sector}</td>
                            <td className="p-3 uppercase font-mono text-[11px]">{r.scope}</td>
                            <td className="p-3 font-mono font-semibold tabular-nums">{r.confidence == null ? "Unscored" : r.confidence + " / 100"}</td>
                            <td className="p-3 text-slate-400">{r.source}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
                <div className="p-3 border-t border-slate-800 flex items-center justify-between text-xs">
                  <span className="text-slate-400 tabular-nums">
                    Page {iocPage} · {iocsTotal.toLocaleString()} matching records
                  </span>
                  <div className="flex gap-2">
                    <button
                      disabled={iocPage <= 1}
                      onClick={() => setIocPage((p) => Math.max(1, p - 1))}
                      className="px-3 py-1 rounded border border-slate-700 disabled:opacity-40"
                    >
                      Previous
                    </button>
                    <button
                      disabled={iocPage * 50 >= iocsTotal}
                      onClick={() => setIocPage((p) => p + 1)}
                      className="px-3 py-1 rounded border border-slate-700 disabled:opacity-40"
                    >
                      Next
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* MODULE 3: LIVE 9-SOURCE LOOKUP */}
          {activeMod === "lookup" && (
            <div className="space-y-5 max-w-5xl">
              <div className={`p-6 rounded-lg border space-y-4 ${card}`}>
                <h2 className="font-display text-lg font-semibold">
                  Live 10-Source Federated Indicator Investigation
                </h2>
                <p className="text-sm text-slate-400">
                  Inspect any IPv4, IPv6, domain, URL, SHA-256, MD5, SHA-1, CVE, email, or crypto wallet across ClickHouse, DNS, Shodan InternetDB (4.3B IPv4), IPinfo/ipwho.is GeoIP, AbuseIPDB, GreyNoise, VirusTotal v3, AlienVault OTX, CIRCL Hashlookup (300M+), and ICANN RDAP with 24-hour Upstash Redis caching.
                </p>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    openEnrich(lookupInput);
                  }}
                  className="flex gap-2"
                >
                  <input
                    value={lookupInput}
                    onChange={(e) => setLookupInput(e.target.value)}
                    placeholder="Enter indicator (e.g. 185.220.101.1, 45.155.205.233, ubldigital.com, 1.1.1.1)..."
                    className={`flex-1 px-3.5 py-2.5 text-sm rounded border font-mono ${inputCls}`}
                  />
                  <button
                    type="submit"
                    disabled={dossierLoading}
                    className="px-5 py-2.5 rounded bg-teal-600 hover:bg-teal-500 disabled:opacity-50 text-white text-sm font-semibold"
                  >
                    {dossierLoading ? "Enriching..." : "Run Live Lookup"}
                  </button>
                </form>
                <div className="flex flex-wrap gap-2 text-xs">
                  <span className="text-slate-400">Quick live tests:</span>
                  {["185.220.101.1", "45.155.205.233", "1.1.1.1", "ubldigital.com"].map((sample) => (
                    <button
                      key={sample}
                      onClick={() => {
                        setLookupInput(sample);
                        openEnrich(sample);
                      }}
                      className="px-2.5 py-1 rounded border border-slate-700 hover:border-teal-500 font-mono"
                    >
                      {sample}
                    </button>
                  ))}
                </div>
              </div>

              {dossierLoading && (
                <div className={`p-8 rounded-lg border text-center space-y-2 ${card}`}>
                  <div className="w-7 h-7 border-2 border-teal-400 border-t-transparent rounded-full animate-spin mx-auto" />
                  <div className="text-sm text-slate-300">Querying 10 live intelligence sources in parallel...</div>
                </div>
              )}

              {dossier && !dossierLoading && (
                <div className={`p-6 rounded-lg border space-y-4 ${card}`}>
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
                    <div>
                      <div className="text-xs uppercase tracking-wider text-teal-400 font-semibold">Live Forensic Verdict</div>
                      <div className="font-mono text-lg font-bold break-all mt-0.5">{dossier.ioc_value}</div>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className="px-3 py-1 rounded border border-teal-500/40 bg-teal-500/10 font-mono text-sm font-bold">
                        Score: {dossier.risk_score}/100 ({dossier.verdict})
                      </span>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
                    <div className="p-3 rounded bg-slate-950/70 border border-slate-800">
                      <div className="text-slate-400">GeoIP & ASN</div>
                      <div className="font-semibold mt-1">{dossier.geoip?.country} · {dossier.geoip?.asn}</div>
                      <div className="text-slate-400 truncate mt-0.5">{dossier.geoip?.org}</div>
                    </div>
                    <div className="p-3 rounded bg-slate-950/70 border border-slate-800">
                      <div className="text-slate-400">VirusTotal v3</div>
                      <div className="font-mono text-base font-bold mt-1">{dossier.virustotal?.malicious ?? 0}/{dossier.virustotal?.total_engines ?? 0}</div>
                      <div className="text-slate-400">{dossier.virustotal?.status}</div>
                    </div>
                    <div className="p-3 rounded bg-slate-950/70 border border-slate-800">
                      <div className="text-slate-400">AbuseIPDB</div>
                      <div className="font-mono text-base font-bold mt-1">{dossier.abuseipdb?.abuse_score ?? 0}%</div>
                      <div className="text-slate-400">{dossier.abuseipdb?.total_reports ?? 0} reports</div>
                    </div>
                    <div className="p-3 rounded bg-slate-950/70 border border-slate-800">
                      <div className="text-slate-400">Shodan & OTX</div>
                      <div className="font-mono text-xs font-semibold mt-1">
                        Ports: {dossier.shodan?.ports?.length ? dossier.shodan.ports.slice(0, 5).join(",") : "None"}
                      </div>
                      <div className="text-slate-400 mt-0.5">OTX Pulses: {dossier.otx?.pulse_count ?? 0}</div>
                    </div>
                  </div>
                  <ul className="list-disc pl-5 text-xs text-slate-300 space-y-1">
                    {(dossier.reasons || []).map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {/* MODULE 4: BULK LOG TRIAGE */}
          {activeMod === "bulk" && (
            <div className="space-y-4">
              <div className={`p-5 rounded-lg border space-y-3 ${card}`}>
                <h2 className="font-display text-base font-semibold">
                  Bulk IOC Extractor & ClickHouse Batch Triage (Up to 500 Indicators)
                </h2>
                <textarea
                  rows={6}
                  value={bulkText}
                  onChange={(e) => setBulkText(e.target.value)}
                  placeholder="Paste raw firewall logs, phishing headers, defanged threat reports (hxxp://, [.]), or a list of IPs/hashes/domains..."
                  className={`w-full p-3 text-xs font-mono rounded border ${inputCls}`}
                />
                <button
                  onClick={runBulkTriage}
                  disabled={bulkLoading}
                  className="px-4 py-2 rounded bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
                >
                  {bulkLoading ? "Extracting & Matching..." : "Extract & Match Against ClickHouse"}
                </button>
              </div>
              {bulkResult && (
                <div className={`p-5 rounded-lg border space-y-3 ${card}`}>
                  <div className="text-sm font-medium">
                    Extracted <span className="font-mono text-teal-400">{bulkResult.extracted_count}</span> indicators ·{" "}
                    <span className="font-mono text-amber-400">{bulkResult.matched_count}</span> matched in ClickHouse warehouse
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left">
                      <thead className="border-b border-slate-800 text-slate-400">
                        <tr>
                          <th className="py-2 pr-4">Indicator</th>
                          <th className="py-2 pr-4">Type</th>
                          <th className="py-2 pr-4">Warehouse Match</th>
                          <th className="py-2 pr-4">Confidence</th>
                          <th className="py-2">Source</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {bulkResult.results.map((r: any, idx: number) => (
                          <tr
                            key={idx}
                            onClick={() => openEnrich(r.ioc_value)}
                            className="hover:bg-teal-500/10 cursor-pointer"
                          >
                            <td className="py-2 pr-4 font-mono text-teal-400">{r.ioc_value}</td>
                            <td className="py-2 pr-4 font-mono uppercase">{r.ioc_type}</td>
                            <td className="py-2 pr-4">
                              {r.matched_in_warehouse ? (
                                <span className="px-2 py-0.5 rounded bg-red-500/15 text-red-400 font-semibold">MATCHED</span>
                              ) : (
                                <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-400">UNLISTED</span>
                              )}
                            </td>
                            <td className="py-2 pr-4 font-mono">{r.matched_in_warehouse && r.confidence != null ? r.confidence + " / 100" : "Unscored"}</td>
                            <td className="py-2 text-slate-400">{r.source}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* MODULE 5: APT & MITRE ATT&CK MATRIX */}
          {activeMod === "apts" && (
            <div className="space-y-4">
              <div className="flex items-center gap-3">
                <input
                  value={aptSearch}
                  onChange={(e) => setAptSearch(e.target.value)}
                  placeholder="Filter APTs (e.g. Transparent Tribe, APT36, SideWinder, Lazarus, Banking)..."
                  className={`w-full max-w-md px-3 py-2 text-xs rounded border ${inputCls}`}
                />
                <span className="text-xs text-slate-400 tabular-nums">{apts.length} tracked intrusion sets</span>
              </div>
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {apts.slice(0, 40).map((a) => (
                  <div key={a.apt_id} className={`p-4 rounded-lg border space-y-2.5 ${card}`}>
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-display font-semibold text-base">{a.name}</div>
                        <div className="text-xs text-slate-400 font-mono">
                          {a.apt_id} · {a.aliases || "No listed aliases"}
                        </div>
                      </div>
                      <span
                        className={`px-2 py-0.5 text-[11px] font-semibold uppercase rounded ${
                          a.target_scope === "pakistan"
                            ? "bg-amber-500/20 text-amber-300"
                            : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {a.target_scope}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 line-clamp-3">{a.description}</p>
                    <div className="text-xs text-teal-400">Target Sectors: {a.target_sectors}</div>
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {(a.techniques || []).slice(0, 10).map((t: any, i: number) => (
                        <span
                          key={i}
                          className="px-2 py-0.5 text-[11px] font-mono rounded bg-slate-950 border border-slate-800 text-slate-300"
                          title={`${t.tactic}: ${t.name}`}
                        >
                          {t.id} {t.name.slice(0, 22)}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* MODULE 6: 12-SECTOR WORKSPACES */}
          {activeMod === "sectors" && (
            <div className="space-y-4">
              <div className="flex flex-wrap gap-2">
                {SECTORS.map((s) => (
                  <button
                    key={s}
                    onClick={() => setSelectedSector(s)}
                    className={`px-3 py-1.5 rounded text-xs font-medium border transition ${
                      selectedSector === s
                        ? "bg-teal-600 text-white border-teal-500"
                        : "border-slate-800 text-slate-300 hover:border-teal-500/50"
                    }`}
                  >
                    {s}
                  </button>
                ))}
              </div>

              {sectorData && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div className={`p-4 rounded-lg border ${card}`}>
                      <div className="text-xs text-slate-400">Sector IOCs ({scope.toUpperCase()})</div>
                      <div className="text-2xl font-display font-bold tabular-nums text-teal-400 mt-1">
                        {(sectorData.total_iocs ?? 0).toLocaleString()}
                      </div>
                    </div>
                    <div className={`p-4 rounded-lg border ${card}`}>
                      <div className="text-xs text-slate-400">Mapped CISA KEV CVEs</div>
                      <div className="text-2xl font-display font-bold tabular-nums text-amber-400 mt-1">
                        {(sectorData.cves || []).length}
                      </div>
                    </div>
                    <div className={`p-4 rounded-lg border ${card}`}>
                      <div className="text-xs text-slate-400">Targeting APT Groups</div>
                      <div className="text-2xl font-display font-bold tabular-nums mt-1">
                        {(sectorData.apts || []).length}
                      </div>
                    </div>
                  </div>

                  <div className={`p-4 rounded-lg border ${card}`}>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
                      Top High-Confidence Indicators for {selectedSector}
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="w-full text-xs text-left">
                        <thead className="border-b border-slate-800 text-slate-400">
                          <tr>
                            <th className="py-2 pr-4">Indicator</th>
                            <th className="py-2 pr-4">Type</th>
                            <th className="py-2 pr-4">Malware</th>
                            <th className="py-2 pr-4">Conf.</th>
                            <th className="py-2">Source</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60">
                          {(sectorData.top_iocs || []).map((r: any, idx: number) => (
                            <tr
                              key={idx}
                              onClick={() => openEnrich(r.ioc_value)}
                              className="hover:bg-teal-500/10 cursor-pointer"
                            >
                              <td className="py-2 pr-4 font-mono text-teal-400 max-w-md truncate">{r.ioc_value}</td>
                              <td className="py-2 pr-4 font-mono uppercase">{r.ioc_type}</td>
                              <td className="py-2 pr-4">{r.malware_family}</td>
                              <td className="py-2 pr-4 font-mono">{r.confidence == null ? "Unscored" : r.confidence + " / 100"}</td>
                              <td className="py-2 text-slate-400">{r.source}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* MODULE 7: CISA KEV & EPSS RADAR */}
          {activeMod === "cves" && (
            <div className="space-y-4">
              <input
                value={cveSearch}
                onChange={(e) => setCveSearch(e.target.value)}
                placeholder="Search CVE ID, vendor, or product (e.g. Fortinet, Microsoft, Palo Alto, Cisco)..."
                className={`w-full max-w-md px-3 py-2 text-xs rounded border ${inputCls}`}
              />
              <div className={`rounded-lg border overflow-hidden ${card}`}>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-950/60 border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="p-3">CVE ID</th>
                        <th className="p-3">Vendor / Product</th>
                        <th className="p-3">EPSS Prob.</th>
                        <th className="p-3">Ransomware</th>
                        <th className="p-3">Sector</th>
                        <th className="p-3">Added</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {cves.map((c) => (
                        <tr key={c.cve_id} className="hover:bg-slate-800/40">
                          <td className="p-3 font-mono font-semibold text-amber-400">{c.cve_id}</td>
                          <td className="p-3">
                            <div className="font-medium">{c.vendor} — {c.product}</div>
                            <div className="text-[11px] text-slate-400 truncate max-w-md">{c.vulnerability_name}</div>
                          </td>
                          <td className="p-3 font-mono tabular-nums">
                            {(Number(c.epss_score || 0) * 100).toFixed(1)}%
                          </td>
                          <td className="p-3">
                            <span
                              className={`px-2 py-0.5 rounded text-[11px] ${
                                c.ransomware_use === "Known"
                                  ? "bg-red-500/15 text-red-400 font-semibold"
                                  : "bg-slate-800 text-slate-400"
                              }`}
                            >
                              {c.ransomware_use}
                            </span>
                          </td>
                          <td className="p-3">{c.sector}</td>
                          <td className="p-3 font-mono text-slate-400">{c.date_added}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* MODULE 8: FORMAL ADVISORY STUDIO & PDF GENERATOR */}
          {activeMod === "advisories" && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <form onSubmit={handleCreateAdvisory} className={`p-5 rounded-lg border space-y-3 h-fit ${card}`}>
                <h2 className="font-display font-semibold text-sm uppercase tracking-wider text-teal-400">
                  Compose New PKCERT / CISA Advisory
                </h2>
                <input
                  required
                  value={advTitle}
                  onChange={(e) => setAdvTitle(e.target.value)}
                  placeholder="Advisory Title..."
                  className={`w-full px-3 py-2 text-xs rounded border ${inputCls}`}
                />
                <select
                  value={advSector}
                  onChange={(e) => setAdvSector(e.target.value)}
                  className={`w-full px-3 py-2 text-xs rounded border ${inputCls}`}
                >
                  {SECTORS.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
                <div className="grid grid-cols-2 gap-2">
                  <select
                    value={advSeverity}
                    onChange={(e) => setAdvSeverity(e.target.value)}
                    className={`px-3 py-2 text-xs rounded border ${inputCls}`}
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                  </select>
                  <select
                    value={advTlp}
                    onChange={(e) => setAdvTlp(e.target.value)}
                    className={`px-3 py-2 text-xs rounded border ${inputCls}`}
                  >
                    <option value="TLP:RED">TLP:RED</option>
                    <option value="TLP:AMBER">TLP:AMBER</option>
                    <option value="TLP:GREEN">TLP:GREEN</option>
                    <option value="TLP:CLEAR">TLP:CLEAR</option>
                  </select>
                </div>
                <input
                  value={advApt}
                  onChange={(e) => setAdvApt(e.target.value)}
                  placeholder="Attributed APT / Actor (optional)"
                  className={`w-full px-3 py-2 text-xs rounded border ${inputCls}`}
                />
                <button
                  disabled={advCreating}
                  type="submit"
                  className="w-full py-2 rounded bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
                >
                  {advCreating ? "Publishing Advisory..." : "Publish Formal Advisory"}
                </button>
              </form>

              <div className="lg:col-span-2 space-y-4">
                {advisories.map((adv) => (
                  <div key={adv.advisory_id} className={`p-5 rounded-lg border space-y-2.5 ${card}`}>
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-2 text-xs font-mono">
                          <span className="text-teal-400 font-semibold">{adv.advisory_id}</span>
                          <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300">{adv.tlp}</span>
                          <span className="px-2 py-0.5 rounded bg-red-500/15 text-red-400 font-semibold">
                            {adv.severity}
                          </span>
                        </div>
                        <h3 className="font-display font-semibold text-base mt-1">{adv.title}</h3>
                      </div>
                      <a
                        href={`${getApiBase()}/api/advisories/${encodeURIComponent(adv.advisory_id)}/pdf`}
                        target="_blank"
                        rel="noreferrer"
                        className="shrink-0 flex items-center gap-1.5 px-3 py-1.5 rounded bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
                      >
                        <Download className="w-3.5 h-3.5" /> Formal PDF
                      </a>
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">{adv.executive_summary}</p>
                    <div className="text-[11px] text-slate-400">
                      Sector: <b>{adv.sector}</b> · Scope: <b className="uppercase">{adv.scope}</b> · Actor: <b>{adv.apt_group}</b>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* MODULE 9: ORGANIZATION EXPORT SETTINGS ENGINE */}
          {activeMod === "export" && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className={`p-5 rounded-lg border space-y-3.5 ${card}`}>
                <h2 className="font-display font-semibold text-sm uppercase tracking-wider text-teal-400">
                  Organization Export Settings (10 Formats)
                </h2>
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">Target Security Platform / Format</label>
                  <select
                    value={expFmt}
                    onChange={(e) => setExpFmt(e.target.value)}
                    className={`w-full px-3 py-2 text-xs rounded border ${inputCls}`}
                  >
                    {EXPORT_FORMATS.map((f) => (
                      <option key={f.id} value={f.id}>{f.label}</option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">Organization Sector</label>
                  <select
                    value={expSector}
                    onChange={(e) => setExpSector(e.target.value)}
                    className={`w-full px-3 py-2 text-xs rounded border ${inputCls}`}
                  >
                    <option value="all">All 12 Sectors</option>
                    {SECTORS.map((s) => (
                      <option key={s} value={s}>{s}</option>
                    ))}
                  </select>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="text-xs text-slate-400">IOC Type</label>
                    <select
                      value={expType}
                      onChange={(e) => setExpType(e.target.value)}
                      className={`w-full px-2.5 py-2 text-xs rounded border mt-1 ${inputCls}`}
                    >
                      <option value="all">All Types</option>
                      {IOC_TYPES.map((t) => (
                        <option key={t} value={t}>{t.toUpperCase()}</option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="text-xs text-slate-400">TLP Marking</label>
                    <select
                      value={expTlp}
                      onChange={(e) => setExpTlp(e.target.value)}
                      className={`w-full px-2.5 py-2 text-xs rounded border mt-1 ${inputCls}`}
                    >
                      <option value="TLP:CLEAR">TLP:CLEAR</option>
                      <option value="TLP:GREEN">TLP:GREEN</option>
                      <option value="TLP:AMBER">TLP:AMBER</option>
                      <option value="TLP:RED">TLP:RED</option>
                    </select>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div>
                    <label className="text-slate-400">Min Confidence: {expMinConf}%</label>
                    <input
                      type="range"
                      min={50}
                      max={99}
                      value={expMinConf}
                      onChange={(e) => setExpMinConf(Number(e.target.value))}
                      className="w-full accent-teal-500 mt-1"
                    />
                  </div>
                  <div>
                    <label className="text-slate-400">Max Indicators</label>
                    <input
                      type="number"
                      min={10}
                      max={5000}
                      value={expLimit}
                      onChange={(e) => setExpLimit(Number(e.target.value))}
                      className={`w-full px-2.5 py-1.5 rounded border mt-1 font-mono ${inputCls}`}
                    />
                  </div>
                </div>
                <label className="flex items-center gap-2 text-xs cursor-pointer">
                  <input
                    type="checkbox"
                    checked={expDefang}
                    onChange={(e) => setExpDefang(e.target.checked)}
                    className="accent-teal-500"
                  />
                  Defang URLs & Domains (hxxp://, [.]) for safe reporting
                </label>
                <div className="flex gap-2 pt-1">
                  <button
                    onClick={previewExport}
                    className="flex-1 py-2 rounded border border-teal-500 text-teal-400 hover:bg-teal-500/10 text-xs font-semibold"
                  >
                    Live Preview
                  </button>
                  <a
                    href={downloadExportUrl()}
                    target="_blank"
                    rel="noreferrer"
                    className="flex-1 py-2 rounded bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold text-center"
                  >
                    Download Package
                  </a>
                </div>
              </div>

              <div className={`lg:col-span-2 p-5 rounded-lg border flex flex-col ${card}`}>
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                  Generated Output Preview ({expFmt.toUpperCase()})
                </div>
                <pre className="flex-1 min-h-[340px] max-h-[520px] overflow-auto p-4 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-teal-300 whitespace-pre-wrap">
                  {expPreview || "Click 'Live Preview' to generate your organization's custom defense package from ClickHouse Cloud."}
                </pre>
              </div>
            </div>
          )}

          {/* MODULE 10: SIEM & FIREWALL LIVE INTEGRATION HUB */}
          {activeMod === "integrations" && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className={`p-5 rounded-lg border space-y-4 ${card}`}>
                <h2 className="font-display font-semibold text-sm uppercase tracking-wider text-teal-400">
                  Live HTTP Pull Feed URLs (Zero-Touch Firewall / SIEM Sync)
                </h2>
                <p className="text-xs text-slate-400">
                  Paste these live endpoints directly into Palo Alto EDL, FortiGate External Connectors, Splunk, Microsoft Sentinel, or MISP. They stream fresh ClickHouse Cloud IOCs automatically.
                </p>
                {[
                  { key: "edl", label: "Palo Alto Firewall EDL", path: `/api/feed/paloalto?scope=${scope}&min_confidence=85` },
                  { key: "fg", label: "FortiGate External Threat Feed", path: `/api/feed/fortigate?scope=${scope}&min_confidence=85` },
                  { key: "stix", label: "STIX 2.1 Live TAXII-Style Bundle", path: `/api/feed/stix21?scope=${scope}&min_confidence=80` },
                  { key: "kql", label: "Microsoft Sentinel KQL Feed", path: `/api/feed/sentinel?scope=${scope}&min_confidence=85` },
                ].map((ep) => {
                  const fullUrl = `${getApiBase()}${ep.path}`;
                  return (
                    <div key={ep.key} className="p-3 rounded bg-slate-950 border border-slate-800 space-y-1.5">
                      <div className="flex items-center justify-between text-xs font-medium">
                        <span>{ep.label}</span>
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => copyText(ep.key, fullUrl)}
                            className="text-teal-400 hover:underline flex items-center gap-1"
                          >
                            {copiedKey === ep.key ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                            {copiedKey === ep.key ? "Copied" : "Copy URL"}
                          </button>
                          <a href={fullUrl} target="_blank" rel="noreferrer" className="text-slate-400 hover:text-white">
                            <ExternalLink className="w-3.5 h-3.5" />
                          </a>
                        </div>
                      </div>
                      <div className="font-mono text-[11px] text-slate-400 break-all">{fullUrl}</div>
                    </div>
                  );
                })}
              </div>

              <div className={`p-5 rounded-lg border space-y-4 ${card}`}>
                <h2 className="font-display font-semibold text-sm uppercase tracking-wider text-teal-400">
                  Live SOAR / Slack / Teams Webhook Push Tester
                </h2>
                <input
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder="https://hooks.slack.com/services/... or webhook.site URL"
                  className={`w-full px-3 py-2 text-xs font-mono rounded border ${inputCls}`}
                />
                <button
                  onClick={async () => {
                    if (!webhookUrl.trim()) return;
                    const res = await apiFetch("/api/webhook/test", {
                      method: "POST",
                      body: JSON.stringify({
                        webhook_url: webhookUrl,
                        sector: selectedSector,
                        scope: scope === "all" ? "pakistan" : scope,
                        min_confidence: 80,
                      }),
                    });
                    setWebhookRes(res);
                  }}
                  className="px-4 py-2 rounded bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
                >
                  Send Live Alert Payload
                </button>
                {webhookRes && (
                  <pre className="p-3 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-teal-300 overflow-auto max-h-64">
                    {JSON.stringify(webhookRes, null, 2)}
                  </pre>
                )}
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Evidence review Forensic Dossier Drawer */}
      <DossierDrawer
        dossier={dossier}
        loading={dossierLoading}
        error={dossierError}
        onClose={() => {
          setDossier(null);
          setDossierError(null);
        }}
        onRefresh={() => dossier && openEnrich(dossier.ioc_value, true)}
      />
    </div>
  );
}
