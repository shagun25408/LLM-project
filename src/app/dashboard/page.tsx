"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";

import { apiError, apiFetch, clearSession, getStoredUser, getToken, SignedInUser } from "@/lib/api";

type Incident = {
  id: number;
  threat_type: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  confidence: number;
  source_ip: string;
  target_service: string;
  status: "OPEN" | "INVESTIGATING" | "RESOLVED";
  detected_at: string;
};

type Summary = {
  total_threats: number;
  critical_threats: number;
  high_threats: number;
  active_incidents: number;
  system_status: string;
  severity_distribution: Record<string, number>;
};

type SecurityEvent = {
  id: number;
  source: string;
  event_type: string;
  severity: string;
  source_ip: string;
  detected_at: string;
};

const EMPTY_SUMMARY: Summary = {
  total_threats: 0,
  critical_threats: 0,
  high_threats: 0,
  active_incidents: 0,
  system_status: "CONNECTING",
  severity_distribution: {},
};

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

function severityStyle(severity: string) {
  if (severity === "CRITICAL") return "border-rose-500/40 bg-rose-500/10 text-rose-300";
  if (severity === "HIGH") return "border-orange-500/40 bg-orange-500/10 text-orange-300";
  if (severity === "MEDIUM") return "border-yellow-500/40 bg-yellow-500/10 text-yellow-300";
  return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300";
}

function formatDate(value: string) {
  return new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export default function DashboardPage() {
  const router = useRouter();
  const [summary, setSummary] = useState<Summary>(EMPTY_SUMMARY);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [user, setUser] = useState<SignedInUser | null>(null);
  const [error, setError] = useState("");
  const [isLoading, setIsLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("ALL");
  const [status, setStatus] = useState("ALL");
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");

  const loadDashboard = useCallback(async (showLoading = false) => {
    if (showLoading) setIsLoading(true);
    const query = new URLSearchParams({ limit: "100" });
    if (severity !== "ALL") query.set("severity", severity);
    if (status !== "ALL") query.set("status", status);
    if (fromDate) query.set("from_date", new Date(`${fromDate}T00:00:00`).toISOString());
    if (toDate) query.set("to_date", new Date(`${toDate}T23:59:59`).toISOString());
    try {
      const [summaryResponse, incidentResponse, eventResponse] = await Promise.all([
        apiFetch("/api/v1/dashboard/summary"),
        apiFetch(`/api/v1/incidents?${query.toString()}`),
        apiFetch("/api/v1/events?limit=8"),
      ]);
      if (!summaryResponse.ok || !incidentResponse.ok || !eventResponse.ok) {
        throw new Error("The dashboard could not load data from the CyberGuard AI API.");
      }
      setSummary(await summaryResponse.json());
      setIncidents(await incidentResponse.json());
      setEvents(await eventResponse.json());
      setError("");
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to reach the CyberGuard AI API.");
    } finally {
      setIsLoading(false);
    }
  }, [fromDate, severity, status, toDate]);

  useEffect(() => {
    const loadUserTimer = window.setTimeout(() => setUser(getStoredUser()), 0);
    return () => window.clearTimeout(loadUserTimer);
  }, []);

  useEffect(() => {
    const firstLoadTimer = window.setTimeout(() => void loadDashboard(true), 0);
    const intervalId = window.setInterval(() => void loadDashboard(), 10_000);
    return () => {
      window.clearTimeout(firstLoadTimer);
      window.clearInterval(intervalId);
    };
  }, [loadDashboard]);

  const visibleIncidents = useMemo(() => {
    const normalizedSearch = search.trim().toLowerCase();
    if (!normalizedSearch) return incidents;
    return incidents.filter((incident) =>
      [incident.threat_type, incident.source_ip, incident.target_service, incident.status]
        .join(" ")
        .toLowerCase()
        .includes(normalizedSearch)
    );
  }, [incidents, search]);

  async function downloadReport() {
    if (!getToken()) {
      router.push("/login?returnTo=/dashboard");
      return;
    }
    try {
      const response = await apiFetch("/api/v1/reports/incidents.csv");
      if (!response.ok) throw new Error(await apiError(response, "Unable to export the report."));
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = "cyberguard-incidents.csv";
      link.click();
      URL.revokeObjectURL(url);
    } catch (exportError) {
      setError(exportError instanceof Error ? exportError.message : "Unable to export the report.");
    }
  }

  function signOut() {
    clearSession();
    setUser(null);
  }

  const chartMaximum = Math.max(...Object.values(summary.severity_distribution), 1);

  return (
    <main className="min-h-screen bg-[#020617] px-5 py-8 text-white md:px-10 lg:px-14">
      <div className="mx-auto max-w-7xl">
        <header className="flex flex-col gap-6 border-b border-slate-800 pb-8 lg:flex-row lg:items-start lg:justify-between">
          <div>
            <p className="text-sm font-bold tracking-[0.28em] text-cyan-400">CYBERGUARD AI SOC</p>
            <h1 className="mt-3 text-4xl font-bold md:text-5xl">Security Dashboard</h1>
            <p className="mt-3 text-lg text-slate-400">Live incident monitoring. Dashboard data refreshes every 10 seconds.</p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Link href="/dashboard/analyze" className="rounded-xl bg-cyan-400 px-4 py-3 font-bold text-slate-950 transition hover:bg-cyan-300">Analyze traffic</Link>
            <button onClick={() => void downloadReport()} className="rounded-xl border border-slate-700 px-4 py-3 font-semibold transition hover:border-cyan-400 hover:text-cyan-300">Export CSV report</button>
            {user ? (
              <button onClick={signOut} className="rounded-xl border border-slate-700 px-4 py-3 text-sm text-slate-300">Sign out {user.username}</button>
            ) : (
              <Link href="/login?returnTo=/dashboard" className="rounded-xl border border-slate-700 px-4 py-3 font-semibold transition hover:border-cyan-400 hover:text-cyan-300">Analyst sign in</Link>
            )}
          </div>
        </header>

        {error && <div className="mt-6 rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-red-200">{error}</div>}

        <section className="mt-8 grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
          <MetricCard label="Total Threats" value={summary.total_threats} tone="text-cyan-300" />
          <MetricCard label="Critical Threats" value={summary.critical_threats} tone="text-rose-300" />
          <MetricCard label="High Threats" value={summary.high_threats} tone="text-orange-300" />
          <MetricCard label="Active Incidents" value={summary.active_incidents} tone="text-yellow-300" />
        </section>

        <section className="mt-8 grid gap-6 lg:grid-cols-[1.25fr_0.75fr]">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6">
            <div className="flex items-center justify-between gap-3">
              <div><h2 className="text-xl font-bold">Severity distribution</h2><p className="mt-1 text-sm text-slate-400">Current incident inventory</p></div>
              <span className="rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-bold text-emerald-300">{summary.system_status}</span>
            </div>
            <div className="mt-6 space-y-4">
              {SEVERITIES.map((item) => {
                const count = summary.severity_distribution[item] || 0;
                return <div key={item} className="grid grid-cols-[80px_1fr_36px] items-center gap-3 text-sm"><span className="font-semibold text-slate-300">{item}</span><div className="h-3 overflow-hidden rounded-full bg-slate-800"><div className={`h-full rounded-full ${item === "CRITICAL" ? "bg-rose-400" : item === "HIGH" ? "bg-orange-400" : item === "MEDIUM" ? "bg-yellow-400" : "bg-emerald-400"}`} style={{ width: `${(count / chartMaximum) * 100}%` }} /></div><span className="text-right font-mono text-slate-300">{count}</span></div>;
              })}
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6">
            <h2 className="text-xl font-bold">Live activity feed</h2>
            <p className="mt-1 text-sm text-slate-400">Newest defensive events received by the API</p>
            <div className="mt-5 space-y-3">
              {events.length ? events.map((event) => <div key={event.id} className="rounded-xl border border-slate-800 bg-slate-950 p-3"><div className="flex items-start justify-between gap-3"><p className="line-clamp-2 font-medium">{event.event_type}</p><span className={`shrink-0 rounded-full border px-2 py-1 text-xs font-bold ${severityStyle(event.severity)}`}>{event.severity}</span></div><p className="mt-2 text-xs text-slate-400">{event.source} · {event.source_ip} · {formatDate(event.detected_at)}</p></div>) : <p className="rounded-xl border border-dashed border-slate-700 p-4 text-sm text-slate-400">No ingested events yet. Use the safe replay simulator or a Suricata/Zeek collector.</p>}
            </div>
          </div>
        </section>

        <section className="mt-8 overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/80">
          <div className="border-b border-slate-800 p-6">
            <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end"><div><h2 className="text-2xl font-bold">Incident history</h2><p className="mt-1 text-slate-400">Search, filter, investigate, and track detected threats.</p></div><button onClick={() => void loadDashboard(true)} className="text-sm font-semibold text-cyan-300 hover:text-cyan-200">Refresh now</button></div>
            <div className="mt-5 grid gap-3 md:grid-cols-2 xl:grid-cols-5">
              <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search threats or IPs" className="rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 outline-none focus:border-cyan-400" />
              <select value={severity} onChange={(event) => setSeverity(event.target.value)} className="rounded-xl border border-slate-700 bg-slate-950 px-4 py-3"><option value="ALL">All severities</option>{SEVERITIES.map((item) => <option key={item}>{item}</option>)}</select>
              <select value={status} onChange={(event) => setStatus(event.target.value)} className="rounded-xl border border-slate-700 bg-slate-950 px-4 py-3"><option value="ALL">All statuses</option><option>OPEN</option><option>INVESTIGATING</option><option>RESOLVED</option></select>
              <input type="date" value={fromDate} onChange={(event) => setFromDate(event.target.value)} className="rounded-xl border border-slate-700 bg-slate-950 px-4 py-3" aria-label="From date" />
              <input type="date" value={toDate} onChange={(event) => setToDate(event.target.value)} className="rounded-xl border border-slate-700 bg-slate-950 px-4 py-3" aria-label="To date" />
            </div>
          </div>
          <div className="overflow-x-auto"><table className="w-full min-w-[850px] text-left"><thead className="border-b border-slate-800 bg-slate-900 text-sm text-slate-400"><tr><th className="px-6 py-4">Threat</th><th className="px-6 py-4">Severity</th><th className="px-6 py-4">Confidence</th><th className="px-6 py-4">Source IP</th><th className="px-6 py-4">Target</th><th className="px-6 py-4">Status</th><th className="px-6 py-4">Detected</th></tr></thead><tbody>{isLoading ? <tr><td colSpan={7} className="px-6 py-10 text-center text-slate-400">Loading live SOC data...</td></tr> : visibleIncidents.length ? visibleIncidents.map((incident) => <tr key={incident.id} className="border-b border-slate-800/80 transition hover:bg-slate-800/50"><td className="px-6 py-4 font-semibold text-cyan-300"><Link href={`/dashboard/incidents/${incident.id}`} className="hover:underline">{incident.threat_type}</Link></td><td className="px-6 py-4"><span className={`rounded-full border px-3 py-1 text-xs font-bold ${severityStyle(incident.severity)}`}>{incident.severity}</span></td><td className="px-6 py-4 font-mono">{(incident.confidence * 100).toFixed(1)}%</td><td className="px-6 py-4 font-mono text-slate-300">{incident.source_ip}</td><td className="px-6 py-4">{incident.target_service}</td><td className="px-6 py-4 text-cyan-300">{incident.status}</td><td className="px-6 py-4 text-sm text-slate-400">{formatDate(incident.detected_at)}</td></tr>) : <tr><td colSpan={7} className="px-6 py-10 text-center text-slate-400">No incidents match the current filters.</td></tr>}</tbody></table></div>
        </section>
      </div>
    </main>
  );
}

function MetricCard({ label, value, tone }: { label: string; value: number; tone: string }) {
  return <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6"><p className="text-slate-400">{label}</p><p className={`mt-3 text-5xl font-bold ${tone}`}>{value}</p></div>;
}
