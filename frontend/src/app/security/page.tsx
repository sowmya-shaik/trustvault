"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  KeyRound,
  Link2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import { useAuth } from "@/components/AuthContext";
import { Navbar } from "@/components/Navbar";
import { SecurityBackground } from "@/components/SecurityBackground";
import { api, ApiError } from "@/lib/api";
import type {
  AnalyticsResponse,
  AuditLogItem,
  AuditVerifyResponse,
  SessionInfo,
} from "@/lib/types";

const DONUT_COLORS = [
  "#14b8a6", // teal
  "#38bdf8", // sky
  "#10b981", // emerald
  "#6366f1", // indigo
  "#f59e0b", // amber
  "#f43f5e", // rose
];

export default function SecurityPage() {
  const { user, loading: authLoading } = useAuth();
  const router = useRouter();

  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [systemAudit, setSystemAudit] = useState<AuditLogItem[]>([]);
  const [chainStatus, setChainStatus] = useState<AuditVerifyResponse | null>(null);
  const [expandedAuditId, setExpandedAuditId] = useState<string | null>(null);
  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [pwNotice, setPwNotice] = useState<string | null>(null);
  const [pwError, setPwError] = useState<string | null>(null);
  const [pwSaving, setPwSaving] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError(null);
    try {
      const [an, sess] = await Promise.all([api.getAnalytics(), api.listSessions()]);
      setAnalytics(an);
      setSessions(sess);

      if (user.role === "ADMIN") {
        const [logs, verify] = await Promise.all([
          api.getSystemAudit({
            action: actionFilter || undefined,
            outcome: outcomeFilter || undefined,
          }),
          api.verifyAuditChain(),
        ]);
        setSystemAudit(logs);
        setChainStatus(verify);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load security telemetry.");
    } finally {
      setLoading(false);
    }
  }, [user, actionFilter, outcomeFilter]);

  useEffect(() => {
    if (!authLoading && !user) {
      router.replace("/");
    } else if (user) {
      void loadData();
    }
  }, [authLoading, user, router, loadData]);

  const handleRevokeSession = async (sessionId: string) => {
    try {
      await api.revokeSession(sessionId);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to revoke session.");
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwNotice(null);
    setPwError(null);
    if (currentPassword.length < 8 || newPassword.length < 8) {
      setPwError("Both current and new passwords must be at least 8 characters.");
      return;
    }
    setPwSaving(true);
    try {
      const res = await api.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setPwNotice(res.message);
      await loadData();
    } catch (err) {
      setPwError(err instanceof ApiError ? err.message : "Failed to rotate password.");
    } finally {
      setPwSaving(false);
    }
  };

  const breakdownEntries = useMemo(
    () =>
      Object.entries(analytics?.action_breakdown || {})
        .sort((a, b) => b[1] - a[1])
        .slice(0, 6),
    [analytics]
  );

  const totalBreakdown = useMemo(
    () => Math.max(1, breakdownEntries.reduce((acc, [, count]) => acc + count, 0)),
    [breakdownEntries]
  );

  // Build SVG Donut segments
  const donutSegments = useMemo(() => {
    const radius = 44;
    const circumference = 2 * Math.PI * radius;
    let offset = 0;
    return breakdownEntries.map(([label, count], idx) => {
      const fraction = count / totalBreakdown;
      const length = fraction * circumference;
      const color =
        label === "ACCESS_DENIED" || label === "LOGIN_FAILED"
          ? "#f43f5e"
          : DONUT_COLORS[idx % DONUT_COLORS.length];
      const seg = {
        label,
        count,
        pct: Math.round(fraction * 100),
        color,
        dasharray: `${length} ${circumference - length}`,
        dashoffset: -offset,
      };
      offset += length;
      return seg;
    });
  }, [breakdownEntries, totalBreakdown]);

  if (authLoading || !user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[var(--tv-bg)] text-sm text-[var(--tv-text-muted)]">
        Loading security workspace...
      </div>
    );
  }

  const maxDaily = Math.max(
    1,
    ...(analytics?.daily_activity.map((d) => d.success + d.denied) || [1])
  );

  const highAlerts = (analytics?.alerts || []).filter((a) => a.severity === "HIGH").length;
  const integrityScore =
    chainStatus && !chainStatus.valid
      ? 35
      : Math.max(72, 100 - highAlerts * 8 - Math.min(12, (analytics?.denied_events_24h || 0) * 2));
  const ringCircumference = 2 * Math.PI * 36;
  const ringOffset = ringCircumference * (1 - integrityScore / 100);

  return (
    <div className="relative min-h-screen overflow-x-hidden bg-[var(--tv-bg)] tv-grid-bg">
      <SecurityBackground />
      <Navbar />

      <main className="relative z-10 mx-auto max-w-7xl space-y-7 px-4 py-8 sm:px-6 lg:px-8">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight">
              {user.role === "ADMIN"
                ? "Security Operations & Global Audit Ledger"
                : "Security Activity & Anomaly Dashboard"}
            </h1>
            <p className="mt-1 text-sm text-[var(--tv-text-muted)]">
              {user.role === "ADMIN"
                ? "System-wide event telemetry, automated threat alerts, and HMAC-SHA256 chain verification."
                : "Real-time access telemetry, session governance, and probe alerts for documents you own."}
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadData()}
            className="inline-flex items-center gap-2 rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] px-4 py-2 text-xs font-semibold hover:border-teal-500"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh Telemetry
          </button>
        </div>

        {error && (
          <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-500">
            {error}
          </div>
        )}

        {/* Security Posture Ring + Zero-Trust Gate Status Strip */}
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="flex items-center gap-4 rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-4 lg:col-span-4">
            <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
              <svg className="h-24 w-24 -rotate-90" viewBox="0 0 88 88">
                <circle
                  cx="44"
                  cy="44"
                  r="36"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="7"
                  className="text-[var(--tv-surface-muted)]"
                />
                <circle
                  cx="44"
                  cy="44"
                  r="36"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="7"
                  strokeLinecap="round"
                  strokeDasharray={ringCircumference}
                  strokeDashoffset={ringOffset}
                  className={
                    integrityScore >= 85
                      ? "text-teal-500"
                      : integrityScore >= 60
                      ? "text-amber-500"
                      : "text-rose-500"
                  }
                />
              </svg>
              <span className="absolute font-mono text-lg font-bold">{integrityScore}%</span>
            </div>
            <div>
              <p className="text-xs font-bold uppercase tracking-wider text-teal-500">
                Vault Posture Index
              </p>
              <p className="mt-1 text-sm font-semibold">
                {chainStatus && !chainStatus.valid
                  ? "Integrity Breach Flagged"
                  : highAlerts > 0
                  ? `${highAlerts} Active Probe Alert(s)`
                  : "Zero-Trust Gates Nominal"}
              </p>
              <p className="mt-1 text-[11px] text-[var(--tv-text-muted)]">
                TVENV1 encryption + live DB auth + HMAC audit triggers active
              </p>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-5 lg:col-span-8">
            {[
              { gate: "G1", name: "AuthZ Guard", status: "Active on all routes" },
              { gate: "G2", name: "Instant Revoke", status: "Live DB + no-store" },
              { gate: "G3", name: "View Isolation", status: "Watermarked PNG/TXT" },
              { gate: "G4", name: "Owner Control", status: "Strict RBAC rules" },
              {
                gate: "G5",
                name: "Audit Chain",
                status:
                  chainStatus === null
                    ? "HMAC + Triggers"
                    : chainStatus.valid
                    ? `Intact (${chainStatus.total_entries})`
                    : "Tampered!",
              },
            ].map((g) => (
              <div
                key={g.gate}
                className="flex flex-col justify-between rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-3.5"
              >
                <div className="flex items-center justify-between">
                  <span className="rounded bg-teal-500/15 px-2 py-0.5 font-mono text-[11px] font-bold text-teal-500">
                    {g.gate}
                  </span>
                  <ShieldCheck className="h-4 w-4 text-emerald-500" />
                </div>
                <div className="mt-2">
                  <p className="text-xs font-semibold">{g.name}</p>
                  <p className="mt-0.5 text-[11px] text-[var(--tv-text-muted)]">{g.status}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        {analytics && (
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            {[
              { label: "Active Documents", value: analytics.total_documents, tone: "text-teal-500" },
              { label: "Active Shares", value: analytics.total_active_shares, tone: "text-sky-500" },
              { label: "Total Audit Events", value: analytics.total_audit_events, tone: "text-indigo-400" },
              { label: "Denied Probes (24h)", value: analytics.denied_events_24h, tone: "text-rose-500" },
              { label: "Failed Logins (24h)", value: analytics.failed_logins_24h, tone: "text-amber-500" },
            ].map((kpi) => (
              <div
                key={kpi.label}
                className="rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-4"
              >
                <p className="text-xs text-[var(--tv-text-muted)]">{kpi.label}</p>
                <p className={`mt-2 text-2xl font-bold ${kpi.tone}`}>{kpi.value}</p>
              </div>
            ))}
          </div>
        )}

        {user.role === "ADMIN" && chainStatus && (
          <div
            className={`flex flex-wrap items-center justify-between gap-4 rounded-2xl border p-5 ${
              chainStatus.valid
                ? "border-emerald-500/30 bg-emerald-500/10"
                : "border-rose-500/40 bg-rose-500/15"
            }`}
          >
            <div className="flex items-start gap-3">
              {chainStatus.valid ? (
                <ShieldCheck className="mt-0.5 h-6 w-6 text-emerald-500" />
              ) : (
                <ShieldAlert className="mt-0.5 h-6 w-6 text-rose-500" />
              )}
              <div>
                <h2 className="text-sm font-bold">
                  {chainStatus.valid
                    ? "HMAC-SHA256 Audit Chain & Mirror Verified Intact"
                    : "CRITICAL: Audit Chain Tampering Detected"}
                </h2>
                <p className="mt-0.5 text-xs text-[var(--tv-text-muted)]">
                  {chainStatus.reason} ({chainStatus.total_entries} total sequenced entries)
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void loadData()}
              className="rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface)] px-3 py-1.5 text-xs font-semibold"
            >
              Re-Verify Chain
            </button>
          </div>
        )}

        <div className="grid gap-6 lg:grid-cols-12">
          {/* 7-day Velocity Chart */}
          <div className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6 lg:col-span-5">
            <div className="mb-4 flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <Activity className="h-4 w-4 text-teal-500" />
                7-Day Security Velocity
              </div>
              <div className="flex items-center gap-3 text-[11px]">
                <span className="inline-flex items-center gap-1">
                  <span className="h-2.5 w-2.5 rounded-xs bg-teal-500" /> Allowed
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2.5 w-2.5 rounded-xs bg-rose-500" /> Denied
                </span>
              </div>
            </div>

            {analytics && (
              <div className="grid h-44 grid-cols-7 items-end gap-2.5 pt-4">
                {analytics.daily_activity.map((day) => {
                  const total = day.success + day.denied;
                  const okH = Math.round((day.success / maxDaily) * 115);
                  const errH = Math.round((day.denied / maxDaily) * 115);
                  return (
                    <div key={day.date} className="flex flex-col items-center gap-1.5">
                      <span className="font-mono text-[10px] text-[var(--tv-text-muted)]">
                        {total > 0 ? total : ""}
                      </span>
                      <div className="flex w-full max-w-[32px] flex-col justify-end gap-0.5">
                        {day.denied > 0 && (
                          <div
                            title={`${day.denied} denied`}
                            style={{ height: `${Math.max(4, errH)}px` }}
                            className="w-full rounded-t bg-rose-500"
                          />
                        )}
                        <div
                          title={`${day.success} allowed`}
                          style={{ height: `${Math.max(4, okH)}px` }}
                          className="w-full rounded bg-teal-500"
                        />
                      </div>
                      <span className="text-[10px] text-[var(--tv-text-muted)]">
                        {day.date.slice(5)}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* SVG Multi-Segment Donut Chart for Event Distribution */}
          <div className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6 lg:col-span-3">
            <div className="mb-4 flex items-center gap-2 text-sm font-semibold">
              <BarChart3 className="h-4 w-4 text-sky-500" />
              Event Mix
            </div>
            {breakdownEntries.length === 0 ? (
              <p className="text-xs text-[var(--tv-text-muted)]">No events recorded yet.</p>
            ) : (
              <div className="flex flex-col items-center gap-4">
                <div className="relative flex h-32 w-32 items-center justify-center">
                  <svg className="h-32 w-32 -rotate-90" viewBox="0 0 110 110">
                    <circle
                      cx="55"
                      cy="55"
                      r="44"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="12"
                      className="text-[var(--tv-surface-muted)]"
                    />
                    {donutSegments.map((seg) => (
                      <circle
                        key={seg.label}
                        cx="55"
                        cy="55"
                        r="44"
                        fill="none"
                        stroke={seg.color}
                        strokeWidth="12"
                        strokeDasharray={seg.dasharray}
                        strokeDashoffset={seg.dashoffset}
                      />
                    ))}
                  </svg>
                  <div className="absolute text-center">
                    <p className="font-mono text-base font-bold">{analytics?.total_audit_events || 0}</p>
                    <p className="text-[10px] text-[var(--tv-text-muted)]">Events</p>
                  </div>
                </div>
                <div className="w-full space-y-1.5">
                  {donutSegments.map((seg) => (
                    <div key={seg.label} className="flex items-center justify-between text-[11px]">
                      <span className="flex items-center gap-1.5 font-mono">
                        <span
                          className="h-2 w-2 rounded-full"
                          style={{ backgroundColor: seg.color }}
                        />
                        {seg.label}
                      </span>
                      <span className="text-[var(--tv-text-muted)]">
                        {seg.count} ({seg.pct}%)
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Automated Threat Alerts */}
          <div className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6 lg:col-span-4">
            <div className="mb-4 flex items-center gap-2 text-sm font-semibold">
              <AlertTriangle className="h-4 w-4 text-amber-500" />
              Automated Threat Alerts
            </div>
            {!analytics || analytics.alerts.length === 0 ? (
              <div className="rounded-xl border border-dashed border-[var(--tv-border)] p-6 text-center text-xs text-[var(--tv-text-muted)]">
                Zero brute-force bursts, IDOR probes, or post-revocation replay attempts detected.
              </div>
            ) : (
              <div className="space-y-3">
                {analytics.alerts.map((alert, idx) => (
                  <div
                    key={`${alert.code}-${idx}`}
                    className={`rounded-xl border p-3.5 ${
                      alert.severity === "HIGH"
                        ? "border-rose-500/30 bg-rose-500/10"
                        : "border-amber-500/30 bg-amber-500/10"
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs font-bold">
                      <span>{alert.title}</span>
                      <span className="rounded px-1.5 py-0.5 text-[10px] uppercase">
                        {alert.severity}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-[var(--tv-text-muted)]">
                      {alert.description}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Active Sessions + Credential Rotation */}
        <div className="grid gap-6 lg:grid-cols-12">
          <section className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6 lg:col-span-7">
            <div className="mb-4 flex items-center gap-2 text-sm font-semibold">
              <KeyRound className="h-4 w-4 text-teal-500" />
              Active Authenticated Sessions ({sessions.length})
            </div>
            <div className="divide-y divide-[var(--tv-border)]">
              {sessions.map((s) => (
                <div key={s.id} className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs">
                  <div>
                    <p className="font-medium">
                      IP: {s.ip_address || "unknown"}{" "}
                      {s.is_current && (
                        <span className="ml-2 rounded-full bg-teal-500/15 px-2 py-0.5 text-[10px] font-semibold text-teal-500">
                          Current Browser
                        </span>
                      )}
                    </p>
                    <p className="mt-0.5 text-[var(--tv-text-muted)]">
                      {s.user_agent || "Unknown device"} • Expires {new Date(s.expires_at).toLocaleString()}
                    </p>
                  </div>
                  {!s.is_current && (
                    <button
                      type="button"
                      onClick={() => handleRevokeSession(s.id)}
                      className="rounded-lg border border-rose-500/30 px-2.5 py-1 font-semibold text-rose-500 hover:bg-rose-500 hover:text-white"
                    >
                      Revoke Session
                    </button>
                  )}
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6 lg:col-span-5">
            <div className="mb-3">
              <h2 className="text-sm font-semibold">Rotate Password &amp; Revoke Other Sessions</h2>
              <p className="mt-0.5 text-xs text-[var(--tv-text-muted)]">
                Rotating credentials immediately revokes every other browser session and logs a PASSWORD_CHANGED event.
              </p>
            </div>
            {pwError && (
              <div className="mb-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-500">
                {pwError}
              </div>
            )}
            {pwNotice && (
              <div className="mb-3 rounded-lg border border-teal-500/30 bg-teal-500/10 px-3 py-2 text-xs text-teal-500">
                {pwNotice}
              </div>
            )}
            <form noValidate onSubmit={handleChangePassword} className="space-y-3">
              <input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                placeholder="Current password (8+ chars)"
                className="w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] px-3 py-2 text-xs outline-none focus:border-teal-500"
              />
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="New password (8+ chars, upper/lower/digit)"
                className="w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] px-3 py-2 text-xs outline-none focus:border-teal-500"
              />
              <button
                type="submit"
                disabled={pwSaving}
                className="w-full rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-teal-500 disabled:opacity-50"
              >
                {pwSaving ? "Rotating..." : "Rotate Password"}
              </button>
            </form>
          </section>
        </div>

        {/* Admin Global Audit Explorer with Visual Hash-Chain Linkage */}
        {user.role === "ADMIN" && (
          <section className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)]">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[var(--tv-border)] px-6 py-4">
              <div>
                <h2 className="text-sm font-semibold">Global Audit Ledger (Append-Only Chain)</h2>
                <p className="text-[11px] text-[var(--tv-text-muted)]">
                  Click any row to inspect the cryptographic link between prev_hash and entry_hash.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <select
                  value={actionFilter}
                  onChange={(e) => setActionFilter(e.target.value)}
                  className="rounded-lg border border-[var(--tv-border)] bg-[var(--tv-bg)] px-3 py-1.5 text-xs"
                >
                  <option value="">All Actions</option>
                  {[
                    "SIGNUP",
                    "LOGIN",
                    "LOGIN_FAILED",
                    "PASSWORD_CHANGED",
                    "EMAIL_VERIFICATION_SENT",
                    "EMAIL_VERIFIED",
                    "UPLOAD",
                    "SHARE",
                    "PERMISSION_UPDATED",
                    "REVOKE",
                    "VIEW",
                    "DOWNLOAD",
                    "DELETE",
                    "ACCESS_DENIED",
                  ].map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
                <select
                  value={outcomeFilter}
                  onChange={(e) => setOutcomeFilter(e.target.value)}
                  className="rounded-lg border border-[var(--tv-border)] bg-[var(--tv-bg)] px-3 py-1.5 text-xs"
                >
                  <option value="">All Outcomes</option>
                  <option value="SUCCESS">SUCCESS</option>
                  <option value="DENIED">DENIED</option>
                </select>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/60 text-[11px] uppercase text-[var(--tv-text-muted)]">
                  <tr>
                    <th className="px-4 py-3">Seq</th>
                    <th className="px-4 py-3">Time</th>
                    <th className="px-4 py-3">Actor</th>
                    <th className="px-4 py-3">Action</th>
                    <th className="px-4 py-3">Outcome</th>
                    <th className="px-4 py-3">Document</th>
                    <th className="px-4 py-3">Entry Hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--tv-border)]">
                  {systemAudit.map((row) => (
                    <React.Fragment key={row.id}>
                      <tr
                        onClick={() =>
                          setExpandedAuditId((prev) => (prev === row.id ? null : row.id))
                        }
                        className="cursor-pointer hover:bg-[var(--tv-surface-muted)]/35"
                      >
                        <td className="px-4 py-2.5 font-mono">#{row.seq_num}</td>
                        <td className="px-4 py-2.5 text-[var(--tv-text-muted)]">
                          {new Date(row.created_at).toLocaleString()}
                        </td>
                        <td className="px-4 py-2.5 font-medium">{row.actor_email}</td>
                        <td className="px-4 py-2.5 font-semibold">{row.action}</td>
                        <td className="px-4 py-2.5">
                          {row.outcome === "DENIED" ? (
                            <span className="inline-flex items-center gap-1 font-semibold text-rose-500">
                              <ShieldX className="h-3.5 w-3.5" /> DENIED
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 font-semibold text-emerald-500">
                              <CheckCircle2 className="h-3.5 w-3.5" /> SUCCESS
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-2.5 text-[var(--tv-text-muted)]">
                          {row.document_title || "—"}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-[var(--tv-text-muted)]">
                          {row.entry_hash.slice(0, 14)}…
                        </td>
                      </tr>
                      {expandedAuditId === row.id && (
                        <tr className="bg-[var(--tv-surface-muted)]/40">
                          <td colSpan={7} className="px-6 py-3.5 font-mono text-[11px]">
                            <div className="mb-2 flex flex-wrap items-center gap-2 text-teal-500">
                              <span className="rounded border border-teal-500/30 bg-teal-500/10 px-2 py-0.5">
                                Block #{Math.max(0, row.seq_num - 1)} ({row.prev_hash.slice(0, 10)}…)
                              </span>
                              <Link2 className="h-3.5 w-3.5" />
                              <span className="rounded border border-teal-500/30 bg-teal-500/10 px-2 py-0.5">
                                Block #{row.seq_num} ({row.entry_hash.slice(0, 10)}…)
                              </span>
                            </div>
                            <div className="grid gap-1">
                              <div>
                                <span className="text-[var(--tv-text-muted)]">entry_hash:</span>{" "}
                                {row.entry_hash}
                              </div>
                              <div>
                                <span className="text-[var(--tv-text-muted)]">prev_hash:</span>{" "}
                                {row.prev_hash}
                              </div>
                              <div>
                                <span className="text-[var(--tv-text-muted)]">ip_address:</span>{" "}
                                {row.ip_address || "unknown"} |{" "}
                                <span className="text-[var(--tv-text-muted)]">metadata:</span>{" "}
                                {JSON.stringify(row.metadata)}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
