"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import { useAuth } from "@/components/AuthContext";
import { Navbar } from "@/components/Navbar";
import { api, ApiError } from "@/lib/api";
import type {
  AnalyticsResponse,
  AuditLogItem,
  AuditVerifyResponse,
  SessionInfo,
} from "@/lib/types";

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
  const breakdownEntries = Object.entries(analytics?.action_breakdown || {}).sort(
    (a, b) => b[1] - a[1]
  );
  const maxActionCount = Math.max(1, ...breakdownEntries.map(([, c]) => c));

  return (
    <div className="min-h-screen bg-[var(--tv-bg)] tv-grid-bg">
      <Navbar />

      <main className="mx-auto max-w-7xl space-y-8 px-4 py-8 sm:px-6 lg:px-8">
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

        {/* Zero-Trust Gate Status Strip */}
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {[
            { gate: "G1", name: "Server AuthZ Guard", status: "Active on all routes" },
            { gate: "G2", name: "Instant Revocation", status: "Live DB checks + no-store" },
            { gate: "G3", name: "View Isolation", status: "Watermarked PNGs only" },
            { gate: "G4", name: "Owner Boundaries", status: "RBAC + Owner enforced" },
            {
              gate: "G5",
              name: "Audit Integrity",
              status:
                chainStatus === null
                  ? "Append-only + HMAC"
                  : chainStatus.valid
                  ? `Verified (${chainStatus.total_entries})`
                  : "Tamper Alert!",
            },
          ].map((g) => (
            <div
              key={g.gate}
              className="rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-3.5"
            >
              <div className="flex items-center justify-between">
                <span className="rounded bg-teal-500/15 px-2 py-0.5 font-mono text-[11px] font-bold text-teal-500">
                  {g.gate}
                </span>
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
              </div>
              <p className="mt-2 text-xs font-semibold">{g.name}</p>
              <p className="mt-0.5 text-[11px] text-[var(--tv-text-muted)]">{g.status}</p>
            </div>
          ))}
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
                    ? "HMAC-SHA256 Audit Chain Verified Intact"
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
                  const okH = Math.round((day.success / maxDaily) * 120);
                  const errH = Math.round((day.denied / maxDaily) * 120);
                  return (
                    <div key={day.date} className="flex flex-col items-center gap-2">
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

          {/* Action Breakdown */}
          <div className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6 lg:col-span-3">
            <div className="mb-4 flex items-center gap-2 text-sm font-semibold">
              <BarChart3 className="h-4 w-4 text-sky-500" />
              Event Distribution
            </div>
            {breakdownEntries.length === 0 ? (
              <p className="text-xs text-[var(--tv-text-muted)]">No events recorded yet.</p>
            ) : (
              <div className="space-y-2.5">
                {breakdownEntries.slice(0, 6).map(([act, count]) => (
                  <div key={act} className="space-y-1">
                    <div className="flex justify-between text-[11px]">
                      <span className="font-mono font-semibold">{act}</span>
                      <span className="text-[var(--tv-text-muted)]">{count}</span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-[var(--tv-surface-muted)]">
                      <div
                        style={{ width: `${Math.max(8, (count / maxActionCount) * 100)}%` }}
                        className={`h-full rounded-full ${
                          act === "ACCESS_DENIED" || act === "LOGIN_FAILED"
                            ? "bg-rose-500"
                            : "bg-teal-500"
                        }`}
                      />
                    </div>
                  </div>
                ))}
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

        {/* Active Sessions */}
        <section className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6">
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

        {/* Credential Rotation (Auto-Revokes Other Sessions) */}
        <section className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6">
          <div className="mb-3">
            <h2 className="text-sm font-semibold">Rotate Password &amp; Invalidate Other Sessions</h2>
            <p className="text-xs text-[var(--tv-text-muted)]">
              Updating your password immediately revokes every other active browser session and records a PASSWORD_CHANGED audit event.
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
          <form noValidate onSubmit={handleChangePassword} className="grid gap-3 sm:grid-cols-3">
            <input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              placeholder="Current password (8+ chars)"
              className="rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] px-3 py-2 text-xs outline-none focus:border-teal-500"
            />
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="New password (8+ chars, upper/lower/digit)"
              className="rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] px-3 py-2 text-xs outline-none focus:border-teal-500"
            />
            <button
              type="submit"
              disabled={pwSaving}
              className="rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-teal-500 disabled:opacity-50"
            >
              {pwSaving ? "Rotating..." : "Rotate Password"}
            </button>
          </form>
        </section>

        {/* Admin Global Audit Explorer with Expandable Hash Inspector */}
        {user.role === "ADMIN" && (
          <section className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)]">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[var(--tv-border)] px-6 py-4">
              <div>
                <h2 className="text-sm font-semibold">Global Audit Ledger (Append-Only)</h2>
                <p className="text-[11px] text-[var(--tv-text-muted)]">
                  Click any row to inspect full prev_hash, entry_hash, and event metadata.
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
                          <td colSpan={7} className="px-6 py-3 font-mono text-[11px]">
                            <div className="grid gap-1.5">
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
