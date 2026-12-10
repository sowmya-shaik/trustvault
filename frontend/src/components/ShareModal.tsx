"use client";

import React, { useEffect, useState } from "react";
import {
  Ban,
  Check,
  Clock,
  Copy,
  Download,
  Eye,
  Search,
  UserPlus,
  X,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { DocumentSummary, Permission, ShareItem, UserSearchItem } from "@/lib/types";

interface ShareModalProps {
  doc: DocumentSummary;
  onClose: () => void;
  onUpdated: () => void;
}

export function ShareModal({ doc, onClose, onUpdated }: ShareModalProps) {
  const [shares, setShares] = useState<ShareItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [email, setEmail] = useState("");
  const [suggestions, setSuggestions] = useState<UserSearchItem[]>([]);
  const [permission, setPermission] = useState<Permission>("VIEW");
  const [expiresInHours, setExpiresInHours] = useState<string>("");
  const [requireVerified, setRequireVerified] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadShares = async () => {
    setLoading(true);
    try {
      const data = await api.listShares(doc.id);
      setShares(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load shares.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadShares();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [doc.id]);

  useEffect(() => {
    const q = email.trim();
    if (q.length < 2) {
      setSuggestions([]);
      return;
    }
    const timer = setTimeout(async () => {
      try {
        const res = await api.searchUsers(q);
        setSuggestions(res);
      } catch {
        setSuggestions([]);
      }
    }, 200);
    return () => clearTimeout(timer);
  }, [email]);

  const handleCopyLink = async () => {
    const url = `${window.location.origin}/documents/${doc.id}`;
    await navigator.clipboard.writeText(url);
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 2000);
  };

  const handleGrant = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      let expiresIso: string | null = null;
      if (expiresInHours) {
        const hours = Number(expiresInHours);
        if (hours > 0) {
          expiresIso = new Date(Date.now() + hours * 3600 * 1000).toISOString();
        }
      }
      await api.grantShare(doc.id, email.trim(), permission, expiresIso, requireVerified);
      setEmail("");
      setSuggestions([]);
      setExpiresInHours("");
      setRequireVerified(false);
      setNotice(`Access (${permission}) granted and logged in tamper-evident audit trail.`);
      await loadShares();
      onUpdated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to grant access.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (recipientId: string, recipientEmail: string) => {
    setError(null);
    setNotice(null);
    try {
      await api.revokeShare(doc.id, recipientId);
      setNotice(`Immediately revoked all access for ${recipientEmail}. Old links now return 403.`);
      await loadShares();
      onUpdated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Revocation failed.");
    }
  };

  const activeShares = shares.filter((s) => s.status === "ACTIVE");
  const pastShares = shares.filter((s) => s.status === "REVOKED");

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="share-modal-title"
        className="tv-modal-pop w-full max-w-2xl rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] shadow-2xl"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--tv-border)] px-6 py-4">
          <div>
            <h2 id="share-modal-title" className="text-lg font-semibold">
              Access Control &amp; Instant Revocation
            </h2>
            <p className="text-xs text-[var(--tv-text-muted)]">{doc.title}</p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopyLink}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] px-3 py-1.5 text-xs font-semibold hover:border-teal-500"
            >
              {copiedLink ? (
                <Check className="h-3.5 w-3.5 text-emerald-500" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              {copiedLink ? "Link Copied" : "Copy Protected Link"}
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close sharing dialog"
              className="rounded-lg p-1.5 text-[var(--tv-text-muted)] hover:bg-[var(--tv-surface-muted)]"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <div className="max-h-[82vh] space-y-5 overflow-y-auto p-6">
          {error && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs font-medium text-rose-500">
              {error}
            </div>
          )}
          {notice && (
            <div className="rounded-xl border border-teal-500/30 bg-teal-500/10 px-4 py-2.5 text-xs font-medium text-teal-600 dark:text-teal-400">
              {notice}
            </div>
          )}

          <form
            onSubmit={handleGrant}
            className="space-y-4 rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/50 p-4"
          >
            <label className="block text-xs font-bold uppercase tracking-wider text-[var(--tv-text-muted)]">
              Grant or Update Recipient Permission
            </label>

            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[var(--tv-text-muted)]" />
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Type recipient email or name (e.g., bob@trustvault.com)..."
                className="w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] py-2 pl-9 pr-3 text-sm outline-none focus:border-teal-500"
              />
              {suggestions.length > 0 && (
                <div className="absolute z-20 mt-1 w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] shadow-xl">
                  {suggestions.map((u) => (
                    <button
                      key={u.id}
                      type="button"
                      onClick={() => {
                        setEmail(u.email);
                        setSuggestions([]);
                      }}
                      className="flex w-full items-center justify-between px-3.5 py-2 text-left text-sm hover:bg-[var(--tv-surface-muted)]"
                    >
                      <span className="font-medium">
                        {u.full_name}{" "}
                        {u.email_verified && (
                          <span className="ml-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-500">
                            Verified
                          </span>
                        )}
                      </span>
                      <span className="text-xs text-[var(--tv-text-muted)]">{u.email}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Interactive Permission Policy Cards */}
            <div className="grid gap-3 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => setPermission("VIEW")}
                className={`rounded-xl border p-3 text-left transition ${
                  permission === "VIEW"
                    ? "border-sky-500 bg-sky-500/10"
                    : "border-[var(--tv-border)] bg-[var(--tv-surface)] hover:border-sky-500/40"
                }`}
              >
                <div className="flex items-center justify-between text-xs font-bold">
                  <span className="inline-flex items-center gap-1.5 text-sky-500">
                    <Eye className="h-3.5 w-3.5" /> VIEW ONLY
                  </span>
                  {permission === "VIEW" && <Check className="h-3.5 w-3.5 text-sky-500" />}
                </div>
                <p className="mt-1 text-[11px] text-[var(--tv-text-muted)]">
                  Watermarked preview only. Raw download endpoint returns 403.
                </p>
              </button>

              <button
                type="button"
                onClick={() => setPermission("DOWNLOAD")}
                className={`rounded-xl border p-3 text-left transition ${
                  permission === "DOWNLOAD"
                    ? "border-emerald-500 bg-emerald-500/10"
                    : "border-[var(--tv-border)] bg-[var(--tv-surface)] hover:border-emerald-500/40"
                }`}
              >
                <div className="flex items-center justify-between text-xs font-bold">
                  <span className="inline-flex items-center gap-1.5 text-emerald-500">
                    <Download className="h-3.5 w-3.5" /> VIEW &amp; DOWNLOAD
                  </span>
                  {permission === "DOWNLOAD" && <Check className="h-3.5 w-3.5 text-emerald-500" />}
                </div>
                <p className="mt-1 text-[11px] text-[var(--tv-text-muted)]">
                  Full original file stream allowed. Cannot re-share or delete.
                </p>
              </button>
            </div>

            <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] px-3.5 py-2.5 text-xs">
              <input
                type="checkbox"
                checked={requireVerified}
                onChange={(e) => setRequireVerified(e.target.checked)}
                className="h-4 w-4 accent-teal-600"
              />
              <div>
                <span className="font-semibold">Require Verified Email Identity</span>
                <p className="text-[11px] text-[var(--tv-text-muted)]">
                  Server blocks recipient until their 6-digit email OTP verification is complete.
                </p>
              </div>
            </label>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="mr-1 text-[11px] font-medium text-[var(--tv-text-muted)]">
                  Expiry:
                </span>
                {[
                  { val: "", label: "None" },
                  { val: "1", label: "1h" },
                  { val: "24", label: "24h" },
                  { val: "168", label: "7d" },
                ].map((opt) => (
                  <button
                    key={opt.label}
                    type="button"
                    onClick={() => setExpiresInHours(opt.val)}
                    className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                      expiresInHours === opt.val
                        ? "bg-teal-600 text-white"
                        : "border border-[var(--tv-border)] bg-[var(--tv-surface)] text-[var(--tv-text-muted)]"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center gap-2 rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-teal-500 disabled:opacity-50"
              >
                <UserPlus className="h-3.5 w-3.5" />
                {submitting ? "Applying Policy..." : "Grant Access"}
              </button>
            </div>
          </form>

          <div>
            <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-[var(--tv-text-muted)]">
              Active Recipients ({activeShares.length})
            </h3>
            {loading ? (
              <p className="text-sm text-[var(--tv-text-muted)]">Loading access list...</p>
            ) : activeShares.length === 0 ? (
              <p className="rounded-xl border border-dashed border-[var(--tv-border)] p-4 text-center text-xs text-[var(--tv-text-muted)]">
                Private: No external users currently have access.
              </p>
            ) : (
              <div className="divide-y divide-[var(--tv-border)] rounded-xl border border-[var(--tv-border)]">
                {activeShares.map((s) => (
                  <div key={s.id} className="flex flex-wrap items-center justify-between gap-3 p-3.5">
                    <div>
                      <p className="text-sm font-semibold">
                        {s.recipient_name}{" "}
                        {s.recipient_verified ? (
                          <span className="ml-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-500">
                            Verified
                          </span>
                        ) : (
                          <span className="ml-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-500">
                            Unverified
                          </span>
                        )}
                      </p>
                      <p className="text-xs text-[var(--tv-text-muted)]">{s.recipient_email}</p>
                      {s.require_verified_recipient && (
                        <p className="mt-1 text-[11px] font-medium text-teal-500">
                          Policy: Verified email required to open
                        </p>
                      )}
                      {s.expires_at && (
                        <p className="mt-1 inline-flex items-center gap-1 text-[11px] text-amber-500">
                          <Clock className="h-3 w-3" />
                          Expires {new Date(s.expires_at).toLocaleString()}
                        </p>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold ${
                          s.permission === "DOWNLOAD"
                            ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                            : "bg-sky-500/15 text-sky-600 dark:text-sky-400"
                        }`}
                      >
                        {s.permission === "DOWNLOAD" ? (
                          <Download className="h-3 w-3" />
                        ) : (
                          <Eye className="h-3 w-3" />
                        )}
                        {s.permission}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleRevoke(s.recipient_id, s.recipient_email)}
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-semibold text-rose-500 transition hover:bg-rose-500 hover:text-white"
                      >
                        <Ban className="h-3.5 w-3.5" />
                        Revoke Now
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {pastShares.length > 0 && (
            <div>
              <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-[var(--tv-text-muted)]">
                Revoked History ({pastShares.length})
              </h3>
              <div className="space-y-1.5">
                {pastShares.slice(0, 5).map((s) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/40 px-3 py-2 text-xs text-[var(--tv-text-muted)]"
                  >
                    <span>
                      {s.recipient_email} ({s.permission})
                    </span>
                    <span>
                      Revoked {s.revoked_at ? new Date(s.revoked_at).toLocaleString() : ""}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
