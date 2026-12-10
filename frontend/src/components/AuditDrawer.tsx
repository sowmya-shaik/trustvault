"use client";

import React, { useEffect, useState } from "react";
import { CheckCircle2, History, ShieldX, X } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { AuditLogItem, DocumentSummary } from "@/lib/types";

interface AuditDrawerProps {
  doc: DocumentSummary;
  onClose: () => void;
}

export function AuditDrawer({ doc, onClose }: AuditDrawerProps) {
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      try {
        const data = await api.getDocumentAudit(doc.id);
        if (active) setLogs(data);
      } catch (err) {
        if (active) {
          setError(err instanceof ApiError ? err.message : "Failed to load audit trail.");
        }
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [doc.id]);

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-xs">
      <div className="tv-slide-right flex h-full w-full max-w-xl flex-col border-l border-[var(--tv-border)] bg-[var(--tv-surface)] shadow-2xl">
        <div className="flex items-center justify-between border-b border-[var(--tv-border)] px-6 py-4">
          <div className="flex items-center gap-2.5">
            <History className="h-5 w-5 text-teal-500" />
            <div>
              <h2 className="text-base font-semibold">Tamper-Evident Audit Timeline</h2>
              <p className="text-xs text-[var(--tv-text-muted)]">{doc.title}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close audit drawer"
            className="rounded-lg p-1.5 text-[var(--tv-text-muted)] hover:bg-[var(--tv-surface-muted)]"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6">
          {loading ? (
            <p className="text-sm text-[var(--tv-text-muted)]">Loading audit history...</p>
          ) : error ? (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-500">
              {error}
            </div>
          ) : logs.length === 0 ? (
            <p className="text-sm text-[var(--tv-text-muted)]">No audit events recorded yet.</p>
          ) : (
            <ol className="relative space-y-4 border-l border-[var(--tv-border)] pl-5">
              {logs.map((item) => (
                <li key={item.id} className="relative">
                  <span
                    className={`absolute -left-[25px] top-1 flex h-3 w-3 rounded-full ring-4 ring-[var(--tv-surface)] ${
                      item.outcome === "DENIED" ? "bg-rose-500" : "bg-teal-500"
                    }`}
                  />
                  <div className="rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/50 p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-[var(--tv-surface)] px-2 py-0.5 text-xs font-bold tracking-wide">
                          {item.action}
                        </span>
                        {item.outcome === "DENIED" ? (
                          <span className="inline-flex items-center gap-1 text-xs font-semibold text-rose-500">
                            <ShieldX className="h-3.5 w-3.5" />
                            DENIED
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-500">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            SUCCESS
                          </span>
                        )}
                      </div>
                      <span className="text-[11px] text-[var(--tv-text-muted)]">
                        #{item.seq_num} • {new Date(item.created_at).toLocaleString()}
                      </span>
                    </div>

                    <p className="mt-2 text-xs">
                      <span className="font-semibold">{item.actor_email}</span>{" "}
                      <span className="text-[var(--tv-text-muted)]">({item.actor_role})</span>
                    </p>

                    {Object.keys(item.metadata).length > 0 && (
                      <div className="mt-2 rounded bg-[var(--tv-surface)] px-2.5 py-1.5 font-mono text-[11px] text-[var(--tv-text-muted)]">
                        {JSON.stringify(item.metadata)}
                      </div>
                    )}

                    <div className="mt-2 flex flex-wrap gap-3 font-mono text-[10px] text-[var(--tv-text-muted)]">
                      <span>hash: {item.entry_hash.slice(0, 14)}…</span>
                      <span>prev: {item.prev_hash.slice(0, 14)}…</span>
                    </div>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </div>
      </div>
    </div>
  );
}
