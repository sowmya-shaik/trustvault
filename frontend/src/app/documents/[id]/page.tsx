"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, Lock, ShieldAlert } from "lucide-react";
import { useAuth } from "@/components/AuthContext";
import { DocumentViewerModal } from "@/components/DocumentViewerModal";
import { Navbar } from "@/components/Navbar";
import { SecurityBackground } from "@/components/SecurityBackground";
import { api, ApiError } from "@/lib/api";
import type { DocumentSummary } from "@/lib/types";

export default function ProtectedDocumentPage() {
  const params = useParams<{ id: string }>();
  const docId = params?.id || "";
  const { user, loading: authLoading } = useAuth();

  const [doc, setDoc] = useState<DocumentSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    if (authLoading) return;
    if (!user) {
      setLoading(false);
      setErrorStatus(401);
      setErrorMessage("Authentication required. Sign in to verify document permissions.");
      return;
    }

    let active = true;
    const load = async () => {
      setLoading(true);
      setErrorMessage(null);
      setErrorStatus(null);
      try {
        const metadata = await api.getDocument(docId);
        if (active) setDoc(metadata);
      } catch (err) {
        if (!active) return;
        if (err instanceof ApiError) {
          setErrorStatus(err.status);
          setErrorMessage(err.message);
        } else {
          setErrorStatus(500);
          setErrorMessage("Unable to verify document access.");
        }
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [authLoading, user, docId]);

  return (
    <div className="relative min-h-screen overflow-x-hidden bg-[var(--tv-bg)] tv-grid-bg">
      <SecurityBackground />
      <Navbar />

      <main className="relative z-10 mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between">
          <Link
            href={user ? "/dashboard" : "/"}
            className="inline-flex items-center gap-2 rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface)] px-3.5 py-2 text-xs font-semibold hover:border-teal-500"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            {user ? "Back to Vault" : "Sign In"}
          </Link>
          <span className="font-mono text-xs text-[var(--tv-text-muted)]">
            Protected Resource ID: {docId}
          </span>
        </div>

        {loading || authLoading ? (
          <div className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-16 text-center text-sm text-[var(--tv-text-muted)]">
            Authorizing document access on server...
          </div>
        ) : errorMessage ? (
          <div className="mx-auto max-w-xl rounded-2xl border border-rose-500/30 bg-[var(--tv-surface)] p-10 text-center shadow-2xl">
            <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-rose-500/15 text-rose-500">
              {errorStatus === 401 ? (
                <Lock className="h-7 w-7" />
              ) : (
                <ShieldAlert className="h-7 w-7" />
              )}
            </div>
            <p className="font-mono text-xs font-bold uppercase tracking-wider text-rose-500">
              HTTP {errorStatus || 403} • Server Authorization Gate
            </p>
            <h1 className="mt-2 text-2xl font-bold">Access Blocked</h1>
            <p className="mt-2 text-sm text-[var(--tv-text-muted)]">{errorMessage}</p>
            <p className="mt-4 rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] px-4 py-3 text-xs text-[var(--tv-text-muted)]">
              This request was evaluated against live database permissions. If your share was
              revoked or you do not own this document ID, the attempt has been logged in the
              tamper-evident audit ledger.
            </p>
            <div className="mt-6">
              <Link
                href={user ? "/dashboard" : "/"}
                className="inline-flex items-center gap-2 rounded-xl bg-teal-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-teal-500"
              >
                {user ? "Return to My Vault" : "Go to Sign In"}
              </Link>
            </div>
          </div>
        ) : doc ? (
          <DocumentViewerModal doc={doc} embedded />
        ) : null}
      </main>
    </div>
  );
}
