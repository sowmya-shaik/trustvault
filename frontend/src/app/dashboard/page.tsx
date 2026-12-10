"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileCheck2,
  FileText,
  FolderLock,
  History,
  LayoutGrid,
  List,
  Lock,
  Search,
  Share2,
  ShieldCheck,
  Trash2,
  UploadCloud,
  Users,
} from "lucide-react";
import { AuditDrawer } from "@/components/AuditDrawer";
import { useAuth } from "@/components/AuthContext";
import { DocumentViewerModal } from "@/components/DocumentViewerModal";
import { Navbar } from "@/components/Navbar";
import { ShareModal } from "@/components/ShareModal";
import { api, ApiError } from "@/lib/api";
import type { DocumentSummary, IntegrityVerifyResponse } from "@/lib/types";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function getFileBadge(mime: string): { label: string; style: string } {
  if (mime === "application/pdf") {
    return { label: "PDF", style: "border-rose-500/30 bg-rose-500/15 text-rose-500" };
  }
  if (mime.includes("wordprocessingml")) {
    return { label: "DOCX", style: "border-blue-500/30 bg-blue-500/15 text-blue-500" };
  }
  if (mime.startsWith("image/")) {
    return { label: "IMG", style: "border-amber-500/30 bg-amber-500/15 text-amber-500" };
  }
  return { label: "TXT", style: "border-teal-500/30 bg-teal-500/15 text-teal-500" };
}

export default function DashboardPage() {
  const { user, loading: authLoading } = useAuth();
  const router = useRouter();

  const [tab, setTab] = useState<"owned" | "shared">("owned");
  const [viewMode, setViewMode] = useState<"list" | "grid">("list");
  const [filterChip, setFilterChip] = useState<"all" | "private" | "shared" | "expiring">("all");
  const [ownedDocs, setOwnedDocs] = useState<DocumentSummary[]>([]);
  const [sharedDocs, setSharedDocs] = useState<DocumentSummary[]>([]);
  const [loadingDocs, setLoadingDocs] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");

  // Upload state with drag-and-drop
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [customTitle, setCustomTitle] = useState("");
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);

  // Feedback & modals
  const [banner, setBanner] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [viewerDoc, setViewerDoc] = useState<DocumentSummary | null>(null);
  const [shareDoc, setShareDoc] = useState<DocumentSummary | null>(null);
  const [auditDoc, setAuditDoc] = useState<DocumentSummary | null>(null);
  const [integrityResult, setIntegrityResult] = useState<Record<string, IntegrityVerifyResponse>>({});

  const fetchDocuments = useCallback(async () => {
    setLoadingDocs(true);
    try {
      const [owned, shared] = await Promise.all([api.listOwned(), api.listShared()]);
      setOwnedDocs(owned);
      setSharedDocs(shared);
    } catch (err) {
      setBanner({
        type: "err",
        text: err instanceof ApiError ? err.message : "Failed to load documents.",
      });
    } finally {
      setLoadingDocs(false);
    }
  }, []);

  useEffect(() => {
    if (!authLoading && !user) {
      router.replace("/");
    } else if (user) {
      void fetchDocuments();
    }
  }, [authLoading, user, router, fetchDocuments]);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) return;
    setUploading(true);
    setBanner(null);
    try {
      const created = await api.uploadDocument(selectedFile, customTitle);
      setSelectedFile(null);
      setCustomTitle("");
      const inputEl = document.getElementById("vault-file-input") as HTMLInputElement | null;
      if (inputEl) inputEl.value = "";
      setBanner({
        type: "ok",
        text: `Stored "${created.title}" privately (SHA-256: ${created.sha256_checksum.slice(0, 12)}…).`,
      });
      setTab("owned");
      await fetchDocuments();
    } catch (err) {
      setBanner({
        type: "err",
        text: err instanceof ApiError ? err.message : "Upload failed.",
      });
    } finally {
      setUploading(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) setSelectedFile(file);
  };

  const handleCopyDocLink = async (docId: string) => {
    await navigator.clipboard.writeText(`${window.location.origin}/documents/${docId}`);
    setCopiedId(docId);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const handleDelete = async (doc: DocumentSummary) => {
    if (!window.confirm(`Permanently delete "${doc.title}" and revoke all active shares?`)) return;
    setBanner(null);
    try {
      await api.deleteDocument(doc.id);
      setBanner({
        type: "ok",
        text: `"${doc.title}" deleted and private payload shredded. Audit trail preserved.`,
      });
      await fetchDocuments();
    } catch (err) {
      setBanner({
        type: "err",
        text: err instanceof ApiError ? err.message : "Delete failed.",
      });
    }
  };

  const handleVerifyIntegrity = async (docId: string) => {
    try {
      const res = await api.verifyIntegrity(docId);
      setIntegrityResult((prev) => ({ ...prev, [docId]: res }));
    } catch (err) {
      setBanner({
        type: "err",
        text: err instanceof ApiError ? err.message : "Integrity verification failed.",
      });
    }
  };

  if (authLoading || !user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[var(--tv-bg)] text-sm text-[var(--tv-text-muted)]">
        Verifying authenticated session...
      </div>
    );
  }

  const totalActiveShares = ownedDocs.reduce((acc, d) => acc + d.active_share_count, 0);

  const activeList = (tab === "owned" ? ownedDocs : sharedDocs).filter((d) => {
    const q = searchQuery.trim().toLowerCase();
    const matchesSearch =
      !q ||
      d.title.toLowerCase().includes(q) ||
      d.original_filename.toLowerCase().includes(q) ||
      d.owner_email.toLowerCase().includes(q);
    if (!matchesSearch) return false;
    if (filterChip === "private") return d.active_share_count === 0 && tab === "owned";
    if (filterChip === "shared") return d.active_share_count > 0;
    if (filterChip === "expiring") return Boolean(d.expires_at);
    return true;
  });

  return (
    <div className="min-h-screen bg-[var(--tv-bg)] tv-grid-bg">
      <Navbar />

      <main className="mx-auto max-w-7xl space-y-7 px-4 py-8 sm:px-6 lg:px-8">
        {/* Posture Strip + Drag & Drop Uploader */}
        <div className="grid gap-6 lg:grid-cols-12">
          <div className="space-y-4 lg:col-span-5">
            <div>
              <div className="inline-flex items-center gap-1.5 rounded-full border border-teal-500/30 bg-teal-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-teal-500">
                <ShieldCheck className="h-3.5 w-3.5" />
                HttpOnly Session Active • Zero Public URLs
              </div>
              <h1 className="mt-2 text-2xl font-bold tracking-tight">Vault Command Center</h1>
              <p className="mt-1 text-xs leading-relaxed text-[var(--tv-text-muted)]">
                Uploads start private by default. Copy protected links to test live revocation or inspect immutable audit logs.
              </p>
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div className="rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-3.5">
                <div className="flex items-center justify-between text-[11px] text-[var(--tv-text-muted)]">
                  <span>Owned</span>
                  <FolderLock className="h-3.5 w-3.5 text-teal-500" />
                </div>
                <p className="mt-1.5 text-2xl font-bold">{ownedDocs.length}</p>
              </div>
              <div className="rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-3.5">
                <div className="flex items-center justify-between text-[11px] text-[var(--tv-text-muted)]">
                  <span>Shared In</span>
                  <Users className="h-3.5 w-3.5 text-sky-500" />
                </div>
                <p className="mt-1.5 text-2xl font-bold">{sharedDocs.length}</p>
              </div>
              <div className="rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-3.5">
                <div className="flex items-center justify-between text-[11px] text-[var(--tv-text-muted)]">
                  <span>Grants Out</span>
                  <Share2 className="h-3.5 w-3.5 text-emerald-500" />
                </div>
                <p className="mt-1.5 text-2xl font-bold">{totalActiveShares}</p>
              </div>
            </div>
          </div>

          <form
            onSubmit={handleUpload}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            className={`rounded-2xl border p-5 shadow-sm transition lg:col-span-7 ${
              dragging
                ? "border-teal-500 bg-teal-500/10"
                : "border-[var(--tv-border)] bg-[var(--tv-surface)]"
            }`}
          >
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <UploadCloud className="h-4 w-4 text-teal-500" />
                Drop or Select Confidential File
              </div>
              <span className="inline-flex items-center gap-1 rounded-full bg-teal-500/10 px-2.5 py-0.5 text-[11px] font-medium text-teal-600 dark:text-teal-400">
                <Lock className="h-3 w-3" /> Private by Default
              </span>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="doc-title" className="mb-1 block text-xs text-[var(--tv-text-muted)]">
                  Document Title (Optional)
                </label>
                <input
                  id="doc-title"
                  type="text"
                  value={customTitle}
                  onChange={(e) => setCustomTitle(e.target.value)}
                  placeholder="e.g., M&A Due Diligence Packet"
                  className="w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] px-3 py-2 text-sm outline-none focus:border-teal-500"
                />
              </div>
              <div>
                <label htmlFor="vault-file-input" className="mb-1 block text-xs text-[var(--tv-text-muted)]">
                  PDF, PNG, JPG, TXT, CSV, MD, DOCX (Max 15 MB)
                </label>
                <input
                  id="vault-file-input"
                  type="file"
                  required={!selectedFile}
                  accept=".pdf,.png,.jpg,.jpeg,.txt,.csv,.md,.docx"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                  className="w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] px-2.5 py-1.5 text-xs file:mr-3 file:rounded-lg file:border-0 file:bg-teal-600 file:px-3 file:py-1 file:text-xs file:font-semibold file:text-white"
                />
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
              <p className="text-[11px] text-[var(--tv-text-muted)]">
                {selectedFile
                  ? `Ready: ${selectedFile.name} (${formatBytes(selectedFile.size)})`
                  : "Magic-byte checked, AES-256-GCM encrypted at rest, SHA-256 hashed, and audit-logged."}
              </p>
              <button
                type="submit"
                disabled={uploading || !selectedFile}
                className="shrink-0 rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-teal-500 disabled:opacity-50"
              >
                {uploading ? "Hashing & Storing..." : "Upload Privately"}
              </button>
            </div>
          </form>
        </div>

        {banner && (
          <div
            className={`rounded-xl border px-4 py-3 text-xs font-medium ${
              banner.type === "ok"
                ? "border-teal-500/30 bg-teal-500/10 text-teal-600 dark:text-teal-400"
                : "border-rose-500/30 bg-rose-500/10 text-rose-500"
            }`}
          >
            {banner.text}
          </div>
        )}

        {/* My Documents Panel */}
        <section className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[var(--tv-border)] px-6 py-4">
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-1 rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] p-1">
                <button
                  type="button"
                  onClick={() => {
                    setTab("owned");
                    setFilterChip("all");
                  }}
                  className={`rounded-lg px-4 py-1.5 text-xs font-semibold transition ${
                    tab === "owned"
                      ? "bg-[var(--tv-surface)] text-[var(--tv-text)] shadow-xs"
                      : "text-[var(--tv-text-muted)]"
                  }`}
                >
                  Owned by Me ({ownedDocs.length})
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTab("shared");
                    setFilterChip("all");
                  }}
                  className={`rounded-lg px-4 py-1.5 text-xs font-semibold transition ${
                    tab === "shared"
                      ? "bg-[var(--tv-surface)] text-[var(--tv-text)] shadow-xs"
                      : "text-[var(--tv-text-muted)]"
                  }`}
                >
                  Shared with Me ({sharedDocs.length})
                </button>
              </div>

              <div className="hidden items-center gap-1.5 sm:flex">
                {(tab === "owned"
                  ? [
                      { k: "all", label: "All" },
                      { k: "private", label: "Private Only" },
                      { k: "shared", label: "Shared Active" },
                    ]
                  : [
                      { k: "all", label: "All" },
                      { k: "expiring", label: "Timed Expiry" },
                    ]
                ).map((c) => (
                  <button
                    key={c.k}
                    type="button"
                    onClick={() => setFilterChip(c.k as typeof filterChip)}
                    className={`rounded-full px-3 py-1 text-[11px] font-semibold transition ${
                      filterChip === c.k
                        ? "bg-teal-500/15 text-teal-500"
                        : "border border-[var(--tv-border)] text-[var(--tv-text-muted)]"
                    }`}
                  >
                    {c.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex w-full items-center gap-2 sm:w-auto">
              <div className="relative flex-1 sm:w-64">
                <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[var(--tv-text-muted)]" />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter title, file, owner..."
                  className="w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] py-1.5 pl-8 pr-3 text-xs outline-none focus:border-teal-500"
                />
              </div>
              <div className="flex rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] p-0.5">
                <button
                  type="button"
                  onClick={() => setViewMode("list")}
                  aria-label="List layout"
                  className={`rounded-lg p-1.5 ${
                    viewMode === "list" ? "bg-[var(--tv-surface)] text-teal-500" : "text-[var(--tv-text-muted)]"
                  }`}
                >
                  <List className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode("grid")}
                  aria-label="Grid layout"
                  className={`rounded-lg p-1.5 ${
                    viewMode === "grid" ? "bg-[var(--tv-surface)] text-teal-500" : "text-[var(--tv-text-muted)]"
                  }`}
                >
                  <LayoutGrid className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>

          {loadingDocs ? (
            <div className="p-12 text-center text-sm text-[var(--tv-text-muted)]">
              Loading vault records...
            </div>
          ) : activeList.length === 0 ? (
            <div className="p-12 text-center">
              <FileText className="mx-auto mb-3 h-10 w-10 text-[var(--tv-text-muted)] opacity-50" />
              <p className="text-sm font-semibold">
                {tab === "owned"
                  ? "No matching uploaded documents."
                  : "No active documents shared with you."}
              </p>
              <p className="mt-1 text-xs text-[var(--tv-text-muted)]">
                {tab === "owned"
                  ? "Upload a confidential file above to begin."
                  : "Shared files disappear immediately the moment an owner revokes access."}
              </p>
            </div>
          ) : (
            <div
              className={
                viewMode === "grid"
                  ? "grid gap-4 p-5 sm:grid-cols-2 lg:grid-cols-3"
                  : "divide-y divide-[var(--tv-border)]"
              }
            >
              {activeList.map((doc) => {
                const integrity = integrityResult[doc.id];
                const badge = getFileBadge(doc.mime_type);
                const canDownload =
                  doc.access_level === "OWNER" || doc.access_level === "DOWNLOAD";
                return (
                  <div
                    key={doc.id}
                    className={
                      viewMode === "grid"
                        ? "flex flex-col justify-between gap-4 rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/30 p-4 transition hover:border-teal-500/40"
                        : "flex flex-col justify-between gap-4 p-5 transition hover:bg-[var(--tv-surface-muted)]/30 md:flex-row md:items-center"
                    }
                  >
                    <div className="flex items-start gap-3.5">
                      <div
                        className={`flex h-11 w-11 shrink-0 flex-col items-center justify-center rounded-xl border font-mono text-[10px] font-bold ${badge.style}`}
                      >
                        <span>{badge.label}</span>
                        <Lock className="mt-0.5 h-2.5 w-2.5 opacity-80" />
                      </div>
                      <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-sm font-bold">{doc.title}</h3>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase ${
                            doc.access_level === "OWNER"
                              ? "bg-teal-500/15 text-teal-600 dark:text-teal-400"
                              : doc.access_level === "DOWNLOAD"
                              ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                              : "bg-sky-500/15 text-sky-600 dark:text-sky-400"
                          }`}
                        >
                          {doc.access_level === "OWNER"
                            ? "OWNER"
                            : doc.access_level === "DOWNLOAD"
                            ? "VIEW & DOWNLOAD"
                            : "VIEW ONLY"}
                        </span>
                        {tab === "owned" && (
                          <span className="rounded-full border border-[var(--tv-border)] px-2 py-0.5 text-[10px] text-[var(--tv-text-muted)]">
                            {doc.active_share_count === 0
                              ? "Private • 0 Shares"
                              : `${doc.active_share_count} Active Share(s)`}
                          </span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-[var(--tv-text-muted)]">
                        <span>{doc.original_filename}</span>
                        <span>{formatBytes(doc.file_size_bytes)}</span>
                        <span>{doc.page_count}p</span>
                        {tab === "shared" && <span>Owner: {doc.owner_email}</span>}
                        {doc.expires_at && (
                          <span className="inline-flex items-center gap-1 text-amber-500">
                            <Clock className="h-3 w-3" />
                            Expires {new Date(doc.expires_at).toLocaleString()}
                          </span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-[var(--tv-text-muted)]">
                        <span className="rounded bg-[var(--tv-surface-muted)] px-1.5 py-0.5 text-[10px] text-teal-500">
                          TVENV1 AES-256
                        </span>
                        <span>SHA-256: {doc.sha256_checksum.slice(0, 16)}…</span>
                        {integrity && (
                          <span
                            className={`inline-flex items-center gap-1 font-sans font-semibold ${
                              integrity.valid ? "text-emerald-500" : "text-rose-500"
                            }`}
                          >
                            <CheckCircle2 className="h-3 w-3" />
                            {integrity.valid ? "Verified" : "Mismatch!"}
                          </span>
                        )}
                      </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setViewerDoc(doc)}
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface)] px-2.5 py-1.5 text-xs font-semibold hover:border-teal-500"
                      >
                        <Eye className="h-3.5 w-3.5 text-teal-500" />
                        View
                      </button>

                      <Link
                        href={`/documents/${doc.id}`}
                        title="Open protected URL route"
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface)] px-2 py-1.5 text-xs text-[var(--tv-text-muted)] hover:text-[var(--tv-text)]"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </Link>

                      <button
                        type="button"
                        onClick={() => handleCopyDocLink(doc.id)}
                        title="Copy protected URL for testing G1/G2"
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface)] px-2 py-1.5 text-xs text-[var(--tv-text-muted)] hover:text-[var(--tv-text)]"
                      >
                        {copiedId === doc.id ? (
                          <Check className="h-3.5 w-3.5 text-emerald-500" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>

                      {canDownload && (
                        <a
                          href={api.getDownloadUrl(doc.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface)] px-2.5 py-1.5 text-xs font-semibold hover:border-emerald-500"
                        >
                          <Download className="h-3.5 w-3.5 text-emerald-500" />
                          Download
                        </a>
                      )}

                      <button
                        type="button"
                        onClick={() => handleVerifyIntegrity(doc.id)}
                        title="Verify stored SHA-256 checksum"
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--tv-text-muted)] hover:text-[var(--tv-text)]"
                      >
                        <FileCheck2 className="h-3.5 w-3.5" />
                        Verify
                      </button>

                      {doc.access_level === "OWNER" && (
                        <>
                          <button
                            type="button"
                            onClick={() => setShareDoc(doc)}
                            className="inline-flex items-center gap-1 rounded-lg bg-teal-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-teal-500"
                          >
                            <Share2 className="h-3.5 w-3.5" />
                            Share / Revoke
                          </button>

                          <button
                            type="button"
                            onClick={() => setAuditDoc(doc)}
                            className="inline-flex items-center gap-1 rounded-lg border border-[var(--tv-border)] px-2.5 py-1.5 text-xs font-semibold hover:border-teal-500"
                          >
                            <History className="h-3.5 w-3.5" />
                            Audit
                          </button>

                          <button
                            type="button"
                            onClick={() => handleDelete(doc)}
                            aria-label={`Delete ${doc.title}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 px-2 py-1.5 text-xs font-semibold text-rose-500 hover:bg-rose-500 hover:text-white"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </main>

      {viewerDoc && (
        <DocumentViewerModal doc={viewerDoc} onClose={() => setViewerDoc(null)} />
      )}
      {shareDoc && (
        <ShareModal
          doc={shareDoc}
          onClose={() => setShareDoc(null)}
          onUpdated={() => void fetchDocuments()}
        />
      )}
      {auditDoc && (
        <AuditDrawer doc={auditDoc} onClose={() => setAuditDoc(null)} />
      )}
    </div>
  );
}
