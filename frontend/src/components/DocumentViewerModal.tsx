"use client";

import React, { useEffect, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  Download,
  EyeOff,
  Lock,
  Maximize2,
  Minimize2,
  ShieldAlert,
  ShieldCheck,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { DocumentSummary, TextPreviewResponse, ViewSessionResponse } from "@/lib/types";

interface DocumentViewerModalProps {
  doc: DocumentSummary;
  onClose?: () => void;
  embedded?: boolean;
}

export function DocumentViewerModal({ doc, onClose, embedded = false }: DocumentViewerModalProps) {
  const [session, setSession] = useState<ViewSessionResponse | null>(null);
  const [page, setPage] = useState(1);
  const [zoom, setZoom] = useState(100);
  const [fullscreen, setFullscreen] = useState(false);
  const [textPage, setTextPage] = useState<TextPreviewResponse | null>(null);
  const [imageNonce, setImageNonce] = useState(Date.now());
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const initView = async () => {
      setLoading(true);
      setError(null);
      try {
        const vs = await api.startViewSession(doc.id);
        if (!active) return;
        setSession(vs);
        setPage(1);
      } catch (err) {
        if (!active) return;
        setError(
          err instanceof ApiError
            ? err.message
            : "Access denied or unable to open document."
        );
      } finally {
        if (active) setLoading(false);
      }
    };
    void initView();
    return () => {
      active = false;
    };
  }, [doc.id]);

  useEffect(() => {
    if (!session || session.preview_mode !== "TEXT") return;
    let active = true;
    const loadText = async () => {
      setError(null);
      try {
        const data = await api.getTextPreviewPage(doc.id, page);
        if (active) setTextPage(data);
      } catch (err) {
        if (active) {
          setError(err instanceof ApiError ? err.message : "Failed to load page.");
        }
      }
    };
    void loadText();
    return () => {
      active = false;
    };
  }, [doc.id, page, session]);

  const canDownload =
    session?.access_level === "OWNER" || session?.access_level === "DOWNLOAD";

  const changePage = (nextPage: number) => {
    setError(null);
    setPage(nextPage);
    setImageNonce(Date.now());
  };

  const handleDownload = async () => {
    setError(null);
    setDownloading(true);
    try {
      await api.downloadDocument(doc.id, doc.original_filename);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Download failed.");
    } finally {
      setDownloading(false);
    }
  };

  const containerClass = embedded
    ? "tv-animate-in flex min-h-[75vh] w-full flex-col rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] shadow-xl"
    : `tv-modal-pop flex flex-col rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] shadow-2xl ${
        fullscreen ? "h-[96vh] w-[96vw]" : "h-[90vh] w-full max-w-5xl"
      }`;

  const content = (
    <div role="dialog" aria-modal={!embedded} className={containerClass}>
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--tv-border)] px-6 py-3.5">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-teal-500/10 text-teal-500">
            <Lock className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base font-semibold">{doc.title}</h2>
            <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--tv-text-muted)]">
              <span>{doc.original_filename}</span>
              <span>•</span>
              <span className="inline-flex items-center gap-1 font-semibold text-teal-500">
                <ShieldCheck className="h-3.5 w-3.5" />
                {session?.access_level || doc.access_level}
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {session?.preview_mode === "IMAGE_PAGES" && (
            <div className="flex items-center rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] px-1.5 py-1">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(60, z - 15))}
                aria-label="Zoom out"
                className="rounded p-1 text-[var(--tv-text-muted)] hover:text-[var(--tv-text)]"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </button>
              <span className="px-2 font-mono text-[11px]">{zoom}%</span>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(160, z + 15))}
                aria-label="Zoom in"
                className="rounded p-1 text-[var(--tv-text-muted)] hover:text-[var(--tv-text)]"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {canDownload ? (
            <button
              type="button"
              disabled={downloading}
              onClick={() => void handleDownload()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-teal-500 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              {downloading ? "Decrypting..." : "Download Original"}
            </button>
          ) : (
            <span
              title="View-only permission: downloads blocked by backend"
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-600 dark:text-sky-400"
            >
              <EyeOff className="h-3.5 w-3.5" />
              View-Only (Download Blocked)
            </span>
          )}

          {!embedded && (
            <button
              type="button"
              onClick={() => setFullscreen((f) => !f)}
              aria-label="Toggle fullscreen viewer"
              className="rounded-lg border border-[var(--tv-border)] p-1.5 text-[var(--tv-text-muted)] hover:text-[var(--tv-text)]"
            >
              {fullscreen ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
            </button>
          )}

          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close document viewer"
              className="rounded-lg p-1.5 text-[var(--tv-text-muted)] hover:bg-[var(--tv-surface-muted)]"
            >
              <X className="h-5 w-5" />
            </button>
          )}
        </div>
      </div>

      <div className="flex-1 overflow-auto bg-[var(--tv-surface-muted)]/60 p-6">
        {loading ? (
          <div className="flex h-full items-center justify-center text-sm text-[var(--tv-text-muted)]">
            Verifying server-side permissions &amp; rendering watermarked preview...
          </div>
        ) : error ? (
          <div className="mx-auto flex max-w-lg flex-col items-center justify-center rounded-2xl border border-rose-500/30 bg-rose-500/10 p-8 text-center">
            <ShieldAlert className="mb-3 h-10 w-10 text-rose-500" />
            <h3 className="text-base font-bold text-rose-500">Zero-Trust Access Blocked (403)</h3>
            <p className="mt-1.5 text-sm text-[var(--tv-text-muted)]">{error}</p>
          </div>
        ) : session?.preview_mode === "TEXT" ? (
          <div className="mx-auto max-w-3xl rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6 shadow-sm">
            <div className="mb-3 flex items-center justify-between border-b border-[var(--tv-border)] pb-2 font-mono text-[11px] text-[var(--tv-text-muted)]">
              <span>{textPage?.watermark_text}</span>
              <span>
                Page {page} / {session.page_count}
              </span>
            </div>
            <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed">
              {textPage?.content || ""}
            </pre>
          </div>
        ) : session ? (
          <div className="flex flex-col items-center">
            <div className="mb-3 rounded-full border border-[var(--tv-border)] bg-[var(--tv-surface)] px-3.5 py-1 text-[11px] text-[var(--tv-text-muted)]">
              Server-rendered watermarked PNG • Live DB authorization per page
            </div>
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={`/api/documents/${doc.id}/preview/pages/${page}?n=${imageNonce}`}
              alt={`Page ${page} of ${doc.title}`}
              style={{ width: `${zoom}%`, maxWidth: "960px" }}
              onContextMenu={(e) => {
                if (!canDownload) e.preventDefault();
              }}
              onError={() =>
                setError(
                  "Access revoked or expired. This page can no longer be loaded from the server."
                )
              }
              className="rounded-lg border border-[var(--tv-border)] bg-white shadow-lg select-none transition-all"
              draggable={false}
            />
          </div>
        ) : null}
      </div>

      {session && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--tv-border)] px-6 py-3">
          <span className="font-mono text-xs text-[var(--tv-text-muted)]">
            SHA-256: {doc.sha256_checksum.slice(0, 18)}…
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => changePage(page - 1)}
              className="inline-flex items-center gap-1 rounded-lg border border-[var(--tv-border)] px-3 py-1.5 text-xs font-medium disabled:opacity-40"
            >
              <ChevronLeft className="h-4 w-4" />
              Prev
            </button>
            <span className="text-xs font-semibold">
              Page {page} of {session.page_count}
            </span>
            <button
              type="button"
              disabled={page >= session.page_count}
              onClick={() => changePage(page + 1)}
              className="inline-flex items-center gap-1 rounded-lg border border-[var(--tv-border)] px-3 py-1.5 text-xs font-medium disabled:opacity-40"
            >
              Next
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}
    </div>
  );

  if (embedded) return content;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      {content}
    </div>
  );
}
