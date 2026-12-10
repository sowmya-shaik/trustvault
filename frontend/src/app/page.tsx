"use client";

import React, { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  Ban,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  FileKey2,
  KeyRound,
  Layers,
  Lock,
  ShieldAlert,
  ShieldCheck,
  UploadCloud,
  UserCheck,
} from "lucide-react";
import { useAuth } from "@/components/AuthContext";
import { Navbar } from "@/components/Navbar";
import { SecurityBackground } from "@/components/SecurityBackground";
import { api, ApiError } from "@/lib/api";

type MatrixRole = "OWNER" | "VIEW" | "DOWNLOAD" | "REVOKED" | "ADMIN";

const PIPELINE_STAGES = [
  {
    step: "01",
    title: "Magic-Byte Gate",
    short: "Upload",
    detail:
      "Validates file signatures (%PDF-, PNG, JPEG, UTF-8, ZIP/XML for DOCX) and blocks HTML/SVG scripts or path traversal.",
    gate: "F2",
  },
  {
    step: "02",
    title: "TVENV1 Envelope",
    short: "Encrypt",
    detail:
      "Generates a random 256-bit DEK per file, encrypts bytes via AES-256-GCM, and wraps the DEK with the master KEK.",
    gate: "At-Rest",
  },
  {
    step: "03",
    title: "Central AuthZ Guard",
    short: "Authorize",
    detail:
      "authorize_document_action() checks live DB ownership, active share, and expiration on every API call—never trusting URLs.",
    gate: "G1 + G2",
  },
  {
    step: "04",
    title: "View Isolation",
    short: "Stream",
    detail:
      "VIEW receives server-rasterized watermarked PNG pages or text slices; /download returns 403 unless DOWNLOAD/OWNER.",
    gate: "G3 + G4",
  },
  {
    step: "05",
    title: "HMAC Audit Chain",
    short: "Verify",
    detail:
      "Append-only DB triggers + serialized HMAC-SHA256 hash chaining + out-of-band JSONL mirror detect any log tampering.",
    gate: "G5",
  },
];

const MATRIX_DETAILS: Record<
  MatrixRole,
  {
    label: string;
    badge: string;
    summary: string;
    rules: Array<{ label: string; allowed: boolean }>;
  }
> = {
  OWNER: {
    label: "Document Owner",
    badge: "Full Custody",
    summary:
      "Uploads stay private by default. Owner controls sharing, instant revocation, audit inspection, and shredding.",
    rules: [
      { label: "View watermarked preview", allowed: true },
      { label: "Download original file bytes", allowed: true },
      { label: "Grant & immediately revoke shares", allowed: true },
      { label: "Inspect document audit trail", allowed: true },
    ],
  },
  VIEW: {
    label: "View-Only",
    badge: "G3 Enforced",
    summary:
      "Receives server-rasterized watermarked PNG pages or bounded UTF-8 text. Original binary never leaves server.",
    rules: [
      { label: "View watermarked preview", allowed: true },
      { label: "Download original file (/download)", allowed: false },
      { label: "Re-share or revoke other users", allowed: false },
      { label: "View owner audit ledger", allowed: false },
    ],
  },
  DOWNLOAD: {
    label: "Downloader",
    badge: "G4 Bounded",
    summary:
      "Authorized to download original file with SHA-256 verification, but blocked from sharing or deleting.",
    rules: [
      { label: "View watermarked preview", allowed: true },
      { label: "Download original file bytes", allowed: true },
      { label: "Re-share or delete document", allowed: false },
      { label: "Access after owner revokes", allowed: false },
    ],
  },
  REVOKED: {
    label: "Revoked / Outsider",
    badge: "G1 + G2 Gate",
    summary:
      "Old links, open tabs, and guessed UUIDs return 403 immediately and trigger automated replay alerts.",
    rules: [
      { label: "Open old preview URL", allowed: false },
      { label: "Hit /download via DevTools or curl", allowed: false },
      { label: "See document in Shared with Me", allowed: false },
      { label: "Logged as ACCESS_DENIED", allowed: true },
    ],
  },
  ADMIN: {
    label: "Security Admin",
    badge: "Governance Only",
    summary:
      "Verifies HMAC-SHA256 audit chain integrity and threat telemetry without silently snooping private payloads.",
    rules: [
      { label: "Inspect global append-only audit", allowed: true },
      { label: "Verify HMAC-SHA256 hash chain", allowed: true },
      { label: "Emergency revoke or delete", allowed: true },
      { label: "Silently download user files", allowed: false },
    ],
  },
};

export default function HomePage() {
  const { user, loading, setUser } = useAuth();
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [selectedRole, setSelectedRole] = useState<MatrixRole>("VIEW");
  const [activeStageIdx, setActiveStageIdx] = useState<number>(0);
  const [pauseSlide, setPauseSlide] = useState(false);

  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!loading && user) {
      router.replace("/dashboard");
    }
  }, [loading, user, router]);

  useEffect(() => {
    if (pauseSlide) return;
    const timer = setInterval(() => {
      setActiveStageIdx((prev) => (prev + 1) % PIPELINE_STAGES.length);
    }, 4200);
    return () => clearInterval(timer);
  }, [pauseSlide]);

  const pwChecks = useMemo(() => {
    const hasMinLen = password.length >= 8;
    const hasCase = /[A-Z]/.test(password) && /[a-z]/.test(password);
    const hasNumber = /\d/.test(password);
    const hasSymbol = /[^A-Za-z0-9]/.test(password);
    const score = [hasMinLen, hasCase, hasNumber, hasSymbol].filter(Boolean).length;
    return { hasMinLen, hasCase, hasNumber, hasSymbol, score };
  }, [password]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes("@")) {
      setError("Please enter a valid email address.");
      return;
    }

    if (mode === "signup" && fullName.trim().length < 2) {
      setError("Full name must be at least 2 characters.");
      return;
    }

    if (password.length < 8) {
      setError("Password must be at least 8 characters long.");
      return;
    }

    if (mode === "signup") {
      if (!pwChecks.hasCase) {
        setError("Password must include both uppercase and lowercase letters.");
        return;
      }
      if (!pwChecks.hasNumber) {
        setError("Password must include at least one number.");
        return;
      }
    }

    setSubmitting(true);
    try {
      const authedUser =
        mode === "login"
          ? await api.login(trimmedEmail, password)
          : await api.signup(trimmedEmail, fullName.trim(), password);
      setUser(authedUser);
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const activeMatrix = MATRIX_DETAILS[selectedRole];
  const activeStage = PIPELINE_STAGES[activeStageIdx];

  return (
    <div className="relative min-h-screen overflow-x-hidden bg-[var(--tv-bg)] tv-grid-bg">
      <SecurityBackground />

      <Navbar />

      {/* Continuous Sliding Cryptographic Security Ticker */}
      <div className="tv-marquee-wrap relative z-10 overflow-hidden border-b border-[var(--tv-border)] bg-[var(--tv-surface)]/75 py-1.5 backdrop-blur-sm">
        <div className="tv-marquee-track gap-8 text-[11px] font-mono text-[var(--tv-text-muted)]">
          {[0, 1].map((dup) => (
            <div key={dup} className="flex shrink-0 items-center gap-8 pr-8">
              <span className="text-teal-500">● AES-256-GCM ENVELOPE (TVENV1)</span>
              <span>● ZERO PUBLIC FILE URLS</span>
              <span className="text-sky-500">● WATERMARKED VIEW ISOLATION (G3)</span>
              <span>● INSTANT LINK REVOCATION (G2)</span>
              <span className="text-emerald-500">● HMAC-SHA256 AUDIT CHAIN (G5)</span>
              <span>● 6-DIGIT EMAIL OTP GUARD</span>
            </div>
          ))}
        </div>
      </div>

      <main className="relative z-10 mx-auto grid max-w-7xl items-start gap-8 px-4 py-8 sm:px-6 lg:grid-cols-12 lg:px-8 lg:py-9">
        {/* Left: Visual Cryptographic Pipeline + Interactive Policy Simulator */}
        <section className="space-y-5 lg:col-span-7">
          <div className="inline-flex items-center gap-2 rounded-full border border-teal-500/30 bg-teal-500/10 px-3.5 py-1 text-xs font-semibold text-teal-600 dark:text-teal-400">
            <ShieldCheck className="h-3.5 w-3.5" />
            Zero-Trust Document Vault • G1–G5 Hard-Gate Architecture
          </div>

          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl xl:text-5xl">
            Confidential sharing with{" "}
            <span className="bg-gradient-to-r from-teal-400 via-emerald-400 to-sky-400 bg-clip-text text-transparent">
              provable revocation
            </span>
            .
          </h1>

          <p className="max-w-2xl text-sm leading-relaxed text-[var(--tv-text-muted)] sm:text-base">
            Every file is envelope-encrypted at rest, isolated behind server-side authorization,
            and tracked in a tamper-evident HMAC hash chain. Click any security stage or role below
            to inspect live enforcement.
          </p>

          {/* Auto-Sliding 5-Stage Security Custody Carousel */}
          <div
            onMouseEnter={() => setPauseSlide(true)}
            onMouseLeave={() => setPauseSlide(false)}
            className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)]/95 p-4 shadow-lg backdrop-blur-md sm:p-5"
          >
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[var(--tv-text-muted)]">
                <Layers className="h-4 w-4 text-teal-500" />
                Zero-Trust Data Custody Pipeline
              </div>
              <span className="rounded-full border border-teal-500/30 bg-teal-500/10 px-2.5 py-0.5 font-mono text-[10px] font-bold text-teal-500">
                {activeStage.gate}
              </span>
            </div>

            <div className="grid grid-cols-5 gap-1.5 sm:gap-2">
              {PIPELINE_STAGES.map((stage, idx) => {
                const selected = idx === activeStageIdx;
                return (
                  <button
                    key={stage.step}
                    type="button"
                    onClick={() => setActiveStageIdx(idx)}
                    className={`group relative rounded-xl border p-2 text-left transition-all duration-300 sm:p-2.5 ${
                      selected
                        ? "border-teal-500 bg-teal-500/12 shadow-sm scale-[1.02]"
                        : "border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/60 hover:border-teal-500/40"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span
                        className={`font-mono text-[10px] font-bold ${
                          selected ? "text-teal-500" : "text-[var(--tv-text-muted)]"
                        }`}
                      >
                        {stage.step}
                      </span>
                      {idx < PIPELINE_STAGES.length - 1 && (
                        <span className="hidden text-[10px] text-[var(--tv-text-muted)] sm:inline">
                          →
                        </span>
                      )}
                    </div>
                    <p className="mt-1 truncate text-[11px] font-semibold">{stage.short}</p>
                  </button>
                );
              })}
            </div>

            {/* Horizontal Sliding Track */}
            <div className="mt-3 overflow-hidden rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/50">
              <div
                className="flex transition-transform duration-500 ease-out"
                style={{ transform: `translateX(-${activeStageIdx * 100}%)` }}
              >
                {PIPELINE_STAGES.map((stage, idx) => (
                  <div
                    key={stage.step}
                    className="flex w-full shrink-0 items-start gap-2.5 px-3.5 py-2.5"
                  >
                    {idx === 0 ? (
                      <UploadCloud className="mt-0.5 h-4 w-4 shrink-0 text-teal-500" />
                    ) : idx === 1 ? (
                      <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-teal-500" />
                    ) : (
                      <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-teal-500" />
                    )}
                    <div>
                      <p className="text-xs font-bold">{stage.title}</p>
                      <p className="mt-0.5 text-[11px] leading-relaxed text-[var(--tv-text-muted)]">
                        {stage.detail}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Interactive Role Capability Matrix */}
          <div className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)]/95 p-4 shadow-lg backdrop-blur-md sm:p-5">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[var(--tv-text-muted)]">
                <FileKey2 className="h-4 w-4 text-sky-500" />
                Live Permission &amp; Gate Simulator
              </div>
              <span className="rounded-full bg-sky-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-sky-500">
                {activeMatrix.badge}
              </span>
            </div>

            <div className="mb-3 flex flex-wrap gap-1.5">
              {(Object.keys(MATRIX_DETAILS) as MatrixRole[]).map((roleKey) => (
                <button
                  key={roleKey}
                  type="button"
                  onClick={() => setSelectedRole(roleKey)}
                  className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${
                    selectedRole === roleKey
                      ? "bg-teal-600 text-white shadow-xs"
                      : "border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] text-[var(--tv-text-muted)] hover:text-[var(--tv-text)]"
                  }`}
                >
                  {MATRIX_DETAILS[roleKey].label}
                </button>
              ))}
            </div>

            <p className="mb-3 text-xs leading-relaxed text-[var(--tv-text-muted)]">
              {activeMatrix.summary}
            </p>

            <div className="grid gap-2 sm:grid-cols-2">
              {activeMatrix.rules.map((rule) => (
                <div
                  key={rule.label}
                  className={`flex items-center gap-2 rounded-xl border px-3 py-2 text-xs font-medium ${
                    rule.allowed
                      ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                      : "border-rose-500/25 bg-rose-500/10 text-rose-500"
                  }`}
                >
                  {rule.allowed ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  ) : (
                    <Ban className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span>{rule.label}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Right: Hardened Auth Card */}
        <section className="lg:col-span-5">
          <div className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)]/95 p-6 shadow-2xl backdrop-blur-md sm:p-7">
            <div className="mb-5 flex items-center justify-between">
              <div>
                <h2 className="text-lg font-bold">
                  {mode === "login" ? "Authenticate Session" : "Create Vault Identity"}
                </h2>
                <p className="text-xs text-[var(--tv-text-muted)]">
                  Argon2id + HttpOnly session protection
                </p>
              </div>
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-teal-500/30 bg-teal-500/10 text-teal-500">
                <Lock className="h-5 w-5" />
              </div>
            </div>

            <div className="relative mb-5 grid grid-cols-2 rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] p-1">
              <div
                aria-hidden="true"
                className={`absolute inset-y-1 left-1 w-[calc(50%-4px)] rounded-lg bg-[var(--tv-surface)] shadow-xs transition-transform duration-300 ease-out ${
                  mode === "signup" ? "translate-x-full" : "translate-x-0"
                }`}
              />
              <button
                type="button"
                onClick={() => {
                  setMode("login");
                  setError(null);
                }}
                className={`relative z-10 rounded-lg py-2 text-sm font-semibold transition-colors ${
                  mode === "login"
                    ? "text-[var(--tv-text)]"
                    : "text-[var(--tv-text-muted)]"
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode("signup");
                  setError(null);
                }}
                className={`relative z-10 rounded-lg py-2 text-sm font-semibold transition-colors ${
                  mode === "signup"
                    ? "text-[var(--tv-text)]"
                    : "text-[var(--tv-text-muted)]"
                }`}
              >
                Create Account
              </button>
            </div>

            {error && (
              <div
                role="alert"
                className="mb-4 flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs font-medium text-rose-500"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <form noValidate onSubmit={handleSubmit} className="space-y-4">
              {mode === "signup" && (
                <div>
                  <label htmlFor="full-name" className="mb-1.5 block text-xs font-semibold">
                    Full Name
                  </label>
                  <input
                    id="full-name"
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Ananya Sharma"
                    className="w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] px-3.5 py-2.5 text-sm outline-none transition focus:border-teal-500"
                  />
                </div>
              )}

              <div>
                <label htmlFor="email" className="mb-1.5 block text-xs font-semibold">
                  Email Address
                </label>
                <input
                  id="email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="alice@trustvault.com"
                  className="w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] px-3.5 py-2.5 text-sm outline-none transition focus:border-teal-500"
                />
              </div>

              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <label htmlFor="password" className="text-xs font-semibold">
                    Password
                  </label>
                  <span
                    className={`font-mono text-[11px] font-medium ${
                      password.length === 0
                        ? "text-[var(--tv-text-muted)]"
                        : pwChecks.hasMinLen
                        ? "text-emerald-500"
                        : "text-rose-500"
                    }`}
                  >
                    {password.length}/8+ chars
                  </span>
                </div>
                <div className="relative">
                  <input
                    id="password"
                    type={showPassword ? "text" : "password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Minimum 8 characters"
                    className="w-full rounded-xl border border-[var(--tv-border)] bg-[var(--tv-bg)] py-2.5 pl-3.5 pr-10 text-sm outline-none transition focus:border-teal-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    className="absolute right-3 top-2.5 text-[var(--tv-text-muted)] hover:text-[var(--tv-text)]"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>

                {mode === "signup" && (
                  <div className="mt-3 space-y-2 rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/50 p-3">
                    <div className="grid grid-cols-4 gap-1.5">
                      {[1, 2, 3, 4].map((level) => (
                        <div
                          key={level}
                          className={`h-1.5 rounded-full transition ${
                            pwChecks.score >= level
                              ? pwChecks.score >= 3
                                ? "bg-emerald-500"
                                : "bg-amber-500"
                              : "bg-[var(--tv-border)]"
                          }`}
                        />
                      ))}
                    </div>
                    <div className="grid grid-cols-2 gap-1.5 text-[11px]">
                      {[
                        { ok: pwChecks.hasMinLen, text: "8+ characters" },
                        { ok: pwChecks.hasCase, text: "Upper & lowercase" },
                        { ok: pwChecks.hasNumber, text: "At least 1 number" },
                        { ok: pwChecks.hasSymbol, text: "Symbol (!@#$)" },
                      ].map((req) => (
                        <div
                          key={req.text}
                          className={`flex items-center gap-1 ${
                            req.ok ? "text-emerald-500" : "text-[var(--tv-text-muted)]"
                          }`}
                        >
                          <Check className="h-3 w-3" />
                          <span>{req.text}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-teal-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-teal-500 disabled:opacity-50"
              >
                <UserCheck className="h-4 w-4" />
                {submitting
                  ? "Verifying Credentials..."
                  : mode === "login"
                  ? "Sign In to Vault"
                  : "Create Protected Account"}
              </button>
            </form>

            <div className="mt-5 grid grid-cols-3 gap-2 border-t border-[var(--tv-border)] pt-4 text-center">
              {[
                { k: "TVENV1", v: "Envelope AES" },
                { k: "HMAC-256", v: "Audit Chain" },
                { k: "0 Links", v: "Private Store" },
              ].map((stat) => (
                <div
                  key={stat.k}
                  className="rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/40 px-2 py-2"
                >
                  <p className="font-mono text-[11px] font-bold text-teal-500">{stat.k}</p>
                  <p className="text-[10px] text-[var(--tv-text-muted)]">{stat.v}</p>
                </div>
              ))}
            </div>

            <div className="mt-4 flex items-start gap-2 rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/50 p-3 text-[11px] leading-relaxed text-[var(--tv-text-muted)]">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-teal-500" />
              <span>
                Server-backed <code className="font-mono">HttpOnly</code> session cookies prevent
                XSS theft. Both UI and API enforce 8+ character password policy.
              </span>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
