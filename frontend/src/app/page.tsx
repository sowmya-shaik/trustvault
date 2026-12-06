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
  Lock,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import { useAuth } from "@/components/AuthContext";
import { Navbar } from "@/components/Navbar";
import { api, ApiError } from "@/lib/api";

type MatrixRole = "OWNER" | "VIEW" | "DOWNLOAD" | "REVOKED" | "ADMIN";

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
      "Uploads stay private by default. Owner controls sharing, revocation, audit inspection, and shredding.",
    rules: [
      { label: "View watermarked preview", allowed: true },
      { label: "Download original file bytes", allowed: true },
      { label: "Grant & immediately revoke shares", allowed: true },
      { label: "Inspect document audit trail", allowed: true },
    ],
  },
  VIEW: {
    label: "View-Only Recipient",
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
    label: "Download Recipient",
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

  return (
    <div className="min-h-screen bg-[var(--tv-bg)] tv-grid-bg">
      <Navbar />

      <main className="mx-auto grid max-w-7xl items-start gap-10 px-4 py-10 sm:px-6 lg:grid-cols-12 lg:px-8 lg:py-16">
        <section className="space-y-6 lg:col-span-7">
          <div className="inline-flex items-center gap-2 rounded-full border border-teal-500/30 bg-teal-500/10 px-3.5 py-1 text-xs font-semibold text-teal-600 dark:text-teal-400">
            <ShieldCheck className="h-3.5 w-3.5" />
            Zero-Trust Document Vault • G1–G5 Hard-Gate Architecture
          </div>

          <h1 className="text-3xl font-bold tracking-tight sm:text-5xl">
            Confidential sharing with{" "}
            <span className="bg-gradient-to-r from-teal-400 to-sky-400 bg-clip-text text-transparent">
              provable revocation
            </span>
            .
          </h1>

          <p className="max-w-2xl text-base leading-relaxed text-[var(--tv-text-muted)]">
            Every document in TrustVault stays private behind server-enforced capability
            guards. Inspect how our backend isolates{" "}
            <strong className="text-[var(--tv-text)]">View-Only</strong> previews from raw
            downloads and kills revoked links instantaneously.
          </p>

          <div className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)]/95 p-5 shadow-lg backdrop-blur-sm">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[var(--tv-text-muted)]">
                <FileKey2 className="h-4 w-4 text-teal-500" />
                Interactive Enforcement Matrix
              </div>
              <span className="rounded-full bg-teal-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-teal-500">
                {activeMatrix.badge}
              </span>
            </div>

            <div className="mb-4 flex flex-wrap gap-1.5">
              {(Object.keys(MATRIX_DETAILS) as MatrixRole[]).map((roleKey) => (
                <button
                  key={roleKey}
                  type="button"
                  onClick={() => setSelectedRole(roleKey)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    selectedRole === roleKey
                      ? "bg-teal-600 text-white shadow-xs"
                      : "border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] text-[var(--tv-text-muted)] hover:text-[var(--tv-text)]"
                  }`}
                >
                  {MATRIX_DETAILS[roleKey].label}
                </button>
              ))}
            </div>

            <p className="mb-4 text-xs leading-relaxed text-[var(--tv-text-muted)]">
              {activeMatrix.summary}
            </p>

            <div className="grid gap-2.5 sm:grid-cols-2">
              {activeMatrix.rules.map((rule) => (
                <div
                  key={rule.label}
                  className={`flex items-center gap-2.5 rounded-xl border px-3 py-2.5 text-xs font-medium ${
                    rule.allowed
                      ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                      : "border-rose-500/25 bg-rose-500/10 text-rose-500"
                  }`}
                >
                  {rule.allowed ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                  ) : (
                    <Ban className="h-4 w-4 shrink-0" />
                  )}
                  <span>{rule.label}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 text-center">
            {[
              { k: "Argon2id", v: "Memory-Hard Passwords" },
              { k: "HMAC-SHA256", v: "Chained Audit Ledger" },
              { k: "0 Public URLs", v: "Server-Streamed Bytes" },
            ].map((stat) => (
              <div
                key={stat.k}
                className="rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface)]/80 px-3 py-3"
              >
                <p className="font-mono text-xs font-bold text-teal-500">{stat.k}</p>
                <p className="mt-0.5 text-[11px] text-[var(--tv-text-muted)]">{stat.v}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="lg:col-span-5">
          <div className="rounded-2xl border border-[var(--tv-border)] bg-[var(--tv-surface)] p-6 shadow-2xl sm:p-8">
            <div className="mb-5 flex items-center justify-between">
              <div>
                <h2 className="text-lg font-bold">
                  {mode === "login" ? "Authenticate Session" : "Create Vault Identity"}
                </h2>
                <p className="text-xs text-[var(--tv-text-muted)]">
                  Minimum 8-character credential policy enforced
                </p>
              </div>
              <Lock className="h-5 w-5 text-teal-500" />
            </div>

            <div className="mb-6 grid grid-cols-2 rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] p-1">
              <button
                type="button"
                onClick={() => {
                  setMode("login");
                  setError(null);
                }}
                className={`rounded-lg py-2 text-sm font-semibold transition ${
                  mode === "login"
                    ? "bg-[var(--tv-surface)] text-[var(--tv-text)] shadow-xs"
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
                className={`rounded-lg py-2 text-sm font-semibold transition ${
                  mode === "signup"
                    ? "bg-[var(--tv-surface)] text-[var(--tv-text)] shadow-xs"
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
                    className={`text-[11px] font-medium ${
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

            <div className="mt-6 flex items-start gap-2.5 rounded-xl border border-[var(--tv-border)] bg-[var(--tv-surface-muted)]/60 p-3 text-[11px] leading-relaxed text-[var(--tv-text-muted)]">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-teal-500" />
              <span>
                Server-backed <code className="font-mono">HttpOnly</code> session cookies
                prevent XSS token theft. Both client and API enforce the 8-character minimum
                password policy.
              </span>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
