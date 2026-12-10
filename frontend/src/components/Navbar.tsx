"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  FileLock2,
  LogOut,
  Moon,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { useAuth } from "./AuthContext";
import { useTheme } from "./ThemeProvider";

export function Navbar() {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const pathname = usePathname();
  const router = useRouter();

  const handleLogout = async () => {
    await logout();
    router.push("/");
  };

  return (
    <header className="sticky top-0 z-40 border-b border-[var(--tv-border)] bg-[var(--tv-surface)]/90 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <div className="flex items-center gap-8">
          <Link href={user ? "/dashboard" : "/"} className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-teal-600 text-white shadow-sm">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <span className="text-lg font-semibold tracking-tight">TrustVault</span>
              <span className="ml-2 hidden rounded-full border border-teal-500/30 bg-teal-500/10 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-teal-600 dark:text-teal-400 sm:inline-block">
                Zero-Trust Share
              </span>
            </div>
          </Link>

          {user && (
            <nav className="hidden items-center gap-1 md:flex" aria-label="Primary navigation">
              <Link
                href="/dashboard"
                className={`flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition ${
                  pathname === "/dashboard"
                    ? "bg-teal-500/10 text-teal-600 dark:text-teal-400"
                    : "text-[var(--tv-text-muted)] hover:bg-[var(--tv-surface-muted)] hover:text-[var(--tv-text)]"
                }`}
              >
                <FileLock2 className="h-4 w-4" />
                My Vault
              </Link>
              <Link
                href="/security"
                className={`flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition ${
                  pathname === "/security"
                    ? "bg-teal-500/10 text-teal-600 dark:text-teal-400"
                    : "text-[var(--tv-text-muted)] hover:bg-[var(--tv-surface-muted)] hover:text-[var(--tv-text)]"
                }`}
              >
                <Activity className="h-4 w-4" />
                {user.role === "ADMIN" ? "Security & Global Audit" : "Security Analytics"}
              </Link>
            </nav>
          )}
        </div>

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={toggleTheme}
            aria-label="Toggle dark or light theme"
            className="flex h-9 w-9 items-center justify-center rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface)] text-[var(--tv-text-muted)] transition hover:text-[var(--tv-text)]"
          >
            {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>

          {user && (
            <>
              <div className="hidden items-center gap-2 rounded-lg border border-[var(--tv-border)] bg-[var(--tv-surface-muted)] px-3 py-1.5 sm:flex">
                <div className="text-right">
                  <p className="text-xs font-semibold leading-none">{user.full_name}</p>
                  <p className="mt-0.5 text-[11px] text-[var(--tv-text-muted)]">{user.email}</p>
                </div>
                <span
                  title={user.email_verified ? "Verified email identity" : "Email verification pending"}
                  className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                    user.email_verified
                      ? "bg-emerald-500/15 text-emerald-500"
                      : "bg-amber-500/15 text-amber-500"
                  }`}
                >
                  {user.email_verified ? "Verified" : "Unverified"}
                </span>
                <span
                  className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                    user.role === "ADMIN"
                      ? "bg-amber-500/15 text-amber-600 dark:text-amber-400"
                      : "bg-slate-500/15 text-slate-600 dark:text-slate-300"
                  }`}
                >
                  {user.role}
                </span>
              </div>

              <button
                type="button"
                onClick={handleLogout}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--tv-border)] px-3 py-2 text-xs font-medium text-[var(--tv-text-muted)] transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-500"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">Sign Out</span>
              </button>
            </>
          )}
        </div>
      </div>

      {user && (
        <div className="flex border-t border-[var(--tv-border)] px-4 py-1.5 md:hidden">
          <Link
            href="/dashboard"
            className={`mr-2 rounded-md px-3 py-1 text-xs font-medium ${
              pathname === "/dashboard" ? "bg-teal-500/10 text-teal-500" : "text-[var(--tv-text-muted)]"
            }`}
          >
            My Vault
          </Link>
          <Link
            href="/security"
            className={`rounded-md px-3 py-1 text-xs font-medium ${
              pathname === "/security" ? "bg-teal-500/10 text-teal-500" : "text-[var(--tv-text-muted)]"
            }`}
          >
            {user.role === "ADMIN" ? "Security & Audit" : "Analytics"}
          </Link>
        </div>
      )}
    </header>
  );
}
