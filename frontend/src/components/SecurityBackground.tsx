"use client";

import React from "react";

/**
 * Animated cryptographic vault & security-system SVG backdrop.
 * Uses pointer-events-none and subtle opacity so foreground cards remain crisp in dark & light themes.
 */
export function SecurityBackground() {
  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden select-none"
    >
      {/* Subtle vertical security scan beam */}
      <div className="tv-bg-scan absolute inset-x-0 h-28 bg-gradient-to-b from-transparent via-teal-400/[0.07] to-transparent" />

      {/* Top-right rotating Vault Radar & Concentric Cryptographic Rings */}
      <div className="absolute -right-28 -top-24 h-[520px] w-[520px] text-teal-500/[0.13] dark:text-teal-400/[0.14]">
        {/* Radar sweep wedge */}
        <div
          className="tv-spin-slow absolute inset-6 rounded-full opacity-45"
          style={{
            background:
              "conic-gradient(from 0deg, rgba(20, 184, 166, 0.22) 0deg, rgba(20, 184, 166, 0.0) 55deg, transparent 360deg)",
          }}
        />
        <svg className="tv-spin-slow h-full w-full" viewBox="0 0 240 240" fill="none">
          <circle
            cx="120"
            cy="120"
            r="110"
            stroke="currentColor"
            strokeWidth="0.8"
            strokeDasharray="6 6"
          />
          <circle cx="120" cy="120" r="88" stroke="currentColor" strokeWidth="1" />
          <path
            d="M120 10v16M120 214v16M10 120h16M214 120h16"
            stroke="currentColor"
            strokeWidth="1.4"
          />
        </svg>
        <svg
          className="tv-spin-reverse absolute inset-0 h-full w-full"
          viewBox="0 0 240 240"
          fill="none"
        >
          <circle
            cx="120"
            cy="120"
            r="64"
            stroke="currentColor"
            strokeWidth="1"
            strokeDasharray="3 5"
          />
          <circle cx="120" cy="120" r="40" stroke="currentColor" strokeWidth="0.9" />
          {/* Inner Lock Glyph */}
          <rect
            x="108"
            y="115"
            width="24"
            height="19"
            rx="3"
            stroke="currentColor"
            strokeWidth="1.3"
          />
          <path
            d="M113 115v-5a7 7 0 0 1 14 0v5"
            stroke="currentColor"
            strokeWidth="1.3"
          />
          <circle cx="120" cy="124" r="2" fill="currentColor" />
        </svg>
      </div>

      {/* Bottom-left Shield Crest & Circuit Security Network */}
      <div className="absolute -bottom-20 -left-20 h-[440px] w-[440px] text-sky-500/[0.11] dark:text-teal-400/[0.11]">
        <svg className="h-full w-full" viewBox="0 0 260 260" fill="none">
          {/* Shield blueprint */}
          <path
            d="M130 34 L198 62 V126 C198 172 168 206 130 226 C92 206 62 172 62 126 V62 L130 34 Z"
            stroke="currentColor"
            strokeWidth="1.2"
          />
          <path
            d="M130 52 L182 74 V124 C182 160 158 188 130 205 C102 188 78 160 78 124 V74 L130 52 Z"
            stroke="currentColor"
            strokeWidth="0.8"
            strokeDasharray="4 4"
          />
          {/* Keyhole & Check inside shield */}
          <circle cx="130" cy="116" r="18" stroke="currentColor" strokeWidth="1.1" />
          <path
            d="M122 116 l5 5 l11 -11"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          {/* Circuit traces */}
          <path
            d="M20 90 H62 M198 90 H245 M28 158 H70 M190 158 H242 M130 12 V34"
            stroke="currentColor"
            strokeWidth="0.9"
          />
          <circle cx="20" cy="90" r="3" fill="currentColor" className="tv-node-pulse" />
          <circle cx="245" cy="90" r="3" fill="currentColor" className="tv-node-pulse" />
          <circle cx="28" cy="158" r="3" fill="currentColor" className="tv-node-pulse" />
          <circle cx="242" cy="158" r="3" fill="currentColor" className="tv-node-pulse" />
          <circle cx="130" cy="12" r="3" fill="currentColor" className="tv-node-pulse" />
        </svg>
      </div>

      {/* Floating security protocol telemetry tags */}
      <div className="tv-float-slow absolute left-[12%] top-[24%] hidden rounded-md border border-teal-500/15 bg-teal-500/[0.04] px-2.5 py-1 font-mono text-[10px] tracking-wider text-teal-500/35 lg:block">
        AES-256-GCM • TVENV1
      </div>
      <div
        className="tv-float-slow absolute right-[14%] bottom-[18%] hidden rounded-md border border-sky-500/15 bg-sky-500/[0.04] px-2.5 py-1 font-mono text-[10px] tracking-wider text-sky-500/35 lg:block"
        style={{ animationDelay: "2.2s" }}
      >
        HMAC-SHA256 • G1–G5 ENFORCED
      </div>
    </div>
  );
}
