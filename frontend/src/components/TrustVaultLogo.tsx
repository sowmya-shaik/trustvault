"use client";

import React from "react";

interface TrustVaultLogoProps {
  className?: string;
  size?: "sm" | "md" | "lg" | "xl";
  animated?: boolean;
}

const SIZE_MAP = {
  sm: "h-7 w-7",
  md: "h-9 w-9",
  lg: "h-12 w-12",
  xl: "h-16 w-16",
};

/**
 * Custom TrustVault vector emblem: Shield + Vault Door + Hinges + 3-Spoke Wheel + Fingerprint Keyhole.
 */
export function TrustVaultLogo({
  className = "",
  size = "md",
  animated = false,
}: TrustVaultLogoProps) {
  return (
    <svg
      viewBox="0 0 120 120"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={`${SIZE_MAP[size]} ${className}`}
    >
      <defs>
        <linearGradient id="tvShieldGrad" x1="18" y1="10" x2="102" y2="112" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#2dd4bf" />
          <stop offset="55%" stopColor="#14b8a6" />
          <stop offset="100%" stopColor="#0284c7" />
        </linearGradient>
      </defs>

      {/* Outer Security Shield */}
      <path
        d="M60 8 L102 24 V58 C102 86 84 104 60 113 C36 104 18 86 18 58 V24 Z"
        stroke="url(#tvShieldGrad)"
        strokeWidth="6.5"
        strokeLinejoin="round"
        fill="rgba(20, 184, 166, 0.08)"
      />

      {/* Circular Vault Door Ring */}
      <circle
        cx="60"
        cy="61"
        r="27"
        stroke="url(#tvShieldGrad)"
        strokeWidth="5"
      />

      {/* Left Vault Door Hinges */}
      <rect x="25" y="47" width="6.5" height="28" rx="2.5" fill="url(#tvShieldGrad)" />
      <rect x="29" y="51" width="6" height="4.5" rx="1.5" fill="url(#tvShieldGrad)" />
      <rect x="29" y="66.5" width="6" height="4.5" rx="1.5" fill="url(#tvShieldGrad)" />

      {/* Right 3-Spoke Vault Handle Wheel */}
      <g
        className={animated ? "origin-[88px_61px] transition-transform duration-700 hover:rotate-90" : ""}
      >
        <line x1="88" y1="61" x2="99" y2="50" stroke="url(#tvShieldGrad)" strokeWidth="4" strokeLinecap="round" />
        <line x1="88" y1="61" x2="99" y2="72" stroke="url(#tvShieldGrad)" strokeWidth="4" strokeLinecap="round" />
        <line x1="88" y1="61" x2="77" y2="61" stroke="url(#tvShieldGrad)" strokeWidth="4" strokeLinecap="round" />
        <circle cx="88" cy="61" r="4.8" fill="url(#tvShieldGrad)" />
      </g>

      {/* Fingerprint Ridges inside Vault */}
      <path
        d="M44 63 C44 51 51 43 60 43 C67 43 72 47 75 53"
        stroke="currentColor"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <path
        d="M48.5 67 C48.5 55 53.5 48 60 48 C65.5 48 69.5 51.5 71.2 57"
        stroke="currentColor"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <path
        d="M52.5 71 C52.2 59 55.5 53 60 53 C63.8 53 66.5 55.8 67.4 60.5"
        stroke="currentColor"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <path
        d="M47 73 C49.5 76.5 52.5 78.5 54.5 79"
        stroke="currentColor"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <path
        d="M67 76.5 C70.5 74.5 73.5 70.5 74.5 66"
        stroke="currentColor"
        strokeWidth="2.4"
        strokeLinecap="round"
      />

      {/* Central Keyhole */}
      <circle cx="60" cy="61.5" r="4.2" fill="url(#tvShieldGrad)" />
      <path
        d="M57.6 64.2 L62.4 64.2 L64.3 75 H55.7 Z"
        fill="url(#tvShieldGrad)"
      />
    </svg>
  );
}
