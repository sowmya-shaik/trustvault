import type { NextConfig } from "next";

function normalizeBackendUrl(raw?: string): string {
  const value = (raw || "http://127.0.0.1:8000").trim().replace(/\/$/, "");
  if (value.startsWith("http://") || value.startsWith("https://")) {
    return value;
  }
  return value.includes(".onrender.com") ? `https://${value}` : `http://${value}`;
}

const backendUrl = normalizeBackendUrl(process.env.BACKEND_URL);

const nextConfig: NextConfig = {
  async rewrites() {
    return [
      {
        source: "/api/:path*",
        destination: `${backendUrl}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
