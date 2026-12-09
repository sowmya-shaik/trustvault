import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function resolveBackendBaseUrl(): string {
  const raw = (process.env.BACKEND_URL || "http://127.0.0.1:8000")
    .trim()
    .replace(/\/$/, "");
  if (raw.startsWith("http://") || raw.startsWith("https://")) {
    return raw;
  }
  return raw.includes(".onrender.com") ? `https://${raw}` : `http://${raw}`;
}

type RouteContext = { params: Promise<{ path: string[] }> };

async function proxyRequest(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  const backendBase = resolveBackendBaseUrl();
  const targetUrl = `${backendBase}/api/${path.join("/")}${request.nextUrl.search}`;

  const forwardHeaders = new Headers();
  for (const headerName of [
    "accept",
    "authorization",
    "content-type",
    "cookie",
    "user-agent",
    "x-forwarded-for",
  ]) {
    const val = request.headers.get(headerName);
    if (val) forwardHeaders.set(headerName, val);
  }

  const method = request.method.toUpperCase();
  const hasBody = method !== "GET" && method !== "HEAD";
  const body = hasBody ? await request.arrayBuffer() : undefined;

  let upstream: Response;
  try {
    upstream = await fetch(targetUrl, {
      method,
      headers: forwardHeaders,
      body,
      redirect: "manual",
      cache: "no-store",
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Network error";
    return NextResponse.json(
      { detail: `Unable to reach backend service (${message}). Please retry in a few seconds.` },
      { status: 502 }
    );
  }

  const responseHeaders = new Headers();
  for (const headerName of [
    "cache-control",
    "content-disposition",
    "content-type",
    "pragma",
    "x-content-type-options",
  ]) {
    const val = upstream.headers.get(headerName);
    if (val) responseHeaders.set(headerName, val);
  }

  const getSetCookie = (
    upstream.headers as Headers & { getSetCookie?: () => string[] }
  ).getSetCookie;
  if (typeof getSetCookie === "function") {
    for (const cookieStr of getSetCookie.call(upstream.headers)) {
      responseHeaders.append("set-cookie", cookieStr);
    }
  } else {
    const singleCookie = upstream.headers.get("set-cookie");
    if (singleCookie) responseHeaders.append("set-cookie", singleCookie);
  }

  const payload = await upstream.arrayBuffer();
  return new NextResponse(payload, {
    status: upstream.status,
    headers: responseHeaders,
  });
}

export const GET = proxyRequest;
export const POST = proxyRequest;
export const PUT = proxyRequest;
export const PATCH = proxyRequest;
export const DELETE = proxyRequest;
export const OPTIONS = proxyRequest;
