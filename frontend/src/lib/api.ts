import type {
  AnalyticsResponse,
  AuditLogItem,
  AuditVerifyResponse,
  DocumentSummary,
  IntegrityVerifyResponse,
  Permission,
  SendVerificationResponse,
  SessionInfo,
  ShareItem,
  TextPreviewResponse,
  User,
  UserSearchItem,
  ViewSessionResponse,
} from "./types";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    ...init,
    credentials: "include",
    cache: "no-store",
    headers: {
      ...(init.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...(init.headers || {}),
    },
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (typeof data?.detail === "string") {
        detail = data.detail;
      } else if (Array.isArray(data?.detail) && data.detail[0]?.msg) {
        detail = data.detail[0].msg;
      }
    } catch {
      // keep fallback detail
    }
    throw new ApiError(res.status, detail);
  }

  return (await res.json()) as T;
}

export const api = {
  // Auth
  signup: (email: string, full_name: string, password: string) =>
    apiFetch<User>("/api/auth/signup", {
      method: "POST",
      body: JSON.stringify({ email, full_name, password }),
    }),

  login: (email: string, password: string) =>
    apiFetch<User>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  logout: () => apiFetch<{ message: string }>("/api/auth/logout", { method: "POST" }),
  me: () => apiFetch<User>("/api/auth/me"),
  listSessions: () => apiFetch<SessionInfo[]>("/api/auth/sessions"),
  revokeSession: (sessionId: string) =>
    apiFetch<{ message: string }>(`/api/auth/sessions/${sessionId}`, { method: "DELETE" }),
  changePassword: (current_password: string, new_password: string) =>
    apiFetch<{ message: string }>("/api/auth/change-password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    }),
  sendVerification: () =>
    apiFetch<SendVerificationResponse>("/api/auth/send-verification", {
      method: "POST",
    }),
  verifyEmail: (code: string) =>
    apiFetch<User>("/api/auth/verify-email", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),

  // Documents
  uploadDocument: (file: File, title?: string) => {
    const form = new FormData();
    form.append("file", file);
    if (title?.trim()) form.append("title", title.trim());
    return apiFetch<DocumentSummary>("/api/documents", {
      method: "POST",
      body: form,
    });
  },
  listOwned: () => apiFetch<DocumentSummary[]>("/api/documents/owned"),
  listShared: () => apiFetch<DocumentSummary[]>("/api/documents/shared"),
  getDocument: (docId: string) => apiFetch<DocumentSummary>(`/api/documents/${docId}`),
  deleteDocument: (docId: string) =>
    apiFetch<{ message: string }>(`/api/documents/${docId}`, { method: "DELETE" }),
  verifyIntegrity: (docId: string) =>
    apiFetch<IntegrityVerifyResponse>(`/api/documents/${docId}/verify-integrity`, {
      method: "POST",
    }),

  // View & Preview
  startViewSession: (docId: string) =>
    apiFetch<ViewSessionResponse>(`/api/documents/${docId}/view-session`, {
      method: "POST",
    }),
  getTextPreviewPage: (docId: string, page: number) =>
    apiFetch<TextPreviewResponse>(`/api/documents/${docId}/preview/pages/${page}`),
  getImagePreviewUrl: (docId: string, page: number) =>
    `/api/documents/${docId}/preview/pages/${page}?t=${Date.now()}`,
  getDownloadUrl: (docId: string) => `/api/documents/${docId}/download`,
  downloadDocument: async (docId: string, fallbackFilename: string): Promise<void> => {
    const res = await fetch(`/api/documents/${docId}/download`, {
      credentials: "include",
      cache: "no-store",
    });
    if (!res.ok) {
      let detail = `Download blocked (${res.status})`;
      try {
        const data = await res.json();
        if (typeof data?.detail === "string") detail = data.detail;
      } catch {
        // fallback message
      }
      throw new ApiError(res.status, detail);
    }
    const blob = await res.blob();
    const disposition = res.headers.get("content-disposition") || "";
    const match = disposition.match(/filename="([^"]+)"/i);
    const filename = match?.[1] || fallbackFilename;
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
  },

  // Shares
  listShares: (docId: string) => apiFetch<ShareItem[]>(`/api/documents/${docId}/shares`),
  grantShare: (
    docId: string,
    recipient_email: string,
    permission: Permission,
    expires_at?: string | null,
    require_verified: boolean = false
  ) =>
    apiFetch<ShareItem>(`/api/documents/${docId}/shares`, {
      method: "POST",
      body: JSON.stringify({
        recipient_email,
        permission,
        expires_at: expires_at || null,
        require_verified,
      }),
    }),
  revokeShare: (docId: string, recipientId: string) =>
    apiFetch<{ message: string }>(`/api/documents/${docId}/shares/${recipientId}`, {
      method: "DELETE",
    }),

  // Users
  searchUsers: (q: string) =>
    apiFetch<UserSearchItem[]>(`/api/users/search?q=${encodeURIComponent(q)}`),

  // Audit & Analytics
  getDocumentAudit: (docId: string) =>
    apiFetch<AuditLogItem[]>(`/api/documents/${docId}/audit`),
  getSystemAudit: (params?: { action?: string; outcome?: string; actor_email?: string }) => {
    const qs = new URLSearchParams();
    if (params?.action) qs.set("action", params.action);
    if (params?.outcome) qs.set("outcome", params.outcome);
    if (params?.actor_email) qs.set("actor_email", params.actor_email);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<AuditLogItem[]>(`/api/audit${suffix}`);
  },
  verifyAuditChain: () => apiFetch<AuditVerifyResponse>("/api/audit/verify"),
  getAnalytics: () => apiFetch<AnalyticsResponse>("/api/audit/analytics"),
};
