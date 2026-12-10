export type Role = "USER" | "ADMIN";
export type Permission = "VIEW" | "DOWNLOAD";
export type AccessLevel = "OWNER" | "VIEW" | "DOWNLOAD" | "ADMIN";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  email_verified: boolean;
  created_at: string;
}

export interface UserSearchItem {
  id: string;
  email: string;
  full_name: string;
  email_verified: boolean;
}

export interface SendVerificationResponse {
  message: string;
  delivery_mode: "smtp" | "sandbox" | "already_verified";
  expires_in_minutes: number;
  demo_code: string | null;
}

export interface SessionInfo {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
  is_current: boolean;
}

export interface DocumentSummary {
  id: string;
  title: string;
  original_filename: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_checksum: string;
  page_count: number;
  owner_id: string;
  owner_name: string;
  owner_email: string;
  access_level: AccessLevel;
  active_share_count: number;
  expires_at: string | null;
  created_at: string;
}

export interface ViewSessionResponse {
  document_id: string;
  title: string;
  mime_type: string;
  page_count: number;
  preview_mode: "IMAGE_PAGES" | "TEXT";
  access_level: "OWNER" | "VIEW" | "DOWNLOAD";
  watermark_text: string;
}

export interface TextPreviewResponse {
  document_id: string;
  page_number: number;
  total_pages: number;
  content: string;
  watermark_text: string;
}

export interface ShareItem {
  id: string;
  document_id: string;
  recipient_id: string;
  recipient_email: string;
  recipient_name: string;
  recipient_verified: boolean;
  permission: Permission;
  status: "ACTIVE" | "REVOKED";
  require_verified_recipient: boolean;
  expires_at: string | null;
  created_at: string;
  updated_at: string;
  revoked_at: string | null;
}

export interface AuditLogItem {
  id: string;
  seq_num: number;
  actor_id: string | null;
  actor_email: string;
  actor_role: string;
  action: string;
  outcome: "SUCCESS" | "DENIED";
  document_id: string | null;
  document_title: string | null;
  target_user_id: string | null;
  ip_address: string | null;
  metadata: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditVerifyResponse {
  valid: boolean;
  total_entries: number;
  broken_at_seq: number | null;
  reason: string | null;
}

export interface IntegrityVerifyResponse {
  document_id: string;
  valid: boolean;
  expected_sha256: string;
  actual_sha256: string | null;
  reason: string | null;
}

export interface SecurityAlert {
  severity: "HIGH" | "MEDIUM" | "LOW";
  code: string;
  title: string;
  description: string;
  actor_email: string | null;
  count: number;
  latest_at: string;
}

export interface AnalyticsResponse {
  total_documents: number;
  total_active_shares: number;
  total_audit_events: number;
  denied_events_24h: number;
  failed_logins_24h: number;
  action_breakdown: Record<string, number>;
  daily_activity: Array<{ date: string; success: number; denied: number }>;
  alerts: SecurityAlert[];
}
