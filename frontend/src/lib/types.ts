export interface UserSession {
  username: string;
  role: string;
  csrf_token: string;
}

export interface GoogleOAuthStartResponse {
  authorization_url: string;
  state: string;
  mock_mode: boolean;
}

export interface AccountSummary {
  id: string;
  provider: string;
  email_address: string;
  scopes: string[];
  key_version: string;
  sync_status: string;
  expires_at: string | null;
  last_synced_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface SyncResponse {
  job_id: string;
  status: string;
  summary: Record<string, unknown> | null;
}

export type EmailCategory =
  | "action_required"
  | "meeting_request"
  | "fyi"
  | "newsletter"
  | "urgent"
  | "suspicious";

export type PriorityLevel = "low" | "medium" | "high" | "urgent";

export interface EmailClassification {
  proposed_reply_subject?: string | null;
  proposed_reply_body?: string | null;
  category: EmailCategory | string;
  priority: PriorityLevel | string;
  requires_reply: boolean;
  meeting_intent: boolean;
  prompt_injection_suspected: boolean;
  injection_signals_json: string[];
  confidence: number;
  rationale: string;
  model_version: string;
  created_at: string;
}

export interface EmailRecipients {
  to?: string[];
  cc?: string[];
  bcc?: string[];
  [key: string]: unknown;
}

export interface EmailSummary {
  id: string;
  account_id: string;
  provider_message_id: string;
  thread_id: string;
  sender: string;
  recipients_json: EmailRecipients;
  subject: string;
  body_sanitized: string;
  snippet: string;
  received_at: string;
  raw_headers_subset_json: Record<string, unknown>;
  created_at: string;
  classification: EmailClassification | null;
}

export type EmailDetail = EmailSummary;

export interface AnalyzeEmailResponse {
  email_id: string;
  classification_id: string;
  category: EmailCategory | string;
  priority: PriorityLevel | string;
  requires_reply: boolean;
  meeting_intent: boolean;
  meeting_duration_minutes: number | null;
  prompt_injection_suspected: boolean;
  injection_signals: string[];
  risk_score: number;
  policy_violations: string[];
  task_count: number;
  task_ids: string[];
  confidence: number;
  model_version: string;
  has_proposed_reply: boolean;
  proposed_reply_subject: string | null;
  proposed_reply_body: string | null;
  rationale: string;
}

export type TaskStatus = "open" | "in_progress" | "done" | "cancelled" | "dismissed";

export interface TaskItem {
  id: string;
  account_id: string;
  source_email_id: string;
  title: string;
  description: string;
  owner: string | null;
  due_at: string | null;
  status: TaskStatus | string;
  priority: PriorityLevel | string;
  dedup_hash: string;
  created_at: string;
  updated_at: string;
}

export interface CreateTaskInput {
  account_id: string;
  source_email_id: string;
  title: string;
  description?: string;
  owner?: string | null;
  due_at?: string | null;
  priority?: PriorityLevel;
}

export interface UpdateTaskInput {
  status?: TaskStatus;
  priority?: PriorityLevel;
  owner?: string | null;
  due_at?: string | null;
}

export interface FreeBusyInterval {
  start: string;
  end: string;
}

export interface FreeBusyResponse {
  account_id: string;
  calendar_id: string;
  time_min: string;
  time_max: string;
  busy_intervals: FreeBusyInterval[];
}

export interface ProposedSlot {
  start: string;
  end: string;
  timezone: string;
  local_start: string;
  local_end: string;
}

export interface ProposeSlotsInput {
  account_id: string;
  window_start: string;
  window_end: string;
  duration_minutes?: number;
  timezone?: string;
  max_slots?: number;
  calendar_id?: string;
  working_hours_start?: number;
  working_hours_end?: number;
  buffer_minutes?: number;
}

export interface ProposeSlotsResponse {
  slots: ProposedSlot[];
  busy_intervals: FreeBusyInterval[];
}

export type ApprovalActionType = "send_email" | "draft_email" | "create_calendar_event";

export type ApprovalStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "executing"
  | "executed"
  | "failed"
  | "delivery_uncertain";

export interface SendEmailPayload {
  to: string[];
  subject: string;
  body: string;
  thread_id?: string | null;
}

export type DraftEmailPayload = SendEmailPayload;

export interface CreateCalendarEventPayload {
  summary: string;
  start: string;
  end: string;
  attendees?: string[];
  description?: string;
  calendar_id?: string;
}

export type ApprovalPayload = SendEmailPayload | DraftEmailPayload | CreateCalendarEventPayload;

export interface ApprovalItem {
  id: string;
  account_id: string;
  source_email_id: string | null;
  action_type: ApprovalActionType | string;
  payload_json: Record<string, unknown>;
  payload_sha256: string;
  status: ApprovalStatus | string;
  idempotency_key: string;
  decided_by: string | null;
  decided_at: string | null;
  decision_reason: string | null;
  execution_attempts: number;
  last_error: string | null;
  external_ref_id: string | null;
  delivery_uncertain: boolean;
  executed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateApprovalInput {
  account_id: string;
  source_email_id?: string | null;
  action_type: ApprovalActionType;
  payload: ApprovalPayload;
  idempotency_key?: string;
}

export interface ExecuteApprovalResponse {
  approval_id: string;
  job_id: string;
  status: string;
  external_ref_id: string | null;
  delivery_uncertain: boolean;
}

export type JobStatus =
  | "queued"
  | "running"
  | "succeeded"
  | "partial_failure"
  | "retry_scheduled"
  | "dead_letter"
  | "failed";

export interface JobItem {
  id: string;
  job_type: string;
  account_id: string | null;
  payload_json: Record<string, unknown>;
  idempotency_key: string;
  status: JobStatus | string;
  attempts: number;
  max_attempts: number;
  next_run_at: string | null;
  last_error: string | null;
  locked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AuditLogItem {
  id: string;
  actor_type: string;
  actor_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  correlation_id: string | null;
  payload_sha256: string | null;
  metadata_json: Record<string, unknown>;
  created_at: string;
}

export interface ApiErrorEnvelope {
  error?: {
    code?: string;
    message?: string;
    details?: Record<string, unknown>;
  };
  detail?: unknown;
  correlation_id?: string;
}
