import type {
  AccountSummary,
  AnalyzeEmailResponse,
  ApiErrorEnvelope,
  ApprovalItem,
  AuditLogItem,
  CreateApprovalInput,
  CreateTaskInput,
  EmailDetail,
  EmailSummary,
  ExecuteApprovalResponse,
  FreeBusyResponse,
  GoogleOAuthStartResponse,
  JobItem,
  ProposeSlotsInput,
  ProposeSlotsResponse,
  SyncResponse,
  TaskItem,
  UpdateTaskInput,
  UserSession,
} from "./types";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

let inMemoryCsrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token && token.trim() ? token.trim() : null;
}

export function getCsrfToken(): string | null {
  return inMemoryCsrfToken;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, unknown>;

  constructor(
    message: string,
    status: number,
    code = "api_error",
    details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

async function parseErrorResponse(response: Response): Promise<ApiClientError> {
  const fallbackMessage = response.statusText || `Request failed (${response.status})`;
  try {
    const raw = (await response.json()) as ApiErrorEnvelope;
    if (raw.error && typeof raw.error === "object") {
      return new ApiClientError(
        raw.error.message || fallbackMessage,
        response.status,
        raw.error.code || "api_error",
        raw.error.details && typeof raw.error.details === "object"
          ? raw.error.details
          : {},
      );
    }
    if (typeof raw.detail === "string") {
      return new ApiClientError(raw.detail, response.status, "validation_error");
    }
    if (Array.isArray(raw.detail)) {
      return new ApiClientError(
        "Request validation failed",
        response.status,
        "validation_error",
        { errors: raw.detail },
      );
    }
  } catch {
    // Response body is not JSON; fall through to generic status error.
  }
  return new ApiClientError(fallbackMessage, response.status);
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();
  const headers = new Headers(options.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (MUTATING_METHODS.has(method) && inMemoryCsrfToken && !headers.has("X-CSRF-Token")) {
    headers.set("X-CSRF-Token", inMemoryCsrfToken);
  }

  const url = path.startsWith("http://") || path.startsWith("https://")
    ? path
    : `${API_BASE_URL}${path}`;

  const response = await fetch(url, {
    ...options,
    method,
    headers,
    credentials: "include",
  });

  if (!response.ok) {
    throw await parseErrorResponse(response);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export async function login(username: string, password: string): Promise<UserSession> {
  const session = await apiFetch<UserSession>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
  setCsrfToken(session.csrf_token);
  return session;
}

export async function logout(): Promise<{ status: string }> {
  try {
    return await apiFetch<{ status: string }>("/api/v1/auth/logout", {
      method: "POST",
    });
  } finally {
    setCsrfToken(null);
  }
}

export async function getMe(): Promise<UserSession> {
  const session = await apiFetch<UserSession>("/api/v1/auth/me", {
    method: "GET",
  });
  setCsrfToken(session.csrf_token);
  return session;
}

export function startGoogleOAuth(redirectUri?: string): Promise<GoogleOAuthStartResponse> {
  const query = buildQuery({ redirect_uri: redirectUri });
  return apiFetch<GoogleOAuthStartResponse>(`/api/v1/auth/google/start${query}`, {
    method: "GET",
  });
}

export function listAccounts(): Promise<AccountSummary[]> {
  return apiFetch<AccountSummary[]>("/api/v1/accounts", { method: "GET" });
}

export function mockConnectAccount(): Promise<AccountSummary> {
  return apiFetch<AccountSummary>("/api/v1/accounts/mock-connect", {
    method: "POST",
  });
}

export function deleteAccount(accountId: string): Promise<{ status: string; id: string }> {
  return apiFetch<{ status: string; id: string }>(
    `/api/v1/accounts/${encodeURIComponent(accountId)}`,
    { method: "DELETE" },
  );
}

export function syncAccount(
  accountId: string,
  options: { force_full?: boolean; execute_now?: boolean } = {},
): Promise<SyncResponse> {
  return apiFetch<SyncResponse>(
    `/api/v1/accounts/${encodeURIComponent(accountId)}/sync`,
    {
      method: "POST",
      body: JSON.stringify({
        force_full: options.force_full ?? false,
        execute_now: options.execute_now ?? true,
      }),
    },
  );
}

export function listEmails(
  params: { account_id?: string; limit?: number; offset?: number } = {},
): Promise<EmailSummary[]> {
  const query = buildQuery(params);
  return apiFetch<EmailSummary[]>(`/api/v1/emails${query}`, { method: "GET" });
}

export function getEmail(emailId: string): Promise<EmailDetail> {
  return apiFetch<EmailDetail>(
    `/api/v1/emails/${encodeURIComponent(emailId)}`,
    { method: "GET" },
  );
}

export function analyzeEmail(emailId: string): Promise<AnalyzeEmailResponse> {
  return apiFetch<AnalyzeEmailResponse>(
    `/api/v1/emails/${encodeURIComponent(emailId)}/analyze`,
    { method: "POST" },
  );
}

export function listTasks(
  params: {
    status?: string;
    priority?: string;
    source_email_id?: string;
    account_id?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<TaskItem[]> {
  const query = buildQuery(params);
  return apiFetch<TaskItem[]>(`/api/v1/tasks${query}`, { method: "GET" });
}

export function createTask(payload: CreateTaskInput): Promise<TaskItem> {
  return apiFetch<TaskItem>("/api/v1/tasks", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function updateTask(taskId: string, payload: UpdateTaskInput): Promise<TaskItem> {
  return apiFetch<TaskItem>(`/api/v1/tasks/${encodeURIComponent(taskId)}`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export function getFreeBusy(params: {
  account_id: string;
  time_min: string;
  time_max: string;
  calendar_id?: string;
}): Promise<FreeBusyResponse> {
  const query = buildQuery({
    account_id: params.account_id,
    time_min: params.time_min,
    time_max: params.time_max,
    calendar_id: params.calendar_id ?? "primary",
  });
  return apiFetch<FreeBusyResponse>(`/api/v1/calendar/freebusy${query}`, {
    method: "GET",
  });
}

export function proposeSlots(payload: ProposeSlotsInput): Promise<ProposeSlotsResponse> {
  return apiFetch<ProposeSlotsResponse>("/api/v1/calendar/propose-slots", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function listApprovals(
  params: {
    status?: string;
    action_type?: string;
    account_id?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<ApprovalItem[]> {
  const query = buildQuery(params);
  return apiFetch<ApprovalItem[]>(`/api/v1/approvals${query}`, { method: "GET" });
}

export function createApproval(payload: CreateApprovalInput): Promise<ApprovalItem> {
  return apiFetch<ApprovalItem>("/api/v1/approvals", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function approveItem(approvalId: string, reason?: string): Promise<ApprovalItem> {
  return apiFetch<ApprovalItem>(
    `/api/v1/approvals/${encodeURIComponent(approvalId)}/approve`,
    {
      method: "POST",
      body: JSON.stringify({ reason: reason?.trim() ? reason.trim() : null }),
    },
  );
}

export function rejectItem(approvalId: string, reason?: string): Promise<ApprovalItem> {
  return apiFetch<ApprovalItem>(
    `/api/v1/approvals/${encodeURIComponent(approvalId)}/reject`,
    {
      method: "POST",
      body: JSON.stringify({ reason: reason?.trim() ? reason.trim() : null }),
    },
  );
}

export function executeApproval(
  approvalId: string,
  executeNow = true,
): Promise<ExecuteApprovalResponse> {
  return apiFetch<ExecuteApprovalResponse>(
    `/api/v1/approvals/${encodeURIComponent(approvalId)}/execute`,
    {
      method: "POST",
      body: JSON.stringify({ execute_now: executeNow }),
    },
  );
}

export function listJobs(
  params: {
    status?: string;
    job_type?: string;
    account_id?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<JobItem[]> {
  const query = buildQuery(params);
  return apiFetch<JobItem[]>(`/api/v1/jobs${query}`, { method: "GET" });
}

export function replayJob(jobId: string): Promise<JobItem> {
  return apiFetch<JobItem>(`/api/v1/jobs/${encodeURIComponent(jobId)}/replay`, {
    method: "POST",
  });
}

export function listAuditLogs(
  params: {
    action?: string;
    resource_type?: string;
    actor_type?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<AuditLogItem[]> {
  const query = buildQuery(params);
  return apiFetch<AuditLogItem[]>(`/api/v1/audit${query}`, { method: "GET" });
}
