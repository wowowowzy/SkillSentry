import type { Report, RiskLevel } from "@skillsecurity/shared";

const baseUrl = import.meta.env.BASE_URL.replace(/\/$/, "");
/** 部署在子路径时（如 /skillsecurity/），API 也必须跟着走同一前缀。 */
export const APP_BASE = baseUrl;
export const API_BASE = `${baseUrl}/api`;

export type Quota = {
  used: number;
  limit: number;
  remaining: number;
  resetAt: string;
  unlimited?: boolean;
};

export type Me = {
  user: { id: string; name: string; email: string; role: "user" | "admin"; plan: string } | null;
  quota: Quota | null;
};

export type Conversation = {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
};

export type ScanSummary = {
  id: string;
  conversationId?: string;
  status: "queued" | "running" | "succeeded" | "partial" | "failed";
  stage: string;
  sourceType: string;
  sourceRef: string | null;
  riskScore: number | null;
  riskLevel: RiskLevel | null;
  isPublic: boolean;
  publicSlug: string | null;
  headline?: string | null;
  error: string | null;
  createdAt: string;
  completedAt: string | null;
};

export type ChatMessage = {
  id: string;
  role: string;
  content: string;
  createdAt: string;
  scan: ScanSummary | null;
};

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly retryAfter?: number;

  constructor(code: string, message: string, status: number, retryAfter?: number) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    if (retryAfter !== undefined) this.retryAfter = retryAfter;
  }
}

async function handle<T>(response: Response): Promise<T> {
  if (response.ok) {
    return (await response.json()) as T;
  }
  let code = "INTERNAL";
  let message = `请求失败（${response.status}）`;
  let retryAfter: number | undefined;
  try {
    const body = (await response.json()) as {
      error?: { code?: string; message?: string; retryAfter?: number };
    };
    code = body.error?.code ?? code;
    message = body.error?.message ?? message;
    retryAfter = body.error?.retryAfter;
  } catch {
    // 非 JSON 错误体
  }
  if (response.status === 401) code = "UNAUTHENTICATED";
  throw new ApiError(code, message, response.status, retryAfter);
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    credentials: "include",
    ...init,
    headers: {
      ...(init?.body instanceof FormData ? {} : { "content-type": "application/json" }),
      ...init?.headers,
    },
  });
  return handle<T>(response);
}

export const api = {
  me: () => request<Me>(`${API_BASE}/me`),
  health: () => request<{ ok: boolean; llm: string | null; sandbox: string }>(`${API_BASE}/health`),

  listConversations: () =>
    request<{ items: Conversation[]; nextCursor: string | null }>(`${API_BASE}/conversations`),
  createConversation: (title?: string) =>
    request<Conversation>(`${API_BASE}/conversations`, {
      method: "POST",
      body: JSON.stringify(title ? { title } : {}),
    }),
  deleteConversation: (id: string) =>
    request<{ ok: boolean }>(`${API_BASE}/conversations/${id}`, { method: "DELETE" }),
  listMessages: (id: string) =>
    request<{ items: ChatMessage[] }>(`${API_BASE}/conversations/${id}/messages`),

  sendText: (conversationId: string, text: string) =>
    request<{ messageId: string; scanId: string }>(`${API_BASE}/conversations/${conversationId}/messages`, {
      method: "POST",
      body: JSON.stringify({ type: "text", text }),
    }),
  sendGit: (conversationId: string, gitUrl: string) =>
    request<{ messageId: string; scanId: string }>(`${API_BASE}/conversations/${conversationId}/messages`, {
      method: "POST",
      body: JSON.stringify({ type: "git", gitUrl }),
    }),
  sendSkillHub: (conversationId: string, text: string) =>
    request<{ messageId: string; scanId: string }>(`${API_BASE}/conversations/${conversationId}/messages`, {
      method: "POST",
      body: JSON.stringify({ type: "skillhub", text }),
    }),
  sendFile: (conversationId: string, file: File, note: string) => {
    const form = new FormData();
    // note 必须在 file 之前：服务端在 request.file() 返回时只能看到已解析的字段。
    if (note) form.append("note", note);
    form.append("file", file);
    return request<{ messageId: string; scanId: string }>(
      `${API_BASE}/conversations/${conversationId}/messages`,
      { method: "POST", body: form },
    );
  },

  getScan: (id: string) => request<ScanSummary>(`${API_BASE}/scans/${id}`),
  getReport: (id: string) => request<Report>(`${API_BASE}/scans/${id}/report`),
  publish: (id: string, isPublic: boolean, expiresInDays: number | null) =>
    request<{ slug: string | null; url?: string }>(`${API_BASE}/scans/${id}/publish`, {
      method: "POST",
      body: JSON.stringify({ isPublic, expiresInDays }),
    }),
  deleteScan: (id: string) => request<{ ok: boolean }>(`${API_BASE}/scans/${id}`, { method: "DELETE" }),
  explain: (id: string, question: string) =>
    request<{ answer: string; digest: string }>(`${API_BASE}/scans/${id}/explain`, {
      method: "POST",
      body: JSON.stringify({ question }),
    }),

  publicReport: (slug: string) => request<Report>(`${API_BASE}/public/reports/${slug}`),

  adminStats: () =>
    request<{
      byStatus: { status: string; count: number }[];
      byLevel: { level: string; count: number }[];
      bySeverity: { severity: string; count: number }[];
      last7Days: number;
      total: number;
    }>(`${API_BASE}/admin/stats`),
  adminReports: (status?: string) =>
    request<{ items: Record<string, unknown>[]; nextCursor: string | null }>(
      `${API_BASE}/admin/reports${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ),
  adminReview: (scanId: string, decision: "approve" | "reject" | "needs_changes", note?: string) =>
    request<{ id: string }>(`${API_BASE}/admin/scans/${scanId}/review`, {
      method: "POST",
      body: JSON.stringify({ decision, ...(note ? { note } : {}) }),
    }),
};

export type ScanStreamEvent =
  | { type: "status"; data: { stage: string; text: string } }
  | { type: "finding"; data: { severity: string; title: string } }
  | { type: "report"; data: { slug: string | null; score: number; level: RiskLevel; status: string } }
  | { type: "error"; data: { code: string; message: string } }
  | { type: "done"; data: Record<string, never> };

/**
 * 用 fetch + ReadableStream 解析 SSE。相比 EventSource，
 * 可携带 cookie、可主动 abort，并且对命名事件的解析更可控。
 */
export async function streamScan(
  scanId: string,
  onEvent: (event: ScanStreamEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const response = await fetch(`${API_BASE}/scans/${scanId}/stream`, {
    credentials: "include",
    headers: { accept: "text/event-stream" },
    signal,
  });
  if (!response.ok || !response.body) {
    throw new ApiError("STREAM_FAILED", "无法连接扫描进度流", response.status);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  const flush = (chunk: string): void => {
    let eventName = "message";
    const dataLines: string[] = [];
    for (const line of chunk.split("\n")) {
      if (line.startsWith(":")) continue;
      if (line.startsWith("event:")) eventName = line.slice(6).trim();
      else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
    }
    if (dataLines.length === 0) return;
    let data: unknown;
    try {
      data = JSON.parse(dataLines.join("\n"));
    } catch {
      return;
    }
    if (
      eventName === "status" ||
      eventName === "finding" ||
      eventName === "report" ||
      eventName === "error" ||
      eventName === "done"
    ) {
      onEvent({ type: eventName, data } as ScanStreamEvent);
    }
  };

  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let index = buffer.indexOf("\n\n");
    while (index >= 0) {
      const chunk = buffer.slice(0, index);
      buffer = buffer.slice(index + 2);
      flush(chunk);
      index = buffer.indexOf("\n\n");
    }
  }
  if (buffer.trim().length > 0) flush(buffer);
}
