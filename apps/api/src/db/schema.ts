import { index, integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const users = sqliteTable("users", {
  id: text("id").primaryKey(),
  provider: text("provider").notNull().default("github"),
  providerId: text("provider_id").notNull(),
  name: text("name"),
  email: text("email"),
  plan: text("plan").notNull().default("free"),
  role: text("role").notNull().default("user"),
  quotaDaily: integer("quota_daily").notNull().default(10),
  createdAt: text("created_at").notNull(),
});

export const conversations = sqliteTable(
  "conversations",
  {
    id: text("id").primaryKey(),
    userId: text("user_id").notNull(),
    title: text("title").notNull(),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull(),
  },
  (table) => [index("conversations_user_idx").on(table.userId)],
);

export const messages = sqliteTable(
  "messages",
  {
    id: text("id").primaryKey(),
    conversationId: text("conversation_id").notNull(),
    role: text("role").notNull(),
    content: text("content").notNull(),
    scanId: text("scan_id"),
    createdAt: text("created_at").notNull(),
  },
  (table) => [index("messages_conversation_idx").on(table.conversationId)],
);

export const scans = sqliteTable(
  "scans",
  {
    id: text("id").primaryKey(),
    conversationId: text("conversation_id").notNull(),
    userId: text("user_id").notNull(),
    status: text("status").notNull().default("queued"),
    stage: text("stage").notNull().default("ingest_source"),
    sourceType: text("source_type").notNull(),
    sourceRef: text("source_ref"),
    contentHash: text("content_hash").notNull(),
    riskScore: integer("risk_score"),
    riskLevel: text("risk_level"),
    reportJson: text("report_json"),
    rulesVersion: text("rules_version").notNull(),
    model: text("model"),
    isPublic: integer("is_public", { mode: "boolean" }).notNull().default(false),
    publicSlug: text("public_slug"),
    expiresAt: text("expires_at"),
    error: text("error"),
    createdAt: text("created_at").notNull(),
    completedAt: text("completed_at"),
  },
  (table) => [
    index("scans_content_hash_idx").on(table.contentHash),
    index("scans_public_slug_idx").on(table.publicSlug),
    index("scans_user_idx").on(table.userId),
    index("scans_status_idx").on(table.status),
  ],
);

export const files = sqliteTable(
  "files",
  {
    id: text("id").primaryKey(),
    scanId: text("scan_id").notNull(),
    path: text("path").notNull(),
    sha256: text("sha256").notNull(),
    size: integer("size").notNull(),
    ext: text("ext").notNull(),
    hasScript: integer("has_script", { mode: "boolean" }).notNull().default(false),
    content: text("content"),
  },
  (table) => [index("files_scan_idx").on(table.scanId)],
);

export const findings = sqliteTable(
  "findings",
  {
    id: text("id").primaryKey(),
    scanId: text("scan_id").notNull(),
    engine: text("engine").notNull(),
    ruleId: text("rule_id"),
    severity: text("severity").notNull(),
    category: text("category").notNull(),
    title: text("title").notNull(),
    evidence: text("evidence").notNull(),
    filePath: text("file_path"),
    lineStart: integer("line_start"),
    lineEnd: integer("line_end"),
    confidence: text("confidence").notNull(),
    remediation: text("remediation").notNull(),
  },
  (table) => [index("findings_scan_idx").on(table.scanId)],
);

export const sandboxRuns = sqliteTable(
  "sandbox_runs",
  {
    id: text("id").primaryKey(),
    scanId: text("scan_id").notNull(),
    status: text("status").notNull(),
    commandHash: text("command_hash"),
    durationMs: integer("duration_ms"),
    netEvents: text("net_events"),
    fileEvents: text("file_events"),
    honeytokenHits: text("honeytoken_hits"),
    stdoutDigest: text("stdout_digest"),
    error: text("error"),
  },
  (table) => [index("sandbox_runs_scan_idx").on(table.scanId)],
);

export const jobs = sqliteTable(
  "jobs",
  {
    id: text("id").primaryKey(),
    type: text("type").notNull(),
    refId: text("ref_id").notNull(),
    status: text("status").notNull().default("queued"),
    attempts: integer("attempts").notNull().default(0),
    runAfter: text("run_after").notNull(),
    lockedAt: text("locked_at"),
    createdAt: text("created_at").notNull(),
  },
  (table) => [index("jobs_status_idx").on(table.status, table.runAfter)],
);

export const adminReviews = sqliteTable(
  "admin_reviews",
  {
    id: text("id").primaryKey(),
    scanId: text("scan_id").notNull(),
    reviewer: text("reviewer").notNull(),
    decision: text("decision").notNull(),
    note: text("note"),
    createdAt: text("created_at").notNull(),
  },
  (table) => [index("admin_reviews_scan_idx").on(table.scanId)],
);

export const rateLimits = sqliteTable("rate_limits", {
  key: text("key").primaryKey(),
  count: integer("count").notNull().default(0),
  windowStart: text("window_start").notNull(),
});

export const schema = {
  users,
  conversations,
  messages,
  scans,
  files,
  findings,
  sandboxRuns,
  jobs,
  adminReviews,
  rateLimits,
};
