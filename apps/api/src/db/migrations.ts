export const MIGRATIONS: { id: string; sql: string }[] = [
  {
    id: "0001_init",
    sql: `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL DEFAULT 'github',
  provider_id TEXT NOT NULL,
  name TEXT,
  email TEXT,
  plan TEXT NOT NULL DEFAULT 'free',
  role TEXT NOT NULL DEFAULT 'user',
  quota_daily INTEGER NOT NULL DEFAULT 20,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS conversations (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  title TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS conversations_user_idx ON conversations(user_id);

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  scan_id TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_conversation_idx ON messages(conversation_id);

CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  stage TEXT NOT NULL DEFAULT 'ingest_source',
  source_type TEXT NOT NULL,
  source_ref TEXT,
  content_hash TEXT NOT NULL,
  risk_score INTEGER,
  risk_level TEXT,
  report_json TEXT,
  rules_version TEXT NOT NULL,
  model TEXT,
  is_public INTEGER NOT NULL DEFAULT 0,
  public_slug TEXT,
  expires_at TEXT,
  error TEXT,
  created_at TEXT NOT NULL,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS scans_content_hash_idx ON scans(content_hash);
CREATE INDEX IF NOT EXISTS scans_public_slug_idx ON scans(public_slug);
CREATE INDEX IF NOT EXISTS scans_user_idx ON scans(user_id);
CREATE INDEX IF NOT EXISTS scans_status_idx ON scans(status);

CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  ext TEXT NOT NULL,
  has_script INTEGER NOT NULL DEFAULT 0,
  content TEXT
);
CREATE INDEX IF NOT EXISTS files_scan_idx ON files(scan_id);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  engine TEXT NOT NULL,
  rule_id TEXT,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  evidence TEXT NOT NULL,
  file_path TEXT,
  line_start INTEGER,
  line_end INTEGER,
  confidence TEXT NOT NULL,
  remediation TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_scan_idx ON findings(scan_id);

CREATE TABLE IF NOT EXISTS sandbox_runs (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  status TEXT NOT NULL,
  command_hash TEXT,
  duration_ms INTEGER,
  net_events TEXT,
  file_events TEXT,
  honeytoken_hits TEXT,
  stdout_digest TEXT,
  error TEXT
);
CREATE INDEX IF NOT EXISTS sandbox_runs_scan_idx ON sandbox_runs(scan_id);

CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  attempts INTEGER NOT NULL DEFAULT 0,
  run_after TEXT NOT NULL,
  locked_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_status_idx ON jobs(status, run_after);

CREATE TABLE IF NOT EXISTS admin_reviews (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  reviewer TEXT NOT NULL,
  decision TEXT NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS admin_reviews_scan_idx ON admin_reviews(scan_id);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  window_start TEXT NOT NULL
);
`,
  },
  {
    id: "0002_free_quota_10",
    sql: `
-- 登录用户（免费 plan）每日扫描配额统一为 10 次。
UPDATE users SET quota_daily = 10 WHERE plan = 'free' AND role = 'user' AND quota_daily <> 10;
`,
  },
  {
    id: "0003_free_quota_10_admin",
    sql: `
-- 修正：管理员同样按 10 次执行（自定义配额请调整 plan 或手动改 quota_daily）。
UPDATE users SET quota_daily = 10 WHERE plan = 'free' AND quota_daily <> 10;
`,
  },
  {
    id: "0004_align_scan_completed_at",
    sql: `
-- 修复历史报告完成时间与 scans.completed_at 的毫秒级不一致：
-- 以已交付报告里的 meta.completedAt 为准，回填数据库，保证同一事实只有一个时间。
UPDATE scans
SET completed_at = json_extract(report_json, '$.meta.completedAt')
WHERE report_json IS NOT NULL
  AND json_extract(report_json, '$.meta.completedAt') IS NOT NULL
  AND completed_at IS NOT NULL
  AND completed_at <> json_extract(report_json, '$.meta.completedAt');
`,
  },
];
