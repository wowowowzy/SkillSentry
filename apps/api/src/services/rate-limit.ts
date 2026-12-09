import type Database from "better-sqlite3";

/**
 * 固定窗口限流：60 次/小时/IP。
 * 使用 SQLite 持久化，多进程部署时可共享（本项目单机）。
 */
export function checkRateLimit(
  sqlite: Database.Database,
  key: string,
  limit: number,
  windowMs: number,
): { allowed: boolean; remaining: number; retryAfter: number } {
  const now = Date.now();
  const windowStart = new Date(Math.floor(now / windowMs) * windowMs).toISOString();
  const retryAfter = Math.ceil((Math.floor(now / windowMs) * windowMs + windowMs - now) / 1000);

  const row = sqlite
    .prepare("SELECT count, window_start FROM rate_limits WHERE key = ?")
    .get(key) as { count: number; window_start: string } | undefined;

  if (!row || row.window_start !== windowStart) {
    sqlite
      .prepare(
        "INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET count = 1, window_start = excluded.window_start",
      )
      .run(key, windowStart);
    return { allowed: true, remaining: limit - 1, retryAfter: 0 };
  }

  if (row.count >= limit) {
    return { allowed: false, remaining: 0, retryAfter };
  }

  sqlite.prepare("UPDATE rate_limits SET count = count + 1 WHERE key = ?").run(key);
  return { allowed: true, remaining: limit - row.count - 1, retryAfter: 0 };
}
