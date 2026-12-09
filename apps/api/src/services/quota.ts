import type Database from "better-sqlite3";
import { and, eq, gte, sql } from "drizzle-orm";
import { AppError, LIMITS } from "@skillsecurity/shared";
import type { AppDb } from "../db/client.js";
import { scans } from "../db/schema.js";

export type Quota = {
  used: number;
  limit: number;
  remaining: number;
  resetAt: string;
  unlimited: boolean;
};

/**
 * 配额按服务器本地自然日计算，而不是 UTC 日。
 * 页面文案是「今日剩余」，中国时区下不能在北京时间 08:00 才换日。
 */
function startOfLocalDay(now = new Date()): Date {
  return new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0, 0);
}

function nextLocalDay(now = new Date()): Date {
  const next = startOfLocalDay(now);
  next.setDate(next.getDate() + 1);
  return next;
}

function localDayKey(now = new Date()): string {
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  return `${now.getFullYear()}-${month}-${day}`;
}

export function getQuota(db: AppDb, userId: string, limit: number): Quota {
  const start = startOfLocalDay();
  const row = db
    .select({ count: sql<number>`count(*)` })
    .from(scans)
    .where(and(eq(scans.userId, userId), gte(scans.createdAt, start.toISOString())))
    .get();
  const used = Number(row?.count ?? 0);
  const unlimited = limit < 0;
  return {
    used,
    limit,
    remaining: unlimited ? -1 : Math.max(0, limit - used),
    resetAt: nextLocalDay().toISOString(),
    unlimited,
  };
}

export function assertQuota(db: AppDb, userId: string, limit: number): void {
  if (limit < 0) return;
  const quota = getQuota(db, userId, limit);
  if (quota.remaining <= 0) {
    const retryAfter = Math.max(
      1,
      Math.ceil((new Date(quota.resetAt).getTime() - Date.now()) / 1000),
    );
    throw new AppError("RATE_LIMITED", "今日扫描配额已用完", retryAfter);
  }
}

const GUEST_QUOTA_PREFIX = "guest-scan:";

function guestQuotaKey(ip: string, now = new Date()): string {
  return `${GUEST_QUOTA_PREFIX}${ip}:${localDayKey(now)}`;
}

/**
 * 未登录配额按 IP 计，本地自然日重置。
 * 按 IP 而不是访客 cookie：清 cookie 不能重置额度。
 * 日期写进 key，跨日自然换一行，避免 UTC 边界。
 */
export function getGuestQuota(sqlite: Database.Database, ip: string, limit: number): Quota {
  const now = new Date();
  const start = startOfLocalDay(now);
  const row = sqlite
    .prepare("SELECT count, window_start FROM rate_limits WHERE key = ?")
    .get(guestQuotaKey(ip, now)) as { count: number; window_start: string } | undefined;
  const used = row && row.window_start === start.toISOString() ? Number(row.count) : 0;
  return {
    used,
    limit,
    remaining: Math.max(0, limit - used),
    resetAt: nextLocalDay(now).toISOString(),
    unlimited: false,
  };
}

/** 只有确定要创建扫描时才扣减，摄入失败不消耗额度。 */
export function assertAndConsumeGuestQuota(
  sqlite: Database.Database,
  ip: string,
  limit: number,
): void {
  const now = new Date();
  const start = startOfLocalDay(now);
  const key = guestQuotaKey(ip, now);
  const row = sqlite
    .prepare("SELECT count, window_start FROM rate_limits WHERE key = ?")
    .get(key) as { count: number; window_start: string } | undefined;
  const used = row && row.window_start === start.toISOString() ? Number(row.count) : 0;
  if (used >= limit) {
    const retryAfter = Math.max(
      1,
      Math.ceil((nextLocalDay(now).getTime() - now.getTime()) / 1000),
    );
    throw new AppError(
      "RATE_LIMITED",
      `未登录用户每天最多 ${limit} 次扫描，登录后提升到 ${LIMITS.DAILY_QUOTA_FREE} 次`,
      retryAfter,
    );
  }
  sqlite
    .prepare(
      `INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?)
       ON CONFLICT(key) DO UPDATE SET
         count = CASE
           WHEN rate_limits.window_start = excluded.window_start THEN rate_limits.count + 1
           ELSE 1
         END,
         window_start = excluded.window_start`,
    )
    .run(key, start.toISOString());
}
