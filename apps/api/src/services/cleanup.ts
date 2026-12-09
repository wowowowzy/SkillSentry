import type Database from "better-sqlite3";
import type { Logger } from "pino";
import { LIMITS, JOB_RETENTION_DAYS } from "@skillsecurity/shared";

const DAY_MS = 24 * 60 * 60 * 1000;

function deleteScanRows(sqlite: Database.Database, scanId: string): void {
  sqlite.prepare("DELETE FROM findings WHERE scan_id = ?").run(scanId);
  sqlite.prepare("DELETE FROM sandbox_runs WHERE scan_id = ?").run(scanId);
  sqlite.prepare("DELETE FROM files WHERE scan_id = ?").run(scanId);
  sqlite.prepare("DELETE FROM admin_reviews WHERE scan_id = ?").run(scanId);
  sqlite.prepare("DELETE FROM jobs WHERE ref_id = ?").run(scanId);
  sqlite.prepare("UPDATE messages SET scan_id = NULL WHERE scan_id = ?").run(scanId);
  sqlite.prepare("DELETE FROM scans WHERE id = ?").run(scanId);
}

/**
 * TTL 清理：
 * - 过期公开报告（按用户设置的 expires_at）删除
 * - 游客会话/扫描/消息/报告保留 3 天，过期物理删除（游客 cookie 有效期 7 天）
 * - 已完成扫描的 files.content 清空（双保险）
 * - 7 天前的 jobs 删除
 * - 过期 rate_limits 清理
 */
export function runCleanup(sqlite: Database.Database, logger: Logger): void {
  const now = new Date().toISOString();
  const jobCutoff = new Date(Date.now() - JOB_RETENTION_DAYS * DAY_MS).toISOString();
  const guestCutoff = new Date(Date.now() - LIMITS.GUEST_RETENTION_DAYS * DAY_MS).toISOString();

  try {
    sqlite.transaction(() => {
      const expired = sqlite
        .prepare("SELECT id FROM scans WHERE expires_at IS NOT NULL AND expires_at < ?")
        .all(now) as { id: string }[];
      for (const row of expired) deleteScanRows(sqlite, row.id);

      // 游客数据：会话按 updated_at、扫描按 created_at 判断；两者取并集，避免留下孤儿。
      const guestConversations = sqlite
        .prepare(
          "SELECT id FROM conversations WHERE user_id LIKE 'guest:%' AND updated_at < ?",
        )
        .all(guestCutoff) as { id: string }[];
      const guestScanIds = new Set(
        (
          sqlite
            .prepare("SELECT id FROM scans WHERE user_id LIKE 'guest:%' AND created_at < ?")
            .all(guestCutoff) as { id: string }[]
        ).map((row) => row.id),
      );
      for (const conversation of guestConversations) {
        const rows = sqlite
          .prepare("SELECT id FROM scans WHERE conversation_id = ?")
          .all(conversation.id) as { id: string }[];
        for (const row of rows) guestScanIds.add(row.id);
      }
      for (const scanId of guestScanIds) {
        sqlite.prepare("DELETE FROM messages WHERE scan_id = ?").run(scanId);
        deleteScanRows(sqlite, scanId);
      }
      for (const conversation of guestConversations) {
        sqlite.prepare("DELETE FROM messages WHERE conversation_id = ?").run(conversation.id);
        sqlite.prepare("DELETE FROM conversations WHERE id = ?").run(conversation.id);
      }

      sqlite
        .prepare("UPDATE files SET content = NULL WHERE scan_id IN (SELECT id FROM scans WHERE completed_at IS NOT NULL)")
        .run();
      sqlite.prepare("DELETE FROM jobs WHERE status IN ('done', 'failed') AND created_at < ?").run(jobCutoff);
      sqlite
        .prepare("DELETE FROM rate_limits WHERE window_start < ?")
        .run(new Date(Date.now() - DAY_MS).toISOString());

      logger.info(
        { expiredScans: expired.length, guestScans: guestScanIds.size, guestConversations: guestConversations.length },
        "cleanup finished",
      );
    })();
  } catch (error) {
    logger.error({ err: error }, "cleanup failed");
  }
}

export function startCleanup(
  sqlite: Database.Database,
  logger: Logger,
  intervalMs = 60 * 60 * 1000,
): { stop: () => void } {
  runCleanup(sqlite, logger);
  const timer = setInterval(() => runCleanup(sqlite, logger), intervalMs);
  timer.unref?.();
  return { stop: () => clearInterval(timer) };
}
