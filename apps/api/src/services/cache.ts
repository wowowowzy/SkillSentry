import { and, desc, eq, inArray } from "drizzle-orm";
import { ReportSchema, type Report } from "@skillsecurity/shared";
import type { AppDb } from "../db/client.js";
import { scans } from "../db/schema.js";

/**
 * 结果缓存：同一用户对相同 content_hash 复用已完成的报告。
 * 不跨用户复用，避免任何元数据泄露。
 */
export function findCachedReport(
  db: AppDb,
  userId: string,
  contentHash: string,
  rulesVersion: string,
): Report | null {
  const row = db
    .select({ reportJson: scans.reportJson })
    .from(scans)
    .where(
      and(
        eq(scans.userId, userId),
        eq(scans.contentHash, contentHash),
        eq(scans.rulesVersion, rulesVersion),
        inArray(scans.status, ["succeeded"]),
      ),
    )
    .orderBy(desc(scans.completedAt))
    .get();
  if (!row?.reportJson) return null;
  try {
    const parsed = ReportSchema.safeParse(JSON.parse(row.reportJson));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}
