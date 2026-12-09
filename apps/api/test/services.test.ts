import { randomUUID } from "node:crypto";
import pino from "pino";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AppError } from "@skillsecurity/shared";
import { openDatabase, type DbHandle } from "../src/db/client.js";
import { files, scans, conversations, messages } from "../src/db/schema.js";
import { runCleanup } from "../src/services/cleanup.js";
import { getGuestQuota, getQuota, assertAndConsumeGuestQuota, assertQuota } from "../src/services/quota.js";
import { checkRateLimit } from "../src/services/rate-limit.js";

let handle: DbHandle;

function insertScan(overrides: Partial<typeof scans.$inferInsert> = {}): string {
  const id = randomUUID();
  const now = new Date().toISOString();
  handle.db
    .insert(scans)
    .values({
      id,
      conversationId: randomUUID(),
      userId: "user-1",
      status: "succeeded",
      stage: "build_report",
      sourceType: "text",
      contentHash: "hash",
      rulesVersion: "rules",
      createdAt: now,
      ...overrides,
    })
    .run();
  return id;
}

beforeEach(() => {
  handle = openDatabase(":memory:");
});

afterEach(() => {
  handle.close();
});

describe("quota", () => {
  it("统计当天用量并计算剩余", () => {
    insertScan();
    insertScan();
    const quota = getQuota(handle.db, "user-1", 20);
    expect(quota.used).toBe(2);
    expect(quota.remaining).toBe(18);
  });

  it("配额用尽时抛出 RATE_LIMITED", () => {
    insertScan();
    expect(() => assertQuota(handle.db, "user-1", 1)).toThrow(AppError);
    try {
      assertQuota(handle.db, "user-1", 1);
    } catch (error) {
      expect((error as AppError).code).toBe("RATE_LIMITED");
      expect((error as AppError).retryAfter).toBeGreaterThan(0);
    }
  });

  it("不统计昨天的扫描", () => {
    insertScan({ createdAt: new Date(Date.now() - 48 * 60 * 60 * 1000).toISOString() });
    expect(getQuota(handle.db, "user-1", 20).used).toBe(0);
  });

  it("配额按本地自然日重置（不是 UTC 日）", () => {
    const quota = getQuota(handle.db, "user-1", 10);
    const reset = new Date(quota.resetAt);
    expect(reset.getHours()).toBe(0);
    expect(reset.getMinutes()).toBe(0);
    const guest = getGuestQuota(handle.sqlite, "9.9.9.9", 3);
    const guestReset = new Date(guest.resetAt);
    expect(guestReset.getHours()).toBe(0);
    expect(guestReset.getMinutes()).toBe(0);
  });

  it("负数配额表示不限次数", () => {
    insertScan();
    const quota = getQuota(handle.db, "user-1", -1);
    expect(quota.unlimited).toBe(true);
    expect(quota.remaining).toBe(-1);
    expect(() => assertQuota(handle.db, "user-1", -1)).not.toThrow();
  });
});

describe("guest quota", () => {
  it("按 IP 每天 3 次，超出后拒绝", () => {
    expect(getGuestQuota(handle.sqlite, "1.2.3.4", 3)).toMatchObject({
      used: 0,
      limit: 3,
      remaining: 3,
    });
    assertAndConsumeGuestQuota(handle.sqlite, "1.2.3.4", 3);
    assertAndConsumeGuestQuota(handle.sqlite, "1.2.3.4", 3);
    expect(getGuestQuota(handle.sqlite, "1.2.3.4", 3)).toMatchObject({
      used: 2,
      remaining: 1,
    });
    assertAndConsumeGuestQuota(handle.sqlite, "1.2.3.4", 3);
    expect(() => assertAndConsumeGuestQuota(handle.sqlite, "1.2.3.4", 3)).toThrow(AppError);
    expect(getGuestQuota(handle.sqlite, "1.2.3.4", 3).remaining).toBe(0);
    // 其他 IP 不受影响
    expect(getGuestQuota(handle.sqlite, "5.6.7.8", 3).used).toBe(0);
  });
});

describe("rate limit", () => {
  it("固定窗口内超过限制则拒绝", () => {
    expect(checkRateLimit(handle.sqlite, "k", 2, 60_000).allowed).toBe(true);
    expect(checkRateLimit(handle.sqlite, "k", 2, 60_000).allowed).toBe(true);
    const denied = checkRateLimit(handle.sqlite, "k", 2, 60_000);
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfter).toBeGreaterThan(0);
  });

  it("不同 key 互不影响", () => {
    expect(checkRateLimit(handle.sqlite, "a", 1, 60_000).allowed).toBe(true);
    expect(checkRateLimit(handle.sqlite, "b", 1, 60_000).allowed).toBe(true);
  });
});

describe("cleanup", () => {
  it("删除过期扫描并清空已完成扫描的文件内容", () => {
    const expiredId = insertScan({
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    });
    handle.db
      .insert(files)
      .values({
        id: randomUUID(),
        scanId: expiredId,
        path: "SKILL.md",
        sha256: "x",
        size: 1,
        ext: "md",
        content: "secret",
      })
      .run();

    const completedId = insertScan({ completedAt: new Date().toISOString() });
    handle.db
      .insert(files)
      .values({
        id: randomUUID(),
        scanId: completedId,
        path: "SKILL.md",
        sha256: "x",
        size: 1,
        ext: "md",
        content: "secret",
      })
      .run();

    runCleanup(handle.sqlite, pino({ level: "silent" }));

    const remaining = handle.db.select().from(scans).all();
    expect(remaining.map((row) => row.id)).toEqual([completedId]);
    const remainingFiles = handle.db.select().from(files).all();
    expect(remainingFiles).toHaveLength(1);
    expect(remainingFiles[0]?.content).toBeNull();
  });

  it("清理 3 天前的游客数据，保留登录用户与近期游客", () => {
    const old = new Date(Date.now() - 4 * 24 * 60 * 60 * 1000).toISOString();
    const recent = new Date().toISOString();
    const conversationId = randomUUID();
    handle.db
      .insert(conversations)
      .values({
        id: conversationId,
        userId: "guest:ttl-test",
        title: "旧游客会话",
        createdAt: old,
        updatedAt: old,
      })
      .run();
    const guestScanId = insertScan({
      userId: "guest:ttl-test",
      conversationId,
      createdAt: old,
      completedAt: old,
    });
    handle.db
      .insert(messages)
      .values({
        id: randomUUID(),
        conversationId,
        role: "user",
        content: "旧游客内容",
        scanId: guestScanId,
        createdAt: old,
      })
      .run();
    handle.db
      .insert(files)
      .values({
        id: randomUUID(),
        scanId: guestScanId,
        path: "SKILL.md",
        sha256: "x",
        size: 1,
        ext: "md",
        content: "secret",
      })
      .run();

    const userOldId = insertScan({ createdAt: old });
    const recentGuestId = insertScan({ userId: "guest:ttl-test", createdAt: recent });

    runCleanup(handle.sqlite, pino({ level: "silent" }));

    const remaining = handle.db.select().from(scans).all().map((row) => row.id);
    expect(remaining).toContain(userOldId);
    expect(remaining).toContain(recentGuestId);
    expect(remaining).not.toContain(guestScanId);
    expect(handle.db.select().from(conversations).all().map((row) => row.id)).not.toContain(
      conversationId,
    );
    expect(handle.db.select().from(messages).all()).toHaveLength(0);
    expect(handle.db.select().from(files).all()).toHaveLength(0);
  });
});
