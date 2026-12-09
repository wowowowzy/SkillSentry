import { randomUUID } from "node:crypto";
import { and, desc, eq, inArray, lt } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError } from "@skillsecurity/shared";
import type { AppDeps } from "../context.js";
import { conversations, findings, jobs, messages, sandboxRuns, scans, files } from "../db/schema.js";
import { requireUser } from "../http/errors.js";

const CreateSchema = z.object({ title: z.string().trim().min(1).max(120).optional() }).strict();

function conversationOf(deps: AppDeps, id: string, userId: string) {
  const row = deps.db.select().from(conversations).where(eq(conversations.id, id)).get();
  if (!row || row.userId !== userId) throw new AppError("NOT_FOUND", "会话不存在");
  return row;
}

export function registerConversationRoutes(app: FastifyInstance, deps: AppDeps): void {
  app.post("/api/conversations", async (request, reply) => {
    const user = requireUser(request.user);
    const body = CreateSchema.parse(request.body ?? {});
    const id = randomUUID();
    const now = new Date().toISOString();
    deps.db
      .insert(conversations)
      .values({ id, userId: user.id, title: body.title ?? "新会话", createdAt: now, updatedAt: now })
      .run();
    reply.status(201);
    return { id, title: body.title ?? "新会话", createdAt: now };
  });

  app.get("/api/conversations", async (request) => {
    const user = requireUser(request.user);
    const query = z
      .object({
        cursor: z.string().datetime().optional(),
        limit: z.coerce.number().int().min(1).max(50).default(20),
      })
      .parse(request.query);
    const where = query.cursor
      ? and(eq(conversations.userId, user.id), lt(conversations.createdAt, query.cursor))
      : eq(conversations.userId, user.id);
    const rows = deps.db
      .select()
      .from(conversations)
      .where(where)
      .orderBy(desc(conversations.createdAt))
      .limit(query.limit + 1)
      .all();
    // 多取一条用于判断是否还有下一页，避免最后一条数据仍返回 nextCursor。
    const hasMore = rows.length > query.limit;
    const pageRows = hasMore ? rows.slice(0, query.limit) : rows;
    return {
      items: pageRows.map((row) => ({
        id: row.id,
        title: row.title,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
      })),
      nextCursor: hasMore ? pageRows[pageRows.length - 1]?.createdAt ?? null : null,
    };
  });

  app.get("/api/conversations/:id/messages", async (request) => {
    const user = requireUser(request.user);
    const { id } = z.object({ id: z.string().min(1) }).parse(request.params);
    conversationOf(deps, id, user.id);

    const rows = deps.db
      .select()
      .from(messages)
      .where(eq(messages.conversationId, id))
      .orderBy(messages.createdAt)
      .all();

    const scanIds = rows.map((row) => row.scanId).filter((value): value is string => Boolean(value));
    const scanRows =
      scanIds.length > 0
        ? deps.db.select().from(scans).where(inArray(scans.id, scanIds)).all()
        : [];
    const scanMap = new Map(scanRows.map((row) => [row.id, row]));

    return {
      items: rows.map((row) => {
        const scan = row.scanId ? scanMap.get(row.scanId) : undefined;
        return {
          id: row.id,
          role: row.role,
          content: row.content,
          createdAt: row.createdAt,
          scan: scan
            ? {
                id: scan.id,
                status: scan.status,
                stage: scan.stage,
                sourceType: scan.sourceType,
                sourceRef: scan.sourceRef,
                riskScore: scan.riskScore,
                riskLevel: scan.riskLevel,
                isPublic: scan.isPublic,
                publicSlug: scan.publicSlug,
                error: scan.error,
                createdAt: scan.createdAt,
                completedAt: scan.completedAt,
              }
            : null,
        };
      }),
    };
  });

  app.delete("/api/conversations/:id", async (request) => {
    const user = requireUser(request.user);
    const { id } = z.object({ id: z.string().min(1) }).parse(request.params);
    conversationOf(deps, id, user.id);

    const scanRows = deps.db.select({ id: scans.id }).from(scans).where(eq(scans.conversationId, id)).all();
    deps.db.transaction((tx) => {
      for (const scan of scanRows) {
        tx.delete(findings).where(eq(findings.scanId, scan.id)).run();
        tx.delete(sandboxRuns).where(eq(sandboxRuns.scanId, scan.id)).run();
        tx.delete(files).where(eq(files.scanId, scan.id)).run();
        tx.delete(jobs).where(eq(jobs.refId, scan.id)).run();
      }
      tx.delete(scans).where(eq(scans.conversationId, id)).run();
      tx.delete(messages).where(eq(messages.conversationId, id)).run();
      tx.delete(conversations).where(eq(conversations.id, id)).run();
    });
    return { ok: true };
  });
}
