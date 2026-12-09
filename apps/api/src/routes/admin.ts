import { randomUUID } from "node:crypto";
import { desc, eq, lt, and } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { AppDeps } from "../context.js";
import { adminReviews, scans, users } from "../db/schema.js";
import { requireAdmin } from "../http/errors.js";

export function registerAdminRoutes(app: FastifyInstance, deps: AppDeps): void {
  app.get("/api/admin/reports", async (request) => {
    requireAdmin(request.user);
    const query = z
      .object({
        cursor: z.string().datetime().optional(),
        limit: z.coerce.number().int().min(1).max(100).default(20),
        status: z.enum(["queued", "running", "succeeded", "partial", "failed"]).optional(),
      })
      .parse(request.query);

    const conditions = [
      ...(query.cursor ? [lt(scans.createdAt, query.cursor)] : []),
      ...(query.status ? [eq(scans.status, query.status)] : []),
    ];

    const rows = deps.db
      .select({
        id: scans.id,
        userId: scans.userId,
        email: users.email,
        status: scans.status,
        sourceType: scans.sourceType,
        sourceRef: scans.sourceRef,
        riskScore: scans.riskScore,
        riskLevel: scans.riskLevel,
        isPublic: scans.isPublic,
        createdAt: scans.createdAt,
        completedAt: scans.completedAt,
      })
      .from(scans)
      .leftJoin(users, eq(scans.userId, users.id))
      .where(conditions.length > 0 ? and(...conditions) : undefined)
      .orderBy(desc(scans.createdAt))
      .limit(query.limit + 1)
      .all();

    const hasMore = rows.length > query.limit;
    const pageRows = hasMore ? rows.slice(0, query.limit) : rows;
    return {
      items: pageRows,
      nextCursor: hasMore ? pageRows[pageRows.length - 1]?.createdAt ?? null : null,
    };
  });

  app.post("/api/admin/scans/:id/review", async (request, reply) => {
    const admin = requireAdmin(request.user);
    const { id } = z.object({ id: z.string().min(1).max(64) }).parse(request.params);
    const body = z
      .object({
        decision: z.enum(["approve", "reject", "needs_changes"]),
        note: z.string().max(2000).optional(),
      })
      .strict()
      .parse(request.body);

    const scan = deps.db.select({ id: scans.id }).from(scans).where(eq(scans.id, id)).get();
    if (!scan) {
      reply.status(404);
      return { error: { code: "NOT_FOUND", message: "扫描不存在" } };
    }

    const reviewId = randomUUID();
    deps.db
      .insert(adminReviews)
      .values({
        id: reviewId,
        scanId: id,
        reviewer: admin.id,
        decision: body.decision,
        note: body.note ?? null,
        createdAt: new Date().toISOString(),
      })
      .run();
    reply.status(201);
    return { id: reviewId };
  });

  app.get("/api/admin/stats", async (request) => {
    requireAdmin(request.user);
    const byStatus = deps.sqlite
      .prepare("SELECT status, COUNT(*) AS count FROM scans GROUP BY status")
      .all() as { status: string; count: number }[];
    const byLevel = deps.sqlite
      .prepare(
        "SELECT risk_level AS level, COUNT(*) AS count FROM scans WHERE risk_level IS NOT NULL GROUP BY risk_level",
      )
      .all() as { level: string; count: number }[];
    const bySeverity = deps.sqlite
      .prepare("SELECT severity, COUNT(*) AS count FROM findings GROUP BY severity")
      .all() as { severity: string; count: number }[];
    const last7Days = deps.sqlite
      .prepare("SELECT COUNT(*) AS count FROM scans WHERE created_at >= ?")
      .get(new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString()) as { count: number };

    return {
      byStatus,
      byLevel,
      bySeverity,
      last7Days: last7Days.count,
      total: byStatus.reduce((sum, row) => sum + row.count, 0),
    };
  });
}
