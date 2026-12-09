import { and, eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, ReportSchema } from "@skillsecurity/shared";
import type { AppDeps } from "../context.js";
import { scans } from "../db/schema.js";

export function registerPublicRoutes(app: FastifyInstance, deps: AppDeps): void {
  app.get("/api/public/reports/:slug", async (request, reply) => {
    const { slug } = z.object({ slug: z.string().min(1).max(64) }).parse(request.params);
    const row = deps.db
      .select()
      .from(scans)
      .where(and(eq(scans.publicSlug, slug), eq(scans.isPublic, true)))
      .get();
    if (!row) throw new AppError("NOT_FOUND", "报告不存在");
    if (row.expiresAt && new Date(row.expiresAt).getTime() < Date.now()) {
      throw new AppError("NOT_FOUND", "报告已过期");
    }
    if (!row.reportJson) throw new AppError("NOT_FOUND", "报告不存在");
    let json: unknown;
    try {
      json = JSON.parse(row.reportJson);
    } catch {
      throw new AppError("INTERNAL", "报告数据损坏");
    }
    const parsed = ReportSchema.safeParse(json);
    if (!parsed.success) throw new AppError("INTERNAL", "报告未通过 schema 校验");
    reply.header("cache-control", "no-store");
    return parsed.data;
  });
}
