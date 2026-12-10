import { randomBytes, randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { getRulesVersion } from "@skillsecurity/core";
import {
  AppError,
  LIMITS,
  ReportSchema,
  STAGE_LABELS,
  type PipelineStage,
  type Report,
} from "@skillsecurity/shared";
import { narrate } from "@skillsecurity/llm";
import type { AppDeps } from "../context.js";
import {
  conversations,
  files as filesTable,
  findings as findingsTable,
  jobs,
  messages,
  sandboxRuns,
  scans,
} from "../db/schema.js";
import { requireUser } from "../http/errors.js";
import {
  assertGitUrl,
  ingestSingleFile,
  ingestText,
  ingestZip,
  isScriptPath,
  type IngestResult,
} from "../ingest/index.js";
import { resolveInstallText, resolveSkillHubText } from "../ingest/skillhub.js";
import { enqueueScan } from "../pipeline/queue.js";
import { checkRateLimit } from "../services/rate-limit.js";
import { assertAndConsumeGuestQuota, assertQuota } from "../services/quota.js";

const ParamsSchema = z.object({ id: z.string().min(1).max(64) });

const JsonMessageSchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("text"), text: z.string().min(1) }).strict(),
  z.object({ type: z.literal("skillhub"), text: z.string().min(1) }).strict(),
  z.object({ type: z.literal("git"), gitUrl: z.string().url() }).strict(),
]);

function conversationOf(deps: AppDeps, id: string, userId: string) {
  const row = deps.db.select().from(conversations).where(eq(conversations.id, id)).get();
  if (!row || row.userId !== userId) throw new AppError("NOT_FOUND", "会话不存在");
  return row;
}

function scanOf(deps: AppDeps, id: string, userId: string) {
  const row = deps.db.select().from(scans).where(eq(scans.id, id)).get();
  if (!row || row.userId !== userId) throw new AppError("NOT_FOUND", "扫描不存在");
  return row;
}

function parseReport(row: { reportJson: string | null }): Report {
  if (!row.reportJson) throw new AppError("UNPROCESSABLE", "报告尚未生成");
  let json: unknown;
  try {
    json = JSON.parse(row.reportJson);
  } catch {
    throw new AppError("INTERNAL", "报告数据损坏");
  }
  const parsed = ReportSchema.safeParse(json);
  if (!parsed.success) throw new AppError("INTERNAL", "报告未通过 schema 校验");
  return parsed.data;
}

function summaryOf(row: typeof scans.$inferSelect) {
  let headline: string | null = null;
  if (row.reportJson) {
    try {
      const report = ReportSchema.safeParse(JSON.parse(row.reportJson));
      if (report.success) headline = report.data.summary.headline;
    } catch {
      headline = null;
    }
  }
  return {
    id: row.id,
    conversationId: row.conversationId,
    status: row.status,
    stage: row.stage,
    sourceType: row.sourceType,
    sourceRef: row.sourceRef,
    riskScore: row.riskScore,
    riskLevel: row.riskLevel,
    isPublic: row.isPublic,
    publicSlug: row.publicSlug,
    error: row.error,
    headline,
    createdAt: row.createdAt,
    completedAt: row.completedAt,
  };
}

function sanitizeSourceRef(value: string | null): string | null {
  if (!value) return null;
  return value.slice(0, 2048);
}

export function registerScanRoutes(app: FastifyInstance, deps: AppDeps): void {
  app.post("/api/conversations/:id/messages", async (request, reply) => {
    const user = requireUser(request.user);
    const { id } = ParamsSchema.parse(request.params);
    const conversation = conversationOf(deps, id, user.id);

    const rate = checkRateLimit(
      deps.sqlite,
      `scan:${request.ip}`,
      LIMITS.RATE_LIMIT_PER_HOUR,
      60 * 60 * 1000,
    );
    if (!rate.allowed) {
      throw new AppError("RATE_LIMITED", "请求过于频繁，请稍后再试", rate.retryAfter);
    }
    if (!request.isGuest) {
      assertQuota(deps.db, user.id, user.quotaDaily);
    }

    let ingest: IngestResult;
    let messageContent: string;
    let note = "";

    if (request.isMultipart()) {
      const upload = await request.file();
      if (!upload) throw new AppError("INVALID_INPUT", "缺少上传文件");
      const buffer = await upload.toBuffer();
      const filename = (upload.filename ?? "upload").slice(0, 200);
      const noteField = upload.fields["note"];
      note =
        noteField && !Array.isArray(noteField)
          ? String((noteField as { value?: unknown }).value ?? "").slice(0, 1000)
          : "";
      ingest = /\.zip$/i.test(filename)
        ? await ingestZip(filename, buffer)
        : ingestSingleFile(filename, buffer);
      messageContent = note ? `上传：${filename}\n${note}` : `上传：${filename}`;
    } else {
      const body = JsonMessageSchema.parse(request.body);
      if (body.type === "text") {
        ingest = (await resolveInstallText(body.text)) ?? ingestText(body.text);
        messageContent = body.text.slice(0, 2000);
      } else if (body.type === "skillhub") {
        const resolved = await resolveSkillHubText(body.text);
        if (!resolved) {
          throw new AppError(
            "UNPROCESSABLE",
            "目前仅支持 SkillHub 安装提示词，请使用：请根据 https://skillhub.cn/install/skillhub.md，安装 @scope/name。",
          );
        }
        ingest = resolved;
        messageContent = body.text.slice(0, 2000);
      } else {
        const gitUrl = assertGitUrl(body.gitUrl);
        ingest = {
          type: "git",
          ref: gitUrl.toString(),
          files: [],
          contentHash: `pending:${randomUUID()}`,
        };
        messageContent = `Git 仓库：${body.gitUrl}`;
      }
    }

    const totalBytes = ingest.files.reduce((sum, file) => sum + file.size, 0);
    if (ingest.files.length > LIMITS.ZIP_MAX_FILES) {
      throw new AppError("TOO_LARGE", `文件数超过 ${LIMITS.ZIP_MAX_FILES} 限制`);
    }
    if (totalBytes > LIMITS.ZIP_UNCOMPRESSED_MAX_BYTES) {
      throw new AppError("TOO_LARGE", "扫描内容总体积超过 50 MB 限制");
    }

    // 访客额度按 IP 扣减；放在摄入与大小校验之后，失败请求不消耗次数。
    if (request.isGuest) {
      assertAndConsumeGuestQuota(deps.sqlite, request.ip, LIMITS.GUEST_QUOTA_DAILY);
    }

    const scanId = randomUUID();
    const messageId = randomUUID();
    const now = new Date().toISOString();

    deps.db.transaction((tx) => {
      tx.insert(scans)
        .values({
          id: scanId,
          conversationId: id,
          userId: user.id,
          status: "queued",
          stage: "ingest_source",
          sourceType: ingest.type,
          sourceRef: sanitizeSourceRef(ingest.ref),
          contentHash: ingest.contentHash,
          rulesVersion: getRulesVersion(),
          model: deps.llmConfig?.model ?? null,
          createdAt: now,
        })
        .run();

      if (ingest.files.length > 0) {
        tx.insert(filesTable)
          .values(
            ingest.files.map((file) => ({
              id: randomUUID(),
              scanId,
              path: file.path.slice(0, 1024),
              sha256: file.sha256,
              size: file.size,
              ext: file.ext,
              hasScript: isScriptPath(file.path),
              content: file.content,
            })),
          )
          .run();
      }

      tx.insert(messages)
        .values({
          id: messageId,
          conversationId: id,
          role: "user",
          content: messageContent,
          scanId,
          createdAt: now,
        })
        .run();

      const title =
        conversation.title === "新会话"
          ? (ingest.ref ?? messageContent).slice(0, 60)
          : conversation.title;
      tx.update(conversations)
        .set({ title, updatedAt: now })
        .where(eq(conversations.id, id))
        .run();
    });

    enqueueScan(deps.sqlite, scanId);
    reply.status(202);
    return { messageId, scanId };
  });

  app.get("/api/scans/:id", async (request) => {
    const user = requireUser(request.user);
    const { id } = ParamsSchema.parse(request.params);
    return summaryOf(scanOf(deps, id, user.id));
  });

  app.get("/api/scans/:id/report", async (request) => {
    const user = requireUser(request.user);
    const { id } = ParamsSchema.parse(request.params);
    const row = scanOf(deps, id, user.id);
    if (row.status === "failed" && !row.reportJson) {
      throw new AppError("UNPROCESSABLE", row.error ?? "扫描失败");
    }
    return parseReport(row);
  });

  app.get("/api/scans/:id/stream", async (request, reply) => {
    const user = requireUser(request.user);
    const { id } = ParamsSchema.parse(request.params);
    const row = scanOf(deps, id, user.id);

    reply.hijack();
    const raw = reply.raw;
    raw.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
    });

    const send = (type: string, data: Record<string, unknown>) => {
      raw.write(`event: ${type}\ndata: ${JSON.stringify(data)}\n\n`);
    };

    let closed = false;
    let unsubscribe: (() => void) | null = null;
    let heartbeat: ReturnType<typeof setInterval> | null = null;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      if (heartbeat) clearInterval(heartbeat);
      unsubscribe?.();
    };

    unsubscribe = deps.events.subscribe(id, (event) => {
      if (closed) return;
      send(event.type, event.data);
      if (event.type === "done") {
        cleanup();
        raw.end();
      }
    });
    heartbeat = setInterval(() => {
      if (!closed) raw.write(": ping\n\n");
    }, 15_000);
    request.raw.on("close", cleanup);

    send("status", {
      stage: row.stage,
      text: STAGE_LABELS[row.stage as PipelineStage] ?? "扫描中",
    });

    const fresh = deps.db.select().from(scans).where(eq(scans.id, id)).get();
    if (fresh && ["succeeded", "partial", "failed"].includes(fresh.status)) {
      if (fresh.reportJson) {
        try {
          const report = ReportSchema.safeParse(JSON.parse(fresh.reportJson));
          if (report.success) {
            send("report", {
              slug: report.data.slug,
              score: report.data.score,
              level: report.data.level,
              status: report.data.status,
            });
          }
        } catch {
          send("error", { code: "INTERNAL", message: "报告数据损坏" });
        }
      } else if (fresh.status === "failed") {
        send("error", { code: "INTERNAL", message: fresh.error ?? "扫描失败" });
      }
      send("done", {});
      cleanup();
      raw.end();
    }
  });

  app.post("/api/scans/:id/publish", async (request) => {
    const user = requireUser(request.user);
    const { id } = ParamsSchema.parse(request.params);
    const row = scanOf(deps, id, user.id);
    const body = z
      .object({
        isPublic: z.boolean(),
        expiresInDays: z.number().int().min(1).max(365).nullable().optional(),
      })
      .strict()
      .parse(request.body);

    if (!body.isPublic) {
      deps.db
        .update(scans)
        .set({ isPublic: false, publicSlug: null, expiresAt: null })
        .where(eq(scans.id, id))
        .run();
      return { slug: null };
    }

    const report = parseReport(row);
    let slug = row.publicSlug;
    if (!slug) {
      for (let attempt = 0; attempt < 5; attempt += 1) {
        const candidate = randomBytes(6).toString("base64url").replace(/[-_]/g, "").slice(0, 8);
        const existing = deps.db
          .select({ id: scans.id })
          .from(scans)
          .where(eq(scans.publicSlug, candidate))
          .get();
        if (!existing) {
          slug = candidate;
          break;
        }
      }
    }
    if (!slug) throw new AppError("INTERNAL", "无法生成分享链接");

    const expiresAt =
      body.expiresInDays == null
        ? null
        : new Date(Date.now() + body.expiresInDays * 24 * 60 * 60 * 1000).toISOString();

    const updatedReport = ReportSchema.parse({ ...report, slug });
    deps.db
      .update(scans)
      .set({
        isPublic: true,
        publicSlug: slug,
        expiresAt,
        reportJson: JSON.stringify(updatedReport),
      })
      .where(eq(scans.id, id))
      .run();

    return { slug, url: `${deps.config.webOrigin}${deps.config.appBasePath}/r/${slug}` };
  });

  app.delete("/api/scans/:id", async (request) => {
    const user = requireUser(request.user);
    const { id } = ParamsSchema.parse(request.params);
    scanOf(deps, id, user.id);
    deps.db.transaction((tx) => {
      tx.delete(findingsTable).where(eq(findingsTable.scanId, id)).run();
      tx.delete(sandboxRuns).where(eq(sandboxRuns.scanId, id)).run();
      tx.delete(filesTable).where(eq(filesTable.scanId, id)).run();
      tx.delete(jobs).where(eq(jobs.refId, id)).run();
      tx.update(messages).set({ scanId: null }).where(eq(messages.scanId, id)).run();
      tx.delete(scans).where(eq(scans.id, id)).run();
    });
    return { ok: true };
  });

  app.post("/api/scans/:id/explain", async (request) => {
    const user = requireUser(request.user);
    const { id } = ParamsSchema.parse(request.params);
    const row = scanOf(deps, id, user.id);
    const body = z.object({ question: z.string().trim().min(1).max(2000) }).strict().parse(request.body);
    const report = parseReport(row);

    // 解释器会调用 LLM，必须有独立限流：按 IP 每小时、按报告每天各设上限。
    const ipRate = checkRateLimit(
      deps.sqlite,
      `explain:${request.ip}`,
      LIMITS.EXPLAIN_PER_HOUR,
      60 * 60 * 1000,
    );
    if (!ipRate.allowed) {
      throw new AppError("RATE_LIMITED", "解释请求过于频繁，请稍后再试", ipRate.retryAfter);
    }
    const reportRate = checkRateLimit(
      deps.sqlite,
      `explain-report:${id}`,
      LIMITS.EXPLAIN_PER_REPORT_DAILY,
      24 * 60 * 60 * 1000,
    );
    if (!reportRate.allowed) {
      throw new AppError(
        "RATE_LIMITED",
        "该报告的解释次数已达上限，请新开一次扫描",
        reportRate.retryAfter,
      );
    }

    const hasInjection =
      report.findings.some((finding) => finding.category === "prompt-injection") ||
      (report.coverage.notes ?? "").includes("注入");
    if (hasInjection) {
      throw new AppError("FORBIDDEN", "报告包含提示注入特征，已禁用解释器");
    }
    if (!deps.llmConfig) {
      throw new AppError("UNPROCESSABLE", "未配置 LLM，无法生成解释");
    }
    const result = await narrate(deps.llmConfig, report, body.question);
    return { answer: result.text, digest: result.outputDigest };
  });
}
