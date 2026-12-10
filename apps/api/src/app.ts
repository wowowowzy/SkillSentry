import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import multipart from "@fastify/multipart";
import fastifyStatic from "@fastify/static";
import fs from "node:fs";
import path from "node:path";
import Fastify, { type FastifyBaseLogger, type FastifyInstance } from "fastify";
import { AppError, LIMITS } from "@skillsecurity/shared";
import { loadLlmConfig } from "@skillsecurity/llm";
import { loadGvisorSandboxConfig, loadSandboxConfig } from "@skillsecurity/sandbox-client";
import { createAuth, registerAuth, trustedOrigins, type SessionUser } from "./auth.js";
import type { AppConfig } from "./config.js";
import type { AppDeps } from "./context.js";
import { openDatabase } from "./db/client.js";
import { registerErrorHandler } from "./http/errors.js";
import { registerSecurityHeaders } from "./http/security-headers.js";
import { createLogger } from "./logger.js";
import { ScanEvents } from "./pipeline/events.js";
import { startWorker } from "./pipeline/queue.js";
import { createRunner } from "./pipeline/runner.js";
import { registerAdminRoutes } from "./routes/admin.js";
import { registerConversationRoutes } from "./routes/conversations.js";
import { registerHealthRoutes } from "./routes/health.js";
import { registerMeRoutes } from "./routes/me.js";
import { registerPublicRoutes } from "./routes/public.js";
import { registerScanRoutes } from "./routes/scans.js";
import { startCleanup } from "./services/cleanup.js";

export type BuildOptions = { startBackground?: boolean; testUser?: SessionUser | null };

export async function buildServer(
  config: AppConfig,
  options: BuildOptions = {},
): Promise<FastifyInstance> {
  const logger = createLogger(config.nodeEnv);
  const handle = openDatabase(config.databasePath);
  const events = new ScanEvents();

  const llmConfig = loadLlmConfig({
    LLM_PROVIDER: config.llm.provider,
    LLM_BASE_URL: config.llm.baseUrl,
    LLM_API_KEY: config.llm.apiKey,
    LLM_MODEL: config.llm.model,
    LLM_TIMEOUT_MS: config.llm.timeoutMs,
    LLM_MOCK: config.llm.mock,
  } as NodeJS.ProcessEnv);

  const sandboxConfig = loadSandboxConfig({
    SANDBOX_URL: config.sandbox.url,
    SANDBOX_SECRET: config.sandbox.secret,
    SANDBOX_TIMEOUT_MS: config.sandbox.timeoutMs,
  } as NodeJS.ProcessEnv);

  // 登录用户可走 gVisor 沙箱；未配置则回退到 dry-run。
  const sandboxGvisorConfig = loadGvisorSandboxConfig({
    SANDBOX_GVISOR_URL: config.sandboxGvisor.url,
    SANDBOX_GVISOR_SECRET: config.sandboxGvisor.secret,
    SANDBOX_GVISOR_TIMEOUT_MS: config.sandboxGvisor.timeoutMs,
    SANDBOX_SECRET: config.sandbox.secret,
    SANDBOX_TIMEOUT_MS: config.sandbox.timeoutMs,
  } as NodeJS.ProcessEnv);

  const deps: AppDeps = {
    config,
    db: handle.db,
    sqlite: handle.sqlite,
    events,
    llmConfig,
    sandboxConfig,
    sandboxGvisorConfig,
    logger,
  };

  const app = Fastify({
    logger: logger as unknown as FastifyBaseLogger,
    trustProxy: true,
    bodyLimit: 1024 * 1024,
    disableRequestLogging: config.nodeEnv === "test",
  });

  await app.register(cors, {
    origin: trustedOrigins(config),
    credentials: true,
    methods: ["GET", "POST", "DELETE", "OPTIONS"],
  });
  await app.register(cookie);
  await app.register(multipart, {
    limits: {
      fileSize: LIMITS.ZIP_MAX_BYTES,
      files: 1,
      fields: 5,
      parts: 10,
    },
  });

  registerErrorHandler(app);
  registerSecurityHeaders(app);
  const auth = createAuth(config, handle.sqlite);
  if (auth) {
    // better-auth 自带 user/session/account/verification 表，首次启动时创建。
    const context = await auth.$context;
    const runMigrations = (
      context as unknown as { runMigrations?: () => Promise<void> }
    ).runMigrations;
    if (runMigrations) await runMigrations();
  }
  registerAuth(app, { config, db: handle.db, auth, testUser: options.testUser });

  // CSRF 防护：带 cookie 的写请求必须来自受信任来源。
  // 无 Origin 的请求（CLI、服务端调用、测试）放行，浏览器跨站表单会携带 Origin。
  const allowedOrigins = new Set(trustedOrigins(config));
  app.addHook("onRequest", async (request) => {
    const method = request.method.toUpperCase();
    if (method === "GET" || method === "HEAD" || method === "OPTIONS") return;
    const url = request.raw.url ?? "";
    if (!url.startsWith("/api/") || url.startsWith("/api/auth/")) return;
    const origin = request.headers.origin;
    if (origin && !allowedOrigins.has(origin)) {
      throw new AppError("FORBIDDEN", "请求来源不被允许");
    }
  });

  registerHealthRoutes(app, deps);
  registerMeRoutes(app, deps);
  registerConversationRoutes(app, deps);
  registerScanRoutes(app, deps);
  registerPublicRoutes(app, deps);
  registerAdminRoutes(app, deps);

  // 生产同容器托管：API 直接提供 Vite 构建产物；开发环境仍由 Vite 负责。
  const webDistReady = Boolean(
    config.webDist && fs.existsSync(path.join(config.webDist, "index.html")),
  );
  if (webDistReady && config.webDist) {
    await app.register(fastifyStatic, {
      root: config.webDist,
      wildcard: true,
      index: ["index.html"],
    });
  }
  app.setNotFoundHandler((request, reply) => {
    if (webDistReady && request.method === "GET" && !request.url.startsWith("/api/")) {
      return reply.type("text/html; charset=utf-8").sendFile("index.html");
    }
    return reply.status(404).send({ error: { code: "NOT_FOUND", message: "资源不存在" } });
  });

  const runScan = createRunner({
    db: handle.db,
    config,
    llmConfig,
    sandboxConfig,
    sandboxGvisorConfig,
    events,
    logger,
  });

  const worker = options.startBackground === false ? null : startWorker(handle.sqlite, runScan, logger);
  const cleanup = options.startBackground === false ? null : startCleanup(handle.sqlite, logger);

  if (!llmConfig) logger.warn("未配置 LLM：语义审查将跳过，报告状态为 partial");
  if (!sandboxConfig) logger.warn("未配置沙箱：动态验证将跳过");
  if (sandboxConfig && !sandboxGvisorConfig) {
    logger.warn("未配置 gVisor 沙箱（SANDBOX_GVISOR_URL）：登录用户动态验证将回退到 dry-run");
  }

  app.addHook("onClose", async () => {
    worker?.stop();
    cleanup?.stop();
    handle.close();
  });

  return app;
}
