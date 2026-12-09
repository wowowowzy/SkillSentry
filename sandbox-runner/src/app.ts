import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import pino, { type Logger } from "pino";
import {
  SandboxRunRequestSchema,
  SandboxRunResultSchema,
  type SandboxRunResult,
} from "@skillsecurity/shared";
import { createBackend, type SandboxBackend } from "./backend.js";
import type { SandboxRunnerConfig } from "./config.js";
import { signPayload, verifySignature, verifyTimestamp } from "./hmac.js";

declare module "fastify" {
  interface FastifyRequest {
    rawBody?: string;
  }
}

export function createRunnerLogger(nodeEnv: string): Logger {
  return pino({
    level: process.env.LOG_LEVEL ?? (nodeEnv === "production" ? "info" : "debug"),
    redact: {
      paths: ["req.headers['x-ss-signature']", "req.headers.authorization", "*.secret"],
      censor: "[REDACTED]",
    },
    ...(nodeEnv !== "production"
      ? { transport: { target: "pino-pretty", options: { colorize: true, translateTime: "SYS:HH:MM:ss" } } }
      : {}),
  });
}

function getHeader(request: FastifyRequest, name: string): string {
  const value = request.headers[name];
  if (Array.isArray(value)) return value[0] ?? "";
  return typeof value === "string" ? value : "";
}

export function buildRunnerApp(
  config: SandboxRunnerConfig,
  backend: SandboxBackend = createBackend(config),
  logger: Logger = createRunnerLogger(config.nodeEnv),
): FastifyInstance {
  const app = Fastify({
    logger: logger as unknown as FastifyInstance["log"],
    bodyLimit: config.maxBodyBytes,
    disableRequestLogging: config.nodeEnv === "test",
  });

  app.addContentTypeParser(
    "application/json",
    { parseAs: "string" },
    (request, body, done) => {
      const raw = typeof body === "string" ? body : body.toString("utf8");
      request.rawBody = raw;
      try {
        done(null, JSON.parse(raw));
      } catch (error) {
        done(error as Error);
      }
    },
  );

  app.get("/health", async () => ({
    ok: true,
    service: "skillsecurity-sandbox-runner",
    version: "0.1.0",
    backend: config.backend,
    isolationLevel: config.backend === "runsc" ? "L2" : "none",
    time: new Date().toISOString(),
  }));

  app.post("/run", async (request, reply) => {
    const timestamp = getHeader(request, "x-ss-timestamp");
    const signature = getHeader(request, "x-ss-signature");
    const rawBody = request.rawBody ?? "";

    if (!timestamp || !signature) {
      reply.status(401).send({ error: { code: "UNAUTHENTICATED", message: "缺少签名头" } });
      return;
    }
    if (!verifyTimestamp(timestamp, config.clockSkewSeconds)) {
      reply.status(401).send({ error: { code: "UNAUTHENTICATED", message: "时间戳过期或非法" } });
      return;
    }
    if (!verifySignature(config.secret, timestamp, rawBody, signature)) {
      reply.status(401).send({ error: { code: "FORBIDDEN", message: "签名校验失败" } });
      return;
    }

    let requestBody: unknown;
    try {
      requestBody = JSON.parse(rawBody);
    } catch {
      reply.status(400).send({ error: { code: "INVALID_INPUT", message: "请求体不是合法 JSON" } });
      return;
    }

    const parsed = SandboxRunRequestSchema.safeParse(requestBody);
    if (!parsed.success) {
      reply.status(400).send({
        error: {
          code: "INVALID_INPUT",
          message: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
        },
      });
      return;
    }

    const rawResult = await backend.run(parsed.data);
    const resultCheck = SandboxRunResultSchema.safeParse(rawResult);
    const result: SandboxRunResult = resultCheck.success
      ? resultCheck.data
      : {
          status: "failed",
          isolationLevel: parsed.data.isolationLevel,
          durationMs: 0,
          exitCode: null,
          stdout: "",
          stderr: "",
          fileEvents: [],
          netEvents: [],
          honeytokenHits: [],
          error: "沙箱结果未通过 schema 校验",
        };

    const body = JSON.stringify(result);
    // 响应使用与请求相同的时间戳签名，客户端据此校验。
    const responseSignature = signPayload(config.secret, timestamp, body);
    reply
      .status(200)
      .header("content-type", "application/json; charset=utf-8")
      .header("x-ss-signature", responseSignature)
      .send(body);
  });

  app.setErrorHandler((error, request, reply) => {
    request.log.warn({ err: error }, "sandbox runner error");
    const status = (error as { statusCode?: number }).statusCode ?? 500;
    reply
      .status(status >= 400 && status < 600 ? status : 500)
      .send({ error: { code: "INTERNAL", message: "沙箱运行器内部错误" } });
  });

  app.setNotFoundHandler((_request, reply) => {
    reply.status(404).send({ error: { code: "NOT_FOUND", message: "资源不存在" } });
  });

  return app;
}
