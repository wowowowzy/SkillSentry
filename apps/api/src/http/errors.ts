import { AppError } from "@skillsecurity/shared";
import type { FastifyInstance } from "fastify";
import { ZodError } from "zod";
import type { SessionUser } from "../auth.js";

export function registerErrorHandler(app: FastifyInstance): void {
  app.setErrorHandler((error, request, reply) => {
    if (error instanceof AppError) {
      if (error.retryAfter !== undefined) reply.header("retry-after", error.retryAfter);
      reply.status(error.status).send(error.toBody());
      return;
    }
    if (error instanceof ZodError) {
      reply.status(400).send({
        error: {
          code: "INVALID_INPUT",
          message: error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
        },
      });
      return;
    }
    const statusCode = (error as { statusCode?: number }).statusCode;
    if (statusCode === 413) {
      reply.status(413).send({ error: { code: "TOO_LARGE", message: "上传内容超过限制" } });
      return;
    }
    request.log.error({ err: error }, "unhandled error");
    reply.status(500).send({ error: { code: "INTERNAL", message: "服务器内部错误" } });
  });
}

export function requireUser(user: SessionUser | null): SessionUser {
  if (!user) throw new AppError("UNAUTHENTICATED", "请先登录");
  return user;
}

export function requireAdmin(user: SessionUser | null): SessionUser {
  const current = requireUser(user);
  if (current.role !== "admin") throw new AppError("FORBIDDEN", "需要管理员权限");
  return current;
}
