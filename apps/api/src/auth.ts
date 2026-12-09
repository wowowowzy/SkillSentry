import type Database from "better-sqlite3";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { betterAuth } from "better-auth";
import { fromNodeHeaders } from "better-auth/node";
import { eq } from "drizzle-orm";
import type { FastifyInstance, FastifyRequest } from "fastify";
import { LIMITS } from "@skillsecurity/shared";
import type { AppConfig } from "./config.js";
import type { AppDb } from "./db/client.js";
import { users } from "./db/schema.js";

export type SessionUser = {
  id: string;
  name: string;
  email: string;
  role: "user" | "admin";
  plan: string;
  quotaDaily: number;
};

export type AuthHandle = ReturnType<typeof createAuth>;

// 允许同一 WEB_ORIGIN 的 localhost / 127.0.0.1 两种写法，避免本地用 IP 打开时
// OAuth 的 state cookie 与回调域名不一致。
export function trustedOrigins(config: AppConfig): string[] {
  const origins = new Set<string>([config.webOrigin]);
  try {
    const url = new URL(config.webOrigin);
    if (url.hostname === "localhost" || url.hostname === "127.0.0.1") {
      for (const hostname of ["localhost", "127.0.0.1"]) {
        const clone = new URL(url.href);
        clone.hostname = hostname;
        origins.add(clone.origin);
      }
    }
  } catch {
    // 非法 WEB_ORIGIN 交给 better-auth 报错，这里不额外抛异常。
  }
  return [...origins];
}

declare module "fastify" {
  interface FastifyRequest {
    user: SessionUser | null;
    isGuest: boolean;
  }
}

export const GUEST_COOKIE = "skillsecurity_guest";
const GUEST_ID_PATTERN = /^[a-f0-9]{32}$/;

function guestSignature(id: string, secret: string): string {
  return createHmac("sha256", secret).update(`guest:${id}`).digest("base64url");
}

/** 访客 ID 用 HMAC 签名，防止伪造他人身份读取会话。 */
export function signGuestId(id: string, secret: string): string {
  return `${id}.${guestSignature(id, secret)}`;
}

export function verifyGuestId(value: string, secret: string): string | null {
  const separator = value.lastIndexOf(".");
  if (separator <= 0) return null;
  const id = value.slice(0, separator);
  const provided = Buffer.from(value.slice(separator + 1));
  if (!GUEST_ID_PATTERN.test(id)) return null;
  const expected = Buffer.from(guestSignature(id, secret));
  if (provided.length !== expected.length) return null;
  return timingSafeEqual(provided, expected) ? id : null;
}

export function createAuth(config: AppConfig, sqlite: Database.Database) {
  if (!config.github) return null;
  return betterAuth({
      database: sqlite,
      baseURL: config.webOrigin,
      basePath: `${config.appBasePath}/api/auth`,
      secret: config.authSecret,
      trustedOrigins: trustedOrigins(config),
      socialProviders: {
        github: {
          clientId: config.github.clientId,
          clientSecret: config.github.clientSecret,
        },
      },
      session: {
        expiresIn: 60 * 60 * 24 * 7,
        updateAge: 60 * 60 * 24,
        cookieCache: { enabled: true, maxAge: 5 * 60 },
      },
      advanced: {
        cookiePrefix: "skillsecurity",
        useSecureCookies: config.nodeEnv === "production",
      },
    });
}

function ensureUser(
  db: AppDb,
  user: { id: string; name: string; email: string; role?: string },
): SessionUser {
  db.insert(users)
    .values({
      id: user.id,
      provider: "github",
      providerId: user.id,
      name: user.name,
      email: user.email,
      role: user.role ?? "user",
      plan: "free",
      quotaDaily: LIMITS.DAILY_QUOTA_FREE,
      createdAt: new Date().toISOString(),
    })
    .onConflictDoNothing()
    .run();

  const row = db.select().from(users).where(eq(users.id, user.id)).get();
  return {
    id: user.id,
    name: row?.name ?? user.name,
    email: row?.email ?? user.email,
    role: row?.role === "admin" ? "admin" : "user",
    plan: row?.plan ?? "free",
    quotaDaily: row?.quotaDaily ?? LIMITS.DAILY_QUOTA_FREE,
  };
}

export function registerAuth(
  app: FastifyInstance,
  deps: { config: AppConfig; db: AppDb; auth: AuthHandle; testUser?: SessionUser | null },
): void {
  const { config, db, auth } = deps;

  app.decorateRequest("user", null);
  app.decorateRequest("isGuest", false);

  if (auth) {
    app.route({
      method: ["GET", "POST"],
      url: `${config.appBasePath}/api/auth/*`,
      handler: async (request, reply) => {
        // Fastify 已经解析过请求体，不能再把原始流交给 better-auth（流已被消费）。
        // 这里重新构造标准 Request，把解析后的 body 原样传回去。
        const url = new URL(request.url, `http://${request.headers.host ?? "localhost"}`);
        const headers = fromNodeHeaders(request.headers);
        headers.delete("content-length");
        headers.delete("transfer-encoding");

        const rawBody = request.body;
        const body =
          rawBody === undefined || rawBody === null
            ? undefined
            : typeof rawBody === "string"
              ? rawBody
              : JSON.stringify(rawBody);

        const response = await auth.handler(
          new Request(url, {
            method: request.method,
            headers,
            ...(body === undefined ? {} : { body }),
          }),
        );

        reply.status(response.status);
        const setCookies =
          typeof response.headers.getSetCookie === "function"
            ? response.headers.getSetCookie()
            : [];
        response.headers.forEach((value, key) => {
          if (key.toLowerCase() === "set-cookie") return;
          reply.header(key, value);
        });
        if (setCookies.length > 0) reply.header("set-cookie", setCookies);

        const text = await response.text();
        return reply.send(text.length > 0 ? text : null);
      },
    });
  }

  app.addHook("onRequest", async (request: FastifyRequest, reply) => {
    if (!request.url.startsWith("/api/")) return;
    // 健康检查、公开报告与登录回调不需要身份，也不给匿名浏览者种 cookie。
    if (
      request.url.startsWith("/api/health") ||
      request.url.startsWith("/api/public") ||
      request.url.startsWith("/api/auth/")
    ) {
      return;
    }

    // 仅测试可注入固定用户；生产配置不会设置 testUser，且 nodeEnv 必须为 test。
    if (config.nodeEnv === "test" && deps.testUser) {
      request.user = ensureUser(db, {
        id: deps.testUser.id,
        name: deps.testUser.name,
        email: deps.testUser.email,
        role: deps.testUser.role,
      });
      return;
    }

    if (auth) {
      try {
        const session = await auth.api.getSession({
          headers: fromNodeHeaders(request.headers),
        });
        if (session?.user) {
          request.user = ensureUser(db, {
            id: session.user.id,
            name: session.user.name,
            email: session.user.email,
          });
          return;
        }
      } catch {
        request.user = null;
      }
    }

    // 未登录：用签名 cookie 识别访客身份（会话隔离），每日额度按 IP 在配额层限制。
    const raw = request.cookies?.[GUEST_COOKIE];
    const existing = raw ? verifyGuestId(raw, config.authSecret) : null;
    const guestId = existing ?? randomBytes(16).toString("hex");
    if (!existing) {
      reply.setCookie(GUEST_COOKIE, signGuestId(guestId, config.authSecret), {
        path: "/",
        httpOnly: true,
        sameSite: "lax",
        secure: config.nodeEnv === "production",
        maxAge: LIMITS.GUEST_SESSION_DAYS * 24 * 60 * 60,
      });
    }
    request.isGuest = true;
    request.user = {
      id: `guest:${guestId}`,
      name: "游客",
      email: "",
      role: "user",
      plan: "guest",
      quotaDaily: LIMITS.GUEST_QUOTA_DAILY,
    };
  });
}
