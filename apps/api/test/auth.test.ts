import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Database from "better-sqlite3";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildServer } from "../src/app.js";
import { signGuestId, verifyGuestId } from "../src/auth.js";
import type { AppConfig } from "../src/config.js";

let tempDir: string;
let app: FastifyInstance | null = null;

const config: AppConfig = {
  nodeEnv: "test",
  host: "127.0.0.1",
  port: 0,
  databasePath: "",
  webOrigin: "http://localhost:5173",
  webDist: null,
  appBasePath: "/skillsecurity",
  authSecret: "test-secret-0123456789abcdef",
  github: { clientId: "test-client-id", clientSecret: "test-client-secret" },
  baseUrl: "http://localhost:5173",
  llm: {},
  sandbox: {},
  sandboxGvisor: {},
  gitCloneProxy: null,
  gitAllowLoopbackHosts: [],
  gitAllowedHosts: ["github.com", "gitlab.com", "gitee.com", "bitbucket.org"],
};

beforeAll(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "skillsecurity-auth-test-"));
  config.databasePath = path.join(tempDir, "auth.db");
  app = await buildServer(config, { startBackground: false });
  await app.ready();
});

afterAll(async () => {
  await app?.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

describe("better-auth integration", () => {
  it("启动时创建 better-auth 所需的表", () => {
    const sqlite = new Database(config.databasePath, { readonly: true });
    try {
      const tables = new Set(
        sqlite
          .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
          .all()
          .map((row) => (row as { name: string }).name),
      );
      for (const table of ["user", "session", "account", "verification"]) {
        expect(tables.has(table)).toBe(true);
      }
      // 业务表也必须存在
      expect(tables.has("scans")).toBe(true);
      expect(tables.has("_migrations")).toBe(true);
    } finally {
      sqlite.close();
    }
  });

  it("未登录按访客身份访问并返回每日 3 次配额", async () => {
    const response = await app!.inject({ method: "GET", url: "/api/me" });
    expect(response.statusCode).toBe(200);
    const body = response.json<{ user: { plan: string; name: string }; quota: { limit: number } }>();
    expect(body.user.plan).toBe("guest");
    expect(body.user.name).toBe("游客");
    expect(body.quota.limit).toBe(3);
    expect(response.headers["set-cookie"]).toBeTruthy();
  });

  it("未登录访问管理接口返回 403", async () => {
    const response = await app!.inject({ method: "GET", url: "/api/admin/reports" });
    expect(response.statusCode).toBe(403);
    expect(response.json<{ error: { code: string } }>().error.code).toBe("FORBIDDEN");
  });

  it("公开健康检查仍可访问", async () => {
    const response = await app!.inject({ method: "GET", url: "/api/health" });
    expect(response.statusCode).toBe(200);
    expect(response.json<{ github: boolean }>().github).toBe(true);
    expect(response.json<{ devAuth?: boolean }>().devAuth).toBeUndefined();
  });

  it("子路径部署时 OAuth 回调地址带 APP_BASE_PATH", async () => {
    const response = await app!.inject({
      method: "POST",
      url: "/skillsecurity/api/auth/sign-in/social",
      payload: { provider: "github", callbackURL: "/skillsecurity/" },
    });
    expect(response.statusCode).toBe(200);
    const authorization = new URL(response.json<{ url: string }>().url);
    expect(authorization.searchParams.get("redirect_uri")).toBe(
      "http://localhost:5173/skillsecurity/api/auth/callback/github",
    );
  });

  it("跨站写请求被 CSRF 防护拒绝", async () => {
    const response = await app!.inject({
      method: "POST",
      url: "/api/conversations",
      headers: { origin: "https://evil.example" },
      payload: {},
    });
    expect(response.statusCode).toBe(403);
  });
});

describe("guest identity", () => {
  const secret = "test-secret-0123456789abcdef";

  it("访客 cookie 使用 HMAC 签名，拒绝伪造与篡改", () => {
    const id = "a".repeat(32);
    const signed = signGuestId(id, secret);
    expect(verifyGuestId(signed, secret)).toBe(id);
    expect(verifyGuestId(signed, "another-secret-0123456789")).toBeNull();
    expect(verifyGuestId(`${"b".repeat(32)}.${signed.split(".")[1]}`, secret)).toBeNull();
    expect(verifyGuestId("not-a-valid-cookie", secret)).toBeNull();
  });
});
