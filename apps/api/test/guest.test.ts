import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildServer } from "../src/app.js";
import type { AppConfig } from "../src/config.js";

let app: FastifyInstance;
let tempDir: string;

const config: AppConfig = {
  nodeEnv: "test",
  host: "127.0.0.1",
  port: 0,
  databasePath: "",
  webOrigin: "http://localhost:5173",
  webDist: null,
  appBasePath: "",
  authSecret: "guest-test-secret-0123456789",
  github: null,
  baseUrl: "http://localhost:5173",
  llm: {},
  sandbox: {},
  sandboxGvisor: {},
  gitCloneProxy: null,
  gitAllowLoopbackHosts: [],
  gitAllowedHosts: ["github.com", "gitlab.com", "gitee.com", "bitbucket.org"],
};

function cookieOf(response: { headers: Record<string, unknown> }): string {
  const raw = response.headers["set-cookie"];
  const value = Array.isArray(raw) ? raw[0] : raw;
  return String(value ?? "").split(";")[0] ?? "";
}

beforeAll(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "skillsecurity-guest-test-"));
  config.databasePath = path.join(tempDir, "guest.db");
  app = await buildServer(config, { startBackground: false });
  await app.ready();
});

afterAll(async () => {
  await app?.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

describe("guest access", () => {
  it("未登录返回访客身份与每日 3 次配额", async () => {
    const response = await app.inject({ method: "GET", url: "/api/me" });
    expect(response.statusCode).toBe(200);
    const body = response.json<{
      user: { id: string; name: string; plan: string };
      quota: { limit: number; remaining: number };
    }>();
    expect(body.user.plan).toBe("guest");
    expect(body.user.name).toBe("游客");
    expect(body.user.id.startsWith("guest:")).toBe(true);
    expect(body.quota).toMatchObject({ limit: 3, remaining: 3 });
    expect(cookieOf(response)).toMatch(/^skillsecurity_guest=/);
  });

  it("同一 cookie 复用访客身份，伪造 cookie 会换成新身份", async () => {
    const first = await app.inject({ method: "GET", url: "/api/me" });
    const cookie = cookieOf(first);
    const id = first.json<{ user: { id: string } }>().user.id;

    const reused = await app.inject({ method: "GET", url: "/api/me", headers: { cookie } });
    expect(reused.json<{ user: { id: string } }>().user.id).toBe(id);

    const forged = await app.inject({
      method: "GET",
      url: "/api/me",
      headers: { cookie: `skillsecurity_guest=${"a".repeat(32)}.fake-signature` },
    });
    expect(forged.json<{ user: { id: string } }>().user.id).not.toBe(id);
    expect(forged.statusCode).toBe(200);
  });

  it("访客会话互相隔离，且不能访问管理接口", async () => {
    const a = cookieOf(await app.inject({ method: "GET", url: "/api/me" }));
    const b = cookieOf(await app.inject({ method: "GET", url: "/api/me" }));
    const created = await app.inject({
      method: "POST",
      url: "/api/conversations",
      headers: { cookie: a },
      payload: {},
    });
    expect(created.statusCode).toBe(201);
    const convId = created.json<{ id: string }>().id;

    const other = await app.inject({
      method: "GET",
      url: `/api/conversations/${convId}/messages`,
      headers: { cookie: b },
    });
    expect(other.statusCode).toBe(404);

    const admin = await app.inject({
      method: "GET",
      url: "/api/admin/reports",
      headers: { cookie: a },
    });
    expect(admin.statusCode).toBe(403);
  });

  it("访客每天第 4 次扫描被拒绝（按 IP）", async () => {
    const me = await app.inject({ method: "GET", url: "/api/me" });
    const cookie = cookieOf(me);
    const created = await app.inject({
      method: "POST",
      url: "/api/conversations",
      headers: { cookie, "x-forwarded-for": "203.0.113.10" },
      payload: {},
    });
    const convId = created.json<{ id: string }>().id;

    for (let index = 0; index < 3; index += 1) {
      const response = await app.inject({
        method: "POST",
        url: `/api/conversations/${convId}/messages`,
        headers: { cookie, "x-forwarded-for": "203.0.113.10" },
        payload: { type: "text", text: `# guest sample ${index}\n\n安全文本` },
      });
      expect(response.statusCode).toBe(202);
    }

    const denied = await app.inject({
      method: "POST",
      url: `/api/conversations/${convId}/messages`,
      headers: { cookie, "x-forwarded-for": "203.0.113.10" },
      payload: { type: "text", text: "# guest sample 4" },
    });
    expect(denied.statusCode).toBe(429);
    expect(denied.json<{ error: { code: string } }>().error.code).toBe("RATE_LIMITED");

    const quota = await app.inject({
      method: "GET",
      url: "/api/me",
      headers: { cookie, "x-forwarded-for": "203.0.113.10" },
    });
    expect(quota.json<{ quota: { used: number; remaining: number } }>().quota).toMatchObject({
      used: 3,
      remaining: 0,
    });
  });
});
