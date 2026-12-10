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
  authSecret: "pagination-test-secret-0123456789",
  github: null,
  baseUrl: "http://localhost:5173",
  llm: {},
  sandbox: {},
  sandboxGvisor: {},
  gitCloneProxy: null,
  gitAllowLoopbackHosts: [],
  gitAllowedHosts: ["github.com", "gitlab.com", "gitee.com", "bitbucket.org"],
};

beforeAll(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "skillsecurity-pagination-test-"));
  config.databasePath = path.join(tempDir, "pagination.db");
  app = await buildServer(config, {
    startBackground: false,
    testUser: {
      id: "test-admin-000000000000000000000000",
      name: "测试管理员",
      email: "test@skillsecurity.local",
      role: "admin",
      plan: "free",
      quotaDaily: 10,
    },
  });
  await app.ready();
  // 固定 4 条会话：limit=2 时正好整页，用于验证末页不再返回游标。
  for (let index = 0; index < 4; index += 1) {
    const response = await app.inject({
      method: "POST",
      url: "/api/conversations",
      payload: { title: `分页样本 ${index + 1}` },
    });
    expect(response.statusCode).toBe(201);
  }
});

afterAll(async () => {
  await app?.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

describe("conversation pagination", () => {
  it("整页结束时 last page 的 nextCursor 为 null", async () => {
    const first = await app.inject({ method: "GET", url: "/api/conversations?limit=2" });
    expect(first.statusCode).toBe(200);
    const page1 = first.json<{ items: { id: string }[]; nextCursor: string | null }>();
    expect(page1.items).toHaveLength(2);
    expect(page1.nextCursor).toBeTruthy();

    const second = await app.inject({
      method: "GET",
      url: `/api/conversations?limit=2&cursor=${encodeURIComponent(page1.nextCursor as string)}`,
    });
    const page2 = second.json<{ items: { id: string }[]; nextCursor: string | null }>();
    expect(page2.items).toHaveLength(2);
    expect(page2.nextCursor).toBeNull();
  });

  it("limit=1 翻完 4 条后不会多出空页", async () => {
    const seen: string[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const query = `/api/conversations?limit=1${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`;
      const response = await app.inject({ method: "GET", url: query });
      const body = response.json() as { items: { id: string }[]; nextCursor: string | null };
      expect(body.items.length).toBe(1);
      seen.push(body.items[0]!.id);
      cursor = body.nextCursor;
      pages += 1;
      expect(pages).toBeLessThan(10);
    } while (cursor);
    expect(seen).toHaveLength(4);
    expect(new Set(seen).size).toBe(4);
    expect(pages).toBe(4);
  });
});
