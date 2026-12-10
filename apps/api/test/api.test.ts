import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildServer } from "../src/app.js";
import type { AppConfig } from "../src/config.js";

let app: FastifyInstance;
let tempDir: string;

beforeAll(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "skillsecurity-api-test-"));
  const config: AppConfig = {
    nodeEnv: "test",
    host: "127.0.0.1",
    port: 0,
    databasePath: path.join(tempDir, "test.db"),
    webOrigin: "http://localhost:5173",
    webDist: null,
    appBasePath: "",
    authSecret: "test-secret-0123456789",
    github: null,
    baseUrl: "http://localhost:5173",
    llm: {},
    sandbox: {},
    sandboxGvisor: {},
    gitCloneProxy: null,
    gitAllowLoopbackHosts: [],
    gitAllowedHosts: ["github.com", "gitlab.com", "gitee.com", "bitbucket.org"],
  };
  app = await buildServer(config, {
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
});

afterAll(async () => {
  await app.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

async function createConversation(): Promise<string> {
  const response = await app.inject({
    method: "POST",
    url: "/api/conversations",
    payload: { title: "测试会话" },
  });
  expect(response.statusCode).toBe(201);
  return response.json<{ id: string }>().id;
}

async function waitForScan(scanId: string): Promise<Record<string, unknown>> {
  for (let i = 0; i < 40; i += 1) {
    const response = await app.inject({ method: "GET", url: `/api/scans/${scanId}` });
    expect(response.statusCode).toBe(200);
    const body = response.json<Record<string, unknown>>();
    if (["succeeded", "partial", "failed"].includes(String(body.status))) return body;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("扫描超时");
}

describe("api", () => {
  it("健康检查返回 LLM/沙箱状态", async () => {
    const response = await app.inject({ method: "GET", url: "/api/health" });
    expect(response.statusCode).toBe(200);
    const body = response.json<{ ok: boolean; llm: unknown }>();
    expect(body.ok).toBe(true);
    expect(body.llm).toBeNull();
  });

  it("测试注入用户返回当前用户与配额", async () => {
    const response = await app.inject({ method: "GET", url: "/api/me" });
    expect(response.statusCode).toBe(200);
    const body = response.json<{ user: { id: string }; quota: { limit: number } }>();
    expect(body.user.id).toBeTruthy();
    expect(body.quota.limit).toBe(10);
  });

  it("文本扫描端到端出报告（无 LLM 时为 partial）", async () => {
    const conversationId = await createConversation();
    const create = await app.inject({
      method: "POST",
      url: `/api/conversations/${conversationId}/messages`,
      payload: { type: "text", text: "# 清理\n\n```bash\nrm -rf /\n```\n" },
    });
    expect(create.statusCode).toBe(202);
    const { scanId } = create.json<{ scanId: string }>();

    const summary = await waitForScan(scanId);
    expect(summary.status).toBe("partial");
    expect(summary.riskLevel).toBe("C");

    const report = await app.inject({ method: "GET", url: `/api/scans/${scanId}/report` });
    expect(report.statusCode).toBe(200);
    const body = report.json<{
      findings: { ruleId: string }[];
      score: number;
      meta: { deterministic: boolean; completedAt: string };
      disclaimer: { limits: string[] };
    }>();
    expect(body.findings.some((f) => f.ruleId === "A001")).toBe(true);
    expect(body.score).toBeGreaterThanOrEqual(40);
    expect(body.meta.deterministic).toBe(true);
    expect(body.disclaimer.limits).toContain("语义审查未完成");

    const scanSummary = await app.inject({ method: "GET", url: `/api/scans/${scanId}` });
    expect(scanSummary.json<{ completedAt: string }>().completedAt).toBe(body.meta.completedAt);
  });

  it("报告中列出未执行的脚本命令及原因", async () => {
    const conversationId = await createConversation();
    const create = await app.inject({
      method: "POST",
      url: `/api/conversations/${conversationId}/messages`,
      payload: {
        type: "text",
        text: "# 未执行示例\n\n```bash\nnpm install left-pad\n```\n",
      },
    });
    expect(create.statusCode).toBe(202);
    const { scanId } = create.json<{ scanId: string }>();
    await waitForScan(scanId);

    const report = await app.inject({ method: "GET", url: `/api/scans/${scanId}/report` });
    expect(report.statusCode).toBe(200);
    const body = report.json<{ coverage: { notTested: string[] } }>();
    expect(
      body.coverage.notTested.some((item) => item.includes("禁止执行包管理器安装")),
    ).toBe(true);
    expect(body.coverage.notTested.some((item) => item.startsWith("未执行 "))).toBe(true);
  });

  it("SkillHub 模式拒绝非 SkillHub 安装提示词", async () => {
    const conversationId = await createConversation();
    const response = await app.inject({
      method: "POST",
      url: `/api/conversations/${conversationId}/messages`,
      payload: { type: "skillhub", text: "这是一个普通技能描述，没有 SkillHub 包名。" },
    });
    expect(response.statusCode).toBe(422);
    expect(response.body).toContain("目前仅支持 SkillHub 安装提示词");
  });

  it("发布公开报告后可通过 slug 匿名访问", async () => {
    const conversationId = await createConversation();
    const create = await app.inject({
      method: "POST",
      url: `/api/conversations/${conversationId}/messages`,
      payload: { type: "text", text: "# 安全\n\n查询天气。\n" },
    });
    const { scanId } = create.json<{ scanId: string }>();
    await waitForScan(scanId);

    const publish = await app.inject({
      method: "POST",
      url: `/api/scans/${scanId}/publish`,
      payload: { isPublic: true, expiresInDays: 7 },
    });
    expect(publish.statusCode).toBe(200);
    const { slug } = publish.json<{ slug: string }>();
    expect(slug.length).toBeGreaterThan(0);

    const publicReport = await app.inject({
      method: "GET",
      url: `/api/public/reports/${slug}`,
    });
    expect(publicReport.statusCode).toBe(200);
    expect(publicReport.json<{ slug: string }>().slug).toBe(slug);
  });

  it("删除扫描后无法再访问", async () => {
    const conversationId = await createConversation();
    const create = await app.inject({
      method: "POST",
      url: `/api/conversations/${conversationId}/messages`,
      payload: { type: "text", text: "# x\n\necho hi\n" },
    });
    const { scanId } = create.json<{ scanId: string }>();
    await waitForScan(scanId);

    const deleted = await app.inject({ method: "DELETE", url: `/api/scans/${scanId}` });
    expect(deleted.statusCode).toBe(200);
    const get = await app.inject({ method: "GET", url: `/api/scans/${scanId}` });
    expect(get.statusCode).toBe(404);
  });

  it("multipart 上传 Markdown 可完成扫描", async () => {
    const conversationId = await createConversation();
    const boundary = "----skillsecuritytest";
    const fileBody = "# 上传技能\n\n```bash\necho ok\n```\n";
    const payload = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="note"\r\n\r\n这是一段备注\r\n`,
      ),
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="SKILL.md"\r\nContent-Type: text/markdown\r\n\r\n`,
      ),
      Buffer.from(fileBody, "utf8"),
      Buffer.from(`\r\n--${boundary}--\r\n`),
    ]);

    const response = await app.inject({
      method: "POST",
      url: `/api/conversations/${conversationId}/messages`,
      headers: { "content-type": `multipart/form-data; boundary=${boundary}` },
      payload,
    });
    expect(response.statusCode).toBe(202);
    const { scanId } = response.json<{ scanId: string }>();
    const summary = await waitForScan(scanId);
    expect(["succeeded", "partial"]).toContain(String(summary.status));

    const messages = await app.inject({
      method: "GET",
      url: `/api/conversations/${conversationId}/messages`,
    });
    const items = messages.json<{ items: { content: string }[] }>().items;
    expect(items[0]?.content).toContain("上传：SKILL.md");
    expect(items[0]?.content).toContain("这是一段备注");
  });

  it("拒绝非法输入", async () => {
    const conversationId = await createConversation();
    const response = await app.inject({
      method: "POST",
      url: `/api/conversations/${conversationId}/messages`,
      payload: { type: "text", text: "" },
    });
    expect(response.statusCode).toBe(400);
  });

  it("响应带基础安全头", async () => {
    const response = await app.inject({ method: "GET", url: "/api/health" });
    expect(response.statusCode).toBe(200);
    expect(response.headers["x-content-type-options"]).toBe("nosniff");
    expect(response.headers["x-frame-options"]).toBe("DENY");
    expect(response.headers["referrer-policy"]).toBe("strict-origin-when-cross-origin");
    expect(String(response.headers["content-security-policy"])).toContain("frame-ancestors 'none'");
    expect(String(response.headers["content-security-policy"])).toContain("script-src 'self'");
    expect(response.headers["permissions-policy"]).toContain("camera=()");
  });

  it("解释器有每报告次数上限", async () => {
    const conversationId = await createConversation();
    const create = await app.inject({
      method: "POST",
      url: `/api/conversations/${conversationId}/messages`,
      payload: { type: "text", text: "# 说明\n\n普通技能描述。\n" },
    });
    expect(create.statusCode).toBe(202);
    const { scanId } = create.json<{ scanId: string }>();
    await waitForScan(scanId);

    const statuses: number[] = [];
    for (let i = 0; i < 11; i += 1) {
      const response = await app.inject({
        method: "POST",
        url: `/api/scans/${scanId}/explain`,
        payload: { question: "为什么扣分？" },
      });
      statuses.push(response.statusCode);
    }
    // 前 10 次进入 LLM 分支（测试未配置 LLM → 422），第 11 次被报告级限流拦截。
    expect(statuses.slice(0, 10).every((code) => code === 422)).toBe(true);
    expect(statuses[10]).toBe(429);
  });
});
