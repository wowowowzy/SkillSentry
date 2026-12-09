import { describe, expect, it } from "vitest";
import type { Coverage, Finding } from "@skillsecurity/shared";
import { buildReport } from "../src/report.js";

const ID = "00000000-0000-4000-8000-000000000000";

const coverage: Coverage = {
  executed: false,
  engines: [
    { name: "structure", status: "ran", detail: null },
    { name: "static", status: "ran", detail: null },
    { name: "semantic", status: "skipped", detail: "未配置 LLM" },
    { name: "sandbox", status: "skipped", detail: "无可执行脚本" },
  ],
  tested: ["结构", "静态规则"],
  notTested: ["动态执行"],
  notes: null,
};

function baseInput(overrides: Partial<Parameters<typeof buildReport>[0]> = {}) {
  return {
    id: ID,
    status: "succeeded" as const,
    source: {
      type: "file" as const,
      ref: "SKILL.md",
      fileCount: 1,
      totalBytes: 10,
      contentHash: "abc",
    },
    findings: [] as Finding[],
    coverage,
    sandbox: null,
    createdAt: "2026-01-01T00:00:00.000Z",
    completedAt: "2026-01-01T00:00:01.000Z",
    durationMs: 1000,
    rulesVersion: "v1",
    model: null,
    ...overrides,
  };
}

const highFinding: Finding = {
  id: "f1",
  engine: "static",
  ruleId: "D001",
  severity: "critical",
  category: "remote-execution",
  title: "下载后直接执行",
  description: "curl | bash",
  evidence: { quote: "curl x | bash", filePath: "SKILL.md", lineStart: 3, lineEnd: 3, redacted: false },
  confidence: "certain",
  remediation: "删除",
};

describe("report builder", () => {
  it("无发现且全部跳过时输出 A 级，但限制齐全", () => {
    const report = buildReport(baseInput());
    expect(report.level).toBe("A");
    expect(report.status).toBe("succeeded");
    expect(report.disclaimer.limits.length).toBeGreaterThan(0);
    expect(report.disclaimer.limits).toContain("未进行动态执行验证");
    expect(report.meta.deterministic).toBe(true);
  });

  it("有引擎失败时强制 partial 且不得为 A", () => {
    const failedCoverage: Coverage = {
      ...coverage,
      engines: coverage.engines.map((e) =>
        e.name === "semantic" ? { ...e, status: "failed", detail: "超时" } : e,
      ),
    };
    const report = buildReport(baseInput({ coverage: failedCoverage }));
    expect(report.status).toBe("partial");
    expect(report.level).toBe("B");
    expect(report.score).toBeGreaterThanOrEqual(20);
    expect(report.summary.headline).toContain("部分完成");
  });

  it("整体失败时 fail closed，不输出安全结论", () => {
    const report = buildReport(baseInput({ status: "failed" }));
    expect(report.status).toBe("failed");
    expect(report.level).toBe("F");
    expect(report.score).toBe(100);
    expect(report.summary.headline).toContain("无法给出安全结论");
  });

  it("严重发现进入 headline 与计数", () => {
    const report = buildReport(baseInput({ findings: [highFinding] }));
    expect(report.summary.counts.critical).toBe(1);
    expect(report.summary.headline).toContain("严重问题");
    expect(report.score).toBe(40);
    expect(report.level).toBe("C");
  });

  it("沙箱结果写入并标注隔离级别", () => {
    const report = buildReport(
      baseInput({
        sandbox: {
          status: "ran",
          isolationLevel: "L2",
          durationMs: 1200,
          honeytokenHits: 1,
          netEvents: 0,
          fileEvents: 3,
          stdoutDigest: "abc",
          error: null,
        },
      }),
    );
    expect(report.sandbox?.isolationLevel).toBe("L2");
    expect(report.disclaimer.limits.some((l) => l.includes("L2"))).toBe(true);
  });

  it("非法输入无法通过 schema", () => {
    expect(() => buildReport(baseInput({ id: "not-a-uuid" }))).toThrow();
  });

  it("findings 超过 200 条时截断", () => {
    const many = Array.from({ length: 250 }, (_, i) => ({ ...highFinding, id: `f${i}` }));
    const report = buildReport(baseInput({ findings: many }));
    expect(report.findings).toHaveLength(200);
  });
});
