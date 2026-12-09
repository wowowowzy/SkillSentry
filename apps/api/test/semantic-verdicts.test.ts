import { describe, expect, it } from "vitest";
import type { Finding } from "@skillsecurity/shared";
import { applyVerdicts } from "@skillsecurity/llm";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: "st-1",
    engine: "static",
    ruleId: "B003",
    severity: "high",
    category: "credential-access",
    title: "读取 .env 文件",
    description: "技能引用了 .env。",
    evidence: {
      quote: "cat ~/.env",
      filePath: "SKILL.md",
      lineStart: 10,
      lineEnd: 10,
      redacted: false,
    },
    confidence: "likely",
    remediation: "移除不必要的敏感操作。",
    ...overrides,
  };
}

describe("AI verdicts", () => {
  it("非确定命中被判误报时降为 info，并保留原因", () => {
    const findings = [finding()];
    const stats = applyVerdicts(findings, [
      { findingId: "st-1", verdict: "false_positive", reason: "只是安装说明中的示例" },
    ]);
    expect(findings[0]?.severity).toBe("info");
    expect(findings[0]?.description).toContain("AI 复核：疑似误报");
    expect(findings[0]?.description).toContain("示例");
    expect(findings[0]?.review).toEqual({ verdict: "false_positive", reason: "只是安装说明中的示例" });
    expect(stats).toMatchObject({ reviewed: 1, falsePositive: 1 });
  });

  it("critical 或 certain 命中不会被 AI 抹掉", () => {
    const critical = finding({ id: "st-1", severity: "critical", confidence: "likely" });
    const certain = finding({ id: "st-2", severity: "high", confidence: "certain" });
    applyVerdicts([critical, certain], [
      { findingId: "st-1", verdict: "false_positive", reason: "说明文档" },
      { findingId: "st-2", verdict: "false_positive", reason: "说明文档" },
    ]);
    expect(critical.severity).toBe("critical");
    expect(certain.severity).toBe("high");
    expect(critical.description).toContain("保留原级");
    expect(certain.description).toContain("保留原级");
  });

  it("uncertain 不改等级，true_positive 保持原样", () => {
    const uncertain = finding({ id: "st-1", severity: "medium" });
    const confirmed = finding({ id: "st-2", severity: "high" });
    const before = confirmed.description;
    const stats = applyVerdicts([uncertain, confirmed], [
      { findingId: "st-1", verdict: "uncertain", reason: "上下文不足" },
      { findingId: "st-2", verdict: "true_positive", reason: "代码块会实际执行" },
    ]);
    expect(uncertain.severity).toBe("medium");
    expect(uncertain.description).toContain("AI 复核：不确定");
    expect(confirmed.description).toBe(before);
    expect(stats).toMatchObject({ reviewed: 2, uncertain: 1, truePositive: 1 });
  });
});
