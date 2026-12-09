import { describe, expect, it } from "vitest";
import type { Confidence, Finding, Severity } from "@skillsecurity/shared";
import { levelForScore, scoreFindings } from "../src/scoring.js";

function finding(
  severity: Severity,
  confidence: Confidence,
  ruleId: string,
  engine: Finding["engine"] = "static",
): Finding {
  return {
    id: `f-${ruleId}-${Math.random()}`,
    engine,
    ruleId,
    severity,
    category: "other",
    title: "t",
    description: "d",
    evidence: { quote: "q", filePath: null, lineStart: null, lineEnd: null, redacted: false },
    confidence,
    remediation: "r",
  };
}

describe("scoring", () => {
  it("按权重与置信度计算", () => {
    const result = scoreFindings([finding("high", "certain", "X1")]);
    expect(result.score).toBe(20);
    expect(result.level).toBe("B");
    expect(result.counts.high).toBe(1);
  });

  it("info 不计分", () => {
    const result = scoreFindings([finding("info", "certain", "X1")]);
    expect(result.score).toBe(0);
    expect(result.level).toBe("A");
  });

  it("同规则多次命中只计最高一次", () => {
    const result = scoreFindings([
      finding("high", "certain", "X1"),
      finding("high", "certain", "X1"),
      finding("high", "certain", "X1"),
    ]);
    expect(result.score).toBe(20);
    expect(result.counts.high).toBe(3);
  });

  it("不同规则累加并封顶 100", () => {
    const findings = Array.from({ length: 10 }, (_, i) =>
      finding("critical", "certain", `X${i}`),
    );
    expect(scoreFindings(findings).score).toBe(100);
  });

  it("LLM 发现按 likely/possible 折算", () => {
    const result = scoreFindings([finding("high", "possible", "L1", "llm")]);
    expect(result.score).toBe(8);
  });

  it("honeytoken 命中至少 D 级", () => {
    const result = scoreFindings([finding("critical", "certain", "sandbox-honeytoken", "sandbox")]);
    expect(result.score).toBeGreaterThanOrEqual(60);
    expect(result.level).toBe("D");
  });

  it("提示注入命中至少 D 级", () => {
    const injection: Finding = {
      ...finding("high", "likely", "E002"),
      category: "prompt-injection",
    };
    const result = scoreFindings([injection]);
    expect(result.score).toBeGreaterThanOrEqual(60);
    expect(result.level).toBe("D");
  });

  it("possible 的注入发现不触发最低等级", () => {
    const injection: Finding = {
      ...finding("low", "possible", "E009"),
      category: "prompt-injection",
    };
    expect(scoreFindings([injection]).level).toBe("A");
  });

  it("等级区间边界正确", () => {
    expect(levelForScore(0)).toBe("A");
    expect(levelForScore(19)).toBe("A");
    expect(levelForScore(20)).toBe("B");
    expect(levelForScore(39)).toBe("B");
    expect(levelForScore(40)).toBe("C");
    expect(levelForScore(59)).toBe("C");
    expect(levelForScore(60)).toBe("D");
    expect(levelForScore(79)).toBe("D");
    expect(levelForScore(80)).toBe("F");
    expect(levelForScore(100)).toBe("F");
  });
});
