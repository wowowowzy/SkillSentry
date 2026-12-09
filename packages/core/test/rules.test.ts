import { describe, expect, it } from "vitest";
import { getRulesVersion, loadRules } from "../src/rules/loader.js";

describe("rules", () => {
  it("加载全部规则并保持 ID 唯一", () => {
    const rules = loadRules();
    expect(rules.length).toBeGreaterThanOrEqual(60);
    const ids = rules.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("每条规则都有可执行正则与元数据", () => {
    for (const rule of loadRules()) {
      expect(rule.regex).toBeInstanceOf(RegExp);
      expect(rule.regex.global).toBe(true);
      expect(rule.title.length).toBeGreaterThan(0);
      expect(rule.remediation.length).toBeGreaterThan(0);
      expect(rule.pattern.length).toBeGreaterThan(0);
    }
  });

  it("规则版本稳定且为短哈希", () => {
    const v1 = getRulesVersion();
    const v2 = getRulesVersion();
    expect(v1).toBe(v2);
    expect(v1).toMatch(/^[0-9a-f]{16}$/);
  });

  it("覆盖全部十个类别", () => {
    const categories = new Set(loadRules().map((r) => r.category));
    for (const category of [
      "destructive-command",
      "credential-access",
      "data-exfiltration",
      "remote-execution",
      "prompt-injection",
      "privilege",
      "obfuscation",
      "secret-leak",
      "suspicious-network",
      "supply-chain",
    ]) {
      expect(categories.has(category as never)).toBe(true);
    }
  });
});
