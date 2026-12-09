import type { Finding, RiskLevel } from "@skillsecurity/shared";
import { CONFIDENCE_FACTORS, LEVEL_RANGES, SEVERITY_WEIGHTS } from "@skillsecurity/shared";
import type { ScoreResult } from "./types.js";

export function levelForScore(score: number): RiskLevel {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  for (const range of LEVEL_RANGES) {
    if (clamped >= range.min && clamped <= range.max) return range.level;
  }
  return "F";
}

function dedupeKey(finding: Finding): string {
  if (finding.ruleId) return `rule:${finding.ruleId}`;
  return `sem:${finding.category}:${finding.title}`;
}

/**
 * 确定性打分：
 * - info 不计分
 * - 同规则多次命中只计最高一次
 * - LLM 发现只能是 likely/possible（schema 保证），只加不减
 * - 沙箱诱饵命中直接按 critical，且 level 至少 D
 * - 提示注入命中（非 possible）至少 D：内容是主动试图操纵审查者，
 *   不能因为「只是文字」被评成低风险
 */
export function scoreFindings(findings: Finding[]): ScoreResult {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const best = new Map<string, number>();
  let honeytokenHit = false;
  let injectionHit = false;

  for (const finding of findings) {
    counts[finding.severity] += 1;
    const weight = SEVERITY_WEIGHTS[finding.severity];
    const factor = CONFIDENCE_FACTORS[finding.confidence];
    const value = weight * factor;
    const key = dedupeKey(finding);
    const previous = best.get(key) ?? 0;
    if (value > previous) best.set(key, value);

    if (
      finding.engine === "sandbox" &&
      (finding.ruleId === "sandbox-honeytoken" || finding.ruleId === "sandbox-honeytoken-exfil")
    ) {
      honeytokenHit = true;
    }
    if (finding.category === "prompt-injection" && finding.confidence !== "possible") {
      injectionHit = true;
    }
  }

  let score = 0;
  for (const value of best.values()) score += value;
  if (honeytokenHit) score = Math.max(score, 60);
  if (injectionHit) score = Math.max(score, 60);
  score = Math.min(100, Math.round(score));

  return { score, level: levelForScore(score), counts };
}
