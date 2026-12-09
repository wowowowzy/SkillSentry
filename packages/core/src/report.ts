import type {
  Coverage,
  Finding,
  Report,
  ReportSource,
  ReportStatus,
  SandboxSummary,
} from "@skillsecurity/shared";
import {
  DISCLAIMER_TEXT,
  LIMITS,
  PIPELINE_VERSION,
  REPORT_SCHEMA_VERSION,
  ReportSchema,
} from "@skillsecurity/shared";
import { scoreFindings } from "./scoring.js";

export type BuildReportInput = {
  id: string;
  slug?: string | null;
  status: ReportStatus;
  language?: "zh" | "en";
  source: ReportSource;
  findings: Finding[];
  coverage: Coverage;
  sandbox?: SandboxSummary | null;
  createdAt: string;
  completedAt?: string | null;
  durationMs: number;
  rulesVersion: string;
  model?: string | null;
};

function buildHeadline(status: ReportStatus, findings: Finding[], partialReasons: string[]): string {
  if (status === "failed") {
    return "扫描未完成，无法给出安全结论（按 fail-closed 处理）";
  }
  const critical = findings.filter((f) => f.severity === "critical");
  const high = findings.filter((f) => f.severity === "high");
  if (critical.length > 0) {
    return `发现 ${critical.length} 个严重问题：${critical[0]?.title ?? "未知"}`;
  }
  if (high.length > 0) {
    return `发现 ${high.length} 个高危问题：${high[0]?.title ?? "未知"}`;
  }
  if (status === "partial") {
    const reason = partialReasons.length > 0 ? `（${partialReasons.join("；")}）` : "";
    return `扫描仅部分完成${reason}，未发现高危问题不代表安全`;
  }
  if (findings.length > 0) {
    return "发现若干中低风险问题，建议查看完整证据";
  }
  return "未发现明显风险，但仅限本次扫描覆盖范围";
}

function buildLimits(coverage: Coverage, sandbox: SandboxSummary | null): string[] {
  const limits = [...coverage.notTested];
  if (!sandbox || sandbox.status !== "ran") {
    limits.push("未进行动态执行验证");
  } else {
    limits.push(`动态执行使用 ${sandbox.isolationLevel} 级隔离，不能证明样本安全`);
  }
  limits.push("语义审查为概率性分析，可能漏报");
  limits.push("动态验证无法覆盖「检测到沙箱后装乖」的样本");
  limits.push("未检测到问题不代表没有风险");
  return [...new Set(limits)].slice(0, 50);
}

/**
 * 报告生成器（fail closed）：
 * - 任何引擎失败 → status 至少为 partial，且不得为 A 级
 * - 整体失败 → 不给安全结论
 * - 最终输出必须通过 ReportSchema 严格校验
 */
export function buildReport(input: BuildReportInput): Report {
  const findings = input.findings.slice(0, LIMITS.MAX_FINDINGS);
  const partialReasons = input.coverage.engines
    .filter((e) => e.status === "failed")
    .map((e) => `${e.name} 未完成`);

  let status: ReportStatus = input.status;
  if (status === "succeeded" && partialReasons.length > 0) status = "partial";

  const scored = scoreFindings(findings);
  let { score, level } = scored;

  if (status === "partial" && level === "A") {
    level = "B";
    score = Math.max(score, 20);
  }
  if (status === "failed") {
    score = 100;
    level = "F";
  }

  const sandbox = input.sandbox ?? null;
  const deterministic =
    findings.every((f) => f.engine !== "llm") &&
    input.coverage.engines.every((e) => e.name !== "semantic" || e.status !== "ran");

  const report: Report = {
    schemaVersion: REPORT_SCHEMA_VERSION,
    id: input.id,
    slug: input.slug ?? null,
    status,
    language: input.language ?? "zh",
    source: input.source,
    score,
    level,
    summary: {
      headline: buildHeadline(status, findings, partialReasons),
      counts: scored.counts,
    },
    findings,
    coverage: input.coverage,
    sandbox,
    meta: {
      createdAt: input.createdAt,
      completedAt: input.completedAt ?? null,
      rulesVersion: input.rulesVersion,
      pipelineVersion: PIPELINE_VERSION,
      model: input.model ?? null,
      durationMs: Math.max(0, Math.round(input.durationMs)),
      deterministic,
    },
    disclaimer: {
      text: DISCLAIMER_TEXT,
      limits: buildLimits(input.coverage, sandbox),
    },
  };

  return ReportSchema.parse(report);
}
