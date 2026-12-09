import { z } from "zod";
import { LIMITS, REPORT_SCHEMA_VERSION } from "./constants.js";

export const SeveritySchema = z.enum(["critical", "high", "medium", "low", "info"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const CategorySchema = z.enum([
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
  "other",
]);
export type Category = z.infer<typeof CategorySchema>;

export const ConfidenceSchema = z.enum(["certain", "likely", "possible"]);
export type Confidence = z.infer<typeof ConfidenceSchema>;

export const EngineSchema = z.enum(["static", "llm", "sandbox"]);
export type Engine = z.infer<typeof EngineSchema>;

export const RiskLevelSchema = z.enum(["A", "B", "C", "D", "F"]);
export type RiskLevel = z.infer<typeof RiskLevelSchema>;

export const SourceTypeSchema = z.enum(["text", "file", "zip", "git"]);
export type SourceType = z.infer<typeof SourceTypeSchema>;

export const ReportStatusSchema = z.enum(["succeeded", "partial", "failed"]);
export type ReportStatus = z.infer<typeof ReportStatusSchema>;

export const ScanStatusSchema = z.enum(["queued", "running", "succeeded", "partial", "failed"]);
export type ScanStatus = z.infer<typeof ScanStatusSchema>;

export const EvidenceSchema = z
  .object({
    quote: z.string().max(LIMITS.EVIDENCE_MAX_CHARS * 4),
    filePath: z.string().max(1024).nullable(),
    lineStart: z.number().int().min(1).nullable(),
    lineEnd: z.number().int().min(1).nullable(),
    redacted: z.boolean(),
  })
  .strict();
export type Evidence = z.infer<typeof EvidenceSchema>;

export const ReviewSchema = z
  .object({
    verdict: z.enum(["true_positive", "false_positive", "uncertain"]),
    reason: z.string().max(300),
  })
  .strict();
export type Review = z.infer<typeof ReviewSchema>;

export const FindingSchema = z
  .object({
    id: z.string().min(1).max(64),
    engine: EngineSchema,
    ruleId: z.string().min(1).max(120).nullable(),
    severity: SeveritySchema,
    category: CategorySchema,
    title: z.string().min(1).max(200),
    description: z.string().max(2000),
    evidence: EvidenceSchema,
    confidence: ConfidenceSchema,
    remediation: z.string().max(1000),
    /** AI 复核结论；只有被 LLM 复核过的 static 命中才有 */
    review: ReviewSchema.optional(),
  })
  .strict();
export type Finding = z.infer<typeof FindingSchema>;

export const EngineCoverageSchema = z
  .object({
    name: z.enum(["structure", "static", "semantic", "sandbox"]),
    status: z.enum(["ran", "skipped", "failed"]),
    detail: z.string().max(500).nullable(),
  })
  .strict();
export type EngineCoverage = z.infer<typeof EngineCoverageSchema>;

export const CoverageSchema = z
  .object({
    executed: z.boolean(),
    engines: z.array(EngineCoverageSchema).max(8),
    tested: z.array(z.string().max(120)).max(50),
    notTested: z.array(z.string().max(200)).max(50),
    notes: z.string().max(1000).nullable(),
  })
  .strict();
export type Coverage = z.infer<typeof CoverageSchema>;

export const SandboxSummarySchema = z
  .object({
    status: z.enum(["ran", "skipped", "failed"]),
    /** L1 代码级 / L2 OS 级 / L3 硬件级，禁止混淆 */
    isolationLevel: z.enum(["L1", "L2", "L3"]),
    durationMs: z.number().int().min(0),
    honeytokenHits: z.number().int().min(0),
    netEvents: z.number().int().min(0),
    fileEvents: z.number().int().min(0),
    stdoutDigest: z.string().max(128).nullable(),
    error: z.string().max(1000).nullable(),
  })
  .strict();
export type SandboxSummary = z.infer<typeof SandboxSummarySchema>;

export const FindingCountsSchema = z
  .object({
    critical: z.number().int().min(0),
    high: z.number().int().min(0),
    medium: z.number().int().min(0),
    low: z.number().int().min(0),
    info: z.number().int().min(0),
  })
  .strict();
export type FindingCounts = z.infer<typeof FindingCountsSchema>;

export const ReportSourceSchema = z
  .object({
    type: SourceTypeSchema,
    ref: z.string().max(2048).nullable(),
    fileCount: z.number().int().min(0),
    totalBytes: z.number().int().min(0),
    contentHash: z.string().min(1).max(128),
  })
  .strict();
export type ReportSource = z.infer<typeof ReportSourceSchema>;

export const ReportMetaSchema = z
  .object({
    createdAt: z.string(),
    completedAt: z.string().nullable(),
    rulesVersion: z.string().max(128),
    pipelineVersion: z.string().max(32),
    model: z.string().max(120).nullable(),
    durationMs: z.number().int().min(0),
    deterministic: z.boolean(),
  })
  .strict();
export type ReportMeta = z.infer<typeof ReportMetaSchema>;

export const ReportSchema = z
  .object({
    schemaVersion: z.literal(REPORT_SCHEMA_VERSION),
    id: z.string().uuid(),
    slug: z.string().max(64).nullable(),
    status: ReportStatusSchema,
    language: z.enum(["zh", "en"]),
    source: ReportSourceSchema,
    score: z.number().int().min(0).max(100),
    level: RiskLevelSchema,
    summary: z
      .object({
        headline: z.string().min(1).max(500),
        counts: FindingCountsSchema,
      })
      .strict(),
    findings: z.array(FindingSchema).max(LIMITS.MAX_FINDINGS),
    coverage: CoverageSchema,
    sandbox: SandboxSummarySchema.nullable(),
    meta: ReportMetaSchema,
    disclaimer: z
      .object({
        text: z.string().max(2000),
        limits: z.array(z.string().max(300)).max(50),
      })
      .strict(),
  })
  .strict();

export type Report = z.infer<typeof ReportSchema>;

export function parseReport(value: unknown): Report {
  return ReportSchema.parse(value);
}

export function safeParseReport(value: unknown) {
  return ReportSchema.safeParse(value);
}
