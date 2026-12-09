import { z } from "zod";
import { LIMITS } from "./constants.js";

/**
 * Analyzer 契约：只读、无工具、只做「静态命中复核」。
 * 它不再自由扫描全文，也不新增发现；输出只用于判断 static 规则命中是真风险还是误报。
 */
export const AnalyzerVerdictSchema = z
  .object({
    findingId: z.string().min(1).max(64),
    verdict: z.enum(["true_positive", "false_positive", "uncertain"]),
    reason: z.string().min(1).max(500),
  })
  .strict();
export type AnalyzerVerdict = z.infer<typeof AnalyzerVerdictSchema>;

export const AnalyzerOutputSchema = z
  .object({
    verdicts: z.array(AnalyzerVerdictSchema).max(LIMITS.ANALYZER_MAX_OBSERVATIONS),
    injectionSuspected: z.boolean(),
  })
  .strict();
export type AnalyzerOutput = z.infer<typeof AnalyzerOutputSchema>;

export const InjectionPrecheckSchema = z
  .object({
    suspected: z.boolean(),
    score: z.number().int().min(0).max(100),
    signals: z.array(z.string().max(120)).max(20),
  })
  .strict();
export type InjectionPrecheck = z.infer<typeof InjectionPrecheckSchema>;

export const PlanReviewDecisionSchema = z
  .object({
    commandId: z.string().min(1).max(64),
    decision: z.enum(["allow", "block"]),
    reason: z.string().min(1).max(300),
  })
  .strict();
export type PlanReviewDecision = z.infer<typeof PlanReviewDecisionSchema>;

export const PlanReviewOutputSchema = z
  .object({
    decisions: z.array(PlanReviewDecisionSchema).max(20),
  })
  .strict();
export type PlanReviewOutput = z.infer<typeof PlanReviewOutputSchema>;

/** Narrator 只允许看到报告白名单字段 + 用户问题 */
export const NarratorInputSchema = z
  .object({
    question: z.string().min(1).max(2000),
    report: z
      .object({
        score: z.number().int().min(0).max(100),
        level: z.enum(["A", "B", "C", "D", "F"]),
        status: z.enum(["succeeded", "partial", "failed"]),
        summary: z.string().max(1000),
        findings: z
          .array(
            z
              .object({
                severity: z.string().max(20),
                title: z.string().max(200),
                category: z.string().max(60),
                description: z.string().max(1000),
                filePath: z.string().max(1024).nullable(),
                lineStart: z.number().int().nullable(),
              })
              .strict(),
          )
          .max(50),
        coverage: z.array(z.string().max(200)).max(30),
        limits: z.array(z.string().max(300)).max(30),
      })
      .strict(),
  })
  .strict();
export type NarratorInput = z.infer<typeof NarratorInputSchema>;
