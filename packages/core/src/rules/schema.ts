import { z } from "zod";
import { CategorySchema, ConfidenceSchema, SeveritySchema } from "@skillsecurity/shared";

export const RuleSchema = z
  .object({
    id: z.string().regex(/^[A-J]\d{3}$/),
    category: CategorySchema,
    severity: SeveritySchema,
    confidence: ConfidenceSchema,
    pattern: z.string().min(1).max(5000),
    flags: z
      .string()
      .regex(/^[imsu]*$/)
      .default(""),
    appliesTo: z.enum(["all", "shell", "code", "text"]),
    title: z.string().min(1).max(200),
    message: z.string().min(1).max(1000),
    remediation: z.string().min(1).max(1000),
    maxMatches: z.number().int().min(1).max(100).optional(),
  })
  .strict();

export const RuleFileSchema = z
  .object({
    version: z.literal(1),
    rules: z.array(RuleSchema).min(1),
  })
  .strict();
