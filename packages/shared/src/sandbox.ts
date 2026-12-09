import { z } from "zod";

/**
 * 沙箱请求/响应契约。API 侧（sandbox-client）与沙箱机（sandbox-runner）
 * 共用同一套 schema，避免两侧漂移。
 */

export const SandboxCommandSchema = z
  .object({
    argv: z.array(z.string().max(500)).min(1).max(20),
    scriptPath: z.string().max(1024).nullable(),
    content: z.string().max(500_000).nullable(),
    timeoutMs: z.number().int().min(1000).max(30_000),
  })
  .strict();
export type SandboxCommand = z.infer<typeof SandboxCommandSchema>;

export const SandboxRunRequestSchema = z
  .object({
    scanId: z.string().max(64),
    isolationLevel: z.enum(["L1", "L2", "L3"]),
    timeoutMs: z.number().int().min(1000).max(30_000),
    commands: z.array(SandboxCommandSchema).max(5),
    workspace: z
      .array(
        z
          .object({
            path: z.string().min(1).max(1024),
            content: z.string().max(2_000_000),
          })
          .strict(),
      )
      .max(500),
  })
  .strict();
export type SandboxRunRequest = z.infer<typeof SandboxRunRequestSchema>;

export const SandboxFileEventSchema = z
  .object({
    path: z.string().max(1024),
    operation: z.enum(["open", "read", "write", "exec", "unlink"]),
    honeytoken: z.boolean(),
  })
  .strict();

export const SandboxNetEventSchema = z
  .object({
    host: z.string().max(255),
    method: z.string().max(16).nullable(),
    path: z.string().max(1024).nullable(),
    bytes: z.number().int().min(0),
    blocked: z.boolean(),
  })
  .strict();

export const SandboxHoneytokenHitSchema = z
  .object({
    path: z.string().max(1024),
    operation: z.string().max(32),
    exfiltrated: z.boolean(),
  })
  .strict();

export const SandboxRunResultSchema = z
  .object({
    status: z.enum(["ran", "failed"]),
    isolationLevel: z.enum(["L1", "L2", "L3"]),
    durationMs: z.number().int().min(0),
    exitCode: z.number().int().nullable(),
    stdout: z.string().max(20_000),
    stderr: z.string().max(20_000),
    fileEvents: z.array(SandboxFileEventSchema).max(500),
    netEvents: z.array(SandboxNetEventSchema).max(500),
    honeytokenHits: z.array(SandboxHoneytokenHitSchema).max(100),
    error: z.string().max(1000).nullable(),
  })
  .strict();
export type SandboxRunResult = z.infer<typeof SandboxRunResultSchema>;
