import { createHmac, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { sanitizeText } from "@skillsecurity/core";
import {
  SandboxRunRequestSchema,
  SandboxRunResultSchema,
  type SandboxRunRequest,
  type SandboxRunResult,
} from "./types.js";

export const SandboxConfigSchema = z
  .object({
    url: z.string().url(),
    secret: z.string().min(16),
    timeoutMs: z.number().int().min(1000).max(60_000).default(35_000),
  })
  .strict();
export type SandboxConfig = z.infer<typeof SandboxConfigSchema>;

export function loadSandboxConfig(env: NodeJS.ProcessEnv = process.env): SandboxConfig | null {
  if (!env.SANDBOX_URL || !env.SANDBOX_SECRET) return null;
  const parsed = SandboxConfigSchema.safeParse({
    url: env.SANDBOX_URL,
    secret: env.SANDBOX_SECRET,
    timeoutMs: Number(env.SANDBOX_TIMEOUT_MS ?? 35_000),
  });
  return parsed.success ? parsed.data : null;
}

/**
 * 登录用户专用的 gVisor 沙箱端点。未配置时返回 null，调用方应回退到普通沙箱（dry-run）。
 * 密钥默认复用 SANDBOX_SECRET，也可用 SANDBOX_GVISOR_SECRET 单独下发。
 */
export function loadGvisorSandboxConfig(
  env: NodeJS.ProcessEnv = process.env,
): SandboxConfig | null {
  const url = env.SANDBOX_GVISOR_URL;
  const secret = env.SANDBOX_GVISOR_SECRET ?? env.SANDBOX_SECRET;
  if (!url || !secret) return null;
  const parsed = SandboxConfigSchema.safeParse({
    url,
    secret,
    timeoutMs: Number(env.SANDBOX_GVISOR_TIMEOUT_MS ?? env.SANDBOX_TIMEOUT_MS ?? 35_000),
  });
  return parsed.success ? parsed.data : null;
}

export class SandboxUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SandboxUnavailableError";
  }
}

export function signPayload(secret: string, timestamp: string, body: string): string {
  return createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");
}

export function verifyPayload(
  secret: string,
  timestamp: string,
  body: string,
  signature: string,
): boolean {
  const expected = signPayload(secret, timestamp, body);
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signature, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * 沙箱客户端：只信任 HMAC 签名且通过 zod 的响应。
 * 沙箱返回的 stdout/stderr 一律视为不可信，做清洗与限长。
 */
export async function runInSandbox(
  config: SandboxConfig,
  request: SandboxRunRequest,
): Promise<SandboxRunResult> {
  const payload = SandboxRunRequestSchema.parse(request);
  const body = JSON.stringify(payload);
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const signature = signPayload(config.secret, timestamp, body);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.timeoutMs);
  try {
    const response = await fetch(`${config.url.replace(/\/$/, "")}/run`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-ss-timestamp": timestamp,
        "x-ss-signature": signature,
      },
      body,
      signal: controller.signal,
    });

    if (!response.ok) {
      throw new SandboxUnavailableError(`沙箱 HTTP ${response.status}`);
    }

    const rawBody = await response.text();
    const responseSignature = response.headers.get("x-ss-signature") ?? "";
    if (!verifyPayload(config.secret, timestamp, rawBody, responseSignature)) {
      throw new SandboxUnavailableError("沙箱响应签名校验失败");
    }

    let json: unknown;
    try {
      json = JSON.parse(rawBody);
    } catch {
      throw new SandboxUnavailableError("沙箱响应不是合法 JSON");
    }
    const parsed = SandboxRunResultSchema.safeParse(json);
    if (!parsed.success) throw new SandboxUnavailableError("沙箱响应未通过 schema 校验");

    return {
      ...parsed.data,
      stdout: sanitizeText(parsed.data.stdout).slice(0, 20_000),
      stderr: sanitizeText(parsed.data.stderr).slice(0, 20_000),
    };
  } catch (error) {
    if (error instanceof SandboxUnavailableError) throw error;
    if (error instanceof Error && error.name === "AbortError") {
      throw new SandboxUnavailableError("沙箱请求超时");
    }
    throw new SandboxUnavailableError("沙箱不可达");
  } finally {
    clearTimeout(timer);
  }
}
