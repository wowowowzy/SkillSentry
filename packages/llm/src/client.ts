import { createHash } from "node:crypto";
import { z } from "zod";
import { LlmError, type ChatMessage, type LlmConfig, type LlmResult } from "./config.js";

const ResponseSchema = z.object({
  choices: z
    .array(
      z.object({
        message: z.object({ content: z.string() }).passthrough(),
      }),
    )
    .min(1),
  usage: z
    .object({
      prompt_tokens: z.number().optional(),
      completion_tokens: z.number().optional(),
    })
    .optional(),
});

/** OpenCode 推理端点要求客户端自带会话标识，便于路由与提示缓存。 */
const OPENCODE_HOST = "opencode.ai";
const CLIENT_USER_AGENT = "SkillSecurity/0.1.0";

function buildHeaders(config: LlmConfig, sessionId?: string): Record<string, string> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    authorization: `Bearer ${config.apiKey}`,
  };

  let host = "";
  try {
    host = new URL(config.baseUrl).hostname;
  } catch {
    // baseUrl 已由 schema 校验，这里只做防御性处理
  }
  if (host === OPENCODE_HOST || host.endsWith(`.${OPENCODE_HOST}`)) {
    headers["user-agent"] = CLIENT_USER_AGENT;
    headers["x-opencode-session"] = sessionId ?? "skillsecurity-analyst";
  }

  return headers;
}

/**
 * 唯一允许调用外部 LLM 的地方。
 * 注意：请求体中永远不包含 tools / functions / 任何可执行能力。
 */
export async function chat(
  config: LlmConfig,
  messages: ChatMessage[],
  options: { sessionId?: string; jsonMode?: boolean } = {},
): Promise<LlmResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.timeoutMs);
  try {
    const body: Record<string, unknown> = {
      model: config.model,
      messages,
      temperature: 0,
      stream: false,
    };
    // Analyzer 需要严格 JSON；Narrator 输出自然语言，不能强制 json_object。
    if (options.jsonMode !== false) body.response_format = { type: "json_object" };

    const response = await fetch(`${config.baseUrl.replace(/\/$/, "")}/chat/completions`, {
      method: "POST",
      headers: buildHeaders(config, options.sessionId),
      body: JSON.stringify(body),
      signal: controller.signal,
    });

    if (!response.ok) {
      throw new LlmError("http", `LLM HTTP ${response.status}`);
    }

    const json: unknown = await response.json();
    const parsed = ResponseSchema.safeParse(json);
    if (!parsed.success) throw new LlmError("parse", "LLM 响应结构非法");
    const content = parsed.data.choices[0]?.message.content ?? "";
    return {
      text: content,
      usage: {
        promptTokens: parsed.data.usage?.prompt_tokens ?? null,
        completionTokens: parsed.data.usage?.completion_tokens ?? null,
      },
    };
  } catch (error) {
    if (error instanceof LlmError) throw error;
    if (error instanceof Error && error.name === "AbortError") {
      throw new LlmError("timeout", "LLM 请求超时");
    }
    throw new LlmError("network", "LLM 网络错误");
  } finally {
    clearTimeout(timer);
  }
}

/** 只记录哈希，不记录原文 */
export function digest(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 32);
}
