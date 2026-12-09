import { z } from "zod";

export type LlmProviderName = "deepseek" | "qwen" | "glm" | "moonshot" | "custom";

export const PROVIDERS: Record<
  Exclude<LlmProviderName, "custom">,
  { baseUrl: string; model: string }
> = {
  deepseek: { baseUrl: "https://api.deepseek.com/v1", model: "deepseek-chat" },
  qwen: { baseUrl: "https://dashscope.aliyuncs.com/compatible-mode/v1", model: "qwen-plus" },
  glm: { baseUrl: "https://open.bigmodel.cn/api/paas/v4", model: "glm-4-flash" },
  moonshot: { baseUrl: "https://api.moonshot.cn/v1", model: "moonshot-v1-8k" },
};

export const LlmConfigSchema = z
  .object({
    baseUrl: z.string().url(),
    apiKey: z.string().min(1),
    model: z.string().min(1).max(120),
    timeoutMs: z.number().int().min(1000).max(120_000).default(20_000),
    mock: z.boolean().default(false),
  })
  .strict();
export type LlmConfig = z.infer<typeof LlmConfigSchema>;

export function loadLlmConfig(env: NodeJS.ProcessEnv = process.env): LlmConfig | null {
  if (env.LLM_MOCK === "true") {
    return {
      baseUrl: "https://mock.invalid/v1",
      apiKey: "mock",
      model: "mock-analyzer",
      timeoutMs: 5_000,
      mock: true,
    };
  }
  const apiKey = env.LLM_API_KEY;
  if (!apiKey) return null;
  const provider = (env.LLM_PROVIDER ?? "deepseek") as LlmProviderName;
  const preset = provider === "custom" ? undefined : PROVIDERS[provider];
  const baseUrl = env.LLM_BASE_URL ?? preset?.baseUrl;
  const model = env.LLM_MODEL ?? preset?.model;
  if (!baseUrl || !model) return null;
  const parsed = LlmConfigSchema.safeParse({
    baseUrl,
    apiKey,
    model,
    timeoutMs: Number(env.LLM_TIMEOUT_MS ?? 20_000),
    mock: false,
  });
  return parsed.success ? parsed.data : null;
}

export type LlmErrorCode = "timeout" | "http" | "parse" | "invalid_output" | "network";

export class LlmError extends Error {
  readonly code: LlmErrorCode;

  constructor(code: LlmErrorCode, message: string) {
    super(message);
    this.name = "LlmError";
    this.code = code;
  }
}

export type LlmUsage = { promptTokens: number | null; completionTokens: number | null };

export type LlmResult = { text: string; usage: LlmUsage };

export type ChatMessage = { role: "system" | "user"; content: string };
