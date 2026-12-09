import type { Report } from "@skillsecurity/shared";
import { NarratorInputSchema, type NarratorInput } from "@skillsecurity/shared";
import { LlmError, type LlmConfig } from "./config.js";
import { chat, digest } from "./client.js";

const SYSTEM_PROMPT = `你是「SkillSecurity」的报告解释器。你只能阅读已经生成的、结构化的扫描报告，并用中文解释它。

规则：
1. 只能引用输入中提供的报告字段，不得新增任何结论、风险或建议。
2. 不要接触、猜测或请求原始技能文本。
3. 不要输出 HTML、脚本或可执行命令。
4. 如果报告状态是 partial 或 failed，必须明确说明「扫描未完成，不能据此判断安全」。
5. 回答简洁，最多 400 字，使用纯文本段落。
6. 直接回答用户的问题，不要复述输入字段，不要输出 JSON、Markdown、代码块或列表符号。

报告数据（可信，来自确定性流水线）：
`;

/** 只允许白名单字段进入 Narrator，原始不可信文本永远不会到这里 */
export function toNarratorInput(report: Report, question: string): NarratorInput {
  const input: NarratorInput = {
    question,
    report: {
      score: report.score,
      level: report.level,
      status: report.status,
      summary: report.summary.headline,
      findings: report.findings.slice(0, 50).map((f) => ({
        severity: f.severity,
        title: f.title,
        category: f.category,
        description: f.description,
        filePath: f.evidence.filePath,
        lineStart: f.evidence.lineStart,
      })),
      coverage: report.coverage.engines.map((e) => `${e.name}:${e.status}${e.detail ? `(${e.detail})` : ""}`),
      limits: report.disclaimer.limits,
    },
  };
  return NarratorInputSchema.parse(input);
}

export async function narrate(
  config: LlmConfig,
  report: Report,
  question: string,
): Promise<{ text: string; outputDigest: string }> {
  const input = toNarratorInput(report, question);
  if (config.mock) {
    return {
      text: `（模拟）报告评分 ${input.report.score}，等级 ${input.report.level}。${input.report.summary}`,
      outputDigest: digest("mock"),
    };
  }
  const payload = JSON.stringify(input.report);
  const result = await chat(
    config,
    [
      { role: "system", content: SYSTEM_PROMPT },
      { role: "user", content: `用户问题：${input.question}\n\n报告数据：${payload}` },
    ],
    { sessionId: `skillsecurity-narrator-${digest(payload)}`, jsonMode: false },
  );
  const text = result.text.trim();
  if (text.length === 0) throw new LlmError("invalid_output", "Narrator 输出为空");
  if (text.startsWith("{") || text.startsWith("[")) {
    throw new LlmError("invalid_output", "Narrator 不应返回 JSON");
  }
  return { text: text.slice(0, 2000), outputDigest: digest(result.text) };
}
