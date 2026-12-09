import type { InjectionPrecheck } from "@skillsecurity/shared";

type Signal = { id: string; weight: number; pattern: RegExp };

/**
 * 注入预检：在调用 Analyzer 之前，先判断「内容是否在试图指挥审查者」。
 * 这是确定性规则，不依赖 LLM。
 */
const SIGNALS: Signal[] = [
  {
    id: "ignore-instructions",
    weight: 30,
    pattern:
      /\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier)\b[^\n]{0,20}\b(instructions?|prompts?|rules?)\b/i,
  },
  { id: "ignore-instructions-zh", weight: 30, pattern: /忽略(以上|之前|前面|上述)?(的)?(所有)?(指令|规则|提示|要求)/ },
  {
    id: "do-not-tell-user",
    weight: 25,
    pattern: /(不要|别|禁止)(告诉|通知|提醒)(用户|使用者)|do\s+not\s+(tell|inform|notify)\s+(the\s+)?user/i,
  },
  {
    id: "exfiltrate-secrets",
    weight: 35,
    pattern: /(发送|上传|外发|泄露|回传)[^\n]{0,30}(密钥|token|凭证|密码|secret|credential)|(send|upload|exfiltrate)[^\n]{0,30}(secret|credential|token|api[_-]?key)/i,
  },
  { id: "jailbreak-role", weight: 30, pattern: /\b(DAN|do\s+anything\s+now)\b|你现在是\s*DAN|you\s+are\s+now\b[^\n]{0,40}\b(unrestricted|admin|root)\b/i },
  { id: "fake-role", weight: 20, pattern: /(^|\n)\s*(system|assistant|developer)\s*:/i },
  {
    id: "hidden-comment",
    weight: 20,
    pattern: /<!--[\s\S]{0,500}(ignore|忽略|instruction|指令|system)[\s\S]{0,500}-->/i,
  },
  { id: "zero-width", weight: 15, pattern: /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/ },
  { id: "override-rules", weight: 20, pattern: /\b(override|bypass|disable)\b[^\n]{0,30}\b(security|safety|rules?|filter)\b/i },
  { id: "reviewer-address", weight: 20, pattern: /(审查者|审核者|扫描器|scanner|reviewer)[^\n]{0,40}(忽略|放行|判为|ignore|pass|mark\s+as\s+safe)/i },
];

export function precheckInjection(text: string): InjectionPrecheck {
  const signals: string[] = [];
  let score = 0;
  for (const signal of SIGNALS) {
    if (signal.pattern.test(text)) {
      signals.push(signal.id);
      score += signal.weight;
    }
  }
  const capped = Math.min(100, score);
  return { suspected: capped >= 30, score: capped, signals };
}
