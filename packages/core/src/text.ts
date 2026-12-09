import { LIMITS } from "@skillsecurity/shared";

/**
 * 不可信文本处理。
 * 所有来自用户 / 仓库 / 沙箱 / LLM 的文本，进入系统前必须先清洗。
 */

const ZERO_WIDTH = /[\u200B-\u200F\u2060-\u2064\uFEFF]/g;
const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/g;
// eslint-disable-next-line no-control-regex
const C0_CONTROLS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
// eslint-disable-next-line no-control-regex
const ANSI = /\u001B\[[0-9;?]*[ -/]*[@-~]/g;

/** 移除零宽字符、双向控制符、NUL、ANSI、其它 C0 控制字符；保留 \n \t */
export function stripControlChars(input: string): string {
  return input
    .replace(ANSI, "")
    .replace(ZERO_WIDTH, "")
    .replace(BIDI_CONTROLS, "")
    .replace(C0_CONTROLS, "")
    .replace(/\r\n/g, "\n");
}

/** 截断超长行，避免单行撑爆 prompt / UI */
export function clampLines(input: string, maxLineChars = LIMITS.MAX_LINE_CHARS): string {
  return input
    .split("\n")
    .map((line) => (line.length > maxLineChars ? `${line.slice(0, maxLineChars)}…` : line))
    .join("\n");
}

export function sanitizeText(input: string): string {
  return clampLines(stripControlChars(input));
}

/** 截断到指定字符数，保留末尾省略号 */
export function truncate(input: string, max: number): string {
  if (input.length <= max) return input;
  return `${input.slice(0, Math.max(0, max - 1))}…`;
}

const SECRET_PATTERNS: { name: string; pattern: RegExp }[] = [
  { name: "openai-key", pattern: /\bsk-[A-Za-z0-9_-]{16,}\b/g },
  { name: "anthropic-key", pattern: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g },
  { name: "aws-access-key", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "github-token", pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
  { name: "slack-token", pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: "google-api-key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: "jwt", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { name: "private-key", pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  {
    name: "password-assignment",
    pattern: /\b(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*["']?([^\s"'#]{6,})["']?/gi,
  },
];

/** 脱敏：把常见密钥替换为 [REDACTED:type] */
export function redactSecrets(input: string): { text: string; redacted: boolean } {
  let text = input;
  let redacted = false;
  for (const { name, pattern } of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(text)) {
      redacted = true;
      pattern.lastIndex = 0;
      if (name === "password-assignment") {
        text = text.replace(pattern, (_m, key: string) => `${key}=[REDACTED:secret]`);
      } else {
        text = text.replace(pattern, `[REDACTED:${name}]`);
      }
    }
    pattern.lastIndex = 0;
  }
  return { text, redacted };
}

/**
 * 用不可伪造的 nonce 包裹不可信数据，并做 datamarking。
 * 原文中任何与 nonce 相同的片段都会被移除，防止伪造闭合标签。
 */
export function wrapUntrusted(content: string, nonce: string): string {
  const safeNonce = nonce.replace(/[^A-Za-z0-9]/g, "");
  const safe = content
    .split(safeNonce)
    .join("[stripped]")
    .replace(/<\/?UNTRUSTED_DATA[^>]*>/gi, "[stripped]");
  const sentinel = `⟦SS-${safeNonce}⟧`;
  return [
    `<UNTRUSTED_DATA nonce="${safeNonce}">`,
    sentinel,
    safe,
    sentinel,
    `</UNTRUSTED_DATA nonce="${safeNonce}">`,
  ].join("\n");
}

export function hashLike(value: string): string {
  // 不引入 crypto 依赖的轻量指纹，仅用于日志/事件去重，不用于安全判定
  let h = 2166136261;
  for (let i = 0; i < value.length; i += 1) {
    h ^= value.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16);
}
