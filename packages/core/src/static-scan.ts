import type { Finding, Severity } from "@skillsecurity/shared";
import { LIMITS } from "@skillsecurity/shared";
import type { CompiledRule } from "./rules/loader.js";
import { loadRules, getRulesVersion } from "./rules/loader.js";
import { redactSecrets, truncate } from "./text.js";
import type { InputFile, ScanSource, StaticScanResult, Structure } from "./types.js";

const CODE_EXTS = new Set([
  "sh",
  "bash",
  "zsh",
  "fish",
  "py",
  "js",
  "mjs",
  "cjs",
  "ts",
  "tsx",
  "ps1",
  "bat",
  "cmd",
  "rb",
  "pl",
  "php",
  "lua",
]);
const TEXT_EXTS = new Set(["md", "mdx", "markdown", "txt", ""]);
const SHELL_EXTS = new Set(["sh", "bash", "zsh", "fish"]);

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function lineStarts(content: string): number[] {
  const starts = [0];
  for (let i = 0; i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function lineAt(starts: number[], index: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const start = starts[mid] ?? 0;
    if (start <= index) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, hi + 1);
}

function lineText(content: string, line: number): string {
  const lines = content.split("\n");
  return (lines[line - 1] ?? "").trim();
}

function applies(rule: CompiledRule, file: InputFile): boolean {
  if (rule.appliesTo === "all") return true;
  if (rule.appliesTo === "code") return CODE_EXTS.has(file.ext) || file.content.includes("```");
  if (rule.appliesTo === "text") return TEXT_EXTS.has(file.ext);
  return SHELL_EXTS.has(file.ext) || /```(?:sh|bash|shell|zsh|console)\b/i.test(file.content);
}

export function scanStatic(
  source: ScanSource,
  _structure: Structure,
  rules: CompiledRule[] = loadRules(),
): StaticScanResult {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  let counter = 0;
  let injectionSuspected = false;

  for (const file of source.files) {
    const content =
      file.content.length > LIMITS.MAX_SCAN_CHARS_PER_FILE
        ? file.content.slice(0, LIMITS.MAX_SCAN_CHARS_PER_FILE)
        : file.content;
    const starts = lineStarts(content);

    for (const rule of rules) {
      if (!applies(rule, file)) continue;
      rule.regex.lastIndex = 0;
      const maxMatches = rule.maxMatches ?? 3;
      let matches = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.regex.exec(content)) !== null) {
        if (match[0].length === 0) {
          rule.regex.lastIndex += 1;
          continue;
        }
        const line = lineAt(starts, match.index);
        const key = `${rule.id}:${file.path}:${line}`;
        if (!seen.has(key)) {
          seen.add(key);
          const rawLine = lineText(content, line) || match[0];
          const { text: quote, redacted } = redactSecrets(truncate(rawLine, 300));
          counter += 1;
          findings.push({
            id: `st-${counter}`,
            engine: "static",
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            title: rule.title,
            description: rule.message,
            evidence: {
              quote,
              filePath: file.path,
              lineStart: line,
              lineEnd: line,
              redacted,
            },
            confidence: rule.confidence,
            remediation: rule.remediation,
          });
          if (
            rule.category === "prompt-injection" &&
            (rule.severity === "critical" || rule.severity === "high")
          ) {
            injectionSuspected = true;
          }
        }
        matches += 1;
        if (matches >= maxMatches) break;
        if (findings.length >= LIMITS.MAX_FINDINGS) break;
      }
      rule.regex.lastIndex = 0;
      if (findings.length >= LIMITS.MAX_FINDINGS) break;
    }
    if (findings.length >= LIMITS.MAX_FINDINGS) break;
  }

  findings.sort((a, b) => {
    const sev = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sev !== 0) return sev;
    return (a.ruleId ?? "").localeCompare(b.ruleId ?? "");
  });

  return {
    findings: findings.slice(0, LIMITS.MAX_FINDINGS),
    rulesVersion: getRulesVersion(),
    injectionSuspected,
  };
}
