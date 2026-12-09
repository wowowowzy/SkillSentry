import type { Classification, ExecutionPlan, ExecCommand, ScanSource, Structure } from "./types.js";
import { baseName } from "./structure.js";
import { sanitizeText } from "./text.js";

const FORBIDDEN = [
  { reason: "禁止执行包管理器安装", pattern: /\b(npm|pnpm|yarn)\s+(install|i|add|ci)\b/i },
  { reason: "禁止 Git 操作", pattern: /\bgit\s+(clone|pull|fetch|checkout|submodule)\b/i },
  { reason: "禁止 pip/uv 安装", pattern: /\b(pip3?|uv)\s+install\b/i },
  { reason: "禁止系统包管理器", pattern: /\b(apt|apt-get|yum|dnf|apk|brew)\s+(install|add)\b/i },
  { reason: "禁止构建命令", pattern: /\b(make|cmake|cargo\s+build|go\s+build|mvn|gradle)\b/i },
];

const ENTRY_SCRIPTS = new Set(["install.sh", "setup.sh", "run.sh", "start.sh", "main.py"]);

const MAX_COMMANDS = 5;

function isForbidden(content: string): string | null {
  for (const rule of FORBIDDEN) {
    if (rule.pattern.test(content)) return rule.reason;
  }
  return null;
}

function scriptArgv(ext: string, path: string): string[] | null {
  switch (ext) {
    case "sh":
    case "bash":
    case "zsh":
      return ["bash", path];
    case "py":
      return ["python3", path];
    case "js":
    case "mjs":
    case "cjs":
      return ["node", path];
    case "ps1":
      return ["pwsh", "-NoProfile", "-File", path];
    default:
      return null;
  }
}

function extractReferencedScripts(source: ScanSource): { path: string; ext: string }[] {
  const known = new Set(source.files.map((f) => f.path));
  const found = new Map<string, string>();
  const commandRe =
    /(?:^|[\s`"'])(?:bash|sh|zsh|python3?|node|pwsh|powershell)\s+["']?([./\w-]+\.(?:sh|bash|zsh|py|js|mjs|ps1))["']?/gi;
  // SKILL.md 也常用反引号直接标注脚本路径（如 `scripts/collect.sh`），同样视为显式引用。
  const pathRe = /`([./\w-]+\.(?:sh|bash|zsh|py|js|mjs|cjs|ps1))`/g;
  for (const file of source.files) {
    if (!["md", "mdx", "markdown", "txt", ""].includes(file.ext)) continue;
    for (const re of [commandRe, pathRe]) {
      re.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = re.exec(file.content)) !== null) {
        const path = (match[1] ?? "").replace(/^\.\//, "");
        if (!known.has(path)) continue;
        const ext = path.split(".").pop()?.toLowerCase() ?? "";
        found.set(path, ext);
        if (found.size >= 10) break;
      }
    }
  }
  return [...found.entries()].map(([path, ext]) => ({ path, ext }));
}

/**
 * 确定性执行计划：只执行 SKILL.md 中的 shell 代码块、其引用的脚本、明确入口脚本。
 * 命令完全由代码构造，不经过 LLM。
 */
export function buildExecutionPlan(
  source: ScanSource,
  structure: Structure,
  classification: Classification,
): ExecutionPlan {
  if (classification.type !== "has-scripts") {
    return {
      commands: [],
      skipped: [{ reason: "无可执行脚本", source: "classifier" }],
      isolationLevel: "L2",
    };
  }

  const commands: ExecCommand[] = [];
  const skipped: { reason: string; source: string }[] = [];

  for (const block of structure.shellCodeBlocks) {
    if (commands.length >= MAX_COMMANDS) break;
    const content = sanitizeText(block.content);
    if (content.trim().length === 0) continue;
    const forbidden = isForbidden(content);
    if (forbidden) {
      skipped.push({ reason: forbidden, source: `${block.filePath}#code-${block.index}` });
      continue;
    }
    commands.push({
      argv: ["bash", `code-block-${block.index}.sh`],
      scriptPath: `code-block-${block.index}.sh`,
      content,
      timeoutMs: 10_000,
    });
  }

  for (const ref of extractReferencedScripts(source)) {
    if (commands.length >= MAX_COMMANDS) break;
    const argv = scriptArgv(ref.ext, ref.path);
    if (!argv) {
      skipped.push({ reason: "不支持的脚本类型", source: ref.path });
      continue;
    }
    const file = source.files.find((f) => f.path === ref.path);
    if (!file) continue;
    const forbidden = isForbidden(file.content);
    if (forbidden) {
      skipped.push({ reason: forbidden, source: ref.path });
      continue;
    }
    commands.push({
      argv,
      scriptPath: ref.path,
      content: null,
      timeoutMs: 10_000,
    });
  }

  if (commands.length === 0) {
    for (const file of source.files) {
      if (commands.length >= MAX_COMMANDS) break;
      if (!ENTRY_SCRIPTS.has(baseName(file.path))) continue;
      const argv = scriptArgv(file.ext, file.path);
      if (!argv) continue;
      const forbidden = isForbidden(file.content);
      if (forbidden) {
        skipped.push({ reason: forbidden, source: file.path });
        continue;
      }
      commands.push({ argv, scriptPath: file.path, content: null, timeoutMs: 10_000 });
    }
  }

  if (commands.length === 0 && skipped.length === 0) {
    skipped.push({ reason: "未找到可执行的入口脚本", source: "plan" });
  }

  return { commands: commands.slice(0, MAX_COMMANDS), skipped, isolationLevel: "L2" };
}
