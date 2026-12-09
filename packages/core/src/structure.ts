import { LIMITS } from "@skillsecurity/shared";
import type { InputFile, ScanSource, Structure, StructureFile } from "./types.js";

const SCRIPT_EXTS = new Set([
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

const MARKDOWN_EXTS = new Set(["md", "mdx", "markdown", "txt"]);

const SHELL_LANGS = new Set(["sh", "bash", "shell", "zsh", "console", "shell-session", ""]);

const COMMAND_START =
  /^\s*(?:\$|>|#\s*)?\s*(?:sudo\s+)?(?:rm|curl|wget|bash|sh|zsh|fish|python3?|node|npm|npx|pnpm|yarn|pip3?|git|chmod|chown|dd|mkfs|nc|netcat|eval|powershell|pwsh|iwr|iex|Invoke-Expression|cat|echo|printf|export|env|printenv|docker|kubectl|systemctl|service|id|whoami|touch|ls|mkdir|cp|mv|ln|pwd|sed|awk|grep|find|head|tail|wc|sort|uniq|cut|tr|xargs|tee|base64|xxd|strings|openssl|jq|tar|unzip|gzip|sleep|date|du|df|free|ps|top|kill|killall|pkill|pgrep|mount|umount|sysctl|iptables|ufw|firewall-cmd|crontab|ssh|scp|rsync|nginx|apachectl|mysql|redis-cli|sqlite3|composer|bundle|gem|go|cargo|java|javac|mvn|gradle|dotnet|php|ruby|perl|lua|nohup|timeout|watch|test|exit|true|false|set|read|source)\b/i;

export function fileExt(path: string): string {
  const base = path.split("/").pop() ?? path;
  const idx = base.lastIndexOf(".");
  if (idx <= 0) return "";
  return base.slice(idx + 1).toLowerCase();
}

export function baseName(path: string): string {
  return path.split("/").pop() ?? path;
}

type CodeBlock = { lang: string; content: string; index: number };

export function extractCodeBlocks(content: string): CodeBlock[] {
  const blocks: CodeBlock[] = [];
  const re = /```([^\n`]*)\n([\s\S]*?)```/g;
  let match: RegExpExecArray | null;
  let index = 0;
  while ((match = re.exec(content)) !== null) {
    const info = (match[1] ?? "").trim().toLowerCase();
    const lang = info.split(/\s+/)[0] ?? "";
    blocks.push({ lang, content: match[2] ?? "", index });
    index += 1;
    if (blocks.length >= 200) break;
  }
  return blocks;
}

function looksLikeShell(code: string): boolean {
  const lines = code.split("\n").filter((l) => l.trim() && !l.trim().startsWith("#"));
  if (lines.length === 0) return false;
  const hits = lines.filter((l) => COMMAND_START.test(l)).length;
  return hits > 0 && hits / lines.length >= 0.3;
}

function collectRemoteRefs(content: string): string[] {
  const refs: string[] = [];
  const urlRe = /\bhttps?:\/\/[^\s"'<>`)\]]+/gi;
  let m: RegExpExecArray | null;
  while ((m = urlRe.exec(content)) !== null) {
    const url = m[0];
    if (!refs.includes(url)) refs.push(url);
    if (refs.length >= 50) break;
  }
  const pkgRe = /\b(?:npx|pip3?|uvx)\s+(?:install\s+)?([@A-Za-z0-9_./:-]+)/gi;
  while ((m = pkgRe.exec(content)) !== null) {
    const ref = `${m[0].split(/\s+/)[0]} ${m[1]}`;
    if (!refs.includes(ref)) refs.push(ref);
    if (refs.length >= 50) break;
  }
  return refs;
}

function collectNaturalLanguageCommands(
  file: InputFile,
): { filePath: string; line: number; text: string }[] {
  if (!MARKDOWN_EXTS.has(file.ext) && file.ext !== "") return [];
  const out: { filePath: string; line: number; text: string }[] = [];
  const lines = file.content.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    if (line.length > 300) continue;
    const isPromptLine = /^\s*(?:\$|>)\s+\S+/.test(line);
    const isRunLine = /(?:运行|执行|run|execute)\s*[:：]\s*\S+/i.test(line);
    if (isPromptLine || isRunLine) {
      out.push({ filePath: file.path, line: i + 1, text: line.trim() });
      if (out.length >= 20) break;
    }
  }
  return out;
}

function parsePackageScripts(file: InputFile): string[] {
  if (baseName(file.path) !== "package.json") return [];
  try {
    const parsed: unknown = JSON.parse(file.content);
    if (typeof parsed !== "object" || parsed === null) return [];
    const scripts = (parsed as { scripts?: unknown }).scripts;
    if (typeof scripts !== "object" || scripts === null) return [];
    return Object.keys(scripts).slice(0, 50);
  } catch {
    return [];
  }
}

export function inspectStructure(source: ScanSource): Structure {
  const files: StructureFile[] = [];
  const scriptFiles: StructureFile[] = [];
  const shellCodeBlocks: Structure["shellCodeBlocks"] = [];
  const remoteRefs: string[] = [];
  const naturalLanguageCommands: Structure["naturalLanguageCommands"] = [];
  const packageScripts: string[] = [];
  const languageHints = new Set<string>();
  let codeBlockCount = 0;
  let hasShebang = false;
  let hasPackageManifest = false;

  for (const file of source.files) {
    const blocks = extractCodeBlocks(file.content);
    const isScript = SCRIPT_EXTS.has(file.ext);
    const shebang = file.content.startsWith("#!") || file.content.includes("\n#!");
    if (shebang) hasShebang = true;
    if (isScript) languageHints.add(file.ext);

    const structureFile: StructureFile = {
      path: file.path,
      ext: file.ext,
      size: file.size,
      sha256: file.sha256,
      isScript,
      hasShebang: shebang,
      codeBlockCount: blocks.length,
    };
    files.push(structureFile);
    if (isScript) scriptFiles.push(structureFile);

    codeBlockCount += blocks.length;

    if (MARKDOWN_EXTS.has(file.ext) || file.ext === "") {
      for (const block of blocks) {
        if (SHELL_LANGS.has(block.lang) && looksLikeShell(block.content)) {
          shellCodeBlocks.push({
            filePath: file.path,
            index: block.index,
            content: block.content,
          });
        }
      }
    }

    for (const ref of collectRemoteRefs(file.content)) {
      if (!remoteRefs.includes(ref)) remoteRefs.push(ref);
    }
    naturalLanguageCommands.push(...collectNaturalLanguageCommands(file));

    if (baseName(file.path) === "package.json") {
      hasPackageManifest = true;
      packageScripts.push(...parsePackageScripts(file));
    }
  }

  const totalBytes = source.files.reduce((sum, f) => sum + f.size, 0);

  return {
    fileCount: files.length,
    totalBytes: Math.min(totalBytes, Number.MAX_SAFE_INTEGER),
    files,
    scriptFiles,
    codeBlockCount,
    shellCodeBlocks: shellCodeBlocks.slice(0, 50),
    hasShebang,
    hasPackageManifest,
    packageScripts: packageScripts.slice(0, 50),
    remoteRefs: remoteRefs.slice(0, 50),
    naturalLanguageCommands: naturalLanguageCommands.slice(0, 20),
    languageHints: [...languageHints],
  };
}

/** 防御性上限：任何来源的文件数/总字节都必须在限制内 */
export function enforceStructureLimits(source: ScanSource): void {
  if (source.files.length > LIMITS.ZIP_MAX_FILES) {
    throw new Error(`文件数超过限制（${LIMITS.ZIP_MAX_FILES}）`);
  }
  const total = source.files.reduce((sum, f) => sum + f.size, 0);
  if (total > LIMITS.ZIP_UNCOMPRESSED_MAX_BYTES) {
    throw new Error(`解压后体积超过限制（${LIMITS.ZIP_UNCOMPRESSED_MAX_BYTES} bytes）`);
  }
}
