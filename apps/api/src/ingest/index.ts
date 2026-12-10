import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import dns from "node:dns/promises";
import { AppError, LIMITS, type SourceType } from "@skillsecurity/shared";
import type { InputFile } from "@skillsecurity/core";
import * as yauzl from "yauzl";

export type IngestResult = {
  type: SourceType;
  ref: string | null;
  files: InputFile[];
  contentHash: string;
};

const TEXT_EXTS = new Set([
  "md",
  "mdx",
  "markdown",
  "txt",
  "json",
  "yaml",
  "yml",
  "toml",
  "ini",
  "cfg",
  "conf",
  "env",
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
  "jsx",
  "ps1",
  "bat",
  "cmd",
  "rb",
  "pl",
  "php",
  "lua",
  "html",
  "htm",
  "css",
  "xml",
  "sql",
  "go",
  "rs",
  "java",
  "kt",
  "c",
  "h",
  "cpp",
  "hpp",
  "cs",
  "swift",
  "dockerfile",
  "gitignore",
  "npmrc",
]);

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

const MAX_FILE_COUNT = LIMITS.ZIP_MAX_FILES;
const MAX_WORKSPACE_BYTES = LIMITS.ZIP_UNCOMPRESSED_MAX_BYTES;

export function extOf(filePath: string): string {
  const base = filePath.split(/[\\/]/).pop() ?? filePath;
  const idx = base.lastIndexOf(".");
  if (idx <= 0) return "";
  return base.slice(idx + 1).toLowerCase();
}

export function isTextPath(filePath: string): boolean {
  const base = (filePath.split(/[\\/]/).pop() ?? "").toLowerCase();
  if (base === "dockerfile" || base === ".gitignore" || base === ".npmrc") return true;
  return TEXT_EXTS.has(extOf(filePath));
}

export function isScriptPath(filePath: string): boolean {
  return SCRIPT_EXTS.has(extOf(filePath));
}

function sha256(content: string): string {
  return createHash("sha256").update(content, "utf8").digest("hex");
}

function contentHashOf(files: InputFile[], type: SourceType): string {
  const hash = createHash("sha256");
  hash.update(type);
  for (const item of [...files].map((f) => f.sha256).sort()) hash.update(item);
  return hash.digest("hex");
}

function makeFile(filePath: string, content: string, size?: number): InputFile {
  return {
    path: filePath,
    content,
    ext: extOf(filePath),
    size: size ?? Buffer.byteLength(content, "utf8"),
    sha256: sha256(content),
  };
}

function safeFileName(name: string): string {
  const base = name.split(/[\\/]/).pop() ?? "upload";
  const cleaned = base.replace(/[^\w.\-\u4e00-\u9fa5]/g, "_").slice(0, 200);
  return cleaned.length > 0 ? cleaned : "upload.txt";
}

function decodeText(buffer: Buffer): string {
  if (buffer.includes(0)) throw new AppError("INVALID_INPUT", "文件包含二进制内容");
  return buffer.toString("utf8").replace(/^\uFEFF/, "");
}

export function ingestText(text: string): IngestResult {
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes === 0) throw new AppError("INVALID_INPUT", "文本不能为空");
  if (bytes > LIMITS.PASTE_MAX_BYTES) {
    throw new AppError("TOO_LARGE", `文本超过 ${LIMITS.PASTE_MAX_BYTES / 1024} KB 限制`);
  }
  const files = [makeFile("SKILL.md", text)];
  return { type: "text", ref: null, files, contentHash: contentHashOf(files, "text") };
}

export function ingestSingleFile(filename: string, buffer: Buffer): IngestResult {
  if (buffer.length > LIMITS.FILE_MAX_BYTES) {
    throw new AppError("TOO_LARGE", `文件超过 ${LIMITS.FILE_MAX_BYTES / 1024 / 1024} MB 限制`);
  }
  const name = safeFileName(filename);
  const ext = extOf(name);
  if (!["md", "mdx", "markdown", "txt"].includes(ext)) {
    throw new AppError("UNPROCESSABLE", "仅支持 .md / .txt 单文件；多文件请使用 zip");
  }
  const content = decodeText(buffer);
  const files = [makeFile(name, content, buffer.length)];
  return { type: "file", ref: name, files, contentHash: contentHashOf(files, "file") };
}

function validateEntryName(rawName: string): string {
  const name = rawName.replace(/\\/g, "/");
  if (name.startsWith("/") || /^[A-Za-z]:/.test(name)) {
    throw new AppError("INVALID_INPUT", "zip 中包含绝对路径");
  }
  const parts = name.split("/");
  if (parts.some((part) => part === "..")) {
    throw new AppError("INVALID_INPUT", "zip 中包含路径穿越（..）");
  }
  if (name.length > 1024) throw new AppError("INVALID_INPUT", "zip 中路径过长");
  return name;
}

export async function ingestZip(filename: string, buffer: Buffer): Promise<IngestResult> {
  if (buffer.length > LIMITS.ZIP_MAX_BYTES) {
    throw new AppError("TOO_LARGE", `zip 超过 ${LIMITS.ZIP_MAX_BYTES / 1024 / 1024} MB 限制`);
  }

  const files = await new Promise<InputFile[]>((resolve, reject) => {
    yauzl.fromBuffer(
      buffer,
      { lazyEntries: true, decodeStrings: true, validateEntrySizes: true },
      (openError, zipFile) => {
        if (openError || !zipFile) {
          reject(new AppError("UNPROCESSABLE", "无法解析 zip 文件"));
          return;
        }
        const collected: InputFile[] = [];
        let totalBytes = 0;
        let count = 0;

        zipFile.on("error", () => reject(new AppError("UNPROCESSABLE", "zip 读取失败")));
        zipFile.on("end", () => resolve(collected));
        zipFile.on("entry", (entry) => {
          try {
            const name = validateEntryName(entry.fileName);
            if (name.endsWith("/")) {
              zipFile.readEntry();
              return;
            }
            count += 1;
            if (count > MAX_FILE_COUNT) {
              throw new AppError("TOO_LARGE", `zip 文件数超过 ${MAX_FILE_COUNT}`);
            }
            totalBytes += entry.uncompressedSize;
            if (totalBytes > MAX_WORKSPACE_BYTES) {
              throw new AppError("TOO_LARGE", "zip 解压后体积超过限制");
            }
            if (entry.uncompressedSize > LIMITS.FILE_MAX_BYTES * 5) {
              throw new AppError("TOO_LARGE", "zip 中单个文件过大");
            }

            if (!isTextPath(name)) {
              collected.push(makeFile(name, "", entry.uncompressedSize));
              zipFile.readEntry();
              return;
            }

            zipFile.openReadStream(entry, (streamError, stream) => {
              if (streamError || !stream) {
                reject(new AppError("UNPROCESSABLE", "zip 条目读取失败"));
                return;
              }
              const chunks: Buffer[] = [];
              let size = 0;
              stream.on("data", (chunk: Buffer) => {
                size += chunk.length;
                if (size > LIMITS.FILE_MAX_BYTES * 5) {
                  stream.destroy();
                  reject(new AppError("TOO_LARGE", "zip 中单个文件过大"));
                  return;
                }
                chunks.push(chunk);
              });
              stream.on("error", () => reject(new AppError("UNPROCESSABLE", "zip 条目读取失败")));
              stream.on("end", () => {
                const content = decodeText(Buffer.concat(chunks));
                collected.push(makeFile(name, content, entry.uncompressedSize));
                zipFile.readEntry();
              });
            });
          } catch (error) {
            zipFile.close();
            reject(error);
          }
        });
        zipFile.readEntry();
      },
    );
  });

  if (files.length === 0) throw new AppError("UNPROCESSABLE", "zip 中没有可用文件");
  return {
    type: "zip",
    ref: safeFileName(filename),
    files,
    contentHash: contentHashOf(files, "zip"),
  };
}

const PRIVATE_HOST =
  /^(localhost|127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0|::1|172\.(1[6-9]|2\d|3[01])\.)/i;

function isPrivateAddress(address: string): boolean {
  const value = address.toLowerCase().replace(/^\[|\]$/g, "");
  if (value.includes(":")) {
    if (value === "::" || value === "::1") return true;
    if (value.startsWith("fe80:") || value.startsWith("fc") || value.startsWith("fd")) return true;
    if (value.startsWith("::ffff:")) return isPrivateAddress(value.slice(7));
    return false;
  }
  const parts = value.split(".").map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part))) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b !== undefined && b >= 64 && b <= 127) return true;
  if (a === 198 && b !== undefined && (b === 18 || b === 19)) return true;
  if (a !== undefined && a >= 224) return true;
  return false;
}

function isLoopbackAddress(address: string): boolean {
  const value = address.toLowerCase().replace(/^\[|\]$/g, "");
  if (value === "::1") return true;
  if (value.startsWith("::ffff:")) return isLoopbackAddress(value.slice(7));
  const parts = value.split(".").map(Number);
  return parts.length === 4 && parts[0] === 127 && parts.every((part) => Number.isInteger(part));
}

/**
 * 允许显式配置的主机解析到回环地址，用于本地 Git 加速器/代理（如 FastGithub 把
 * github.com 指到 127.0.0.1）。只放宽回环，其他内网段仍一律拒绝。
 */
export function isLoopbackProxyAllowed(
  hostname: string,
  addresses: { address: string }[],
  allowLoopbackHosts: string[],
): boolean {
  if (addresses.length === 0) return false;
  if (!allowLoopbackHosts.includes(hostname.toLowerCase())) return false;
  return addresses.every((item) => isLoopbackAddress(item.address));
}

export type ResolvedAddress = { address: string; family: number };

/**
 * 解析域名并确认所有地址都是公网地址，返回已校验的地址。
 * 调用方必须用返回值建立连接（DNS pinning），否则「先校验、后解析」仍可被 DNS rebinding 绕过。
 */
export async function resolvePublicHost(
  url: URL,
  options: {
    allowLoopbackHosts?: string[];
    onRelaxed?: (hostname: string) => void;
    errorScope?: "git" | "url";
  } = {},
): Promise<ResolvedAddress[]> {
  const scope = options.errorScope ?? "url";
  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  if (PRIVATE_HOST.test(hostname) || hostname.endsWith(".internal")) {
    throw new AppError(
      "FORBIDDEN",
      scope === "git" ? "不允许克隆内网或元数据地址" : "不允许访问内网或元数据地址",
    );
  }
  let addresses: ResolvedAddress[];
  try {
    addresses = await dns.lookup(hostname, { all: true });
  } catch {
    throw new AppError("INVALID_INPUT", scope === "git" ? "无法解析 Git 域名" : "无法解析域名");
  }
  const isPublic = addresses.length > 0 && addresses.every((item) => !isPrivateAddress(item.address));
  if (isPublic) return addresses;
  if (isLoopbackProxyAllowed(hostname, addresses, options.allowLoopbackHosts ?? [])) {
    options.onRelaxed?.(hostname);
    return addresses;
  }
  throw new AppError(
    "FORBIDDEN",
    scope === "git" ? "Git 域名解析到了内网地址" : "域名解析到了内网地址",
  );
}

const DEFAULT_GIT_ALLOWED_HOSTS = ["github.com", "gitlab.com", "gitee.com", "bitbucket.org"];

export function defaultGitAllowedHosts(): string[] {
  return [...DEFAULT_GIT_ALLOWED_HOSTS];
}

/**
 * Git 克隆由 git/curl 自己解析 DNS，无法钉住 IP，因此退化为域名白名单：
 * 白名单域名的 DNS 不受攻击者控制，能消除 rebinding 与「重定向到内网」两条路径。
 */
export function assertGitHostAllowed(hostname: string, allowedHosts: string[]): void {
  if (allowedHosts.length === 0) return;
  const host = hostname.toLowerCase();
  if (allowedHosts.some((entry) => host === entry || host.endsWith(`.${entry}`))) return;
  throw new AppError(
    "FORBIDDEN",
    "不允许从该域名克隆仓库；如确需使用，请在 GIT_ALLOWED_HOSTS 中配置",
  );
}

export function assertGitUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new AppError("INVALID_INPUT", "Git URL 格式非法");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new AppError("INVALID_INPUT", "仅支持 http(s) Git URL");
  }
  if (url.username || url.password) {
    throw new AppError("INVALID_INPUT", "Git URL 不能包含凭据");
  }
  if (PRIVATE_HOST.test(url.hostname) || url.hostname.endsWith(".internal")) {
    throw new AppError("FORBIDDEN", "不允许克隆内网或元数据地址");
  }
  return url;
}

/** 通用公网 URL 校验：协议、凭据、内网地址与 DNS 解析结果。 */
export async function assertPublicHttpUrl(raw: string): Promise<URL> {
  const url = assertGitUrl(raw);
  await resolvePublicHost(url);
  return url;
}

/** 国内服务器可通过代理前缀克隆 github.com，例如 https://ghproxy.net/ + 原始 URL。 */
export function applyGitCloneProxy(url: URL, proxy: string | null): URL {
  if (!proxy || url.hostname !== "github.com") return url;
  return new URL(`${proxy}${url.toString()}`);
}

function runGit(args: string[], timeoutMs: number): Promise<void> {
  return new Promise((resolve, reject) => {
    execFile(
      "git",
      args,
      {
        timeout: timeoutMs,
        maxBuffer: 1024 * 1024,
        env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_ASKPASS: "echo" },
        windowsHide: true,
      },
      (error) => {
        if (error) reject(new AppError("TIMEOUT", "Git 克隆失败或超时"));
        else resolve();
      },
    );
  });
}

function walkDirectory(root: string): { path: string; size: number }[] {
  const out: { path: string; size: number }[] = [];
  const stack = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) break;
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      if (entry.name === ".git") continue;
      const full = path.join(current, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile()) {
        const stat = fs.lstatSync(full);
        out.push({ path: path.relative(root, full).replace(/\\/g, "/"), size: stat.size });
        if (out.length > MAX_FILE_COUNT) {
          throw new AppError("TOO_LARGE", `仓库文件数超过 ${MAX_FILE_COUNT}`);
        }
      }
    }
  }
  return out;
}

export async function ingestGit(
  rawUrl: string,
  options: {
    allowLoopbackHosts?: string[];
    onLoopbackRelaxed?: (hostname: string) => void;
    cloneProxy?: string | null;
    allowedHosts?: string[];
  } = {},
): Promise<IngestResult> {
  const url = assertGitUrl(rawUrl);
  assertGitHostAllowed(url.hostname, options.allowedHosts ?? DEFAULT_GIT_ALLOWED_HOSTS);
  await resolvePublicHost(url, {
    allowLoopbackHosts: options.allowLoopbackHosts,
    onRelaxed: options.onLoopbackRelaxed,
    errorScope: "git",
  });
  const cloneUrl = applyGitCloneProxy(url, options.cloneProxy ?? null);
  if (cloneUrl.toString() !== url.toString()) {
    // 代理节点同样必须是公网地址，避免把 Git 请求引向内网。
    await resolvePublicHost(cloneUrl);
  }
  const workRoot = fs.mkdtempSync(path.join(os.tmpdir(), "skillsecurity-git-"));
  const target = path.join(workRoot, "repo");
  const hooks = path.join(workRoot, "hooks");
  fs.mkdirSync(hooks, { recursive: true });

  try {
    await runGit(
      [
        "-c",
        `core.hooksPath=${hooks}`,
        "-c",
        "core.symlinks=false",
        "-c",
        "http.followRedirects=false",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        "--no-recurse-submodules",
        cloneUrl.toString(),
        target,
      ],
      LIMITS.GIT_CLONE_TIMEOUT_MS,
    );

    const entries = walkDirectory(target);
    const totalBytes = entries.reduce((sum, entry) => sum + entry.size, 0);
    if (totalBytes > LIMITS.GIT_WORKSPACE_MAX_BYTES) {
      throw new AppError("TOO_LARGE", "Git 工作区超过 100 MB 限制");
    }

    const files: InputFile[] = [];
    for (const entry of entries.slice(0, MAX_FILE_COUNT)) {
      if (!isTextPath(entry.path)) {
        files.push(makeFile(entry.path, "", entry.size));
        continue;
      }
      const full = path.join(target, entry.path);
      const buffer = fs.readFileSync(full);
      if (buffer.length > LIMITS.FILE_MAX_BYTES) {
        files.push(makeFile(entry.path, "", entry.size));
        continue;
      }
      try {
        files.push(makeFile(entry.path, decodeText(buffer), entry.size));
      } catch {
        files.push(makeFile(entry.path, "", entry.size));
      }
    }

    if (files.length === 0) throw new AppError("UNPROCESSABLE", "仓库中没有可扫描文件");
    return {
      type: "git",
      ref: url.toString(),
      files,
      contentHash: contentHashOf(files, "git"),
    };
  } finally {
    fs.rmSync(workRoot, { recursive: true, force: true });
  }
}
