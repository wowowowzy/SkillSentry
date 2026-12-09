import path from "node:path";

/** 去掉 ANSI 转义、控制字符、C1 控制、双向控制符，避免污染日志与前端。 */
export function sanitizeOutput(value: string): string {
  return value
    // eslint-disable-next-line no-control-regex
    .replace(/\u001B\[[0-9;?]*[ -/]*[@-~]/g, "")
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g, "")
    .replace(/[\u202A-\u202E\u2066-\u2069]/g, "")
    .replace(/\r\n?/g, "\n");
}

export function capText(value: string, max = 20_000): string {
  if (value.length <= max) return value;
  return `${value.slice(0, max)}\n…[截断 ${value.length - max} 字符]`;
}

/**
 * 把请求中的相对路径解析成 workspace 内的安全绝对路径。
 * 拒绝绝对路径、盘符、`..` 片段、NUL。
 */
export function resolveInside(root: string, relative: string): string | null {
  if (relative.includes("\u0000")) return null;
  const normalized = relative.replace(/\\/g, "/");
  if (normalized.startsWith("/") || /^[A-Za-z]:/.test(normalized)) return null;
  const parts = normalized.split("/").filter((part) => part.length > 0 && part !== ".");
  if (parts.length === 0) return null;
  if (parts.some((part) => part === "..")) return null;

  const resolved = path.resolve(root, ...parts);
  const rootWithSep = root.endsWith(path.sep) ? root : `${root}${path.sep}`;
  if (resolved !== root && !resolved.startsWith(rootWithSep)) return null;
  return resolved;
}

export function posixRelative(root: string, absolute: string): string {
  return path.relative(root, absolute).split(path.sep).join("/");
}
