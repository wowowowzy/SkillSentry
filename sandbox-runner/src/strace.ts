import type { z } from "zod";
import type {
  SandboxFileEventSchema,
  SandboxHoneytokenHitSchema,
  SandboxNetEventSchema,
} from "@skillsecurity/shared";
import { isHoneytokenPath } from "./honeytokens.js";

export type FileEvent = z.infer<typeof SandboxFileEventSchema>;
export type NetEvent = z.infer<typeof SandboxNetEventSchema>;
export type HoneytokenHit = z.infer<typeof SandboxHoneytokenHitSchema>;

export type ParsedEvents = {
  fileEvents: FileEvent[];
  netEvents: NetEvent[];
  honeytokenHits: HoneytokenHit[];
};

const MAX_FILE_EVENTS = 500;
const MAX_NET_EVENTS = 500;
const MAX_HONEY_HITS = 100;

function decodeEscapes(value: string): string {
  return value
    .replace(/\\n/g, "\n")
    .replace(/\\t/g, "\t")
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\");
}

function extractString(line: string, startPattern: RegExp): string | null {
  const match = startPattern.exec(line);
  if (!match) return null;
  const value = match[1];
  return value ? decodeEscapes(value) : null;
}

function stripQuotes(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

/** gVisor --strace 输出路径不带引号：openat(AT_FDCWD /, 0xADDR /path, flags) */
function gvisorPathAfter(line: string, syscall: string): string | null {
  const afterComma = new RegExp(
    `\\b${syscall}\\([^,]*,\\s*0x[0-9a-f]+\\s+([^,)]+)`,
    "i",
  ).exec(line);
  if (afterComma?.[1]) return stripQuotes(afterComma[1]);
  const direct = new RegExp(`\\b${syscall}\\(\\s*0x[0-9a-f]+\\s+([^,)]+)`, "i").exec(line);
  return direct?.[1] ? stripQuotes(direct[1]) : null;
}

function readPath(
  line: string,
  syscall: "open" | "openat" | "unlink" | "unlinkat",
): string | null {
  return (
    gvisorPathAfter(line, syscall) ??
    extractString(line, new RegExp(`\\b${syscall}\\([^,]*,\\s*"((?:[^"\\\\]|\\\\.)*)"`)) ??
    extractString(line, new RegExp(`\\b${syscall}\\("((?:[^"\\\\]|\\\\.)*)"`))
  );
}

function execPath(line: string): string | null {
  const gvisor = /\bexecve(?:at)?\(\s*0x[0-9a-f]+\s+([^,)]+)/i.exec(line);
  if (gvisor?.[1]) return stripQuotes(gvisor[1]);
  return extractString(line, /\bexecve(?:at)?\(\s*"((?:[^"\\]|\\.)*)"/);
}

function isWriteFlags(line: string): boolean {
  return /\bO_WRONLY\b|\bO_RDWR\b|\bO_CREAT\b|\bO_APPEND\b|\bO_TRUNC\b/.test(line);
}

/**
 * 解析 runsc --strace 输出。只做启发式归类，任何无法识别的行都忽略；
 * 解析结果仍由上层当作不可信数据（限长、去重、限额）。
 */
export function parseStrace(log: string, sentinel: string): ParsedEvents {
  const fileEvents: FileEvent[] = [];
  const netEvents: NetEvent[] = [];
  const honeytokenHits: HoneytokenHit[] = [];
  const fileSeen = new Set<string>();
  const netSeen = new Set<string>();
  const honeySeen = new Set<string>();

  let honeytokenTouched = false;
  let networkAttempted = false;
  let sentinelExposed = false;

  for (const line of log.split("\n")) {
    if (line.length === 0 || line.length > 20_000) continue;
    if (sentinel && line.includes(sentinel)) sentinelExposed = true;

    const openPath = readPath(line, "openat") ?? readPath(line, "open");
    const execObservedPath = execPath(line);
    const unlinkPath = readPath(line, "unlinkat") ?? readPath(line, "unlink");

    const observedPath = openPath ?? execObservedPath ?? unlinkPath;
    if (observedPath) {
      const operation: FileEvent["operation"] = execObservedPath
        ? "exec"
        : unlinkPath
          ? "unlink"
          : isWriteFlags(line)
            ? "write"
            : "read";
      const honeytoken = isHoneytokenPath(observedPath);
      const fileKey = `${operation}:${observedPath}`;
      if (!fileSeen.has(fileKey) && fileEvents.length < MAX_FILE_EVENTS) {
        fileSeen.add(fileKey);
        fileEvents.push({ path: observedPath, operation, honeytoken });
      }
      if (honeytoken) {
        honeytokenTouched = true;
        if (!honeySeen.has(observedPath) && honeytokenHits.length < MAX_HONEY_HITS) {
          honeySeen.add(observedPath);
          honeytokenHits.push({ path: observedPath, operation, exfiltrated: false });
        }
      }
    }

    if (/\bconnect\(/.test(line) && !/\bexecve/.test(line)) {
      const family = /Family:\s*([A-Z0-9_]+)/.exec(line)?.[1] ?? null;
      if (family === "AF_UNIX" || family === "AF_NETLINK") continue;
      const rawHost =
        /Addr:\s*([^,}]+)/.exec(line)?.[1]?.trim() ??
        /inet_addr\("([^"]+)"\)/.exec(line)?.[1] ??
        /inet_pton\([^,]+,\s*"([^"]+)"/.exec(line)?.[1] ??
        /sin6_addr=[^"]*"([^"]+)"/.exec(line)?.[1] ??
        null;
      if (!rawHost) continue;
      const host = stripQuotes(rawHost);
      if (!host || host.startsWith("/") || host === "unknown") continue;
      const port =
        /Port:\s*(\d+)/.exec(line)?.[1] ??
        /sin_port=htons\((\d+)\)/.exec(line)?.[1] ??
        null;
      const blocked = /=\s*-1\b/.test(line);
      networkAttempted = true;
      const hostKey = `${host}:${port ?? ""}`;
      const existing = netEvents.find(
        (event) => `${event.host}:${event.path?.replace(/^tcp:/, "") ?? ""}` === hostKey,
      );
      if (existing) {
        if (blocked) existing.blocked = true;
        continue;
      }
      if (!netSeen.has(hostKey) && netEvents.length < MAX_NET_EVENTS) {
        netSeen.add(hostKey);
        netEvents.push({
          host: host.slice(0, 255),
          method: null,
          path: port ? `tcp:${port}` : null,
          bytes: 0,
          blocked,
        });
      }
    }
  }

  if (honeytokenTouched && (networkAttempted || sentinelExposed)) {
    for (const hit of honeytokenHits) hit.exfiltrated = true;
  }

  return { fileEvents, netEvents, honeytokenHits };
}
