import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  SandboxRunRequest,
  SandboxRunResult,
} from "@skillsecurity/shared";
import type { SandboxRunnerConfig } from "./config.js";
import { buildHoneytokens } from "./honeytokens.js";
import { buildOciConfig, buildRunscArgs } from "./oci.js";
import { capText, resolveInside, sanitizeOutput } from "./safety.js";
import { parseStrace, type ParsedEvents } from "./strace.js";

export interface SandboxBackend {
  run(request: SandboxRunRequest): Promise<SandboxRunResult>;
}

type CommandOutcome = {
  exitCode: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  spawnError: string | null;
};

/** workspace 总体积上限，防止通过多次请求耗尽沙箱磁盘。 */
const MAX_WORKSPACE_BYTES = 5 * 1024 * 1024;

function isRootfsReady(rootfs: string): boolean {
  try {
    return fs.statSync(rootfs).isDirectory();
  } catch {
    return false;
  }
}

/** 把 workspace 与内联脚本写入本次运行的 rootfs 副本。 */
function materializeWorkspace(
  rootfs: string,
  request: SandboxRunRequest,
): { ok: true } | { ok: false; error: string } {
  const workspaceRoot = path.join(rootfs, "workspace");
  fs.mkdirSync(workspaceRoot, { recursive: true });

  let totalBytes = 0;
  for (const file of request.workspace) {
    totalBytes += Buffer.byteLength(file.content, "utf8");
  }
  for (const command of request.commands) {
    if (command.content) totalBytes += Buffer.byteLength(command.content, "utf8");
  }
  if (totalBytes > MAX_WORKSPACE_BYTES) {
    return { ok: false, error: "workspace 总体积超过 5 MB 限制" };
  }

  for (const file of request.workspace) {
    const target = resolveInside(workspaceRoot, file.path);
    if (!target) return { ok: false, error: `workspace 路径非法：${file.path.slice(0, 200)}` };
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, file.content, { encoding: "utf8", mode: 0o644 });
  }

  for (const command of request.commands) {
    if (!command.scriptPath || command.content === null) continue;
    const target = resolveInside(workspaceRoot, command.scriptPath);
    if (!target) return { ok: false, error: `脚本路径非法：${command.scriptPath.slice(0, 200)}` };
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, command.content, { encoding: "utf8", mode: 0o644 });
  }

  return { ok: true };
}

function materializeHoneytokens(rootfs: string, sentinel: string): string[] {
  const written: string[] = [];
  for (const token of buildHoneytokens(sentinel)) {
    const relative = token.path.replace(/^\//, "");
    const target = resolveInside(rootfs, relative);
    if (!target) continue;
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, token.content, { encoding: "utf8", mode: 0o644 });
    written.push(token.path);
  }
  return written;
}

function collectLogFiles(dir: string, out: string[], depth = 0): void {
  if (depth > 4) return;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectLogFiles(full, out, depth + 1);
    } else if (entry.isFile()) {
      try {
        const stat = fs.statSync(full);
        if (stat.size > 2 * 1024 * 1024) continue;
        out.push(fs.readFileSync(full, "utf8"));
      } catch {
        // 日志读取失败不影响主流程
      }
    }
  }
}

function killTree(pid: number | undefined): void {
  if (pid === undefined) return;
  try {
    if (process.platform === "win32") {
      process.kill(pid, "SIGKILL");
    } else {
      process.kill(-pid, "SIGKILL");
    }
  } catch {
    // 进程可能已退出
  }
}

function runProcess(
  executable: string,
  args: string[],
  timeoutMs: number,
): Promise<CommandOutcome> {
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let spawnError: string | null = null;
    let finished = false;

    const child = spawn(executable, args, {
      stdio: ["ignore", "pipe", "pipe"],
      detached: process.platform !== "win32",
      env: {
        PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
        LANG: "C",
      },
    });

    const finish = (exitCode: number | null): void => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve({
        exitCode,
        timedOut,
        stdout: capText(sanitizeOutput(stdout), 20_000),
        stderr: capText(sanitizeOutput(stderr), 20_000),
        spawnError,
      });
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child.pid);
    }, timeoutMs);

    child.stdout?.on("data", (chunk: Buffer) => {
      if (stdout.length < 64 * 1024) stdout += chunk.toString("utf8");
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderr.length < 64 * 1024) stderr += chunk.toString("utf8");
    });
    child.on("error", (error) => {
      spawnError = error.message.slice(0, 500);
      finish(null);
    });
    child.on("close", (code) => finish(code));
  });
}

function mergeEvents(target: ParsedEvents, incoming: ParsedEvents): void {
  const fileSeen = new Set(target.fileEvents.map((event) => `${event.operation}:${event.path}`));
  const netSeen = new Set(target.netEvents.map((event) => `${event.host}:${event.path ?? ""}`));
  const honeySeen = new Set(target.honeytokenHits.map((hit) => hit.path));

  for (const event of incoming.fileEvents) {
    const key = `${event.operation}:${event.path}`;
    if (fileSeen.has(key) || target.fileEvents.length >= 500) continue;
    fileSeen.add(key);
    target.fileEvents.push(event);
  }
  for (const event of incoming.netEvents) {
    const key = `${event.host}:${event.path ?? ""}`;
    if (netSeen.has(key) || target.netEvents.length >= 500) continue;
    netSeen.add(key);
    target.netEvents.push(event);
  }
  for (const hit of incoming.honeytokenHits) {
    if (honeySeen.has(hit.path) || target.honeytokenHits.length >= 100) continue;
    honeySeen.add(hit.path);
    target.honeytokenHits.push(hit);
  }
}

/** 真实 gVisor 后端：每个命令一个一次性容器，跑完即销毁。 */
export class RunscBackend implements SandboxBackend {
  constructor(private readonly config: SandboxRunnerConfig) {}

  async run(request: SandboxRunRequest): Promise<SandboxRunResult> {
    const start = Date.now();
    const sentinel = `SS-HONEY-${randomUUID()}`;
    const events: ParsedEvents = { fileEvents: [], netEvents: [], honeytokenHits: [] };
    const stdoutParts: string[] = [];
    const stderrParts: string[] = [];
    let lastExit: number | null = null;
    let lastError: string | null = null;

    if (!isRootfsReady(this.config.rootfs)) {
      return this.failure(request, start, `沙箱 rootfs 未就绪：${this.config.rootfs}`);
    }

    const runDir = fs.mkdtempSync(path.join(this.config.workRoot, "run-"));
    const rootfs = path.join(runDir, "rootfs");
    const stateDir = path.join(runDir, "state");
    const logDir = path.join(runDir, "logs");

    try {
      fs.cpSync(this.config.rootfs, rootfs, {
        recursive: true,
        dereference: false,
        verbatimSymlinks: true,
        errorOnExist: false,
      });
      fs.mkdirSync(stateDir, { recursive: true });
      fs.mkdirSync(logDir, { recursive: true });

      const materialized = materializeWorkspace(rootfs, request);
      if (!materialized.ok) {
        return this.failure(request, start, materialized.error);
      }
      materializeHoneytokens(rootfs, sentinel);

      const deadline = start + request.timeoutMs;
      for (const command of request.commands) {
        const remaining = deadline - Date.now();
        if (remaining <= 1000) {
          lastError = "沙箱总时长超时";
          break;
        }
        // 复用同一份只读 rootfs；config.json 放在 bundle 根（runDir），
        // root.path 相对 bundle 指向 rootfs。
        const ociConfig = buildOciConfig({
          argv: command.argv,
          cwd: "/workspace",
          rootless: this.config.rootless,
        });
        fs.writeFileSync(
          path.join(runDir, "config.json"),
          JSON.stringify(ociConfig, null, 2),
          "utf8",
        );

        const containerId = `ss-${randomUUID().slice(0, 12)}`;
        const args = buildRunscArgs({
          runscPath: this.config.runscPath,
          stateDir,
          bundleDir: runDir,
          logDir,
          containerId,
          ignoreCgroups: this.config.rootless,
          directfs: this.config.directfs,
        });
        const executable = args.shift() ?? this.config.runscPath;
        const commandTimeout = Math.max(1000, Math.min(command.timeoutMs, remaining));
        const outcome = await runProcess(executable, args, commandTimeout);

        if (outcome.spawnError) {
          lastError = `runsc 启动失败：${outcome.spawnError}`;
        }
        if (outcome.timedOut) {
          lastError = `命令执行超时（${commandTimeout}ms）`;
        }
        if (outcome.exitCode !== null) lastExit = outcome.exitCode;
        stdoutParts.push(outcome.stdout);
        stderrParts.push(outcome.stderr);

        const logChunks: string[] = [];
        collectLogFiles(logDir, logChunks);
        mergeEvents(events, parseStrace([...logChunks, outcome.stderr].join("\n"), sentinel));

        if (outcome.spawnError) break;
      }

      const durationMs = Date.now() - start;
      const error = lastError;

      return {
        status: "ran",
        isolationLevel: request.isolationLevel,
        durationMs,
        exitCode: lastExit,
        stdout: capText(sanitizeOutput(stdoutParts.join("\n")), 20_000),
        stderr: capText(sanitizeOutput(stderrParts.join("\n")), 20_000),
        fileEvents: events.fileEvents,
        netEvents: events.netEvents,
        honeytokenHits: events.honeytokenHits,
        error,
      };
    } catch (error) {
      return this.failure(
        request,
        start,
        error instanceof Error ? error.message.slice(0, 500) : "沙箱执行失败",
      );
    } finally {
      try {
        fs.rmSync(runDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
      } catch {
        // runsc 可能延迟释放 null-netns 挂载；再异步重试一次，仍失败则留给启动清理。
        setTimeout(() => {
          try {
            fs.rmSync(runDir, { recursive: true, force: true });
          } catch {
            // 忽略：目录位于受控 workRoot，启动时会清理。
          }
        }, 10_000).unref();
      }
    }
  }

  private failure(
    request: SandboxRunRequest,
    start: number,
    error: string,
  ): SandboxRunResult {
    return {
      status: "failed",
      isolationLevel: request.isolationLevel,
      durationMs: Date.now() - start,
      exitCode: null,
      stdout: "",
      stderr: "",
      fileEvents: [],
      netEvents: [],
      honeytokenHits: [],
      error: error.slice(0, 1000),
    };
  }
}

/**
 * dry-run 后端：明确不执行任何不可信代码，返回 failed。
 * 用于本地开发/测试，保持 fail-closed，绝不伪装成「已动态验证」。
 */
export class DryRunBackend implements SandboxBackend {
  async run(request: SandboxRunRequest): Promise<SandboxRunResult> {
    return {
      status: "failed",
      isolationLevel: request.isolationLevel,
      durationMs: 0,
      exitCode: null,
      stdout: "",
      stderr: "",
      fileEvents: [],
      netEvents: [],
      honeytokenHits: [],
      error: "dry-run 后端：未执行任何代码（fail closed）",
    };
  }
}

export function createBackend(config: SandboxRunnerConfig): SandboxBackend {
  return config.backend === "dry-run" ? new DryRunBackend() : new RunscBackend(config);
}

export function defaultWorkRoot(): string {
  return path.join(os.tmpdir(), "skillsecurity-run");
}
