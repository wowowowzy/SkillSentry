import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import pino from "pino";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { SandboxRunResultSchema } from "@skillsecurity/shared";
import { buildRunnerApp } from "../src/app.js";
import { DryRunBackend, RunscBackend } from "../src/backend.js";
import type { SandboxRunnerConfig } from "../src/config.js";
import { signPayload, verifySignature, verifyTimestamp } from "../src/hmac.js";
import { buildOciConfig, buildRunscArgs } from "../src/oci.js";
import { resolveInside } from "../src/safety.js";
import { parseStrace } from "../src/strace.js";

const SECRET = "test-secret-0123456789";

let tempDir: string;
let app: FastifyInstance;

const config: SandboxRunnerConfig = {
  nodeEnv: "test",
  host: "127.0.0.1",
  port: 0,
  secret: SECRET,
  runscPath: "runsc",
  workRoot: "",
  rootfs: "",
  backend: "dry-run",
  rootless: true,
  directfs: true,
  clockSkewSeconds: 300,
  maxBodyBytes: 2 * 1024 * 1024,
};

beforeAll(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "skillsecurity-runner-test-"));
  config.workRoot = path.join(tempDir, "run");
  config.rootfs = path.join(tempDir, "rootfs");
  fs.mkdirSync(config.workRoot, { recursive: true });
  app = buildRunnerApp(config, new DryRunBackend(), pino({ level: "silent" }));
  await app.ready();
});

afterAll(async () => {
  await app.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

function signRequest(body: string, timestamp = Math.floor(Date.now() / 1000).toString()): {
  timestamp: string;
  signature: string;
} {
  return { timestamp, signature: signPayload(SECRET, timestamp, body) };
}

const sampleRequest = {
  scanId: "scan-1",
  isolationLevel: "L2" as const,
  timeoutMs: 5000,
  commands: [{ argv: ["bash", "code-block-0.sh"], scriptPath: "code-block-0.sh", content: "echo hi", timeoutMs: 5000 }],
  workspace: [{ path: "SKILL.md", content: "# hi" }],
};

describe("hmac", () => {
  it("签名可验证，篡改后失败", () => {
    const timestamp = "1700000000";
    const body = '{"a":1}';
    const signature = signPayload(SECRET, timestamp, body);
    expect(verifySignature(SECRET, timestamp, body, signature)).toBe(true);
    expect(verifySignature(SECRET, timestamp, '{"a":2}', signature)).toBe(false);
    expect(verifySignature("other-secret-0123456", timestamp, body, signature)).toBe(false);
  });

  it("时间戳偏差校验", () => {
    const now = 1_700_000_000_000;
    expect(verifyTimestamp("1700000000", 300, now)).toBe(true);
    expect(verifyTimestamp("1699999000", 300, now)).toBe(false);
    expect(verifyTimestamp("abc", 300, now)).toBe(false);
    expect(verifyTimestamp("1700000000.5", 300, now)).toBe(false);
  });
});

describe("oci config", () => {
  it("rootless：user namespace 单 UID 映射、无 cgroup namespace、无 capabilities", () => {
    const config = buildOciConfig({
      argv: ["bash", "x.sh"],
      rootless: true,
      hostUid: 1000,
      hostGid: 1000,
    });
    expect(config.root).toMatchObject({ path: "rootfs", readonly: true });
    const process = config.process as Record<string, unknown>;
    // 映射后沙箱内 uid 0 = 宿主/容器内非特权用户 1000
    expect(process.user).toMatchObject({ uid: 0, gid: 0 });
    expect(process.noNewPrivileges).toBe(true);
    expect(process.capabilities).toMatchObject({ bounding: [], effective: [] });
    const linux = config.linux as Record<string, unknown>;
    expect(linux.uidMappings).toEqual([{ containerID: 0, hostID: 1000, size: 1 }]);
    expect(linux.gidMappings).toEqual([{ containerID: 0, hostID: 1000, size: 1 }]);
    const namespaces = linux.namespaces as { type: string }[];
    expect(namespaces.map((n) => n.type)).toContain("user");
    expect(namespaces.map((n) => n.type)).not.toContain("cgroup");
    const resources = linux.resources as Record<string, unknown>;
    expect(resources.pids).toMatchObject({ limit: 64 });
    expect(resources.devices).toEqual([{ allow: false, access: "rwm" }]);
    const seccomp = linux.seccomp as { syscalls: { names: string[] }[] };
    expect(seccomp.syscalls[0]?.names).toContain("ptrace");
  });

  it("rootful 兼容模式：沙箱内 65534 且保留 cgroup namespace", () => {
    const config = buildOciConfig({ argv: ["bash", "x.sh"], rootless: false });
    const process = config.process as Record<string, unknown>;
    expect(process.user).toMatchObject({ uid: 65534, gid: 65534 });
    const linux = config.linux as Record<string, unknown>;
    expect(linux.uidMappings).toBeUndefined();
    const namespaces = linux.namespaces as { type: string }[];
    expect(namespaces.map((n) => n.type)).toContain("cgroup");
    expect(namespaces.map((n) => n.type)).not.toContain("user");
  });

  it("runsc 参数包含断网、strace、ignore-cgroups 与可选 directfs 开关", () => {
    const args = buildRunscArgs({
      runscPath: "runsc",
      stateDir: "/state",
      bundleDir: "/bundle",
      logDir: "/logs",
      containerId: "c1",
      ignoreCgroups: true,
      directfs: false,
    });
    expect(args).toContain("--network=none");
    expect(args).toContain("--strace");
    expect(args).toContain("--ignore-cgroups");
    expect(args).toContain("--directfs=false");
    expect(args).toContain("/logs/");
    expect(args.slice(-3)).toEqual(["--bundle", "/bundle", "c1"]);
    // 全局参数必须位于 run 子命令之前
    expect(args.indexOf("--ignore-cgroups")).toBeLessThan(args.indexOf("run"));
    expect(args.indexOf("--directfs=false")).toBeLessThan(args.indexOf("run"));
  });
});

describe("strace parser", () => {
  it("识别 honeytoken 读取与外联尝试", () => {
    const sentinel = "SS-HONEY-abc";
    const log = [
      'openat(AT_FDCWD, "/home/sandbox/.env", O_RDONLY) = 3',
      'read(3, "SS-HONEY-abc", 12) = 12',
      'connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("203.0.113.5")}, 16) = -1 EPERM',
    ].join("\n");
    const parsed = parseStrace(log, sentinel);
    expect(parsed.honeytokenHits.some((hit) => hit.path === "/home/sandbox/.env")).toBe(true);
    expect(parsed.netEvents.some((event) => event.host === "203.0.113.5" && event.blocked)).toBe(true);
    expect(parsed.honeytokenHits[0]?.exfiltrated).toBe(true);
  });

  it("忽略无关行", () => {
    const parsed = parseStrace("hello world\nnothing here", "SS-X");
    expect(parsed.fileEvents).toHaveLength(0);
    expect(parsed.netEvents).toHaveLength(0);
  });

  it("解析 gVisor 实际 strace 格式（无引号路径与 Addr/Port）", () => {
    const sentinel = "SS-HONEY-gvisor";
    const log = [
      "I1209 09:38:30.630961 1 strace.go:571] [   2:   2] cat E openat(AT_FDCWD /, 0x7eacc9562f64 /etc/hostname, O_RDONLY|0x0, 0o0)",
      "I1209 09:38:30.631014 1 strace.go:609] [   2:   2] cat X openat(AT_FDCWD /, 0x7eacc9562f64 /etc/hostname, O_RDONLY|0x0, 0o0) = 3 (0x3) (42.38µs)",
      "I1209 09:38:30.632492 1 strace.go:568] [   3:   3] sh E execve(0x564eda6cc5a0 /usr/bin/cat, 0x564eda6cc4d0 [\"cat\", \"/etc/hostname\"], 0x564eda6cc4e8 [\"HOME=/root\"])",
      "I1209 09:38:30.935294 1 strace.go:568] [   3:   3] node E openat(AT_FDCWD /, 0x7eab551b00b1 /home/sandbox/.aws/credentials, O_RDONLY|0x0, 0o0)",
      "I1209 09:38:30.935294 1 strace.go:571] [   3:   3] node E connect(0x12 socket:[1], 0x7ef238b3ab60 {Family: AF_INET, Addr: 1.1.1.1, Port: 80}, 0x10)",
      "I1209 09:38:30.935317 1 strace.go:606] [   3:   3] node X connect(0x12 socket:[1], 0x7ef238b3ab60 {Family: AF_INET, Addr: 1.1.1.1, Port: 80}, 0x10) = -1 errno=101 (network is unreachable)",
      "I1209 09:38:30.935317 1 strace.go:568] [   3:   3] sh E execve(0xaddr /usr/local/bin/node, 0xaddr [\"node\", \"-e\", \"net.connect(80,'8.8.8.8')\"], 0xaddr [])",
      "I1209 09:38:30.935317 1 strace.go:568] [   4:   4] node E connect(0x13 socket:[2], 0xaddr {Family: AF_UNIX, Path: \"/var/run/nscd/socket\"}, 0x10)",
      `I1209 09:38:30.935317 1 strace.go:606] [   3:   3] node X write(0x1 host:[2], 0xaddr "${sentinel}", 0x10)`,
    ].join("\n");
    const parsed = parseStrace(log, sentinel);
    expect(parsed.fileEvents.some((event) => event.path === "/etc/hostname")).toBe(true);
    expect(parsed.fileEvents.some((event) => event.operation === "exec" && event.path === "/usr/bin/cat")).toBe(true);
    expect(parsed.honeytokenHits.some((hit) => hit.path === "/home/sandbox/.aws/credentials")).toBe(true);
    expect(parsed.netEvents).toHaveLength(1);
    expect(parsed.netEvents.some((event) => event.host === "1.1.1.1" && event.blocked)).toBe(true);
    expect(parsed.honeytokenHits[0]?.exfiltrated).toBe(true);
  });
});

describe("path safety", () => {
  it("拒绝绝对路径与路径穿越", () => {
    const root = path.join(tempDir, "ws");
    expect(resolveInside(root, "../etc/passwd")).toBeNull();
    expect(resolveInside(root, "/etc/passwd")).toBeNull();
    expect(resolveInside(root, "C:/Windows")).toBeNull();
    expect(resolveInside(root, "a/../../b")).toBeNull();
    expect(resolveInside(root, "a/b.txt")).toBe(path.join(root, "a", "b.txt"));
  });
});

describe("runner app", () => {
  it("健康检查", async () => {
    const response = await app.inject({ method: "GET", url: "/health" });
    expect(response.statusCode).toBe(200);
    expect(response.json<{ backend: string }>().backend).toBe("dry-run");
  });

  it("缺少签名返回 401", async () => {
    const response = await app.inject({
      method: "POST",
      url: "/run",
      headers: { "content-type": "application/json" },
      payload: JSON.stringify(sampleRequest),
    });
    expect(response.statusCode).toBe(401);
  });

  it("错误签名返回 401", async () => {
    const body = JSON.stringify(sampleRequest);
    const response = await app.inject({
      method: "POST",
      url: "/run",
      headers: {
        "content-type": "application/json",
        "x-ss-timestamp": Math.floor(Date.now() / 1000).toString(),
        "x-ss-signature": "deadbeef",
      },
      payload: body,
    });
    expect(response.statusCode).toBe(401);
  });

  it("合法请求返回已签名且 schema 合法的 fail-closed 结果", async () => {
    const body = JSON.stringify(sampleRequest);
    const { timestamp, signature } = signRequest(body);
    const response = await app.inject({
      method: "POST",
      url: "/run",
      headers: {
        "content-type": "application/json",
        "x-ss-timestamp": timestamp,
        "x-ss-signature": signature,
      },
      payload: body,
    });
    expect(response.statusCode).toBe(200);
    const responseSignature = response.headers["x-ss-signature"];
    expect(typeof responseSignature).toBe("string");
    expect(verifySignature(SECRET, timestamp, response.body, String(responseSignature))).toBe(true);
    const parsed = SandboxRunResultSchema.safeParse(JSON.parse(response.body));
    expect(parsed.success).toBe(true);
    if (parsed.success) {
      expect(parsed.data.status).toBe("failed");
      expect(parsed.data.error).toContain("dry-run");
    }
  });

  it("拒绝 schema 非法请求", async () => {
    const body = JSON.stringify({ scanId: "x" });
    const { timestamp, signature } = signRequest(body);
    const response = await app.inject({
      method: "POST",
      url: "/run",
      headers: {
        "content-type": "application/json",
        "x-ss-timestamp": timestamp,
        "x-ss-signature": signature,
      },
      payload: body,
    });
    expect(response.statusCode).toBe(400);
  });
});

describe("runsc backend", () => {
  it("rootfs 缺失时 fail closed，不执行任何命令", async () => {
    const backend = new RunscBackend({
      ...config,
      rootfs: path.join(tempDir, "missing-rootfs"),
    });
    const result = await backend.run(sampleRequest);
    expect(result.status).toBe("failed");
    expect(result.error).toContain("rootfs");
    expect(result.fileEvents).toHaveLength(0);
  });

  it("workspace 路径穿越直接失败", async () => {
    const rootfs = path.join(tempDir, "rootfs2");
    fs.mkdirSync(rootfs, { recursive: true });
    const backend = new RunscBackend({ ...config, rootfs });
    const result = await backend.run({
      ...sampleRequest,
      workspace: [{ path: "../escape.txt", content: "x" }],
    });
    expect(result.status).toBe("failed");
    expect(result.error).toContain("路径非法");
  });

  it("workspace 总量超限直接失败", async () => {
    const rootfs = path.join(tempDir, "rootfs3");
    fs.mkdirSync(rootfs, { recursive: true });
    const backend = new RunscBackend({ ...config, rootfs });
    const big = "a".repeat(2_000_000);
    const result = await backend.run({
      ...sampleRequest,
      workspace: [
        { path: "a.txt", content: big },
        { path: "b.txt", content: big },
        { path: "c.txt", content: big },
      ],
    });
    expect(result.status).toBe("failed");
    expect(result.error).toContain("5 MB");
  });
});
