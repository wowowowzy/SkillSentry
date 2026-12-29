import fs from "node:fs";
import path from "node:path";
import { z } from "zod";

const EnvSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("production"),
  HOST: z.string().default("0.0.0.0"),
  PORT: z.coerce.number().int().min(1).max(65535).default(9000),
  SANDBOX_SECRET: z.string().min(16),
  /** runsc 可执行文件路径 */
  SANDBOX_RUNSC_PATH: z.string().default("runsc"),
  /** 每次运行创建的临时目录根 */
  SANDBOX_WORK_ROOT: z.string().default("/var/lib/skillsecurity/run"),
  /** 只读基础 rootfs 模板（内含最小 Linux + bash） */
  SANDBOX_ROOTFS: z.string().default("/opt/skillsecurity/rootfs"),
  /** 后端模式：runsc 为真实执行；dry-run 不执行任何代码（fail closed） */
  SANDBOX_BACKEND: z.enum(["runsc", "dry-run"]).default("runsc"),
  /** rootless：runsc 以非 root 身份运行，通过 OCI user namespace 映射到当前用户；不再使用 cgroup */
  SANDBOX_ROOTLESS: z
    .enum(["true", "false"])
    .default("true")
    .transform((value) => value === "true"),
  /** DirectFS 开关；false 时退回 gofer 文件通道（更保守但更慢） */
  SANDBOX_DIRECTFS: z
    .enum(["true", "false"])
    .default("true")
    .transform((value) => value === "true"),
  /** 允许的请求时间戳偏差（秒） */
  SANDBOX_CLOCK_SKEW_SECONDS: z.coerce.number().int().min(1).max(3600).default(300),
  SANDBOX_MAX_BODY_BYTES: z.coerce.number().int().min(1024).max(16 * 1024 * 1024).default(2 * 1024 * 1024),
});

export type SandboxRunnerConfig = {
  nodeEnv: "development" | "test" | "production";
  host: string;
  port: number;
  secret: string;
  runscPath: string;
  workRoot: string;
  rootfs: string;
  backend: "runsc" | "dry-run";
  rootless: boolean;
  directfs: boolean;
  clockSkewSeconds: number;
  maxBodyBytes: number;
};

export function loadRunnerConfig(env: NodeJS.ProcessEnv = process.env): SandboxRunnerConfig {
  const parsed = EnvSchema.parse(env);
  const workRoot = path.resolve(parsed.SANDBOX_WORK_ROOT);
  // workRoot 由 runner 自己创建；生产环境应位于 tmpfs 或可安全清空的专用目录。
  try {
    fs.mkdirSync(workRoot, { recursive: true });
  } catch {
    // 目录不可写时在首次运行时失败，不静默吞掉
  }
  return {
    nodeEnv: parsed.NODE_ENV,
    host: parsed.HOST,
    port: parsed.PORT,
    secret: parsed.SANDBOX_SECRET,
    runscPath: parsed.SANDBOX_RUNSC_PATH,
    workRoot,
    rootfs: path.resolve(parsed.SANDBOX_ROOTFS),
    backend: parsed.SANDBOX_BACKEND,
    rootless: parsed.SANDBOX_ROOTLESS,
    directfs: parsed.SANDBOX_DIRECTFS,
    clockSkewSeconds: parsed.SANDBOX_CLOCK_SKEW_SECONDS,
    maxBodyBytes: parsed.SANDBOX_MAX_BODY_BYTES,
  };
}
