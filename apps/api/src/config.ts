import fs from "node:fs";
import path from "node:path";
import { z } from "zod";

const EnvSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  HOST: z.string().default("127.0.0.1"),
  PORT: z.coerce.number().int().min(1).max(65535).default(8787),
  DATABASE_PATH: z.string().default("./data/skillsecurity.db"),
  WEB_ORIGIN: z.string().default("http://localhost:5173"),
  APP_BASE_PATH: z.string().optional(),
  WEB_DIST: z.string().optional(),
  BETTER_AUTH_SECRET: z.string().min(16).optional(),
  GITHUB_CLIENT_ID: z.string().optional(),
  GITHUB_CLIENT_SECRET: z.string().optional(),
  LLM_PROVIDER: z.string().optional(),
  LLM_BASE_URL: z.string().optional(),
  LLM_API_KEY: z.string().optional(),
  LLM_MODEL: z.string().optional(),
  LLM_TIMEOUT_MS: z.string().optional(),
  LLM_MOCK: z.string().optional(),
  SANDBOX_URL: z.string().optional(),
  SANDBOX_SECRET: z.string().optional(),
  SANDBOX_TIMEOUT_MS: z.string().optional(),
  // 登录用户专用 gVisor 沙箱（未配置时登录用户回退到 SANDBOX_URL 的 dry-run）
  SANDBOX_GVISOR_URL: z.string().optional(),
  SANDBOX_GVISOR_SECRET: z.string().optional(),
  SANDBOX_GVISOR_TIMEOUT_MS: z.string().optional(),
  // 国内服务器访问 github.com 的超时/污染时，可配置 Git 克隆代理前缀（如 https://ghproxy.net/）。
  GIT_CLONE_PROXY: z.string().optional(),
  // 显式允许解析到回环地址的主机（本地 Git 加速器 / 代理场景），例如 FastGithub。
  GIT_ALLOW_LOOPBACK_HOSTS: z.string().optional(),
  // Git 克隆域名白名单（逗号分隔），默认 github/gitlab/gitee/bitbucket；设为 * 表示不限制。
  GIT_ALLOWED_HOSTS: z.string().optional(),
});

export type AppConfig = {
  nodeEnv: "development" | "test" | "production";
  host: string;
  port: number;
  databasePath: string;
  webOrigin: string;
  appBasePath: string;
  webDist: string | null;
  authSecret: string;
  github: { clientId: string; clientSecret: string } | null;
  baseUrl: string;
  llm: { provider?: string; baseUrl?: string; apiKey?: string; model?: string; timeoutMs?: string; mock?: string };
  sandbox: { url?: string; secret?: string; timeoutMs?: string };
  sandboxGvisor: { url?: string; secret?: string; timeoutMs?: string };
  gitCloneProxy: string | null;
  gitAllowLoopbackHosts: string[];
  gitAllowedHosts: string[];
};

function normalizeBasePath(value: string | undefined): string {
  const trimmed = (value ?? "").trim();
  if (!trimmed || trimmed === "/") return "";
  return `/${trimmed.replace(/^\/+|\/+$/g, "")}`;
}

function normalizeGitCloneProxy(value: string | undefined): string | null {
  const trimmed = (value ?? "").trim();
  if (!trimmed) return null;
  const url = new URL(trimmed);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("GIT_CLONE_PROXY 必须是 http(s) URL");
  }
  if (url.username || url.password) {
    throw new Error("GIT_CLONE_PROXY 不能包含凭据");
  }
  return url.toString().replace(/\/$/, "") + "/";
}

function normalizeGitAllowedHosts(value: string | undefined): string[] {
  const defaults = ["github.com", "gitlab.com", "gitee.com", "bitbucket.org"];
  if (value === undefined) return defaults;
  const trimmed = value.trim();
  // 唯一的“关闭白名单”方式，需要显式配置，避免空值意外放开限制。
  if (trimmed === "*") return [];
  const hosts = trimmed
    .split(",")
    .map((host) => host.trim().toLowerCase())
    .filter((host) => host.length > 0);
  return hosts.length > 0 ? hosts : defaults;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = EnvSchema.parse(env);
  const databasePath = path.resolve(parsed.DATABASE_PATH);
  fs.mkdirSync(path.dirname(databasePath), { recursive: true });
  const appBasePath = normalizeBasePath(parsed.APP_BASE_PATH);
  const gitCloneProxy = normalizeGitCloneProxy(parsed.GIT_CLONE_PROXY);

  const github =
    parsed.GITHUB_CLIENT_ID && parsed.GITHUB_CLIENT_SECRET
      ? { clientId: parsed.GITHUB_CLIENT_ID, clientSecret: parsed.GITHUB_CLIENT_SECRET }
      : null;

  const authSecret =
    parsed.BETTER_AUTH_SECRET ??
    (parsed.NODE_ENV !== "production" ? "dev-only-insecure-secret-change-me" : undefined);
  if (!authSecret) {
    throw new Error("生产环境必须配置 BETTER_AUTH_SECRET（至少 16 字符）");
  }

  return {
    nodeEnv: parsed.NODE_ENV,
    host: parsed.HOST,
    port: parsed.PORT,
    databasePath,
    webOrigin: parsed.WEB_ORIGIN,
    appBasePath,
    webDist: parsed.WEB_DIST ? path.resolve(parsed.WEB_DIST) : null,
    authSecret,
    github,
    baseUrl: parsed.WEB_ORIGIN,
    llm: {
      provider: parsed.LLM_PROVIDER,
      baseUrl: parsed.LLM_BASE_URL,
      apiKey: parsed.LLM_API_KEY,
      model: parsed.LLM_MODEL,
      timeoutMs: parsed.LLM_TIMEOUT_MS,
      mock: parsed.LLM_MOCK,
    },
    sandbox: {
      url: parsed.SANDBOX_URL,
      secret: parsed.SANDBOX_SECRET,
      timeoutMs: parsed.SANDBOX_TIMEOUT_MS,
    },
    sandboxGvisor: {
      url: parsed.SANDBOX_GVISOR_URL,
      secret: parsed.SANDBOX_GVISOR_SECRET,
      timeoutMs: parsed.SANDBOX_GVISOR_TIMEOUT_MS,
    },
    gitCloneProxy,
    gitAllowLoopbackHosts: (parsed.GIT_ALLOW_LOOPBACK_HOSTS ?? "")
      .split(",")
      .map((host) => host.trim().toLowerCase())
      .filter((host) => host.length > 0),
    gitAllowedHosts: normalizeGitAllowedHosts(parsed.GIT_ALLOWED_HOSTS),
  };
}
