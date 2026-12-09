import "./load-env.js";
import fs from "node:fs";
import path from "node:path";
import { buildRunnerApp } from "./app.js";
import { loadRunnerConfig } from "./config.js";

function cleanupStaleRuns(workRoot: string, maxAgeMs = 10 * 60 * 1000): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(workRoot, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (!entry.isDirectory() || !entry.name.startsWith("run-")) continue;
    const dir = path.join(workRoot, entry.name);
    try {
      const stat = fs.statSync(dir);
      if (Date.now() - stat.mtimeMs < maxAgeMs) continue;
      fs.rmSync(dir, {
        recursive: true,
        force: true,
        maxRetries: 3,
        retryDelay: 100,
      });
    } catch {
      // 单次清理失败不影响运行。
    }
  }
}

async function main(): Promise<void> {
  const config = loadRunnerConfig();
  cleanupStaleRuns(config.workRoot, 0);
  const app = buildRunnerApp(config);

  const shutdown = async (signal: string): Promise<void> => {
    app.log.info({ signal }, "sandbox runner shutting down");
    try {
      await app.close();
    } finally {
      process.exit(0);
    }
  };
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));

  try {
    await app.listen({ host: config.host, port: config.port });
    const cleanupTimer = setInterval(() => cleanupStaleRuns(config.workRoot), 60_000);
    cleanupTimer.unref();
    app.log.info(
      { host: config.host, port: config.port, backend: config.backend },
      "sandbox runner started",
    );
  } catch (error) {
    app.log.error({ err: error }, "sandbox runner failed to start");
    process.exit(1);
  }
}

void main();
