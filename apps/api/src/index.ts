import "./load-env.js";
import { buildServer } from "./app.js";
import { loadConfig } from "./config.js";

async function main(): Promise<void> {
  const config = loadConfig();
  const app = await buildServer(config);

  const shutdown = async (signal: string): Promise<void> => {
    app.log.info({ signal }, "shutting down");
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
    app.log.info({ url: `http://${config.host}:${config.port}` }, "SkillSecurity API started");
  } catch (error) {
    app.log.error({ err: error }, "failed to start");
    process.exit(1);
  }
}

void main();
