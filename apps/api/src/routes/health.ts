import type { FastifyInstance } from "fastify";
import type { AppDeps } from "../context.js";

export function registerHealthRoutes(app: FastifyInstance, deps: AppDeps): void {
  app.get("/api/health", async () => ({
    ok: true,
    version: "0.1.0",
    time: new Date().toISOString(),
    llm: deps.llmConfig ? deps.llmConfig.model : null,
    sandbox: deps.sandboxConfig ? "configured" : "disabled",
    sandboxGvisor: deps.sandboxGvisorConfig ? "configured" : "disabled",
    github: deps.config.github !== null,
    webOrigin: deps.config.webOrigin,
  }));
}
