import type Database from "better-sqlite3";
import type { Logger } from "pino";
import type { LlmConfig } from "@skillsecurity/llm";
import type { SandboxConfig } from "@skillsecurity/sandbox-client";
import type { AppConfig } from "./config.js";
import type { AppDb } from "./db/client.js";
import type { ScanEvents } from "./pipeline/events.js";

export type AppDeps = {
  config: AppConfig;
  db: AppDb;
  sqlite: Database.Database;
  events: ScanEvents;
  llmConfig: LlmConfig | null;
  sandboxConfig: SandboxConfig | null;
  sandboxGvisorConfig: SandboxConfig | null;
  logger: Logger;
};
