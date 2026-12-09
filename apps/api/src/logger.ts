import pino, { type Logger } from "pino";

export function createLogger(nodeEnv: string): Logger {
  return pino({
    level: process.env.LOG_LEVEL ?? (nodeEnv === "production" ? "info" : "debug"),
    redact: {
      paths: [
        "req.headers.authorization",
        "req.headers.cookie",
        "res.headers['set-cookie']",
        "*.apiKey",
        "*.api_key",
        "*.secret",
        "*.password",
        "*.token",
        "*.authorization",
      ],
      censor: "[REDACTED]",
    },
    ...(nodeEnv !== "production"
      ? {
          transport: {
            target: "pino-pretty",
            options: { colorize: true, translateTime: "SYS:HH:MM:ss", ignore: "pid,hostname" },
          },
        }
      : {}),
  });
}
