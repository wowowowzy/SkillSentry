import { randomUUID } from "node:crypto";
import type Database from "better-sqlite3";
import type { Logger } from "pino";
import type { RunScan } from "./runner.js";

type JobRow = { id: string; ref_id: string; attempts: number };

export function enqueueScan(sqlite: Database.Database, scanId: string): string {
  const id = randomUUID();
  const now = new Date().toISOString();
  sqlite
    .prepare(
      "INSERT INTO jobs (id, type, ref_id, status, attempts, run_after, created_at) VALUES (?, 'scan', ?, 'queued', 0, ?, ?)",
    )
    .run(id, scanId, now, now);
  return id;
}

export type WorkerHandle = { stop: () => void };

/**
 * 单并发 worker：从 SQLite jobs 表原子领取任务。
 * 扫描结果不依赖 worker 存活；崩溃后任务会在启动时重置并重跑。
 */
export function startWorker(
  sqlite: Database.Database,
  runScan: RunScan,
  logger: Logger,
  intervalMs = 500,
): WorkerHandle {
  let running = false;
  let stopped = false;

  sqlite
    .prepare(
      "UPDATE jobs SET status = 'queued', locked_at = NULL WHERE status = 'running' AND (locked_at IS NULL OR locked_at < ?)",
    )
    .run(new Date(Date.now() - 10 * 60 * 1000).toISOString());

  const claim = sqlite.prepare(`
    UPDATE jobs SET status = 'running', locked_at = ?
    WHERE id = (
      SELECT id FROM jobs
      WHERE status = 'queued' AND run_after <= ?
      ORDER BY created_at ASC
      LIMIT 1
    )
    RETURNING id, ref_id, attempts
  `);

  const finish = sqlite.prepare("UPDATE jobs SET status = ?, locked_at = NULL WHERE id = ?");
  const retry = sqlite.prepare(
    "UPDATE jobs SET status = 'queued', attempts = ?, run_after = ?, locked_at = NULL WHERE id = ?",
  );

  async function tick(): Promise<void> {
    if (running || stopped) return;
    running = true;
    let job: JobRow | undefined;
    try {
      job = claim.get(new Date().toISOString(), new Date().toISOString()) as JobRow | undefined;
      if (job) {
        logger.debug({ jobId: job.id, scanId: job.ref_id }, "job claimed");
        try {
          await runScan(job.ref_id);
          finish.run("done", job.id);
        } catch (error) {
          const attempts = job.attempts + 1;
          if (attempts < 2) {
            const runAfter = new Date(Date.now() + 5_000).toISOString();
            retry.run(attempts, runAfter, job.id);
            logger.warn({ jobId: job.id, err: error }, "job requeued");
          } else {
            finish.run("failed", job.id);
            logger.error({ jobId: job.id, err: error }, "job failed");
          }
        }
      }
    } catch (error) {
      logger.error({ err: error }, "worker tick failed");
    } finally {
      running = false;
    }
  }

  const timer = setInterval(() => {
    void tick();
  }, intervalMs);
  timer.unref?.();

  return {
    stop: () => {
      stopped = true;
      clearInterval(timer);
    },
  };
}
