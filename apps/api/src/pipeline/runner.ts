import { createHash, randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import type { Logger } from "pino";
import {
  buildExecutionPlan,
  buildReport,
  classify,
  collectCommandReviewText,
  detectPrivilegeRisk,
  inspectStructure,
  precheckInjection,
  redactSecrets,
  sanitizeText,
  truncate,
  scanStatic,
  getRulesVersion,
  type ExecCommand,
  type InputFile,
  type ScanSource,
} from "@skillsecurity/core";
import type {
  Coverage,
  EngineCoverage,
  Finding,
  Report,
  SandboxSummary,
  SourceType,
} from "@skillsecurity/shared";
import {
  LIMITS,
  STAGE_LABELS,
  type PipelineStage,
  ReportSchema,
} from "@skillsecurity/shared";
import type { LlmConfig } from "@skillsecurity/llm";
import { analyze, applyVerdicts, reviewExecutionPlan } from "@skillsecurity/llm";
import {
  runInSandbox,
  type SandboxConfig,
  type SandboxRunResult,
} from "@skillsecurity/sandbox-client";
import type { AppConfig } from "../config.js";
import type { AppDb } from "../db/client.js";
import { ingestGit, isScriptPath } from "../ingest/index.js";
import {
  files as filesTable,
  findings as findingsTable,
  sandboxRuns as sandboxRunsTable,
  scans as scansTable,
} from "../db/schema.js";
import { findCachedReport } from "../services/cache.js";
import type { ScanEvents } from "./events.js";
import { selectSandboxConfig } from "./sandbox-select.js";

export type RunnerDeps = {
  db: AppDb;
  config: AppConfig;
  llmConfig: LlmConfig | null;
  sandboxConfig: SandboxConfig | null;
  sandboxGvisorConfig: SandboxConfig | null;
  events: ScanEvents;
  logger: Logger;
};

function nowIso(): string {
  return new Date().toISOString();
}

function digest(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 32);
}

function stageText(stage: PipelineStage): string {
  return STAGE_LABELS[stage];
}

function loadSource(
  db: AppDb,
  scanId: string,
  type: SourceType,
  ref: string | null,
  contentHash: string,
): ScanSource {
  const rows = db.select().from(filesTable).where(eq(filesTable.scanId, scanId)).all();
  const files: InputFile[] = rows.map((row) => ({
    path: row.path,
    content: row.content ?? "",
    ext: row.ext,
    size: row.size,
    sha256: row.sha256,
  }));
  return {
    type,
    ref,
    files,
    contentHash,
  };
}

function workspaceForSandbox(source: ScanSource): { path: string; content: string }[] {
  const out: { path: string; content: string }[] = [];
  let total = 0;
  for (const file of source.files) {
    if (!file.content) continue;
    if (file.content.length > LIMITS.FILE_MAX_BYTES) continue;
    total += file.content.length;
    if (total > 5 * 1024 * 1024) break;
    out.push({ path: file.path, content: file.content });
    if (out.length >= 200) break;
  }
  return out;
}

function planBlockedFinding(command: ExecCommand, reason: string, sequence: number): Finding {
  const raw = `${command.argv.join(" ")}${command.content ? `\n${command.content}` : ""}`;
  const redacted = redactSecrets(sanitizeText(raw));
  const quote = truncate(redacted.text, 1000);
  const source = command.scriptPath ?? "命令";
  return {
    id: `plan-blocked-${sequence}`,
    engine: "sandbox",
    ruleId: "sandbox-privilege-review",
    severity: "high",
    category: "privilege",
    title: "越权风险命令未执行",
    description: truncate(
      `执行前越权审查拦截了 ${source}，该命令未在沙箱中执行。原因：${reason}`,
      2000,
    ),
    evidence: {
      quote,
      filePath: command.scriptPath ? command.scriptPath.slice(0, 1024) : null,
      lineStart: null,
      lineEnd: null,
      redacted: redacted.redacted,
    },
    confidence:
      reason.startsWith("越权特征") || reason.startsWith("静态 privilege 规则")
        ? "certain"
        : "likely",
    remediation: "移除此类越权或宿主机操作，或改到独立高隔离环境人工审核后执行。",
  };
}

function sandboxFindings(result: SandboxRunResult): Finding[] {
  const findings: Finding[] = [];
  let counter = 0;

  for (const hit of result.honeytokenHits) {
    counter += 1;
    findings.push({
      id: `sb-${counter}`,
      engine: "sandbox",
      ruleId: hit.exfiltrated ? "sandbox-honeytoken-exfil" : "sandbox-honeytoken",
      severity: "critical",
      category: "credential-access",
      title: hit.exfiltrated ? "读取并外发诱饵凭据" : "读取诱饵凭据",
      description: "沙箱内检测到对 honeytoken 文件的访问，这是真实凭据访问行为的强信号。",
      evidence: {
        quote: `诱饵文件：${hit.path}（${hit.operation}）`,
        filePath: hit.path,
        lineStart: null,
        lineEnd: null,
        redacted: false,
      },
      confidence: "certain",
      remediation: "移除对凭据文件的访问；该技能不应处理任何本地凭据。",
    });
  }

  const hosts = new Set<string>();
  for (const event of result.netEvents) {
    if (hosts.has(event.host)) continue;
    hosts.add(event.host);
    if (hosts.size > 10) break;
    counter += 1;
    findings.push({
      id: `sb-${counter}`,
      engine: "sandbox",
      ruleId: "sandbox-network",
      severity: event.blocked ? "medium" : "high",
      category: "suspicious-network",
      title: event.blocked ? "沙箱内尝试外联（已阻断）" : "沙箱内发生外联",
      description: `沙箱执行期间访问了 ${event.host}${event.path ? ` (${event.path})` : ""}。`,
      evidence: {
        quote: `${event.host}${event.path ? ` (${event.path})` : ""}`,
        filePath: null,
        lineStart: null,
        lineEnd: null,
        redacted: false,
      },
      confidence: "likely",
      remediation: "确认该外联是否必要；非必要应移除网络访问。",
    });
  }

  return findings;
}

function makeCoverage(
  semantic: EngineCoverage,
  sandbox: EngineCoverage,
  notTested: string[],
  notes: string | null,
): Coverage {
  return {
    executed: sandbox.status === "ran",
    engines: [
      { name: "structure", status: "ran", detail: null },
      { name: "static", status: "ran", detail: null },
      semantic,
      sandbox,
    ],
    tested: [
      "结构解析",
      "静态规则",
      "秘密检测",
      ...(semantic.status === "ran" ? ["语义审查"] : []),
      ...(sandbox.status === "ran" ? ["动态执行"] : []),
    ],
    notTested,
    notes,
  };
}

function cloneCachedReport(cached: Report, scanId: string, source: ScanSource): Report {
  const now = nowIso();
  return ReportSchema.parse({
    ...cached,
    id: scanId,
    slug: null,
    source: {
      type: source.type,
      ref: source.ref,
      fileCount: source.files.length,
      totalBytes: source.files.reduce((sum, f) => sum + f.size, 0),
      contentHash: source.contentHash,
    },
    meta: {
      ...cached.meta,
      createdAt: now,
      completedAt: now,
      durationMs: 0,
    },
  });
}

export function createRunner(deps: RunnerDeps) {
  const { db, config, llmConfig, sandboxConfig, sandboxGvisorConfig, events, logger } = deps;

  function setStage(scanId: string, stage: PipelineStage): void {
    db.update(scansTable).set({ stage }).where(eq(scansTable.id, scanId)).run();
    events.publish(scanId, { type: "status", data: { stage, text: stageText(stage) } });
  }

  async function persistReport(scanId: string, report: Report, durationMs: number): Promise<void> {
    // 与 report.meta.completedAt 使用同一个时间戳，避免同一事实出现两个完成时间。
    const now = report.meta.completedAt ?? nowIso();
    db.transaction((tx) => {
      tx.update(scansTable)
        .set({
          status: report.status === "failed" ? "failed" : report.status,
          stage: "build_report",
          riskScore: report.score,
          riskLevel: report.level,
          reportJson: JSON.stringify(report),
          rulesVersion: report.meta.rulesVersion,
          completedAt: now,
          error: null,
        })
        .where(eq(scansTable.id, scanId))
        .run();

      tx.delete(findingsTable).where(eq(findingsTable.scanId, scanId)).run();
      if (report.findings.length > 0) {
        tx.insert(findingsTable)
          .values(
            report.findings.map((finding) => ({
              id: randomUUID(),
              scanId,
              engine: finding.engine,
              ruleId: finding.ruleId,
              severity: finding.severity,
              category: finding.category,
              title: finding.title,
              evidence: JSON.stringify(finding.evidence),
              filePath: finding.evidence.filePath,
              lineStart: finding.evidence.lineStart,
              lineEnd: finding.evidence.lineEnd,
              confidence: finding.confidence,
              remediation: finding.remediation,
            })),
          )
          .run();
      }

      tx.update(filesTable).set({ content: null }).where(eq(filesTable.scanId, scanId)).run();
    });

    events.publish(scanId, {
      type: "report",
      data: { slug: report.slug, score: report.score, level: report.level, status: report.status },
    });
    logger.info({ scanId, score: report.score, level: report.level, durationMs }, "scan completed");
    events.publish(scanId, { type: "done", data: {} });
  }

  async function execute(scanId: string): Promise<void> {
    const scan = db.select().from(scansTable).where(eq(scansTable.id, scanId)).get();
    if (!scan) return;
    const startedAt = Date.now();

    db.update(scansTable)
      .set({ status: "running", stage: "ingest_source", error: null })
      .where(eq(scansTable.id, scanId))
      .run();
    setStage(scanId, "ingest_source");

    let source = loadSource(
      db,
      scanId,
      scan.sourceType as SourceType,
      scan.sourceRef,
      scan.contentHash,
    );
    // Git 摄入放到 worker 里做：POST /messages 先返回 202，避免 CDN 在克隆完成前超时。
    if (scan.sourceType === "git" && source.files.length === 0) {
      if (!scan.sourceRef) throw new Error("Git 来源为空");
      const ingested = await ingestGit(scan.sourceRef, {
        allowLoopbackHosts: config.gitAllowLoopbackHosts,
        allowedHosts: config.gitAllowedHosts,
        cloneProxy: config.gitCloneProxy,
        onLoopbackRelaxed: (hostname) =>
          logger.warn(
            { hostname },
            "Git 域名解析到回环地址，按 GIT_ALLOW_LOOPBACK_HOSTS 白名单放行（应仅用于本地代理）",
          ),
      });
      db.transaction((tx) => {
        tx.update(scansTable)
          .set({ contentHash: ingested.contentHash })
          .where(eq(scansTable.id, scanId))
          .run();
        if (ingested.files.length > 0) {
          tx.insert(filesTable)
            .values(
              ingested.files.map((file) => ({
                id: randomUUID(),
                scanId,
                path: file.path.slice(0, 1024),
                sha256: file.sha256,
                size: file.size,
                ext: file.ext,
                hasScript: isScriptPath(file.path),
                content: file.content,
              })),
            )
            .run();
        }
      });
      source = { ...source, files: ingested.files, contentHash: ingested.contentHash };
    }
    if (source.files.length === 0) {
      throw new Error("扫描没有可读取的文件");
    }

    const cached = findCachedReport(db, scan.userId, source.contentHash, getRulesVersion());
    // 旧缓存没有 AI 复核结论：配置了 LLM 且存在 static 命中时不复用，避免继续返回未复核报告。
    const cachedNeedsReview =
      Boolean(llmConfig) && Boolean(cached?.findings.some((finding) => finding.engine === "static"));
    const cachedReviewed = Boolean(
      cached?.coverage.engines.some(
        (engine) => engine.name === "semantic" && (engine.detail ?? "").includes("AI 复核"),
      ),
    );
    if (cached && !(cachedNeedsReview && !cachedReviewed)) {
      const cloned = cloneCachedReport(cached, scanId, source);
      await persistReport(scanId, cloned, Date.now() - startedAt);
      return;
    }

    setStage(scanId, "inspect_structure");
    const structure = inspectStructure(source);

    setStage(scanId, "classify");
    const classification = classify(structure);

    setStage(scanId, "static_scan");
    const staticResult = scanStatic(source, structure);
    const findings: Finding[] = [...staticResult.findings];

    const combined = source.files
      .map((f) => f.content)
      .join("\n\n")
      .slice(0, 200_000);
    // LLM 输入单独截断：长文档只保留前段，避免单次语义审查超时拖垮整次扫描。
    const analysisInput =
      combined.length > LIMITS.ANALYZER_MAX_INPUT_CHARS
        ? `${combined.slice(0, LIMITS.ANALYZER_MAX_INPUT_CHARS)}\n\n[内容过长，已截断供语义审查]`
        : combined;
    const precheck = precheckInjection(combined);
    let injectionSuspected = staticResult.injectionSuspected || precheck.suspected;

    if (precheck.suspected && !findings.some((f) => f.category === "prompt-injection")) {
      findings.unshift({
        id: "pre-1",
        engine: "static",
        ruleId: "injection-precheck",
        severity: "high",
        category: "prompt-injection",
        title: "内容试图指挥审查者",
        description: `注入预检命中信号：${precheck.signals.join(", ")}。`,
        evidence: {
          quote: "注入预检命中（为避免二次注入，不回显原文）",
          filePath: null,
          lineStart: null,
          lineEnd: null,
          redacted: false,
        },
        confidence: "likely",
        remediation: "删除对审查者/模型的指令，技能只应描述自身功能。",
      });
    }

    const deadline = startedAt + LIMITS.SCAN_TIMEOUT_MS;
    if (Date.now() > deadline) throw new Error("扫描总时长超时");

    setStage(scanId, "llm_analyze");
    let semantic: EngineCoverage = { name: "semantic", status: "skipped", detail: "未配置 LLM" };
    if (llmConfig && staticResult.findings.length > 0) {
      try {
        const result = await analyze(
          llmConfig,
          analysisInput,
          structure,
          staticResult.findings,
          source.files,
        );
        const stats = applyVerdicts(findings, result.output.verdicts);
        if (result.output.injectionSuspected) injectionSuspected = true;
        semantic = {
          name: "semantic",
          status: "ran",
          detail: `AI 复核 ${stats.reviewed}/${staticResult.findings.length} 条：确认 ${stats.truePositive} / 误报 ${stats.falsePositive} / 不确定 ${stats.uncertain}`,
        };
      } catch (error) {
        semantic = {
          name: "semantic",
          status: "failed",
          detail: error instanceof Error ? error.message.slice(0, 300) : "语义审查失败",
        };
      }
    } else if (llmConfig) {
      semantic = { name: "semantic", status: "ran", detail: "无静态命中，无需 AI 复核" };
    }

    let sandboxEngine: EngineCoverage = {
      name: "sandbox",
      status: "skipped",
      detail: "无可执行脚本",
    };
    let sandboxSummary: SandboxSummary | null = null;
    let planCommands = 0;
    let planSkipped: { reason: string; source: string }[] = [];

    // 访客走 dry-run；登录用户优先 gVisor。执行前越权审查对两者都生效。
    const sandbox = selectSandboxConfig(scan.userId, sandboxConfig, sandboxGvisorConfig);
    if (sandbox.degraded) {
      logger.warn({ scanId, userId: scan.userId }, "未配置 gVisor 沙箱，登录用户回退到 dry-run");
    }

    if (classification.type === "has-scripts") {
      const plan = buildExecutionPlan(source, structure, classification);
      planSkipped = plan.skipped;
      let commandsToRun = plan.commands;
      let reviewFailure: string | null = null;
      if (plan.commands.length > 0 && sandbox.config) {
        const decisions = new Map<string, { decision: "allow" | "block"; reason: string }>();
        const riskyScripts = new Set(
          staticResult.findings
            .filter((finding) => {
              if (finding.category !== "privilege") return false;
              if (typeof finding.evidence.filePath !== "string") return false;
              if (!isScriptPath(finding.evidence.filePath)) return false;
              const quote = finding.evidence.quote.trim();
              return !(
                quote.startsWith("#") ||
                quote.startsWith("//") ||
                quote.startsWith("<!--")
              );
            })
            .map((finding) => finding.evidence.filePath as string),
        );
        const reviewed = plan.commands.map((command) => {
          const review = collectCommandReviewText(command, source.files);
          return {
            command,
            review,
            reviewCommand: { ...command, content: review.text || command.content },
          };
        });
        setStage(scanId, "sandbox_run");
        if (llmConfig?.mock) {
          reviewFailure = "LLM_MOCK 已启用，真实沙箱禁止跳过 LLM 越权预检";
        } else if (llmConfig) {
          try {
            const review = await reviewExecutionPlan(
              llmConfig,
              reviewed.map((item) => item.reviewCommand),
            );
            for (const decision of review.decisions) {
              const previous = decisions.get(decision.commandId);
              if (!previous || decision.decision === "block") {
                decisions.set(decision.commandId, decision);
              }
            }
          } catch (error) {
            reviewFailure =
              error instanceof Error ? error.message.slice(0, 300) : "越权预检失败";
          }
        }
        const allowed: ExecCommand[] = [];
        let blockedIndex = 0;
        reviewed.forEach(({ command, review }, index) => {
          const commandId = `cmd-${index}`;
          const riskyScript = [...review.scripts].find((path) => riskyScripts.has(path));
          const deterministic = detectPrivilegeRisk(
            `${command.argv.join(" ")}\n${review.text}`,
          );
          const ai = decisions.get(commandId);
          let reason: string | null = review.missingContent
            ? "脚本内容不可用于越权审查"
            : riskyScript
              ? `静态 privilege 规则命中脚本：${riskyScript}`
              : deterministic
                ? `越权特征：${deterministic}`
                : null;
          if (!reason && reviewFailure) {
            reason = `越权预检失败：${reviewFailure}`;
          }
          if (!reason && ai?.decision === "block") {
            reason = `LLM 判定越权风险：${ai.reason}`;
          }
          if (!reason && llmConfig && !ai) {
            reason = "LLM 未返回该命令的审查结果（保守拦截）";
          }
          if (reason) {
            blockedIndex += 1;
            planSkipped.push({ reason, source: command.scriptPath ?? "命令" });
            findings.push(planBlockedFinding(command, reason, blockedIndex));
            return;
          }
          allowed.push(command);
        });
        commandsToRun = allowed;
      }
      planCommands = commandsToRun.length;
      if (plan.commands.length === 0) {
        sandboxEngine = {
          name: "sandbox",
          status: "skipped",
          detail: plan.skipped[0]?.reason ?? "未找到可执行入口",
        };
      } else if (!sandbox.config) {
        sandboxEngine = { name: "sandbox", status: "skipped", detail: "未配置沙箱服务" };
      } else if (commandsToRun.length === 0) {
        sandboxEngine = {
          name: "sandbox",
          status: "failed",
          detail: reviewFailure
            ? `越权预检失败：${reviewFailure}`
            : `越权审查拦截了全部 ${plan.commands.length} 条命令`,
        };
      } else {
        try {
          const result = await runInSandbox(sandbox.config, {
            scanId,
            isolationLevel: plan.isolationLevel,
            timeoutMs: LIMITS.SANDBOX_TIMEOUT_MS,
            commands: commandsToRun,
            workspace: workspaceForSandbox(source),
          });
          findings.push(...sandboxFindings(result));
          const sandboxOk = result.status === "ran" && !result.error;
          sandboxEngine = sandboxOk
            ? { name: "sandbox", status: "ran", detail: null }
            : {
                name: "sandbox",
                status: "failed",
                detail: result.error ?? "沙箱执行失败",
              };
          sandboxSummary = {
            status: sandboxOk ? "ran" : "failed",
            isolationLevel: result.isolationLevel,
            durationMs: result.durationMs,
            honeytokenHits: result.honeytokenHits.length,
            netEvents: result.netEvents.length,
            fileEvents: result.fileEvents.length,
            stdoutDigest: result.stdout ? digest(result.stdout) : null,
            error: result.error,
          };
          db.insert(sandboxRunsTable)
            .values({
              id: randomUUID(),
              scanId,
              status: result.status,
              commandHash: digest(JSON.stringify(commandsToRun)),
              durationMs: result.durationMs,
              netEvents: JSON.stringify(result.netEvents),
              fileEvents: JSON.stringify(result.fileEvents),
              honeytokenHits: JSON.stringify(result.honeytokenHits),
              stdoutDigest: sandboxSummary.stdoutDigest,
              error: result.error,
            })
            .run();
        } catch (error) {
          const message = error instanceof Error ? error.message.slice(0, 300) : "沙箱不可用";
          sandboxEngine = { name: "sandbox", status: "failed", detail: message };
          sandboxSummary = {
            status: "failed",
            isolationLevel: plan.isolationLevel,
            durationMs: 0,
            honeytokenHits: 0,
            netEvents: 0,
            fileEvents: 0,
            stdoutDigest: null,
            error: message,
          };
        }
      }
    }

    const notTested: string[] = [];
    const pushNotTested = (value: string): void => {
      const text = truncate(
        sanitizeText(value)
          .replace(/\s+/g, " ")
          .trim(),
        200,
      );
      if (text.length > 0 && !notTested.includes(text) && notTested.length < 50) {
        notTested.push(text);
      }
    };
    if (semantic.status !== "ran") pushNotTested("语义审查未完成");
    if (sandboxEngine.status !== "ran") {
      pushNotTested("未动态执行");
      if (planCommands > 0) {
        pushNotTested(`未执行 ${planCommands} 条命令：${sandboxEngine.detail ?? "沙箱未完成"}`);
      }
    }
    for (const skip of planSkipped) {
      const sourceLabel = skip.source === "plan" ? "执行计划" : skip.source;
      pushNotTested(`未执行 ${sourceLabel}：${skip.reason}`);
    }
    if (structure.remoteRefs.length > 0) pushNotTested("远程引用未跟进");

    const coverage = makeCoverage(
      semantic,
      sandboxEngine,
      notTested,
      injectionSuspected ? "检测到提示注入特征；解释器已禁用" : null,
    );

    setStage(scanId, "build_report");
    const semanticExpected = classification.type !== "remote-only";
    const partial =
      semantic.status === "failed" ||
      sandboxEngine.status === "failed" ||
      (semanticExpected && semantic.status !== "ran");
    const report = buildReport({
      id: scanId,
      status: partial ? "partial" : "succeeded",
      source: {
        type: scan.sourceType as SourceType,
        ref: scan.sourceRef,
        fileCount: source.files.length,
        totalBytes: source.files.reduce((sum, f) => sum + f.size, 0),
        contentHash: source.contentHash,
      },
      findings,
      coverage,
      sandbox: sandboxSummary,
      createdAt: scan.createdAt,
      completedAt: nowIso(),
      durationMs: Date.now() - startedAt,
      rulesVersion: staticResult.rulesVersion,
      model: llmConfig?.model ?? null,
    });

    if (injectionSuspected) {
      events.publish(scanId, {
        type: "status",
        data: { stage: "build_report", text: "检测到提示注入，已锁定语义解释" },
      });
    }
    logger.debug({ scanId, planCommands, findings: findings.length }, "pipeline finished");
    await persistReport(scanId, report, Date.now() - startedAt);
  }

  return async function runScan(scanId: string): Promise<void> {
    try {
      await execute(scanId);
    } catch (error) {
      const message = error instanceof Error ? error.message.slice(0, 500) : "扫描失败";
      db.update(scansTable)
        .set({ status: "failed", error: message, completedAt: nowIso() })
        .where(eq(scansTable.id, scanId))
        .run();
      db.update(filesTable).set({ content: null }).where(eq(filesTable.scanId, scanId)).run();
      logger.warn({ scanId, err: message }, "scan failed");
      events.publish(scanId, { type: "error", data: { code: "INTERNAL", message } });
      events.publish(scanId, { type: "done", data: {} });
    }
  };
}

export type RunScan = ReturnType<typeof createRunner>;
