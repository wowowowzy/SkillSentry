import { useMemo, useState } from "react";
import type { Finding, Report } from "@skillsecurity/shared";
import {
  CheckCircle2,
  CircleDashed,
  Copy,
  Download,
  ExternalLink,
  ShieldAlert,
  Trash2,
  XCircle,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Textarea } from "@/components/ui/input";
import { APP_BASE, api } from "@/lib/api";
import { RiskBadge } from "@/components/RiskBadge";
import {
  CATEGORY_LABEL,
  SEVERITY_LABEL,
  cn,
  formatBytes,
  formatDate,
  severityColor,
  severityRank,
} from "@/lib/utils";

const ENGINE_LABEL: Record<string, string> = {
  structure: "结构解析",
  static: "静态规则",
  semantic: "语义审查",
  sandbox: "动态执行",
};

const CONFIDENCE_LABEL: Record<string, string> = {
  certain: "确定",
  likely: "较可能",
  possible: "可能",
};

const REVIEW_LABEL: Record<string, string> = {
  true_positive: "AI 复核：确认",
  false_positive: "AI 复核：误报",
  uncertain: "AI 复核：不确定",
};

const REVIEW_VARIANT: Record<string, "success" | "info" | "medium"> = {
  true_positive: "success",
  false_positive: "info",
  uncertain: "medium",
};

function StatusIcon({ status }: { status: string }): React.JSX.Element {
  if (status === "ran") return <CheckCircle2 className="h-4 w-4 text-emerald-600" />;
  if (status === "failed") return <XCircle className="h-4 w-4 text-red-600" />;
  return <CircleDashed className="h-4 w-4 text-slate-400" />;
}

function ScoreRing({ score, level }: { score: number; level: string }): React.JSX.Element {
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference;
  const stroke =
    level === "A" || level === "B"
      ? "#10b981"
      : level === "C"
        ? "#f59e0b"
        : level === "D"
          ? "#f97316"
          : "#ef4444";
  return (
    <div className="relative h-32 w-32 shrink-0">
      <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
        <circle cx="50" cy="50" r={radius} fill="none" stroke="#e5e7eb" strokeWidth="8" />
        <circle
          cx="50"
          cy="50"
          r={radius}
          fill="none"
          stroke={stroke}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-3xl font-bold text-slate-900">{score}</span>
        <span className="text-[10px] font-medium uppercase tracking-[0.04em] text-slate-500">
          risk score
        </span>
      </div>
    </div>
  );
}

function FindingItem({ finding }: { finding: Finding }): React.JSX.Element {
  return (
    <div className="rounded-lg border border-border bg-card p-5">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={finding.severity as "critical"}>{SEVERITY_LABEL[finding.severity]}</Badge>
        <span className="text-sm font-medium text-slate-900">{finding.title}</span>
        <Badge variant="outline" className="text-[10px] uppercase">
          {finding.engine}
        </Badge>
        {finding.review && (
          <Badge
            variant={REVIEW_VARIANT[finding.review.verdict] ?? "outline"}
            title={finding.review.reason}
          >
            {REVIEW_LABEL[finding.review.verdict] ?? finding.review.verdict}
          </Badge>
        )}
        {finding.ruleId && (
          <span className="font-mono text-[11px] text-slate-500">{finding.ruleId}</span>
        )}
        <span className="ml-auto text-[11px] text-slate-500">
          {CATEGORY_LABEL[finding.category] ?? finding.category} ·{" "}
          {CONFIDENCE_LABEL[finding.confidence] ?? finding.confidence}
        </span>
      </div>

      {finding.description && (
        <p className="mt-2 text-sm leading-[1.65] text-slate-600">{finding.description}</p>
      )}

      <div className="mt-3 overflow-hidden rounded-md border border-border bg-slate-50">
        <div className="flex items-center justify-between border-b border-border bg-white px-3 py-1.5 text-[11px] text-slate-500">
          <span className="font-mono">
            {finding.evidence.filePath ?? "—"}
            {finding.evidence.lineStart
              ? `:${finding.evidence.lineStart}${finding.evidence.lineEnd && finding.evidence.lineEnd !== finding.evidence.lineStart ? `-${finding.evidence.lineEnd}` : ""}`
              : ""}
          </span>
          {finding.evidence.redacted && <span>已脱敏</span>}
        </div>
        <pre className="scrollbar-thin overflow-x-auto px-3 py-2 font-mono text-xs leading-6 text-slate-700">
          {finding.evidence.quote}
        </pre>
      </div>

      <p className="mt-3 text-xs leading-6 text-emerald-700">
        <span className="font-medium">修复建议：</span>
        {finding.remediation}
      </p>
    </div>
  );
}

export function ReportView({
  report,
  owner = false,
  onDelete,
  onPublishChange,
}: {
  report: Report;
  owner?: boolean;
  onDelete?: () => void;
  onPublishChange?: (slug: string | null) => void;
}): React.JSX.Element {
  const [slug, setSlug] = useState<string | null>(report.slug);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const [askError, setAskError] = useState<string | null>(null);

  const sorted = useMemo(
    () =>
      [...report.findings].sort(
        (a, b) =>
          severityRank(a.severity) - severityRank(b.severity) ||
          (a.evidence.filePath ?? "").localeCompare(b.evidence.filePath ?? ""),
      ),
    [report.findings],
  );

  const counts = report.summary.counts;
  const shareUrl = slug ? `${window.location.origin}${APP_BASE}/r/${slug}` : null;
  const injectionLocked =
    report.findings.some((finding) => finding.category === "prompt-injection") ||
    (report.coverage.notes ?? "").includes("注入");

  const exportJson = (): void => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `skillsecurity-${report.id.slice(0, 8)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const copyShare = async (): Promise<void> => {
    if (!shareUrl) return;
    await navigator.clipboard.writeText(shareUrl);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const togglePublish = async (): Promise<void> => {
    setBusy(true);
    try {
      const result = await api.publish(report.id, slug === null, slug === null ? 30 : null);
      setSlug(result.slug);
      onPublishChange?.(result.slug);
    } finally {
      setBusy(false);
    }
  };

  const ask = async (): Promise<void> => {
    if (!question.trim()) return;
    setAsking(true);
    setAskError(null);
    setAnswer(null);
    try {
      const result = await api.explain(report.id, question.trim());
      setAnswer(result.answer);
    } catch (error) {
      setAskError(error instanceof Error ? error.message : "解释失败");
    } finally {
      setAsking(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card className="overflow-hidden">
        <div className="grid gap-6 p-6 md:grid-cols-[auto,1fr]">
          <ScoreRing score={report.score} level={report.level} />
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <RiskBadge level={report.level} score={report.score} size="lg" />
              <Badge
                variant={
                  report.status === "succeeded"
                    ? "success"
                    : report.status === "partial"
                      ? "medium"
                      : "critical"
                }
              >
                {report.status === "succeeded"
                  ? "扫描完成"
                  : report.status === "partial"
                    ? "部分覆盖"
                    : "扫描失败"}
              </Badge>
              {!report.meta.deterministic && <Badge variant="secondary">含语义推断</Badge>}
            </div>
            <h1 className="text-xl font-semibold leading-snug text-slate-900">
              {report.summary.headline}
            </h1>
            <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-slate-500">
              <span>
                来源：{report.source.type}
                {report.source.ref ? ` · ${report.source.ref}` : ""}
              </span>
              <span>文件：{report.source.fileCount}</span>
              <span>体积：{formatBytes(report.source.totalBytes)}</span>
              <span>完成：{formatDate(report.meta.completedAt)}</span>
              <span>耗时：{report.meta.durationMs} ms</span>
              <span>模型：{report.meta.model ?? "未使用"}</span>
            </div>
            <div className="flex flex-wrap gap-2 pt-1">
              {(["critical", "high", "medium", "low", "info"] as const).map((severity) => (
                <span
                  key={severity}
                  className={cn(
                    "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium",
                    severityColor(severity),
                  )}
                >
                  <span className="h-1.5 w-1.5 rounded-full bg-current" />
                  {SEVERITY_LABEL[severity]} {counts[severity]}
                </span>
              ))}
            </div>
            <div className="flex flex-wrap gap-2 pt-2">
              <Button variant="outline" size="sm" onClick={exportJson}>
                <Download className="h-4 w-4" /> 导出 JSON
              </Button>
              {owner && (
                <Button variant="outline" size="sm" onClick={() => void togglePublish()} disabled={busy}>
                  {slug ? "取消公开" : "生成分享链接"}
                </Button>
              )}
              {shareUrl && (
                <>
                  <Button variant="ghost" size="sm" onClick={() => void copyShare()}>
                    <Copy className="h-4 w-4" /> {copied ? "已复制" : "复制链接"}
                  </Button>
                  <Button variant="ghost" size="sm" asChild>
                    <a href={shareUrl} target="_blank" rel="noreferrer noopener">
                      <ExternalLink className="h-4 w-4" /> 打开
                    </a>
                  </Button>
                </>
              )}
              {owner && onDelete && (
                <Button variant="ghost" size="sm" className="text-red-600 hover:text-red-700" onClick={onDelete}>
                  <Trash2 className="h-4 w-4" /> 删除
                </Button>
              )}
            </div>
          </div>
        </div>
      </Card>

      <div className="grid gap-6 lg:grid-cols-[2fr,1fr]">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlert className="h-4 w-4 text-primary" />
              发现项（{sorted.length}）
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {sorted.length === 0 ? (
              <p className="rounded-md border border-dashed border-border bg-slate-50 p-6 text-center text-sm text-slate-500">
                本次覆盖范围内未发现明显问题。未发现不代表安全，请结合覆盖范围判断。
              </p>
            ) : (
              sorted.map((finding) => <FindingItem key={finding.id} finding={finding} />)
            )}
          </CardContent>
        </Card>

        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">覆盖范围</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="space-y-2">
                {report.coverage.engines.map((engine) => (
                  <div key={engine.name} className="flex items-start gap-2">
                    <StatusIcon status={engine.status} />
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-slate-700">
                          {ENGINE_LABEL[engine.name] ?? engine.name}
                        </span>
                        <span className="text-[11px] text-slate-500">{engine.status}</span>
                      </div>
                      {engine.detail && (
                        <p className="text-xs text-slate-500">{engine.detail}</p>
                      )}
                    </div>
                  </div>
                ))}
              </div>
              {report.coverage.notTested.length > 0 && (
                <div>
                  <div className="mb-1 text-xs font-medium text-amber-800">未执行 / 未覆盖</div>
                  <ul className="list-disc space-y-1 pl-5 text-xs text-slate-500">
                    {report.coverage.notTested.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
              )}
              {report.coverage.notes && (
                <p className="rounded-md border border-amber-200 bg-amber-50 p-2 text-xs text-amber-800">
                  {report.coverage.notes}
                </p>
              )}
            </CardContent>
          </Card>

          {report.sandbox && (
            <Card>
              <CardHeader>
                <CardTitle className="text-base">动态执行（{report.sandbox.isolationLevel}）</CardTitle>
              </CardHeader>
              <CardContent className="space-y-1 text-xs text-slate-500">
                <div>状态：{report.sandbox.status}</div>
                <div>耗时：{report.sandbox.durationMs} ms</div>
                <div>诱饵命中：{report.sandbox.honeytokenHits}</div>
                <div>网络事件：{report.sandbox.netEvents}</div>
                <div>文件事件：{report.sandbox.fileEvents}</div>
                {report.sandbox.error && <div className="text-amber-700">{report.sandbox.error}</div>}
                <p className="pt-2 text-[11px] leading-relaxed">
                  隔离级别 L2 为 OS 级（gVisor），不是代码级隔离。动态验证不能证明安全。
                </p>
              </CardContent>
            </Card>
          )}

          <Card>
            <CardHeader>
              <CardTitle className="text-base">报告说明</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs text-slate-500">
              <p>{report.disclaimer.text}</p>
              {report.disclaimer.limits.length > 0 && (
                <ul className="list-disc space-y-1 pl-5">
                  {report.disclaimer.limits.map((limit) => (
                    <li key={limit}>{limit}</li>
                  ))}
                </ul>
              )}
              <div className="space-y-0.5 pt-2 font-mono text-[10px] text-slate-400">
                <div>rules: {report.meta.rulesVersion}</div>
                <div>pipeline: {report.meta.pipelineVersion}</div>
                <div>hash: {report.source.contentHash.slice(0, 16)}…</div>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>

      {owner && injectionLocked && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">解释器已禁用</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm leading-[1.65] text-slate-600">
              报告检测到提示注入特征。为避免解释器被二次操纵，本次已锁定「向报告提问」功能；
              风险定级不受影响。
            </p>
          </CardContent>
        </Card>
      )}

      {owner && !injectionLocked && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">向报告提问</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-xs text-slate-500">
              解释器只能读取本报告的结构化字段，看不到原始技能文本，也不会改变风险定级。
            </p>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Textarea
                value={question}
                onChange={(event) => setQuestion(event.target.value)}
                placeholder="例如：这条发现具体危险在哪里？我应该先修哪一个？"
                className="min-h-[64px]"
                maxLength={2000}
              />
              <Button onClick={() => void ask()} disabled={asking || question.trim().length === 0}>
                {asking ? "分析中…" : "提问"}
              </Button>
            </div>
            {askError && <p className="text-xs text-red-600">{askError}</p>}
            {answer && (
              <div className="rounded-md border border-border bg-slate-50 p-3 text-sm leading-[1.65] text-slate-700">
                {answer}
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
