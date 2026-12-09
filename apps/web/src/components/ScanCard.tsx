import { Link } from "react-router-dom";
import { ArrowRight, FileText, GitBranch, Upload } from "lucide-react";
import type { ScanSummary } from "@/lib/api";
import { RiskBadge } from "@/components/RiskBadge";
import { Badge } from "@/components/ui/badge";
import { formatDate } from "@/lib/utils";

const SOURCE_ICON = {
  text: FileText,
  file: Upload,
  zip: Upload,
  git: GitBranch,
};

const STATUS_LABEL: Record<string, string> = {
  queued: "排队中",
  running: "扫描中",
  succeeded: "已完成",
  partial: "部分覆盖",
  failed: "失败",
};

export function ScanCard({ scan }: { scan: ScanSummary }): React.JSX.Element {
  const Icon = SOURCE_ICON[scan.sourceType as keyof typeof SOURCE_ICON] ?? FileText;
  const pending = scan.status === "queued" || scan.status === "running";
  const reportable = scan.status === "succeeded" || scan.status === "partial";

  return (
    <div className="rounded-lg border border-border bg-card p-6 shadow-sm transition-all duration-150 ease-out hover:-translate-y-0.5 hover:shadow-md">
      <div className="flex flex-wrap items-center gap-2">
        <Icon className="h-4 w-4 text-slate-400" />
        <span className="truncate text-sm text-slate-600">
          {scan.sourceRef ?? "粘贴文本"}
        </span>
        <Badge
          variant={
            scan.status === "succeeded"
              ? "success"
              : scan.status === "partial"
                ? "medium"
                : scan.status === "failed"
                  ? "critical"
                  : "secondary"
          }
        >
          {STATUS_LABEL[scan.status] ?? scan.status}
        </Badge>
        {scan.isPublic && <Badge variant="outline">已公开</Badge>}
        <span className="ml-auto text-[11px] text-slate-500">
          {formatDate(scan.completedAt ?? scan.createdAt)}
        </span>
      </div>

      {scan.riskLevel && (
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <RiskBadge level={scan.riskLevel} score={scan.riskScore} />
          {scan.headline && (
            <span className="text-sm text-slate-600">{scan.headline}</span>
          )}
        </div>
      )}

      {scan.error && <p className="mt-2 text-xs text-red-600">{scan.error}</p>}

      {reportable && (
        <div className="mt-3 flex flex-wrap gap-2">
          <Link
            to={`/report/${scan.id}`}
            className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-3 py-1.5 text-xs font-medium text-slate-700 shadow-sm transition-all duration-150 hover:-translate-y-0.5 hover:bg-slate-50 hover:shadow-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
          >
            查看完整报告 <ArrowRight className="h-3.5 w-3.5" />
          </Link>
          {scan.publicSlug && (
            <Link
              to={`/r/${scan.publicSlug}`}
              className="inline-flex items-center gap-1 rounded-md px-3 py-1.5 text-xs font-medium text-primary hover:text-primary-hover hover:underline"
            >
              公开分享页
            </Link>
          )}
          {pending && <span className="text-xs text-slate-500">处理中…</span>}
        </div>
      )}
    </div>
  );
}
