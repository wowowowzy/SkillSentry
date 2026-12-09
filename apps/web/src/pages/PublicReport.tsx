import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Loader2, ShieldHalf } from "lucide-react";
import { api } from "@/lib/api";
import { ReportView } from "@/components/ReportView";
import { AppFooter } from "@/components/Header";
import { Button } from "@/components/ui/button";

export function PublicReportPage(): React.JSX.Element {
  const { slug } = useParams();
  const reportQuery = useQuery({
    queryKey: ["public-report", slug],
    queryFn: () => api.publicReport(slug as string),
    enabled: Boolean(slug),
    retry: false,
  });

  return (
    <div className="flex min-h-full flex-col">
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex h-16 max-w-[1120px] items-center gap-3 px-4 sm:px-6">
          <Link to="/" className="flex items-center gap-2">
            <ShieldHalf className="h-5 w-5 text-primary" />
            <span className="text-lg font-semibold tracking-tight text-slate-900">SkillSecurity</span>
          </Link>
          <span className="text-xs text-slate-500">公开报告</span>
          <Button variant="outline" size="sm" className="ml-auto" asChild>
            <Link to="/">我也要扫描</Link>
          </Button>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[1120px] flex-1 px-4 py-6 sm:px-6">
        {reportQuery.isLoading && (
          <div className="flex items-center gap-2 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" /> 加载报告…
          </div>
        )}
        {reportQuery.isError && (
          <div className="rounded-lg border border-border bg-card p-10 text-center shadow-sm">
            <p className="text-sm text-slate-500">
              {reportQuery.error instanceof Error ? reportQuery.error.message : "报告不存在或已过期"}
            </p>
            <Button variant="outline" size="sm" className="mt-4" asChild>
              <Link to="/">返回首页</Link>
            </Button>
          </div>
        )}
        {reportQuery.data && <ReportView report={reportQuery.data} />}
      </main>
      <AppFooter />
    </div>
  );
}
