import { useNavigate, useParams, Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Loader2 } from "lucide-react";
import { api, type Me } from "@/lib/api";
import { Header, AppFooter } from "@/components/Header";
import { ReportView } from "@/components/ReportView";
import { Button } from "@/components/ui/button";

export function ReportPage({ me }: { me: Me }): React.JSX.Element {
  const { id } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const reportQuery = useQuery({
    queryKey: ["report", id],
    queryFn: () => api.getReport(id as string),
    enabled: Boolean(id),
  });

  const remove = async (): Promise<void> => {
    if (!id) return;
    if (!window.confirm("确定删除该扫描报告？此操作不可撤销。")) return;
    await api.deleteScan(id);
    await queryClient.invalidateQueries({ queryKey: ["conversations"] });
    navigate("/", { replace: true });
  };

  return (
    <div className="flex min-h-full flex-col">
      <Header me={me} />
      <main className="mx-auto w-full max-w-[1120px] flex-1 px-4 py-6 sm:px-6">
        <Button variant="ghost" size="sm" className="mb-4" asChild>
          <Link to="/">
            <ArrowLeft className="h-4 w-4" /> 返回
          </Link>
        </Button>

        {reportQuery.isLoading && (
          <div className="flex items-center gap-2 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" /> 加载报告…
          </div>
        )}
        {reportQuery.isError && (
          <div className="rounded-lg border border-red-200 bg-red-50 p-6 text-sm text-red-700">
            {reportQuery.error instanceof Error ? reportQuery.error.message : "报告加载失败"}
          </div>
        )}
        {reportQuery.data && (
          <ReportView report={reportQuery.data} owner onDelete={() => void remove()} />
        )}
      </main>
      <AppFooter />
    </div>
  );
}
