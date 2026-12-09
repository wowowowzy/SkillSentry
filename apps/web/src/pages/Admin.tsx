import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { api, type Me } from "@/lib/api";
import { Header, AppFooter } from "@/components/Header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RiskBadge } from "@/components/RiskBadge";
import { formatDate } from "@/lib/utils";

const STATUSES = ["queued", "running", "succeeded", "partial", "failed"] as const;

export function AdminPage({ me }: { me: Me }): React.JSX.Element {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<string | undefined>(undefined);
  const statsQuery = useQuery({ queryKey: ["admin-stats"], queryFn: api.adminStats });
  const reportsQuery = useQuery({
    queryKey: ["admin-reports", status],
    queryFn: () => api.adminReports(status),
    refetchInterval: 10_000,
  });

  const review = async (scanId: string, decision: "approve" | "reject"): Promise<void> => {
    await api.adminReview(scanId, decision);
    await queryClient.invalidateQueries({ queryKey: ["admin-reports"] });
  };

  const stats = statsQuery.data;
  const items = (reportsQuery.data?.items ?? []) as {
    id: string;
    userId: string;
    email: string | null;
    status: string;
    sourceType: string;
    sourceRef: string | null;
    riskScore: number | null;
    riskLevel: string | null;
    isPublic: boolean;
    createdAt: string;
  }[];

  return (
    <div className="flex min-h-full flex-col">
      <Header me={me} />
      <main className="mx-auto w-full max-w-[1120px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        <h1 className="text-xl font-semibold text-slate-900">管理后台</h1>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-xs text-muted-foreground">总扫描</CardTitle>
            </CardHeader>
            <CardContent className="text-2xl font-semibold">{stats?.total ?? "—"}</CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="text-xs text-muted-foreground">近 7 天</CardTitle>
            </CardHeader>
            <CardContent className="text-2xl font-semibold">{stats?.last7Days ?? "—"}</CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="text-xs text-muted-foreground">按状态</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-1">
              {stats?.byStatus.map((row) => (
                <Badge key={row.status} variant="secondary">
                  {row.status} {row.count}
                </Badge>
              ))}
              {!stats && <span className="text-sm text-muted-foreground">—</span>}
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="text-xs text-muted-foreground">按等级</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-1">
              {stats?.byLevel.map((row) => (
                <Badge key={row.level} variant="outline">
                  {row.level} {row.count}
                </Badge>
              ))}
              {!stats && <span className="text-sm text-muted-foreground">—</span>}
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <CardTitle className="text-base">扫描列表</CardTitle>
            <div className="flex flex-wrap gap-1">
              <Button
                size="sm"
                variant={status === undefined ? "secondary" : "ghost"}
                onClick={() => setStatus(undefined)}
              >
                全部
              </Button>
              {STATUSES.map((item) => (
                <Button
                  key={item}
                  size="sm"
                  variant={status === item ? "secondary" : "ghost"}
                  onClick={() => setStatus(item)}
                >
                  {item}
                </Button>
              ))}
            </div>
          </CardHeader>
          <CardContent>
            {reportsQuery.isLoading && (
              <div className="flex items-center gap-2 text-sm text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin" /> 加载…
              </div>
            )}
            <div className="scrollbar-thin overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-xs">
                <thead className="text-slate-500">
                  <tr className="border-b border-border">
                    <th className="py-2 pr-3 font-medium">ID</th>
                    <th className="py-2 pr-3 font-medium">用户</th>
                    <th className="py-2 pr-3 font-medium">来源</th>
                    <th className="py-2 pr-3 font-medium">等级</th>
                    <th className="py-2 pr-3 font-medium">状态</th>
                    <th className="py-2 pr-3 font-medium">时间</th>
                    <th className="py-2 pr-3 font-medium">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr key={item.id} className="border-b border-border/50">
                      <td className="py-2 pr-3 font-mono">
                        <Link to={`/report/${item.id}`} className="text-primary hover:underline">
                          {item.id.slice(0, 8)}
                        </Link>
                      </td>
                      <td className="py-2 pr-3">{item.email ?? item.userId.slice(0, 8)}</td>
                      <td className="max-w-[200px] truncate py-2 pr-3">
                        {item.sourceType} · {item.sourceRef ?? "—"}
                      </td>
                      <td className="py-2 pr-3">
                        {item.riskLevel ? (
                          <RiskBadge level={item.riskLevel} score={item.riskScore} size="sm" />
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="py-2 pr-3">{item.status}</td>
                      <td className="py-2 pr-3 text-muted-foreground">{formatDate(item.createdAt)}</td>
                      <td className="py-2 pr-3">
                        <div className="flex gap-1">
                          <Button size="sm" variant="ghost" onClick={() => void review(item.id, "approve")}>
                            通过
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-red-600 hover:text-red-700"
                            onClick={() => void review(item.id, "reject")}
                          >
                            驳回
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {items.length === 0 && !reportsQuery.isLoading && (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-muted-foreground">
                        没有数据
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      </main>
      <AppFooter />
    </div>
  );
}
