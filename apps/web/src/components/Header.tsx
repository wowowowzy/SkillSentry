import { Link, useNavigate } from "react-router-dom";
import { LogOut, ShieldCheck, ShieldHalf } from "lucide-react";
import { API_BASE, type Me } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";

export function Header({ me }: { me: Me | null }): React.JSX.Element {
  const navigate = useNavigate();
  const logout = async (): Promise<void> => {
    try {
      await fetch(`${API_BASE}/auth/sign-out`, { method: "POST", credentials: "include" });
    } catch {
      // 忽略
    }
    navigate("/login", { replace: true });
    window.location.reload();
  };

  return (
    <header className="sticky top-0 z-20 border-b border-border bg-card">
      <div className="mx-auto flex h-16 max-w-[1120px] items-center gap-6 px-4 sm:px-6">
        <Link
          to="/"
          className="flex items-center gap-2 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
        >
          <ShieldHalf className="h-5 w-5 text-primary" />
          <span className="text-lg font-semibold tracking-tight text-slate-900">SkillSecurity</span>
          <span className="hidden text-xs text-muted-foreground sm:inline">Agent 技能安全扫描</span>
        </Link>

        <nav className="ml-2 flex items-center gap-6 text-sm">
          <Link
            to="/"
            className="rounded px-0.5 py-1 text-sm font-medium text-slate-500 transition-all duration-150 ease-out hover:-translate-y-px hover:text-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
          >
            扫描
          </Link>
          {me?.user?.role === "admin" && (
            <Link
              to="/admin"
              className="rounded px-0.5 py-1 text-sm font-medium text-slate-500 transition-all duration-150 ease-out hover:-translate-y-px hover:text-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
            >
              管理
            </Link>
          )}
        </nav>

        <div className="ml-auto flex items-center gap-3">
          {me?.quota && (
            <Badge
              variant={
                !me.quota.unlimited && me.quota.remaining === 0 ? "critical" : "secondary"
              }
            >
              {me.quota.unlimited
                ? "不限次数"
                : `今日剩余 ${me.quota.remaining}/${me.quota.limit}`}
            </Badge>
          )}
          {me?.user && me.user.plan === "guest" ? (
            <div className="flex items-center gap-2">
              <span className="hidden text-xs text-slate-500 sm:inline">
                游客 · 登录后每日 10 次
              </span>
              <Button variant="outline" size="sm" asChild>
                <Link to="/login">登录</Link>
              </Button>
            </div>
          ) : me?.user ? (
            <div className="flex items-center gap-2">
              <span className="hidden text-xs text-slate-500 sm:inline">{me.user.name}</span>
              <Button variant="ghost" size="icon" onClick={() => void logout()} title="退出">
                <LogOut className="h-4 w-4" />
              </Button>
            </div>
          ) : null}
        </div>
      </div>
    </header>
  );
}

export function AppFooter(): React.JSX.Element {
  return (
    <footer className="border-t border-border bg-card py-6 text-center text-xs text-slate-500">
      <div className="mx-auto flex max-w-[1120px] flex-wrap items-center justify-center gap-2 px-4">
        <ShieldCheck className="h-3.5 w-3.5 text-slate-400" />
        未检测到问题不代表安全 · 动态验证不能证明安全 · 语义审查是概率性的
        <span className="text-slate-300">·</span>
        <Link
          to="/terms"
          className="text-slate-500 underline-offset-2 transition-colors hover:text-primary hover:underline"
        >
          用户协议与免责声明
        </Link>
      </div>
    </footer>
  );
}
