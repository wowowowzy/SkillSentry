import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  AlertCircle,
  ArrowRight,
  Github,
  Loader2,
  ShieldCheck,
  ShieldHalf,
  Sparkles,
  Terminal,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { APP_BASE, API_BASE } from "@/lib/api";

type AuthInfo = {
  github: boolean;
  webOrigin?: string;
};

async function fetchAuthInfo(): Promise<AuthInfo> {
  const response = await fetch(`${API_BASE}/health`);
  if (!response.ok) throw new Error("无法获取服务状态");
  const data = (await response.json()) as Partial<AuthInfo>;
  return {
    github: data.github === true,
    webOrigin: data.webOrigin,
  };
}

export function LoginPage(): React.JSX.Element {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const authInfo = useQuery({
    queryKey: ["auth-info"],
    queryFn: fetchAuthInfo,
    staleTime: 60_000,
    retry: 1,
  });

  const info = authInfo.data;
  const githubEnabled = info?.github === true;

  const signInGithub = async (): Promise<void> => {
    setError(null);
    setPending(true);
    try {
      // OAuth 的 state cookie 绑定在发起登录的域名上，回调域名由 WEB_ORIGIN 决定。
      // 用 127.0.0.1 打开时先跳到 localhost，避免回调时读不到 state cookie。
      if (info?.webOrigin) {
        const canonical = new URL(info.webOrigin);
        if (window.location.origin !== canonical.origin) {
          window.location.assign(`${canonical.origin}${APP_BASE}/login`);
          return;
        }
      }

      const response = await fetch(`${API_BASE}/auth/sign-in/social`, {
        method: "POST",
        credentials: "include",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ provider: "github", callbackURL: `${APP_BASE}/` }),
      });
      if (!response.ok) {
        const detail = (await response.text()).slice(0, 160);
        throw new Error(`登录请求失败（HTTP ${response.status}）${detail ? `：${detail}` : ""}`);
      }
      const data = (await response.json()) as { url?: string };
      if (!data.url) throw new Error("服务端没有返回 GitHub 授权地址");
      window.location.assign(data.url);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "GitHub 登录失败，请稍后重试");
      setPending(false);
    }
  };

  return (
    <div className="min-h-full bg-background">
      <div className="mx-auto grid min-h-full max-w-[1120px] items-center gap-12 px-4 py-16 sm:px-6 lg:grid-cols-2">
        <div className="space-y-6">
          <div className="flex items-center gap-2">
            <span className="flex h-10 w-10 items-center justify-center rounded-lg border border-blue-100 bg-blue-50">
              <ShieldHalf className="h-5 w-5 text-primary" />
            </span>
            <span className="text-lg font-semibold tracking-tight text-slate-900">SkillSecurity</span>
          </div>
          <div className="space-y-3">
            <p className="text-xs font-medium uppercase tracking-[0.04em] text-primary">
              Agent Skill Security
            </p>
            <h1 className="text-4xl font-bold leading-[1.15] tracking-[-0.02em] text-slate-900">
              在安装技能之前，
              <br />
              先看清它会做什么。
            </h1>
            <p className="max-w-xl text-base leading-[1.65] text-slate-500">
              确定性流水线负责解析、规则与打分；语义审查器没有任何工具权限；带脚本的技能会在
              gVisor 沙箱中动态执行。未检测到问题，不等于安全。
            </p>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            {[
              { icon: ShieldCheck, title: "确定性定级", desc: "AI 复核静态命中" },
              { icon: Terminal, title: "动态验证", desc: "只读 rootfs · 断网" },
              { icon: Sparkles, title: "证据报告", desc: "覆盖范围透明" },
            ].map((item) => (
              <div
                key={item.title}
                className="rounded-lg border border-border bg-card p-6 shadow-sm transition-all duration-150 hover:-translate-y-0.5 hover:shadow-md"
              >
                <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-50">
                  <item.icon className="h-4 w-4 text-primary" />
                </span>
                <div className="mt-3 text-sm font-semibold text-slate-900">{item.title}</div>
                <div className="text-xs text-slate-500">{item.desc}</div>
              </div>
            ))}
          </div>
        </div>

        <Card className="mx-auto w-full max-w-md">
          <CardHeader>
            <CardTitle className="text-xl">登录</CardTitle>
            <p className="text-sm text-slate-500">
              {githubEnabled ? "使用 GitHub 账号继续。" : "当前环境未启用 GitHub 登录。"}
            </p>
          </CardHeader>
          <CardContent className="space-y-4">
            {authInfo.isLoading && (
              <div className="flex items-center gap-2 rounded-md border border-border bg-slate-50 px-3 py-3 text-sm text-slate-500">
                <Loader2 className="h-4 w-4 animate-spin" /> 正在检查登录方式…
              </div>
            )}

            {githubEnabled && (
              <Button
                className="w-full"
                size="lg"
                disabled={pending}
                onClick={() => void signInGithub()}
              >
                {pending ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" /> 正在跳转…
                  </>
                ) : (
                  <>
                    <Github className="h-4 w-4" /> 使用 GitHub 登录
                  </>
                )}
              </Button>
            )}

            {!authInfo.isLoading && !githubEnabled && (
              <div className="space-y-3 rounded-md border border-border bg-slate-50 p-4">
                <p className="text-xs leading-6 text-slate-500">
                  未配置 <code className="rounded bg-white px-1 py-0.5 font-mono text-[11px]">GITHUB_CLIENT_ID</code>{" "}
                  与{" "}
                  <code className="rounded bg-white px-1 py-0.5 font-mono text-[11px]">GITHUB_CLIENT_SECRET</code>
                  。当前可直接以试用用户继续，每天 3 次。
                </p>
                <Button className="w-full" variant="outline" size="lg" asChild>
                  <Link to="/">
                    进入控制台 <ArrowRight className="h-4 w-4" />
                  </Link>
                </Button>
              </div>
            )}

            {authInfo.isError && (
              <div className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 p-3 text-xs leading-6 text-red-700">
                <AlertCircle className="mt-1 h-3.5 w-3.5 shrink-0" />
                <span>
                  无法连接后端服务：{authInfo.error instanceof Error ? authInfo.error.message : "未知错误"}
                </span>
              </div>
            )}

            {error && (
              <div className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 p-3 text-xs leading-6 text-red-700">
                <AlertCircle className="mt-1 h-3.5 w-3.5 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <p className="text-center text-xs text-slate-400">
              LLM 无任何工具权限 · 流水线确定性执行 · 不可信内容一律当数据
            </p>
            <p className="text-center text-xs text-slate-400">
              不登录也可以先试用，每天 3 次；登录后每天 10 次
            </p>
            <p className="text-center text-xs text-slate-400">
              继续即表示你已同意
              <Link to="/terms" className="text-primary underline-offset-2 hover:underline">
                《用户协议与免责声明》
              </Link>
              ，扫描结果仅供参考
            </p>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
