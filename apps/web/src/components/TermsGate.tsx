import { useState, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { ShieldHalf } from "lucide-react";
import { Button } from "@/components/ui/button";
import { TermsContent } from "@/pages/Terms";
import { acceptTerms, hasAcceptedTerms } from "@/lib/terms";

/**
 * 首次使用前的用户协议闸门。
 * 完整协议页 /terms 与公开报告 /r/:slug 不拦，其余入口必须先同意。
 */
export function TermsGate({ children }: { children: ReactNode }): React.JSX.Element {
  const location = useLocation();
  const [accepted, setAccepted] = useState(hasAcceptedTerms);
  const [checked, setChecked] = useState(false);
  const [declined, setDeclined] = useState(false);

  const exempt =
    location.pathname === "/terms" || location.pathname.startsWith("/r/");

  if (exempt || accepted) return <>{children}</>;

  if (declined) {
    return (
      <div className="grid-fade flex min-h-full items-center justify-center px-4 py-16">
        <div className="w-full max-w-md rounded-lg border border-border bg-card p-8 text-center shadow-sm">
          <ShieldHalf className="mx-auto h-8 w-8 text-primary" />
          <h1 className="mt-4 text-lg font-semibold text-slate-900">需要同意用户协议才能使用</h1>
          <p className="mt-2 text-sm leading-6 text-slate-500">
            你已拒绝用户协议。本服务仅向同意该协议的用户提供，扫描结果仅供参考，作者不承担使用风险。
          </p>
          <div className="mt-6 flex flex-col gap-2">
            <Button onClick={() => setDeclined(false)}>重新查看协议</Button>
            <Button variant="outline" asChild>
              <Link to="/terms">阅读完整协议</Link>
            </Button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="grid-fade flex min-h-full items-center justify-center px-4 py-10">
      <div className="w-full max-w-3xl rounded-lg border border-border bg-card shadow-sm">
        <div className="flex items-center gap-2 border-b border-border px-6 py-5">
          <ShieldHalf className="h-5 w-5 text-primary" />
          <div>
            <h1 className="text-base font-semibold text-slate-900">用户协议与免责声明</h1>
            <p className="text-xs text-slate-500">首次使用前请阅读并同意以下条款</p>
          </div>
        </div>

        <div className="max-h-[56vh] overflow-y-auto px-6 py-5">
          <div className="mb-4 rounded-md border border-amber-200 bg-amber-50 p-3 text-xs leading-6 text-amber-800">
            重要提示：SkillSecurity 的扫描结果是自动化辅助判断，<strong>仅供安全参考</strong>，
            可能存在误报或漏报；未检测到问题不代表技能安全。作者与运营者不对使用本服务或安装第三方技能
            造成的任何损失负责。
          </div>
          <TermsContent />
        </div>

        <div className="space-y-4 border-t border-border px-6 py-5">
          <label className="flex cursor-pointer items-start gap-3 text-sm leading-6 text-slate-600">
            <input
              type="checkbox"
              className="mt-1 h-4 w-4 rounded border-slate-300 text-primary focus:ring-ring"
              checked={checked}
              onChange={(event) => setChecked(event.target.checked)}
            />
            <span>
              我已阅读并理解上述内容，知道扫描结果仅供参考，并同意自行承担使用本服务及安装第三方
              技能的风险。
            </span>
          </label>
          <div className="flex flex-col gap-2 sm:flex-row sm:justify-end">
            <Button variant="outline" onClick={() => setDeclined(true)}>
              不同意
            </Button>
            <Button
              disabled={!checked}
              onClick={() => {
                acceptTerms();
                setAccepted(true);
              }}
            >
              同意并继续
            </Button>
          </div>
          <p className="text-center text-xs text-slate-400">
            也可以先<Link to="/terms" className="text-primary hover:underline">查看完整协议页</Link>
          </p>
        </div>
      </div>
    </div>
  );
}
