import { Link } from "react-router-dom";
import { ArrowLeft, ShieldHalf } from "lucide-react";
import { AppFooter } from "@/components/Header";
import { Button } from "@/components/ui/button";
import { TermsSection } from "@/lib/terms";

export function TermsContent(): React.JSX.Element {
  return (
    <div className="space-y-6">
      <p className="text-sm leading-[1.75] text-slate-600">
        SkillSecurity 是一个自动化的 Agent 技能安全辅助扫描工具。请在开始使用前完整阅读本协议。
        点击“同意并继续”、登录或继续使用本服务，即表示你已阅读、理解并同意本协议的全部内容。
      </p>

      <TermsSection title="1. 服务性质">
        <p>
          本服务通过静态规则、大模型复核以及可选的沙箱执行，对用户提交的技能文本、文件或公开
          Git 仓库做初步检查，并生成风险评分与报告。报告仅供安全参考，不构成安全认证、渗透测试
          结论、合规审计意见或任何形式的专业建议。
        </p>
      </TermsSection>

      <TermsSection title="2. 结果局限性">
        <ul className="list-disc space-y-1 pl-5">
          <li>自动化扫描可能存在误报、漏报和判断偏差，大模型复核具有概率性。</li>
          <li>未检测到问题不代表技能安全；扫描通过也不能证明技能不存在恶意行为。</li>
          <li>沙箱（如启用）与真实运行环境存在差异，无法覆盖所有运行路径和条件触发行为。</li>
          <li>静态规则只覆盖已知模式，无法发现全新的攻击手法或经过混淆的恶意逻辑。</li>
        </ul>
      </TermsSection>

      <TermsSection title="3. 用户责任">
        <ul className="list-disc space-y-1 pl-5">
          <li>你是否安装、运行或信任某个技能，应由你自行判断并承担相应风险。</li>
          <li>你应遵守适用法律法规、第三方许可和平台规则，不得提交违法、侵权或恶意内容。</li>
          <li>请勿上传真实密钥、口令、个人隐私或其他敏感信息；如已上传，请及时删除报告。</li>
          <li>不得利用本服务攻击、探测或干扰他人系统，不得绕过配额、限流或访问控制。</li>
        </ul>
      </TermsSection>

      <TermsSection title="4. 责任限制">
        <p>
          在适用法律允许的最大范围内，本项目的作者、维护者与运营者不对因使用或无法使用本服务
          而产生的任何直接、间接、偶然、特殊或后果性损失承担责任，包括但不限于数据丢失、业务
          中断、设备损坏、密钥或凭据泄露、被第三方攻击、利润损失或声誉损害。
        </p>
        <p>
          本服务按“现状”和“现有”提供，不附带任何明示或默示的担保，包括但不限于适销性、特定
          用途适用性、准确性、完整性和不侵权担保。你使用本服务即表示自行承担全部相关风险。
        </p>
      </TermsSection>

      <TermsSection title="5. 数据与隐私">
        <p>
          为完成扫描和展示报告，本服务会临时保存你提交的内容与生成的报告。游客数据默认保留
          3 天，到期后由清理任务删除；登录用户的数据保留至其主动删除。公开报告由你主动发布，
          发布后任何获得链接的人都可以查看，请谨慎操作。
        </p>
      </TermsSection>

      <TermsSection title="6. 第三方内容与链接">
        <p>
          本服务可能克隆或展示来自第三方 Git 仓库、链接或开源组件的内容。我们不对第三方内容的
          安全性、合法性、准确性或可用性负责，也不对其变更承担责任。
        </p>
      </TermsSection>

      <TermsSection title="7. 协议变更">
        <p>
          我们可能根据功能或法律要求更新本协议。更新后的协议将在本页面公布，继续使用本服务即
          视为接受更新后的条款。如你不同意，请停止使用本服务。
        </p>
      </TermsSection>

      <TermsSection title="8. 其他">
        <p>
          本协议不构成对你任何权利的放弃，也不构成对任何责任的免除超出法律允许范围的部分。
          如本协议任何条款被认定无效，其余条款仍然有效。
        </p>
      </TermsSection>
    </div>
  );
}

export function TermsPage(): React.JSX.Element {
  return (
    <div className="flex min-h-full flex-col">
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex h-16 max-w-[880px] items-center gap-3 px-4 sm:px-6">
          <Link to="/" className="flex items-center gap-2">
            <ShieldHalf className="h-5 w-5 text-primary" />
            <span className="text-lg font-semibold tracking-tight text-slate-900">SkillSecurity</span>
          </Link>
          <span className="text-xs text-slate-500">用户协议与免责声明</span>
          <Button variant="outline" size="sm" className="ml-auto" asChild>
            <Link to="/">
              <ArrowLeft className="h-4 w-4" /> 返回
            </Link>
          </Button>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[880px] flex-1 px-4 py-8 sm:px-6">
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm sm:p-8">
          <div className="mb-6 space-y-2 border-b border-border pb-5">
            <h1 className="text-2xl font-bold tracking-tight text-slate-900">用户协议与免责声明</h1>
            <p className="text-xs text-slate-500">版本日期：2026-12-09 · 使用前请仔细阅读</p>
          </div>
          <TermsContent />
        </div>
      </main>
      <AppFooter />
    </div>
  );
}
