import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function severityRank(severity: string): number {
  return ["critical", "high", "medium", "low", "info"].indexOf(severity);
}

export const SEVERITY_LABEL: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "提示",
};

export const CATEGORY_LABEL: Record<string, string> = {
  "destructive-command": "破坏性命令",
  "credential-access": "凭据访问",
  "data-exfiltration": "数据外发",
  "remote-execution": "远程执行",
  "prompt-injection": "提示注入",
  privilege: "权限提升",
  obfuscation: "混淆",
  "secret-leak": "秘密泄露",
  "suspicious-network": "可疑网络",
  "supply-chain": "供应链",
  other: "其他",
};

export const STAGE_LABEL: Record<string, string> = {
  ingest_source: "接收来源",
  inspect_structure: "解析结构",
  classify: "判断类型",
  static_scan: "静态检测",
  llm_analyze: "语义审查",
  sandbox_run: "动态验证",
  build_report: "生成报告",
};

export const STAGE_ORDER = [
  "ingest_source",
  "inspect_structure",
  "classify",
  "static_scan",
  "llm_analyze",
  "sandbox_run",
  "build_report",
];

export function levelColor(level: string): string {
  switch (level) {
    case "A":
      return "text-emerald-700 border-emerald-200 bg-emerald-50";
    case "B":
      return "text-green-700 border-green-200 bg-green-50";
    case "C":
      return "text-amber-800 border-amber-200 bg-amber-50";
    case "D":
      return "text-orange-700 border-orange-200 bg-orange-50";
    default:
      return "text-red-700 border-red-200 bg-red-50";
  }
}

export function severityColor(severity: string): string {
  switch (severity) {
    case "critical":
      return "text-red-700 border-red-200 bg-red-50";
    case "high":
      return "text-orange-700 border-orange-200 bg-orange-50";
    case "medium":
      return "text-amber-800 border-amber-200 bg-amber-50";
    case "low":
      return "text-sky-700 border-sky-200 bg-sky-50";
    default:
      return "text-slate-600 border-slate-200 bg-slate-100";
  }
}
