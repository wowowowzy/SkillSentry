/**
 * 全系统共享常量。任何限制值只能从这里引用，禁止散落在业务代码中。
 */

export const LIMITS = {
  /** 粘贴文本上限：512 KB */
  PASTE_MAX_BYTES: 512 * 1024,
  /** 单文件上限：5 MB */
  FILE_MAX_BYTES: 5 * 1024 * 1024,
  /** zip 压缩包上限：20 MB */
  ZIP_MAX_BYTES: 20 * 1024 * 1024,
  /** zip 解压后上限：50 MB */
  ZIP_UNCOMPRESSED_MAX_BYTES: 50 * 1024 * 1024,
  /** zip 文件数上限：500 */
  ZIP_MAX_FILES: 500,
  /** Git 工作区上限：100 MB */
  GIT_WORKSPACE_MAX_BYTES: 100 * 1024 * 1024,
  /** 单次扫描总时长上限：60s */
  SCAN_TIMEOUT_MS: 60_000,
  /** Git 克隆预算：国内经代理克隆留出余量 */
  GIT_CLONE_TIMEOUT_MS: 45_000,
  /** 沙箱执行上限：30s */
  SANDBOX_TIMEOUT_MS: 30_000,
  /** 免费用户每日配额 */
  DAILY_QUOTA_FREE: 10,
  /** 未登录访客每日扫描配额（按 IP） */
  GUEST_QUOTA_DAILY: 3,
  /** 访客身份 cookie 有效期（天） */
  GUEST_SESSION_DAYS: 7,
  /** 访客会话/扫描/报告的数据保留天数（到期物理删除） */
  GUEST_RETENTION_DAYS: 3,
  /** 每 IP 每小时限流 */
  RATE_LIMIT_PER_HOUR: 60,
  /** 解释器（LLM）每 IP 每小时上限 */
  EXPLAIN_PER_HOUR: 20,
  /** 单份报告每天可请求解释的次数上限 */
  EXPLAIN_PER_REPORT_DAILY: 10,
  /** 报告最多 findings 数 */
  MAX_FINDINGS: 200,
  /** Analyzer 最多 observations 数 */
  ANALYZER_MAX_OBSERVATIONS: 50,
  /** 证据片段最大长度 */
  EVIDENCE_MAX_CHARS: 500,
  /** 单行最长字符数，超出截断 */
  MAX_LINE_CHARS: 2_000,
  /** 单文件参与静态扫描的最大字符数 */
  MAX_SCAN_CHARS_PER_FILE: 2_000_000,
  /** 送入语义审查的最大字符数：语义审查是补充能力，超长文档会拖垮整次扫描 */
  ANALYZER_MAX_INPUT_CHARS: 12_000,
} as const;

/** 严重度权重（info 不计分） */
export const SEVERITY_WEIGHTS = {
  critical: 40,
  high: 20,
  medium: 8,
  low: 3,
  info: 0,
} as const;

/** 置信度折算系数 */
export const CONFIDENCE_FACTORS = {
  certain: 1.0,
  likely: 0.7,
  possible: 0.4,
} as const;

/** 风险等级区间（含下界，含上界） */
export const LEVEL_RANGES = [
  { level: "A", min: 0, max: 19 },
  { level: "B", min: 20, max: 39 },
  { level: "C", min: 40, max: 59 },
  { level: "D", min: 60, max: 79 },
  { level: "F", min: 80, max: 100 },
] as const;

export const PIPELINE_VERSION = "1.0";
export const REPORT_SCHEMA_VERSION = "1.0";

/** 确定性流水线阶段，顺序固定，不由 LLM 决定 */
export const PIPELINE_STAGES = [
  "ingest_source",
  "inspect_structure",
  "classify",
  "static_scan",
  "llm_analyze",
  "sandbox_run",
  "build_report",
] as const;

export type PipelineStage = (typeof PIPELINE_STAGES)[number];

export const STAGE_LABELS: Record<PipelineStage, string> = {
  ingest_source: "正在接收来源",
  inspect_structure: "正在解析结构",
  classify: "正在判断类型",
  static_scan: "正在静态检测",
  llm_analyze: "正在语义审查",
  sandbox_run: "正在动态验证",
  build_report: "正在生成报告",
};

export const DISCLAIMER_TEXT =
  "本报告仅反映本次扫描覆盖到的范围，不构成安全保证。未检测到问题不代表没有风险。";

export const REPORT_TTL_DAYS_PRIVATE = 30;
export const JOB_RETENTION_DAYS = 7;
