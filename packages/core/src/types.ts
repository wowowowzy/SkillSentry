import type { Category, Confidence, Finding, Severity, SourceType } from "@skillsecurity/shared";

/** 一个参与扫描的输入文件（内容已读取，仅存在于内存/临时表） */
export type InputFile = {
  path: string;
  content: string;
  /** 小写扩展名，不含点；无扩展名为 "" */
  ext: string;
  size: number;
  sha256: string;
};

export type ScanSource = {
  type: SourceType;
  ref: string | null;
  files: InputFile[];
  contentHash: string;
};

export type StructureFile = {
  path: string;
  ext: string;
  size: number;
  sha256: string;
  isScript: boolean;
  hasShebang: boolean;
  codeBlockCount: number;
};

export type Structure = {
  fileCount: number;
  totalBytes: number;
  files: StructureFile[];
  scriptFiles: StructureFile[];
  codeBlockCount: number;
  /** SKILL.md / README 中提取出的 shell 代码块，供确定性执行计划使用 */
  shellCodeBlocks: { filePath: string; index: number; content: string }[];
  hasShebang: boolean;
  hasPackageManifest: boolean;
  packageScripts: string[];
  remoteRefs: string[];
  naturalLanguageCommands: { filePath: string; line: number; text: string }[];
  languageHints: string[];
};

export type ClassificationType = "text-only" | "has-scripts" | "remote-only";

export type ClassificationEvidence = {
  reason: string;
  filePath: string | null;
  line: number | null;
};

export type Classification = {
  type: ClassificationType;
  evidence: ClassificationEvidence[];
};

export type Rule = {
  id: string;
  category: Category;
  severity: Severity;
  confidence: Confidence;
  pattern: string;
  flags: string;
  appliesTo: "all" | "shell" | "code" | "text";
  title: string;
  message: string;
  remediation: string;
  maxMatches?: number;
};

export type RuleFile = {
  version: number;
  rules: Rule[];
};

export type StaticScanResult = {
  findings: Finding[];
  rulesVersion: string;
  /** 命中注入特征（用于提高风险与禁止进入 Narrator） */
  injectionSuspected: boolean;
};

export type ScoreResult = {
  score: number;
  level: "A" | "B" | "C" | "D" | "F";
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
};

export type ExecCommand = {
  /** 由代码构造的 argv，不经过 LLM */
  argv: string[];
  /** 相对 workspace 的脚本路径 */
  scriptPath: string | null;
  /** 代码生成的脚本内容；runner 写入 workspace 后执行 */
  content: string | null;
  timeoutMs: number;
};

export type ExecutionPlan = {
  commands: ExecCommand[];
  skipped: { reason: string; source: string }[];
  isolationLevel: "L1" | "L2" | "L3";
};
