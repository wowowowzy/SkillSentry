import { cn, levelColor } from "@/lib/utils";

const LEVEL_TEXT: Record<string, string> = {
  A: "基本安全",
  B: "低风险",
  C: "中风险",
  D: "高风险",
  F: "极高风险",
};

export function RiskBadge({
  level,
  score,
  size = "md",
}: {
  level: string | null;
  score: number | null;
  size?: "sm" | "md" | "lg";
}): React.JSX.Element {
  const resolved = level ?? "?";
  return (
    <div
      className={cn(
        "inline-flex items-center gap-2 rounded-lg border font-semibold shadow-sm",
        levelColor(resolved),
        size === "sm" && "px-2 py-1 text-xs",
        size === "md" && "px-3 py-1.5 text-sm",
        size === "lg" && "px-4 py-2 text-base",
      )}
      title={LEVEL_TEXT[resolved] ?? "未知"}
    >
      <span className="font-mono text-lg font-bold leading-none">{resolved}</span>
      <span className="text-xs font-medium opacity-80">
        {score ?? "—"} 分 · {LEVEL_TEXT[resolved] ?? "未知"}
      </span>
    </div>
  );
}
