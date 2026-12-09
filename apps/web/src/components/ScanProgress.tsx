import { useEffect, useRef, useState } from "react";
import { Check, Loader2, XCircle } from "lucide-react";
import { streamScan, type ScanStreamEvent } from "@/lib/api";
import { STAGE_LABEL, STAGE_ORDER, cn } from "@/lib/utils";

type Props = {
  scanId: string;
  onDone?: (scanId: string) => void;
  onFailed?: (message: string) => void;
};

export function ScanProgress({ scanId, onDone, onFailed }: Props): React.JSX.Element {
  const [stage, setStage] = useState("ingest_source");
  const [text, setText] = useState("已加入队列");
  const [error, setError] = useState<string | null>(null);
  const [finished, setFinished] = useState(false);
  const [events, setEvents] = useState<string[]>([]);
  const doneRef = useRef(false);

  useEffect(() => {
    doneRef.current = false;
    const controller = new AbortController();

    const finish = (): void => {
      if (doneRef.current) return;
      doneRef.current = true;
      setFinished(true);
      onDone?.(scanId);
    };

    const handle = (event: ScanStreamEvent): void => {
      if (event.type === "status") {
        setStage(event.data.stage);
        setText(event.data.text);
      } else if (event.type === "finding") {
        setEvents((prev) => [
          ...prev.slice(-4),
          `[${event.data.severity}] ${event.data.title}`,
        ]);
      } else if (event.type === "report") {
        setText(`扫描完成：${event.data.level} 级 / ${event.data.score} 分`);
      } else if (event.type === "error") {
        setError(event.data.message);
        onFailed?.(event.data.message);
      } else if (event.type === "done") {
        finish();
      }
    };

    void streamScan(scanId, handle, controller.signal).catch((err: unknown) => {
      if (controller.signal.aborted) return;
      const message = err instanceof Error ? err.message : "进度流中断";
      setError(message);
      doneRef.current = true;
      setFinished(true);
      onFailed?.(message);
    });

    return () => {
      controller.abort();
    };
  }, [scanId]);

  const currentIndex = STAGE_ORDER.indexOf(stage);

  return (
    <div className="rounded-lg border border-border bg-card p-6 shadow-sm">
      <div className="mb-3 flex items-center gap-2 text-sm">
        {error ? (
          <XCircle className="h-4 w-4 text-red-600" />
        ) : finished ? (
          <Check className="h-4 w-4 text-emerald-600" />
        ) : (
          <Loader2 className="h-4 w-4 animate-spin text-primary" />
        )}
        <span className="font-medium text-slate-900">
          {error ? "扫描中断" : finished ? "扫描完成" : "正在扫描"}
        </span>
        <span className="text-xs text-slate-500">{text}</span>
      </div>

      <ol className="grid gap-1.5 text-xs sm:grid-cols-2">
        {STAGE_ORDER.map((item, index) => {
          const isDone = finished || (currentIndex >= 0 && index < currentIndex);
          const isCurrent = !finished && index === currentIndex;
          return (
            <li
              key={item}
              className={cn(
                "flex items-center gap-2 rounded-md px-2 py-1",
                isCurrent && "bg-blue-50 font-medium text-primary",
                isDone && "text-emerald-700",
                !isDone && !isCurrent && "text-slate-500",
              )}
            >
              {isDone ? (
                <Check className="h-3.5 w-3.5" />
              ) : isCurrent ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <span className="inline-block h-3.5 w-3.5 rounded-full border border-current opacity-40" />
              )}
              {STAGE_LABEL[item] ?? item}
            </li>
          );
        })}
      </ol>

      {events.length > 0 && (
        <ul className="mt-3 space-y-1 border-t border-border pt-2 font-mono text-[11px] text-slate-500">
          {events.map((event) => (
            <li key={event}>{event}</li>
          ))}
        </ul>
      )}

      {error && <p className="mt-2 text-xs text-red-600">{error}</p>}
    </div>
  );
}
