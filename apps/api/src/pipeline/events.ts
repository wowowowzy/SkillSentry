export type ScanEventType = "status" | "finding" | "report" | "error" | "done";

export type ScanEvent = {
  type: ScanEventType;
  data: Record<string, unknown>;
};

type Listener = (event: ScanEvent) => void;

export class ScanEvents {
  private readonly subscribers = new Map<string, Set<Listener>>();

  subscribe(scanId: string, listener: Listener): () => void {
    let set = this.subscribers.get(scanId);
    if (!set) {
      set = new Set();
      this.subscribers.set(scanId, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) this.subscribers.delete(scanId);
    };
  }

  publish(scanId: string, event: ScanEvent): void {
    const set = this.subscribers.get(scanId);
    if (!set) return;
    for (const listener of set) {
      try {
        listener(event);
      } catch {
        // 单个订阅者异常不影响扫描
      }
    }
  }
}
