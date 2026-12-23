import type { SseEventName } from "./client.ts";

export interface SseUpdate {
  event: SseEventName;
  seq: number;
  payload: Record<string, unknown>;
}

export class WotSseClient {
  private source: EventSource | null = null;
  private reconnectTimer: number | null = null;
  private backoffMs = 500;
  private lastSeq = 0;

  connect(
    repo: string,
    events: SseEventName[],
    onEvent: (update: SseUpdate) => void,
    onStatus: (status: "connected" | "reconnecting" | "offline") => void,
  ): void {
    this.disconnect();
    const open = () => {
      const qs = new URLSearchParams();
      if (repo) qs.set("repo", repo);
      if (events.length > 0) qs.set("events", events.join(","));
      if (this.lastSeq > 0) qs.set("last_event_id", String(this.lastSeq));
      const es = new EventSource(`/api/v1/events?${qs.toString()}`, { withCredentials: true });
      this.source = es;

      es.onopen = () => {
        this.backoffMs = 500;
        onStatus("connected");
      };

      const handleEvent = (name: SseEventName) => (msg: MessageEvent<string>) => {
        const parsedSeq = Number(msg.lastEventId || 0);
        if (Number.isFinite(parsedSeq) && parsedSeq > this.lastSeq) {
          this.lastSeq = parsedSeq;
        }
        try {
          const payload = msg.data ? (JSON.parse(msg.data) as Record<string, unknown>) : {};
          onEvent({ event: name, seq: this.lastSeq, payload });
        } catch {
          onEvent({ event: name, seq: this.lastSeq, payload: {} });
        }
      };

      for (const name of events) {
        es.addEventListener(name, handleEvent(name));
      }
      es.addEventListener("resync_required", handleEvent("resync_required"));

      es.onerror = () => {
        es.close();
        this.source = null;
        onStatus("reconnecting");
        this.reconnectTimer = window.setTimeout(() => {
          this.backoffMs = Math.min(10_000, this.backoffMs * 2);
          open();
        }, this.backoffMs);
      };
    };
    open();
  }

  disconnect(): void {
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.source) {
      this.source.close();
      this.source = null;
    }
  }
}
