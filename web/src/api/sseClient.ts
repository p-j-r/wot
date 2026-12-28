import type { SseEventName } from "./client.ts";

export interface SseUpdate {
  event: SseEventName;
  seq: number;
  payload: Record<string, unknown>;
}

export const CANONICAL_SSE_EVENTS: readonly SseEventName[] = [
  "change_landed",
  "change_failed_check",
  "approval_requested",
  "change_conflicted",
  "review_commented",
  "handoff_requested",
  "post_submit_culprit",
  "issue_created",
  "issue_updated",
  "issue_commented",
  "discussion_created",
  "discussion_updated",
  "discussion_commented",
  "attachment_purged",
  "purge_epoch_advanced",
  "radar_updated",
  "landing_queue_updated",
  "approval_recorded",
  "check_completed",
  "resync_required",
];

export function buildSseEventsUrl(
  repo: string,
  events: readonly SseEventName[],
  lastSeq = 0,
): string {
  const qs = new URLSearchParams();
  if (repo) qs.set("repo", repo);
  const unique = [...new Set(events)];
  if (unique.length > 0) qs.set("events", unique.join(","));
  if (lastSeq > 0) qs.set("last_event_id", String(lastSeq));
  return `/api/v1/events?${qs.toString()}`;
}

export interface EventSourceLike {
  onopen: ((ev: Event) => void) | null;
  onerror: ((ev: Event) => void) | null;
  addEventListener(type: string, listener: (ev: MessageEvent<string>) => void): void;
  close(): void;
}

export type EventSourceFactory = (url: string, init: EventSourceInit) => EventSourceLike;

export class WotSseClient {
  private source: EventSourceLike | null = null;
  private reconnectTimer: ReturnType<typeof globalThis.setTimeout> | null = null;
  private backoffMs = 500;
  private lastSeq = 0;
  private readonly createEventSource: EventSourceFactory;

  constructor(
    createEventSource: EventSourceFactory = (url, init) => new EventSource(url, init),
  ) {
    this.createEventSource = createEventSource;
  }

  connect(
    repo: string,
    events: readonly SseEventName[] = CANONICAL_SSE_EVENTS,
    onEvent: (update: SseUpdate) => void,
    onStatus: (status: "connected" | "reconnecting" | "offline") => void,
  ): void {
    this.disconnect();
    const open = () => {
      const url = buildSseEventsUrl(repo, events, this.lastSeq);
      const es = this.createEventSource(url, { withCredentials: true });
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

      const listeners = new Set<SseEventName>([...events, "resync_required"]);
      for (const name of listeners) {
        es.addEventListener(name, handleEvent(name));
      }

      es.onerror = () => {
        es.close();
        this.source = null;
        onStatus("reconnecting");
        this.reconnectTimer = globalThis.setTimeout(() => {
          this.backoffMs = Math.min(10_000, this.backoffMs * 2);
          open();
        }, this.backoffMs);
      };
    };
    open();
  }

  disconnect(): void {
    if (this.reconnectTimer !== null) {
      globalThis.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.source) {
      this.source.close();
      this.source = null;
    }
  }
}
