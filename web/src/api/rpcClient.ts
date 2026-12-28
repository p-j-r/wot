import type { BatchItem, RpcMethod, RpcMethodArgsMap } from "./client.ts";
import { MAX_BATCH_COST, MAX_BATCH_ITEMS, RPC_BATCH_COST } from "./client.ts";

export interface ApiErrorEnvelope {
  code: string;
  msg: string;
  retryable: boolean;
  action: string;
  requires_human_stepup?: boolean;
}

export class WotApiError extends Error {
  readonly status: number;
  readonly envelope: ApiErrorEnvelope;

  constructor(status: number, envelope: ApiErrorEnvelope) {
    super(envelope.msg);
    this.status = status;
    this.envelope = envelope;
  }
}

export interface WebSessionInfo {
  user: {
    user_id: string;
    display_name?: string;
    email?: string;
    brain_owner?: boolean;
  };
  csrf_token: string;
  hw_flags: number;
  expires_ns: number;
}

export interface UploadedAttachmentInfo {
  upload_id: string;
  attachment_id: string;
  blob_id: string;
  sha256: string;
  filename: string;
  content_type: string;
  byte_len: number;
}

export class WotRpcClient {
  private csrfToken = "";

  setCsrfToken(token: string): void {
    this.csrfToken = token;
  }

  getCsrfToken(): string {
    return this.csrfToken;
  }

  async redeemCliCode(code: string): Promise<WebSessionInfo> {
    const res = await this.rawFetch("/api/v1/auth/cli/redeem", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
    if (typeof res.csrf_token === "string") {
      this.csrfToken = res.csrf_token;
    }
    return res as unknown as WebSessionInfo;
  }

  async authMe(): Promise<WebSessionInfo> {
    const res = await this.rawFetch("/api/v1/auth/me", { method: "GET" });
    if (typeof res.csrf_token === "string" && res.csrf_token.length > 0) {
      this.csrfToken = res.csrf_token;
    }
    return res as unknown as WebSessionInfo;
  }

  async logout(allSessions = false): Promise<void> {
    await this.rawFetch(allSessions ? "/api/v1/auth/logout_all" : "/api/v1/auth/logout", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Wot-CSRF": this.csrfToken,
      },
      body: "{}",
    });
    this.csrfToken = "";
  }

  async webauthnRegisterBegin(): Promise<Record<string, unknown>> {
    return this.rawFetch("/api/v1/auth/webauthn/register/begin", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Wot-CSRF": this.csrfToken,
      },
      body: "{}",
    });
  }

  async webauthnRegisterFinish(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.rawFetch("/api/v1/auth/webauthn/register/finish", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Wot-CSRF": this.csrfToken,
      },
      body: JSON.stringify(payload),
    });
  }

  async webauthnLoginBegin(): Promise<Record<string, unknown>> {
    return this.rawFetch("/api/v1/auth/webauthn/login/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
  }

  async webauthnLoginFinish(payload: Record<string, unknown>): Promise<WebSessionInfo> {
    const res = await this.rawFetch("/api/v1/auth/webauthn/login/finish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (typeof res.csrf_token === "string") {
      this.csrfToken = res.csrf_token;
    }
    return res as unknown as WebSessionInfo;
  }

  async webauthnStepupBegin(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.rawFetch("/api/v1/auth/webauthn/stepup/begin", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Wot-CSRF": this.csrfToken,
      },
      body: JSON.stringify({ action }),
    });
  }

  async webauthnStepupFinish(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.rawFetch("/api/v1/auth/webauthn/stepup/finish", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Wot-CSRF": this.csrfToken,
      },
      body: JSON.stringify(payload),
    });
  }

  async uploadAttachment(repo: string, file: File): Promise<UploadedAttachmentInfo> {
    const url = `/api/v1/uploads?repo=${encodeURIComponent(repo)}&filename=${encodeURIComponent(file.name || "upload.bin")}`;
    const res = await this.rawFetch(url, {
      method: "POST",
      headers: {
        "Content-Type": file.type || "application/octet-stream",
        "X-Wot-CSRF": this.csrfToken,
      },
      body: file,
    });
    return res as unknown as UploadedAttachmentInfo;
  }

  async rpc<M extends RpcMethod>(
    op: M,
    args: RpcMethodArgsMap[M],
    reqId = crypto.randomUUID(),
    fields?: string[],
  ): Promise<Record<string, unknown>> {
    const bodyObj: Record<string, unknown> = { v: 1, req_id: reqId, op, args };
    if (fields && fields.length > 0) {
      bodyObj.fields = fields;
    }
    const envelope = await this.rawFetch("/api/v1/rpc", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Wot-CSRF": this.csrfToken,
      },
      body: JSON.stringify(bodyObj),
    });
    return (envelope.data as Record<string, unknown>) ?? {};
  }

  async batch<M extends RpcMethod>(
    items: Array<BatchItem<M>>,
  ): Promise<Array<{ id: string; ok: boolean; data?: Record<string, unknown>; err?: ApiErrorEnvelope }>> {
    if (items.length > MAX_BATCH_ITEMS) {
      throw new WotApiError(400, {
        code: "batch_cost_exceeded",
        msg: `Batch exceeds max ${MAX_BATCH_ITEMS} items`,
        retryable: false,
        action: "split_batch",
      });
    }
    let cost = 0;
    for (const item of items) {
      const c = RPC_BATCH_COST[item.method];
      if (c === undefined) {
        throw new WotApiError(400, {
          code: "mutating_op_in_batch",
          msg: `Operation ${item.method} cannot execute in batch`,
          retryable: false,
          action: "use_rpc_route",
        });
      }
      cost += c;
    }
    if (cost > MAX_BATCH_COST) {
      throw new WotApiError(400, {
        code: "batch_cost_exceeded",
        msg: `Batch weighted cost ${cost} exceeds cap ${MAX_BATCH_COST}`,
        retryable: false,
        action: "split_batch",
      });
    }

    const res = await this.rawFetch("/api/v1/batch", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Wot-CSRF": this.csrfToken,
      },
      body: JSON.stringify({ v: 1, ops: items }),
    });
    return (res.results as Array<{ id: string; ok: boolean; data?: Record<string, unknown>; err?: ApiErrorEnvelope }>) ?? [];
  }

  private async rawFetch(url: string, init: RequestInit): Promise<Record<string, unknown>> {
    const resp = await fetch(url, {
      ...init,
      credentials: "same-origin",
    });
    const text = await resp.text();
    let json: Record<string, unknown> = {};
    try {
      json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    } catch {
      json = {};
    }
    if (!resp.ok || json.ok === false) {
      const errObj = (json.err as Partial<ApiErrorEnvelope> | undefined) ?? {};
      throw new WotApiError(resp.status, {
        code: errObj.code ?? "brain_unreachable",
        msg: errObj.msg ?? `HTTP ${resp.status} request failed`,
        retryable: Boolean(errObj.retryable),
        action: errObj.action ?? "inspect_error",
        requires_human_stepup: errObj.code === "hardware_key_required" || errObj.code === "step_up_required",
      });
    }
    return json;
  }
}
