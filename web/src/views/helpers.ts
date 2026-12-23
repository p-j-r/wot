import { WotApiError, type WotRpcClient } from "../api/rpcClient.ts";
import { renderMarkdownSafeHtml } from "../security/markdown.ts";
import { hydrateMermaidSandboxes } from "../security/mermaid.ts";
import { setSafeInnerHtml } from "../security/trustedTypes.ts";
import { renderAttachmentCard, type AttachmentMeta } from "./attachmentCard.ts";
import { openActionStepUpModal } from "./webauthnSheet.ts";

export interface ForgePostItem {
  seq: number;
  by: string;
  via_agent?: boolean;
  body: string;
  body_purged?: boolean;
  created_ns: number;
  reply_to_seq?: number | null;
  attachments?: AttachmentMeta[];
}

export interface ForgeLinkedChange {
  change_id: string;
  kind: string;
  active: boolean;
}

export interface ForgeThreadSummary {
  num: number;
  kind: "issue" | "discussion";
  title: string;
  status: string;
  by: string;
  via_agent?: boolean;
  labels?: string[];
  assignees?: string[];
  category?: string | null;
  answer_post_seq?: number | null;
  linked_changes?: ForgeLinkedChange[];
  created_ns?: number;
  updated_ns?: number;
}

export interface ForgeThreadDetail extends ForgeThreadSummary {
  uuid: string;
  body: string;
  body_purged?: boolean;
  close_reason?: string | null;
  path_scope?: string | null;
  closed_by?: string | null;
  attachments?: AttachmentMeta[];
  posts?: ForgePostItem[];
}

export function renderForgeMarkdown(text: string): HTMLElement {
  const box = el("div");
  setSafeInnerHtml(box, renderMarkdownSafeHtml(text));
  hydrateMermaidSandboxes(box);
  return box;
}

export function renderPrincipalPills(by: string, viaAgent?: boolean): HTMLElement {
  const row = el("span");
  row.style.display = "inline-flex";
  row.style.gap = "0.35rem";
  row.style.alignItems = "center";
  row.appendChild(el("span", "pill mono", by));
  if (viaAgent) {
    const badge = el("span", "pill pill-agent", "agent");
    badge.title = "Authored via delegated agent session";
    row.appendChild(badge);
  }
  return row;
}

export function renderPostAttachments(repo: string, atts?: AttachmentMeta[]): HTMLElement | null {
  if (!atts || atts.length === 0) return null;
  const grid = el("div", "att-grid");
  for (const att of atts) {
    grid.appendChild(renderAttachmentCard(repo, att));
  }
  return grid;
}

export async function uploadSelectedFiles(
  client: WotRpcClient,
  repo: string,
  input: HTMLInputElement,
): Promise<string[]> {
  const files = input.files;
  if (!files || files.length === 0) return [];
  const ids: string[] = [];
  for (let i = 0; i < files.length; i += 1) {
    const f = files[i];
    if (!f) continue;
    const uploaded = await client.uploadAttachment(repo, f);
    ids.push(uploaded.upload_id);
  }
  return ids;
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function renderThreePartError(err: unknown): HTMLElement {
  const card = el("div", "card error-card");
  if (err instanceof WotApiError) {
    card.appendChild(el("div", undefined, `What happened: ${err.envelope.msg}`));
    card.appendChild(
      el("div", "mono", `Why (${err.envelope.code}, HTTP ${err.status}): action=${err.envelope.action}`),
    );
    const nextText = err.envelope.requires_human_stepup
      ? "Next step: Complete a hardware security key / WebAuthn confirmation before retrying."
      : `Next step: ${humanActionHint(err.envelope.action)}`;
    card.appendChild(el("div", undefined, nextText));
    return card;
  }
  const message = err instanceof Error ? err.message : String(err);
  card.appendChild(el("div", undefined, `What happened: ${message}`));
  card.appendChild(el("div", undefined, "Why: Unexpected client or network error."));
  card.appendChild(el("div", undefined, "Next step: Refresh or check wot-web gateway status."));
  return card;
}

function humanActionHint(action: string): string {
  switch (action) {
    case "reauthenticate":
      return "Run `wot auth web` in your terminal and paste the 60-second code.";
    case "request_owner_approval":
      return "Obtain approval from required OWNERS listed on the changed paths.";
    case "inspect_findings":
      return "Review check findings on the Change before submitting to the Landing Train.";
    default:
      return "Adjust your selection and try again.";
  }
}

export function makeKtzPill(ktz: string): HTMLElement {
  const pill = el("span", "pill pill-ktz", ktz);
  pill.title = "Stable Change ID — stays the same as you edit";
  return pill;
}

export function renderActionableError(
  err: unknown,
  client: WotRpcClient,
  actionPayload: Record<string, unknown>,
  onRetryAfterStepup: () => Promise<void> | void,
): HTMLElement {
  const card = renderThreePartError(err);
  if (err instanceof WotApiError && err.envelope.requires_human_stepup) {
    const btn = el("button", "btn btn-primary", "Verify with Passkey & Retry");
    btn.style.marginTop = "0.5rem";
    btn.addEventListener("click", () => {
      void openActionStepUpModal(client, actionPayload, onRetryAfterStepup);
    });
    card.appendChild(btn);
  }
  return card;
}
