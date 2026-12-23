import { el } from "./helpers.ts";

export interface AttachmentMeta {
  attachment_id: string;
  filename: string;
  content_type: string;
  byte_len: number;
  sha256?: string;
  purged?: boolean;
  uploaded_by?: string;
  purge_meta?: {
    purged_ns?: number;
    epoch?: number;
  } | null;
}

export type AttachmentTier = "raster" | "svg" | "video" | "sandboxed";

export function classifyAttachmentTier(contentType: string): AttachmentTier {
  const mime = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  if (
    mime === "image/png" ||
    mime === "image/jpeg" ||
    mime === "image/webp" ||
    mime === "image/gif"
  ) {
    return "raster";
  }
  if (mime === "image/svg+xml") {
    return "svg";
  }
  if (mime === "video/mp4" || mime === "video/webm") {
    return "video";
  }
  return "sandboxed";
}

export function formatTombstoneCopy(att: AttachmentMeta): {
  what: string;
  why: string;
  next: string;
} {
  const epoch = att.purge_meta?.epoch !== undefined ? ` (audit epoch ${att.purge_meta.epoch})` : "";
  return {
    what: `Attachment purged (410 Gone): ${att.filename} (${formatByteSize(att.byte_len)})`,
    why: `Physically scrubbed from content storage${epoch} via root owner action.`,
    next: "Continue reading the thread or request a redacted replacement upload.",
  };
}

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function buildAttachmentUrl(repo: string, attachmentId: string): string {
  return `/api/v1/attachments/${encodeURIComponent(repo)}/${encodeURIComponent(attachmentId)}`;
}

export function renderAttachmentCard(repo: string, att: AttachmentMeta): HTMLElement {
  if (att.purged) {
    const tomb = el("div", "card tombstone-card");
    const copy = formatTombstoneCopy(att);
    const hdr = el("div");
    hdr.style.display = "flex";
    hdr.style.gap = "0.5rem";
    hdr.style.alignItems = "center";
    hdr.appendChild(el("span", "pill pill-radar", "410 Gone"));
    hdr.appendChild(el("strong", undefined, copy.what));
    tomb.appendChild(hdr);
    tomb.appendChild(el("div", undefined, copy.why));
    tomb.appendChild(el("div", "mono", copy.next));
    return tomb;
  }

  const url = buildAttachmentUrl(repo, att.attachment_id);
  const tier = classifyAttachmentTier(att.content_type);
  const card = el("div", "card att-card");

  const metaRow = el("div");
  metaRow.style.display = "flex";
  metaRow.style.justifyContent = "space-between";
  metaRow.style.alignItems = "center";
  metaRow.style.gap = "0.5rem";
  metaRow.style.flexWrap = "wrap";

  const title = el("strong", "mono", att.filename);
  const badges = el("div");
  badges.style.display = "flex";
  badges.style.gap = "0.4rem";
  badges.style.alignItems = "center";
  badges.appendChild(el("span", "pill", `${att.content_type} · ${formatByteSize(att.byte_len)}`));
  if (tier === "svg") {
    badges.appendChild(el("span", "pill pill-radar", "Static preview — scripts disabled"));
  }
  const dlLink = el("a", "btn", "Download");
  dlLink.href = url;
  dlLink.download = att.filename;
  dlLink.rel = "noopener noreferrer";
  badges.appendChild(dlLink);

  metaRow.append(title, badges);
  card.appendChild(metaRow);

  if (tier === "raster" || tier === "svg") {
    // Non-interactive <img> guarantees zero script execution even for SVG.
    const img = el("img", "att-preview-img");
    img.src = url;
    img.alt = att.filename;
    img.loading = "lazy";
    card.appendChild(img);
  } else if (tier === "video") {
    const video = el("video", "att-preview-video");
    video.controls = true;
    video.preload = "none";
    video.src = url;
    card.appendChild(video);
  } else {
    card.appendChild(
      el("div", undefined, "What: Active or document content is isolated by sandbox policy."),
    );
    card.appendChild(
      el("div", undefined, `Why: ${att.content_type} files always download as attachments rather than executing in the browser origin.`),
    );
    card.appendChild(el("div", undefined, "Next step: Click Download to inspect locally."));
  }

  return card;
}
