import type { AtSelector } from "../api/client.ts";
import type { WotRpcClient } from "../api/rpcClient.ts";
import { renderMarkdownSafeHtml } from "../security/markdown.ts";
import { hydrateMermaidSandboxes } from "../security/mermaid.ts";
import { setSafeInnerHtml } from "../security/trustedTypes.ts";
import { el, renderThreePartError } from "./helpers.ts";

export interface CodeViewState {
  selector: AtSelector;
  dir: string;
  selectedFile: string | null;
}

export async function renderCodeView(
  container: HTMLElement,
  client: WotRpcClient,
  repo: string,
  mainSeq: number,
  state: CodeViewState,
  onReload: () => void,
): Promise<void> {
  while (container.firstChild) container.removeChild(container.firstChild);

  const headerCard = el("div", "card");
  headerCard.style.display = "flex";
  headerCard.style.alignItems = "center";
  headerCard.style.justifyContent = "space-between";
  headerCard.style.flexWrap = "wrap";
  headerCard.style.gap = "0.75rem";

  const titleWrap = el("div");
  const isLive = state.selector === "main@tip" || state.selector === `main@${mainSeq}`;
  const label = isLive ? `main@${mainSeq} · live` : `${state.selector} · snapshot`;
  titleWrap.appendChild(el("span", `pill ${isLive ? "pill-live" : ""}`, label));

  const timeTravelWrap = el("div");
  timeTravelWrap.style.display = "flex";
  timeTravelWrap.style.gap = "0.4rem";
  const seqInput = el("input", "input mono");
  seqInput.placeholder = "main@tip or main@140";
  seqInput.value = state.selector;
  const goBtn = el("button", "btn", "Time-travel snapshot");
  goBtn.addEventListener("click", () => {
    const val = seqInput.value.trim();
    if (val === "main@tip" || /^main@[0-9]+$/.test(val) || /^(rev:|change:|k_to_z:|ws:)/.test(val)) {
      state.selector = val as AtSelector;
      onReload();
    }
  });
  const liveBtn = el("button", "btn", "Jump to live");
  liveBtn.addEventListener("click", () => {
    state.selector = "main@tip";
    onReload();
  });
  timeTravelWrap.append(seqInput, goBtn, liveBtn);
  headerCard.append(titleWrap, timeTravelWrap);
  container.appendChild(headerCard);

  try {
    const results = await client.batch([
      {
        id: "tree",
        method: "list",
        args: { repo, dir: state.dir, at: state.selector, limit: 200 },
      },
      {
        id: "diff",
        method: "diff",
        args: { repo, a: "main@tip", b: state.selector, max_bytes: 65_536 },
      },
    ]);

    const treeCard = el("div", "card");
    const breadcrumb = el("div", "mono", `Directory: /${state.dir}`);
    treeCard.appendChild(breadcrumb);
    if (state.dir) {
      const upBtn = el("button", "btn", ".. (parent directory)");
      upBtn.style.margin = "0.4rem 0";
      upBtn.addEventListener("click", () => {
        const parts = state.dir.split("/").filter(Boolean);
        parts.pop();
        state.dir = parts.join("/");
        onReload();
      });
      treeCard.appendChild(upBtn);
    }

    const treeRes = results[0];
    const entries = ((treeRes?.data?.entries as Array<{ name?: string; kind?: string; size?: number }>) ?? []);
    if (entries.length === 0) {
      treeCard.appendChild(el("p", undefined, "Empty directory at this snapshot."));
    } else {
      const list = el("ul");
      list.style.listStyle = "none";
      list.style.padding = "0";
      for (const entry of entries) {
        const li = el("li");
        li.style.padding = "0.2rem 0";
        const name = String(entry.name ?? "");
        const fullPath = state.dir ? `${state.dir}/${name}` : name;
        const btn = el("button", "btn", `${entry.kind === "tree" ? "[dir]" : "[file]"} ${name}`);
        btn.addEventListener("click", () => {
          if (entry.kind === "tree") {
            state.dir = fullPath;
            state.selectedFile = null;
          } else {
            state.selectedFile = fullPath;
          }
          onReload();
        });
        li.appendChild(btn);
        if (typeof entry.size === "number" && entry.kind !== "tree") {
          li.appendChild(el("span", "mono", ` (${entry.size} B)`));
        }
        list.appendChild(li);
      }
      treeCard.appendChild(list);
    }
    container.appendChild(treeCard);

    if (state.selectedFile) {
      await renderFilePreview(container, client, repo, state.selector, state.selectedFile);
    }

    const diffRes = results[1];
    const diffCard = el("div", "card");
    diffCard.appendChild(el("h3", undefined, "Snapshot Diff"));
    const files = (diffRes?.data?.files as Array<Record<string, unknown>>) ?? [];
    if (files.length === 0) {
      diffCard.appendChild(el("p", undefined, "Matches main@tip cleanly (no file differences)."));
    } else {
      for (const f of files.slice(0, 50)) {
        diffCard.appendChild(
          el("div", "mono", `${String(f.op ?? "modified")} ${String(f.path ?? "")}`),
        );
      }
    }
    container.appendChild(diffCard);
  } catch (err) {
    container.appendChild(renderThreePartError(err));
  }
}

async function renderFilePreview(
  container: HTMLElement,
  client: WotRpcClient,
  repo: string,
  at: AtSelector,
  filePath: string,
): Promise<void> {
  const card = el("div", "card");
  card.appendChild(el("h3", "mono", filePath));

  try {
    const stat = await client.rpc("stat", { repo, path: filePath, at });
    if (stat.purged === true) {
      const tomb = el("div", "card error-card");
      tomb.appendChild(el("div", undefined, "What: File content purged (410 Gone)."));
      tomb.appendChild(el("div", undefined, "Why: Physically scrubbed under purge_epoch policy."));
      tomb.appendChild(el("div", undefined, "Next step: Inspect earlier main@N snapshots only if unpurged, or replace via a new Change."));
      card.appendChild(tomb);
      container.appendChild(card);
      return;
    }

    const blobUrl = `/api/v1/blobs/${encodeURIComponent(repo)}?at=${encodeURIComponent(at)}&path=${encodeURIComponent(filePath)}`;
    const downloadLink = el("a", "btn", "Download raw blob");
    downloadLink.href = blobUrl;
    downloadLink.download = filePath.split("/").pop() ?? "blob.bin";
    card.appendChild(downloadLink);

    const ext = filePath.split(".").pop()?.toLowerCase() ?? "";
    if (["png", "jpg", "jpeg", "webp", "gif"].includes(ext)) {
      const img = el("img");
      img.src = blobUrl;
      img.alt = filePath;
      img.style.maxWidth = "100%";
      img.style.display = "block";
      img.style.marginTop = "0.75rem";
      card.appendChild(img);
    } else if (ext === "svg") {
      card.appendChild(
        el("p", "pill pill-radar", "Static preview unavailable inline — scripts disabled for SVGs. Use Download above."),
      );
    } else if (ext === "md") {
      const data = await client.rpc("read", { repo, path: filePath, at });
      const b64 = String(data.content_b64 ?? "");
      const text = decodeUtf8Base64(b64);
      const rendered = el("div");
      setSafeInnerHtml(rendered, renderMarkdownSafeHtml(text));
      card.appendChild(rendered);
      hydrateMermaidSandboxes(rendered);
    } else {
      const data = await client.rpc("read", { repo, path: filePath, at });
      const b64 = String(data.content_b64 ?? "");
      const pre = el("pre", "mono");
      pre.style.overflowX = "auto";
      pre.textContent = b64 ? decodeUtf8Base64(b64) : "(empty binary or streamed blob)";
      card.appendChild(pre);
    }
  } catch (err) {
    card.appendChild(renderThreePartError(err));
  }
  container.appendChild(card);
}

function decodeUtf8Base64(b64: string): string {
  if (!b64) return "";
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}
