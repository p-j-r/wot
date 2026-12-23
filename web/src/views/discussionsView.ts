import type { WotRpcClient } from "../api/rpcClient.ts";
import {
  el,
  renderActionableError,
  renderForgeMarkdown,
  renderPostAttachments,
  renderPrincipalPills,
  uploadSelectedFiles,
  type ForgeThreadDetail,
  type ForgeThreadSummary,
} from "./helpers.ts";

export interface DiscussionsViewState {
  selectedNum: number | null;
  categoryFilter: "all" | "qa" | "rfc" | "general";
}

export function formatCategoryLabel(cat: string | null | undefined): string {
  switch ((cat ?? "general").toLowerCase()) {
    case "qa":
      return "Q&A";
    case "rfc":
      return "RFC";
    default:
      return "General";
  }
}

export async function renderDiscussionsView(
  container: HTMLElement,
  client: WotRpcClient,
  repo: string,
  state: DiscussionsViewState,
  onChange: () => void,
  onPromotedToIssue: (newIssueNum: number) => void,
): Promise<void> {
  while (container.firstChild) container.removeChild(container.firstChild);

  const feedback = el("div");
  const topCard = el("div", "card");
  const hdr = el("div");
  hdr.style.display = "flex";
  hdr.style.justifyContent = "space-between";
  hdr.style.alignItems = "center";
  hdr.style.flexWrap = "wrap";
  hdr.style.gap = "0.5rem";
  hdr.appendChild(el("h2", undefined, "Discussions"));

  const filterRow = el("div", "chip-row");
  filterRow.style.marginBottom = "0";
  for (const [val, label] of [
    ["all", "All"],
    ["qa", "Q&A"],
    ["rfc", "RFC"],
    ["general", "General"],
  ] as const) {
    const chip = el("button", `chip ${state.categoryFilter === val ? "selected" : ""}`, label);
    chip.addEventListener("click", () => {
      state.categoryFilter = val;
      state.selectedNum = null;
      onChange();
    });
    filterRow.appendChild(chip);
  }
  hdr.appendChild(filterRow);
  topCard.appendChild(hdr);
  container.append(topCard, feedback);

  try {
    if (state.selectedNum === null) {
      const createCard = el("details", "card");
      createCard.appendChild(el("summary", undefined, "+ Start Discussion"));
      const catSel = document.createElement("select");
      catSel.className = "input";
      for (const [v, l] of [["general", "General"], ["qa", "Q&A"], ["rfc", "RFC"]] as const) {
        const o = document.createElement("option");
        o.value = v;
        o.textContent = l;
        catSel.appendChild(o);
      }
      const titleInput = el("input", "input");
      titleInput.placeholder = "Discussion topic title";
      titleInput.style.flex = "1";
      const topRow = el("div");
      topRow.style.display = "flex";
      topRow.style.gap = "0.5rem";
      topRow.style.margin = "0.5rem 0";
      topRow.append(catSel, titleInput);

      const bodyInput = document.createElement("textarea");
      bodyInput.className = "input";
      bodyInput.placeholder = "Context, RFC proposal, or question...";
      bodyInput.rows = 4;
      bodyInput.style.width = "100%";
      bodyInput.style.marginBottom = "0.5rem";

      const fileInput = document.createElement("input");
      fileInput.type = "file";
      fileInput.multiple = true;
      fileInput.className = "input";

      const startBtn = el("button", "btn btn-primary", "Publish Discussion");
      startBtn.style.marginLeft = "0.5rem";
      startBtn.addEventListener("click", async () => {
        while (feedback.firstChild) feedback.removeChild(feedback.firstChild);
        const title = titleInput.value.trim();
        if (!title) {
          feedback.appendChild(el("div", "card error-card", "Discussion title is required."));
          return;
        }
        startBtn.disabled = true;
        try {
          const upload_ids = await uploadSelectedFiles(client, repo, fileInput);
          const res = await client.rpc("thread_create", {
            repo,
            kind: "discussion",
            category: catSel.value,
            title,
            body: bodyInput.value,
            upload_ids,
          });
          if (typeof res.num === "number") {
            state.selectedNum = res.num;
          }
          onChange();
        } catch (err) {
          feedback.appendChild(renderActionableError(err, client, { op: "thread_create", repo, title }, onChange));
        } finally {
          startBtn.disabled = false;
        }
      });
      createCard.append(topRow, bodyInput, fileInput, startBtn);
      container.appendChild(createCard);

      const data = await client.rpc("thread_list", {
        repo,
        kind: "discussion",
        limit: 50,
      });
      const allItems = (data.items as ForgeThreadSummary[] | undefined) ?? [];
      const items = allItems.filter((it) => {
        if (state.categoryFilter === "all") return true;
        return (it.category ?? "general").toLowerCase() === state.categoryFilter;
      });
      if (items.length === 0) {
        const empty = el("div", "card");
        empty.appendChild(el("p", undefined, "No discussions in this category yet."));
        container.appendChild(empty);
        return;
      }

      const listCard = el("div", "card");
      for (const it of items) {
        const row = el("div");
        row.style.display = "flex";
        row.style.justifyContent = "space-between";
        row.style.alignItems = "center";
        row.style.gap = "0.5rem";
        row.style.padding = "0.5rem 0";
        row.style.borderBottom = "1px solid var(--border)";
        row.style.flexWrap = "wrap";

        const left = el("div");
        left.style.display = "flex";
        left.style.alignItems = "center";
        left.style.gap = "0.5rem";
        const openBtn = el("button", "btn", `#${it.num} ${it.title}`);
        openBtn.addEventListener("click", () => {
          state.selectedNum = it.num;
          onChange();
        });
        left.append(openBtn, el("span", "pill", formatCategoryLabel(it.category)), el("span", "pill", it.status));
        if (it.answer_post_seq) {
          left.appendChild(el("span", "pill pill-accepted", "Answered"));
        }
        row.append(left, renderPrincipalPills(it.by, it.via_agent));
        listCard.appendChild(row);
      }
      container.appendChild(listCard);
      return;
    }

    const backBtn = el("button", "btn", "← All Discussions");
    backBtn.style.marginBottom = "0.75rem";
    backBtn.addEventListener("click", () => {
      state.selectedNum = null;
      onChange();
    });
    container.appendChild(backBtn);

    const detail = (await client.rpc("thread_get", {
      repo,
      num: state.selectedNum,
    })) as unknown as ForgeThreadDetail;

    const mainCard = el("div", "card");
    const head = el("div");
    head.style.display = "flex";
    head.style.justifyContent = "space-between";
    head.style.flexWrap = "wrap";
    head.style.gap = "0.5rem";
    head.appendChild(el("h2", undefined, `#${detail.num} ${detail.title}`));
    const pills = el("div");
    pills.style.display = "flex";
    pills.style.gap = "0.4rem";
    pills.append(
      el("span", "pill", formatCategoryLabel(detail.category)),
      el("span", "pill", detail.status),
      renderPrincipalPills(detail.by, detail.via_agent),
    );
    head.appendChild(pills);
    mainCard.appendChild(head);

    if (detail.body_purged) {
      mainCard.appendChild(el("div", "card tombstone-card", "Original discussion body was physically purged."));
    } else if (detail.body) {
      mainCard.appendChild(renderForgeMarkdown(detail.body));
    }
    const topAtts = renderPostAttachments(repo, detail.attachments);
    if (topAtts) mainCard.appendChild(topAtts);

    const modRow = el("div");
    modRow.style.display = "flex";
    modRow.style.gap = "0.5rem";
    modRow.style.marginTop = "0.75rem";
    const promoteBtn = el("button", "btn btn-primary", "Promote to Issue");
    promoteBtn.addEventListener("click", async () => {
      try {
        const res = await client.rpc("thread_promote", { repo, num: detail.num });
        onPromotedToIssue(typeof res.num === "number" ? res.num : detail.num);
      } catch (err) {
        feedback.appendChild(renderActionableError(err, client, { op: "thread_promote", repo, num: detail.num }, onChange));
      }
    });
    const isLocked = detail.status === "locked";
    const lockBtn = el("button", "btn", isLocked ? "Unlock Discussion" : "Lock Discussion");
    lockBtn.addEventListener("click", async () => {
      try {
        await client.rpc("thread_lock", { repo, num: detail.num, locked: !isLocked });
        onChange();
      } catch (err) {
        feedback.appendChild(renderActionableError(err, client, { op: "thread_lock", repo, num: detail.num, locked: !isLocked }, onChange));
      }
    });
    modRow.append(promoteBtn, lockBtn);
    mainCard.appendChild(modRow);
    container.appendChild(mainCard);

    for (const post of detail.posts ?? []) {
      const isAccepted = detail.answer_post_seq === post.seq;
      const pCard = el("div", `card ${isAccepted ? "pill-accepted" : ""}`);
      const ph = el("div");
      ph.style.display = "flex";
      ph.style.justifyContent = "space-between";
      ph.style.alignItems = "center";
      ph.style.gap = "0.5rem";
      ph.appendChild(renderPrincipalPills(post.by, post.via_agent));

      const rightPost = el("div");
      rightPost.style.display = "flex";
      rightPost.style.gap = "0.4rem";
      rightPost.style.alignItems = "center";
      if (isAccepted) {
        rightPost.appendChild(el("span", "pill pill-accepted", "Accepted Answer"));
      } else {
        const accBtn = el("button", "btn", "Accept Answer");
        accBtn.addEventListener("click", async () => {
          try {
            await client.rpc("thread_accept_answer", { repo, num: detail.num, post_seq: post.seq });
            onChange();
          } catch (err) {
            feedback.appendChild(renderActionableError(err, client, { op: "thread_accept_answer", repo, num: detail.num, post_seq: post.seq }, onChange));
          }
        });
        rightPost.appendChild(accBtn);
      }
      rightPost.appendChild(el("span", "pill mono", `#${post.seq}`));
      ph.appendChild(rightPost);
      pCard.appendChild(ph);

      if (post.body_purged) {
        pCard.appendChild(el("div", "card tombstone-card", "Reply body physically purged."));
      } else {
        pCard.appendChild(renderForgeMarkdown(post.body));
      }
      const pAtts = renderPostAttachments(repo, post.attachments);
      if (pAtts) pCard.appendChild(pAtts);
      container.appendChild(pCard);
    }

    if (!isLocked) {
      const replyCard = el("div", "card");
      const replyBody = document.createElement("textarea");
      replyBody.className = "input";
      replyBody.placeholder = "Add a reply...";
      replyBody.rows = 3;
      replyBody.style.width = "100%";
      replyBody.style.marginBottom = "0.5rem";
      const replyFile = document.createElement("input");
      replyFile.type = "file";
      replyFile.multiple = true;
      replyFile.className = "input";
      const replyBtn = el("button", "btn btn-primary", "Post Reply");
      replyBtn.style.marginLeft = "0.5rem";
      replyBtn.addEventListener("click", async () => {
        try {
          const upload_ids = await uploadSelectedFiles(client, repo, replyFile);
          await client.rpc("thread_post_create", {
            repo,
            num: detail.num,
            body: replyBody.value,
            upload_ids,
          });
          onChange();
        } catch (err) {
          feedback.appendChild(renderActionableError(err, client, { op: "thread_post_create", repo, num: detail.num }, onChange));
        }
      });
      replyCard.append(replyBody, replyFile, replyBtn);
      container.appendChild(replyCard);
    }
  } catch (err) {
    feedback.appendChild(renderActionableError(err, client, { op: "thread_get", repo }, onChange));
  }
}
