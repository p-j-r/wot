import type { WotRpcClient } from "../api/rpcClient.ts";
import {
  el,
  makeKtzPill,
  renderActionableError,
  renderForgeMarkdown,
  renderPostAttachments,
  renderPrincipalPills,
  uploadSelectedFiles,
  type ForgeThreadDetail,
  type ForgeThreadSummary,
} from "./helpers.ts";

export interface IssuesViewState {
  selectedNum: number | null;
  statusFilter: "open" | "closed" | "all";
}

export function formatCloseReasonLabel(reason: string | null | undefined): string {
  switch (reason) {
    case "completed":
      return "Completed";
    case "wontfix":
      return "Won't fix";
    case "duplicate":
      return "Duplicate";
    default:
      return reason || "Closed";
  }
}

export async function renderIssuesView(
  container: HTMLElement,
  client: WotRpcClient,
  repo: string,
  state: IssuesViewState,
  onChange: () => void,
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
  hdr.appendChild(el("h2", undefined, "Issues"));

  const filterRow = el("div", "chip-row");
  filterRow.style.marginBottom = "0";
  for (const stVal of ["open", "closed", "all"] as const) {
    const chip = el("button", `chip ${state.statusFilter === stVal ? "selected" : ""}`, stVal);
    chip.addEventListener("click", () => {
      state.statusFilter = stVal;
      state.selectedNum = null;
      onChange();
    });
    filterRow.appendChild(chip);
  }
  hdr.appendChild(filterRow);
  topCard.appendChild(hdr);
  container.append(topCard, feedback);

  const renderIssueList = async () => {
    const createCard = el("details", "card");
    createCard.appendChild(el("summary", undefined, "+ New Issue"));
    const titleInput = el("input", "input");
    titleInput.placeholder = "Title (clear problem statement)";
    titleInput.style.width = "100%";
    titleInput.style.margin = "0.5rem 0";

    const bodyInput = document.createElement("textarea");
    bodyInput.className = "input";
    bodyInput.placeholder = "Markdown description...";
    bodyInput.rows = 4;
    bodyInput.style.width = "100%";
    bodyInput.style.marginBottom = "0.5rem";

    const metaRow = el("div");
    metaRow.style.display = "flex";
    metaRow.style.gap = "0.5rem";
    metaRow.style.flexWrap = "wrap";
    metaRow.style.marginBottom = "0.5rem";
    const labelsInput = el("input", "input");
    labelsInput.placeholder = "labels (comma-separated)";
    const assigneesInput = el("input", "input");
    assigneesInput.placeholder = "assignees (comma-separated)";
    const fileInput = document.createElement("input");
    fileInput.type = "file";
    fileInput.multiple = true;
    fileInput.className = "input";
    metaRow.append(labelsInput, assigneesInput, fileInput);

    const submitBtn = el("button", "btn btn-primary", "Create Issue");
    submitBtn.addEventListener("click", async () => {
      while (feedback.firstChild) feedback.removeChild(feedback.firstChild);
      const title = titleInput.value.trim();
      if (!title) {
        feedback.appendChild(el("div", "card error-card", "Issue title is required."));
        return;
      }
      submitBtn.disabled = true;
      try {
        const upload_ids = await uploadSelectedFiles(client, repo, fileInput);
        const labels = labelsInput.value.split(",").map((s) => s.trim()).filter(Boolean);
        const assignees = assigneesInput.value.split(",").map((s) => s.trim()).filter(Boolean);
        const created = await client.rpc("thread_create", {
          repo,
          kind: "issue",
          title,
          body: bodyInput.value,
          labels,
          assignees,
          upload_ids,
        });
        if (typeof created.num === "number") {
          state.selectedNum = created.num;
        }
        onChange();
      } catch (err) {
        feedback.appendChild(
          renderActionableError(err, client, { op: "thread_create", repo, title }, () => {
            submitBtn.click();
          }),
        );
      } finally {
        submitBtn.disabled = false;
      }
    });
    createCard.append(titleInput, bodyInput, metaRow, submitBtn);
    container.appendChild(createCard);

    const data = await client.rpc("thread_list", {
      repo,
      kind: "issue",
      status: state.statusFilter === "all" ? undefined : state.statusFilter,
      limit: 50,
    });
    const items = (data.items as ForgeThreadSummary[] | undefined) ?? [];
    if (items.length === 0) {
      const empty = el("div", "card");
      empty.appendChild(el("p", undefined, "No issues match the selected status filter."));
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
      left.style.flexWrap = "wrap";
      const openBtn = el("button", "btn", `#${it.num} ${it.title}`);
      openBtn.addEventListener("click", () => {
        state.selectedNum = it.num;
        onChange();
      });
      left.append(openBtn, el("span", "pill", it.status));
      for (const lbl of it.labels ?? []) {
        left.appendChild(el("span", "pill", lbl));
      }
      for (const lc of it.linked_changes ?? []) {
        if (lc.active) {
          left.appendChild(makeKtzPill(`${lc.kind}:${lc.change_id.slice(0, 8)}`));
        }
      }
      row.append(left, renderPrincipalPills(it.by, it.via_agent));
      listCard.appendChild(row);
    }
    container.appendChild(listCard);
  };

  try {
    if (state.selectedNum === null) {
      await renderIssueList();
      return;
    }

    const backBtn = el("button", "btn", "← All Issues");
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

    const rightPills = el("div");
    rightPills.style.display = "flex";
    rightPills.style.gap = "0.4rem";
    rightPills.style.alignItems = "center";
    rightPills.append(
      el("span", "pill", detail.status === "closed" ? formatCloseReasonLabel(detail.close_reason) : detail.status),
      renderPrincipalPills(detail.by, detail.via_agent),
    );
    head.appendChild(rightPills);
    mainCard.appendChild(head);

    if (detail.body_purged) {
      mainCard.appendChild(el("div", "card tombstone-card", "Original issue body was physically purged from content storage."));
    } else if (detail.body) {
      mainCard.appendChild(renderForgeMarkdown(detail.body));
    }
    const topAtts = renderPostAttachments(repo, detail.attachments);
    if (topAtts) mainCard.appendChild(topAtts);

    const actionBar = el("div");
    actionBar.style.display = "flex";
    actionBar.style.gap = "0.5rem";
    actionBar.style.flexWrap = "wrap";
    actionBar.style.marginTop = "0.75rem";

    if (detail.status === "closed") {
      const reopenBtn = el("button", "btn btn-primary", "Reopen Issue");
      reopenBtn.addEventListener("click", async () => {
        try {
          await client.rpc("thread_reopen", { repo, num: detail.num });
          onChange();
        } catch (err) {
          feedback.appendChild(renderActionableError(err, client, { op: "thread_reopen", repo, num: detail.num }, onChange));
        }
      });
      actionBar.appendChild(reopenBtn);
    } else {
      const reasonSel = document.createElement("select");
      reasonSel.className = "input";
      for (const r of ["completed", "wontfix", "duplicate"]) {
        const opt = document.createElement("option");
        opt.value = r;
        opt.textContent = r;
        reasonSel.appendChild(opt);
      }
      const closeBtn = el("button", "btn", "Close Issue");
      closeBtn.addEventListener("click", async () => {
        try {
          await client.rpc("thread_close", { repo, num: detail.num, reason: reasonSel.value });
          onChange();
        } catch (err) {
          feedback.appendChild(renderActionableError(err, client, { op: "thread_close", repo, num: detail.num }, onChange));
        }
      });
      actionBar.append(reasonSel, closeBtn);
    }

    const changeIdInput = el("input", "input mono");
    changeIdInput.placeholder = "Change UUID";
    const linkKindSel = document.createElement("select");
    linkKindSel.className = "input";
    for (const k of ["resolves", "references"]) {
      const opt = document.createElement("option");
      opt.value = k;
      opt.textContent = k;
      linkKindSel.appendChild(opt);
    }
    const linkBtn = el("button", "btn", "Link Change");
    linkBtn.addEventListener("click", async () => {
      const cid = changeIdInput.value.trim();
      if (!cid) return;
      try {
        await client.rpc("thread_link_change", {
          repo,
          num: detail.num,
          change_id: cid,
          kind: linkKindSel.value,
          active: true,
        });
        onChange();
      } catch (err) {
        feedback.appendChild(renderActionableError(err, client, { op: "thread_link_change", repo, num: detail.num, change_id: cid }, onChange));
      }
    });
    actionBar.append(changeIdInput, linkKindSel, linkBtn);
    mainCard.appendChild(actionBar);

    if ((detail.linked_changes ?? []).length > 0) {
      const linkRow = el("div", "chip-row");
      linkRow.style.marginTop = "0.75rem";
      for (const lc of detail.linked_changes ?? []) {
        if (!lc.active) continue;
        linkRow.appendChild(makeKtzPill(`${lc.kind} -> ${lc.change_id}`));
      }
      mainCard.appendChild(linkRow);
    }
    container.appendChild(mainCard);

    for (const post of detail.posts ?? []) {
      const pCard = el("div", "card");
      const ph = el("div");
      ph.style.display = "flex";
      ph.style.justifyContent = "space-between";
      ph.style.alignItems = "center";
      ph.appendChild(renderPrincipalPills(post.by, post.via_agent));
      ph.appendChild(el("span", "pill mono", `#${post.seq}`));
      pCard.appendChild(ph);
      if (post.body_purged) {
        pCard.appendChild(el("div", "card tombstone-card", "Comment body physically purged."));
      } else {
        pCard.appendChild(renderForgeMarkdown(post.body));
      }
      const pAtts = renderPostAttachments(repo, post.attachments);
      if (pAtts) pCard.appendChild(pAtts);
      container.appendChild(pCard);
    }

    const replyCard = el("div", "card");
    const replyBody = document.createElement("textarea");
    replyBody.className = "input";
    replyBody.placeholder = "Add a comment...";
    replyBody.rows = 3;
    replyBody.style.width = "100%";
    replyBody.style.marginBottom = "0.5rem";
    const replyFile = document.createElement("input");
    replyFile.type = "file";
    replyFile.multiple = true;
    replyFile.className = "input";
    const replyBtn = el("button", "btn btn-primary", "Post Comment");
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
  } catch (err) {
    feedback.appendChild(renderActionableError(err, client, { op: "thread_get", repo }, onChange));
  }
}
