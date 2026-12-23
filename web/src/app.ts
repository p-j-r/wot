import type { SseEventName } from "./api/client.ts";
import { WotRpcClient, type WebSessionInfo } from "./api/rpcClient.ts";
import { WotSseClient } from "./api/sseClient.ts";
import { renderAuthRedeemView } from "./views/authView.ts";
import { renderChangesView, revsetForFilterChip, type ChangeFilterChip } from "./views/changesView.ts";
import { renderCodeView, type CodeViewState } from "./views/codeView.ts";
import { renderDiscussionsView, type DiscussionsViewState } from "./views/discussionsView.ts";
import { el, renderThreePartError } from "./views/helpers.ts";
import { renderIssuesView, type IssuesViewState } from "./views/issuesView.ts";
import { renderLandingTrainView } from "./views/landingTrainView.ts";
import { performPasskeyRegistration } from "./views/webauthnSheet.ts";

type NavTab = "code" | "changes" | "train" | "issues" | "discussions";

const SUBSCRIBED_EVENTS: SseEventName[] = [
  "main_advanced",
  "change_updated",
  "check_finished",
  "workspace_conflict",
  "review_comment",
  "handoff",
  "issue_created",
  "issue_updated",
  "issue_commented",
  "discussion_created",
  "discussion_commented",
  "attachment_purged",
  "purge_epoch_advanced",
  "resync_required",
];

export class WotForgeApp {
  private readonly root: HTMLElement;
  private readonly client = new WotRpcClient();
  private readonly sse = new WotSseClient();

  private session: WebSessionInfo | null = null;
  private repo = "default";
  private mainSeq = 0;
  private activeTab: NavTab = "code";
  private sseStatus: "connected" | "reconnecting" | "offline" = "offline";
  private codeState: CodeViewState = { selector: "main@tip", dir: "", selectedFile: null };
  private issuesState: IssuesViewState = { selectedNum: null, statusFilter: "open" };
  private discussionsState: DiscussionsViewState = { selectedNum: null, categoryFilter: "all" };
  private filterChip: ChangeFilterChip = "active_stacks";
  private revsetExpr = revsetForFilterChip("active_stacks", "");

  constructor(root: HTMLElement) {
    this.root = root;
  }

  async mount(): Promise<void> {
    try {
      this.session = await this.client.authMe();
      this.startLiveEvents();
    } catch {
      this.session = null;
    }
    await this.render();
  }

  private startLiveEvents(): void {
    this.sse.connect(
      this.repo,
      SUBSCRIBED_EVENTS,
      (ev) => {
        if (ev.event === "main_advanced" && typeof ev.payload.main_seq === "number") {
          this.mainSeq = ev.payload.main_seq;
        }
        void this.renderContentOnly();
      },
      (status) => {
        this.sseStatus = status;
        const badge = document.getElementById("sse-badge");
        if (badge) {
          badge.textContent = status === "connected" ? "live" : status;
          badge.className = `pill ${status === "connected" ? "pill-live" : "pill-radar"}`;
        }
      },
    );
  }

  private async render(): Promise<void> {
    while (this.root.firstChild) this.root.removeChild(this.root.firstChild);

    const topbar = el("header", "topbar");
    const brand = el("div", "brand");
    brand.appendChild(el("span", undefined, "Wot Forge"));
    const ssePill = el(
      "span",
      `pill ${this.sseStatus === "connected" ? "pill-live" : ""}`,
      this.sseStatus === "connected" ? "live" : this.sseStatus,
    );
    ssePill.id = "sse-badge";
    brand.appendChild(ssePill);
    topbar.appendChild(brand);

    const nav = el("nav", "nav-tabs");
    const tabs: Array<{ id: NavTab; label: string }> = [
      { id: "code", label: "Code" },
      { id: "changes", label: "Changes" },
      { id: "train", label: "Landing Train" },
      { id: "issues", label: "Issues" },
      { id: "discussions", label: "Discussions" },
    ];
    for (const t of tabs) {
      const btn = el("button", `tab-btn ${this.activeTab === t.id ? "active" : ""}`, t.label);
      btn.addEventListener("click", () => {
        this.activeTab = t.id;
        void this.render();
      });
      nav.appendChild(btn);
    }
    topbar.appendChild(nav);

    const rightControls = el("div");
    rightControls.style.display = "flex";
    rightControls.style.alignItems = "center";
    rightControls.style.gap = "0.5rem";

    const repoInput = el("input", "input mono");
    repoInput.value = this.repo;
    repoInput.style.width = "130px";
    repoInput.setAttribute("aria-label", "Repository name");
    repoInput.addEventListener("change", () => {
      const next = repoInput.value.trim();
      if (next) {
        this.repo = next;
        this.codeState.dir = "";
        this.codeState.selectedFile = null;
        if (this.session) this.startLiveEvents();
        void this.render();
      }
    });
    rightControls.appendChild(repoInput);

    if (this.session) {
      rightControls.appendChild(el("span", "pill", `@${this.session.user.user_id}`));
      const addPasskeyBtn = el("button", "btn", "+ Passkey");
      addPasskeyBtn.title = "Register a WebAuthn passkey or hardware security key";
      addPasskeyBtn.addEventListener("click", async () => {
        const main = document.getElementById("main-view");
        try {
          await performPasskeyRegistration(this.client);
          addPasskeyBtn.textContent = "Passkey Added";
        } catch (err) {
          if (main) main.prepend(renderThreePartError(err));
        }
      });
      const signOutBtn = el("button", "btn", "Sign out");
      signOutBtn.addEventListener("click", async () => {
        await this.client.logout(false);
        this.sse.disconnect();
        this.session = null;
        this.sseStatus = "offline";
        await this.render();
      });
      rightControls.append(addPasskeyBtn, signOutBtn);
    }
    topbar.appendChild(rightControls);

    const main = el("main", "container");
    main.id = "main-view";
    this.root.append(topbar, main);
    await this.renderContentOnly();
  }

  private async renderContentOnly(): Promise<void> {
    const main = document.getElementById("main-view");
    if (!main) return;
    while (main.firstChild) main.removeChild(main.firstChild);

    if (!this.session) {
      main.appendChild(
        renderAuthRedeemView(this.client, () => {
          void this.mount();
        }),
      );
      return;
    }

    switch (this.activeTab) {
      case "code":
        await renderCodeView(main, this.client, this.repo, this.mainSeq, this.codeState, () => {
          void this.renderContentOnly();
        });
        break;
      case "changes":
        await renderChangesView(
          main,
          this.client,
          this.repo,
          this.session.user.user_id,
          this.filterChip,
          this.revsetExpr,
          (chip, revset) => {
            this.filterChip = chip;
            this.revsetExpr = revset;
            void this.renderContentOnly();
          },
        );
        break;
      case "train":
        await renderLandingTrainView(main, this.client, this.repo);
        break;
      case "issues":
        await renderIssuesView(main, this.client, this.repo, this.issuesState, () => {
          void this.renderContentOnly();
        });
        break;
      case "discussions":
        await renderDiscussionsView(
          main,
          this.client,
          this.repo,
          this.discussionsState,
          () => {
            void this.renderContentOnly();
          },
          (newIssueNum) => {
            this.activeTab = "issues";
            this.issuesState.selectedNum = newIssueNum;
            void this.render();
          },
        );
        break;
    }
  }
}
