import type { WotRpcClient } from "../api/rpcClient.ts";
import { el, makeKtzPill, renderThreePartError } from "./helpers.ts";

export type ChangeFilterChip = "active_stacks" | "needs_my_approval" | "on_train" | "conflicts";

export function revsetForFilterChip(chip: ChangeFilterChip, currentUserId: string): string {
  switch (chip) {
    case "active_stacks":
      return "ancestors(@) & ~ancestors(main)";
    case "needs_my_approval":
      return currentUserId ? `review_requested(${currentUserId})` : "all()";
    case "on_train":
      return "landing_queue()";
    case "conflicts":
      return "conflicts()";
  }
}

export interface StackChangeItem {
  change_id: string;
  k_to_z: string;
  description: string;
  head_rev?: string;
  parent_change_id?: string;
  status?: string;
  owners?: Array<{ path_prefix: string; needed: number; owners: string[] }>;
  conflicts?: Array<{ path: string; your_change_label?: string; base_rev?: string; incoming_label?: string }>;
  radar_overlaps?: Array<{ other_change_id: string; files_count: number }>;
}

export function sortStackSpine(items: StackChangeItem[]): StackChangeItem[] {
  const byId = new Map(items.map((c) => [c.change_id, c]));
  const depthOf = (id: string, seen = new Set<string>()): number => {
    if (seen.has(id)) return 0;
    seen.add(id);
    const item = byId.get(id);
    if (!item?.parent_change_id || !byId.has(item.parent_change_id)) return 0;
    return 1 + depthOf(item.parent_change_id, seen);
  };
  return [...items].sort((a, b) => depthOf(b.change_id) - depthOf(a.change_id));
}

export async function renderChangesView(
  container: HTMLElement,
  client: WotRpcClient,
  repo: string,
  userId: string,
  activeChip: ChangeFilterChip,
  revsetExpr: string,
  onFilterChange: (chip: ChangeFilterChip, revset: string) => void,
): Promise<void> {
  while (container.firstChild) container.removeChild(container.firstChild);

  const filterCard = el("div", "card");
  const chipRow = el("div", "chip-row");
  const chipSpecs: Array<{ id: ChangeFilterChip; label: string }> = [
    { id: "active_stacks", label: "Active stacks" },
    { id: "needs_my_approval", label: "Needs my approval" },
    { id: "on_train", label: "On train" },
    { id: "conflicts", label: "Conflicts" },
  ];

  for (const spec of chipSpecs) {
    const btn = el("button", `chip ${activeChip === spec.id ? "selected" : ""}`, spec.label);
    btn.addEventListener("click", () => {
      onFilterChange(spec.id, revsetForFilterChip(spec.id, userId));
    });
    chipRow.appendChild(btn);
  }
  filterCard.appendChild(chipRow);

  const revsetRow = el("div");
  revsetRow.style.display = "flex";
  revsetRow.style.gap = "0.5rem";
  const revsetInput = el("input", "input mono");
  revsetInput.style.flex = "1";
  revsetInput.value = revsetExpr;
  revsetInput.setAttribute("aria-label", "Revset expression");
  const applyBtn = el("button", "btn btn-primary", "Run revset");
  applyBtn.addEventListener("click", () => {
    onFilterChange(activeChip, revsetInput.value.trim() || "ancestors(main)");
  });
  revsetRow.append(revsetInput, applyBtn);
  filterCard.appendChild(revsetRow);
  container.appendChild(filterCard);

  try {
    const [statusData, radarData] = await Promise.all([
      client.rpc("status", { repo, limit: 100 }),
      client.rpc("radar", { repo, paths: [] }),
    ]);

    const rawChanges = (statusData.changes as StackChangeItem[] | undefined) ?? [];
    const overlaps = (radarData.overlaps as Array<Record<string, unknown>> | undefined) ?? [];
    const ordered = sortStackSpine(rawChanges);

    if (ordered.length === 0) {
      const empty = el("div", "card");
      empty.appendChild(el("p", undefined, "No open Changes match the current filter."));
      container.appendChild(empty);
      return;
    }

    for (let i = 0; i < ordered.length; i += 1) {
      const ch = ordered[i]!;
      const row = el("div", "stack-item");
      const spine = el("div", "spine-col");
      spine.appendChild(el("div", "spine-node"));
      if (i + 1 < ordered.length) spine.appendChild(el("div", "spine-line"));
      row.appendChild(spine);

      const card = el("div", "card");
      const header = el("div");
      header.style.display = "flex";
      header.style.alignItems = "center";
      header.style.gap = "0.5rem";
      header.style.flexWrap = "wrap";

      header.appendChild(makeKtzPill(ch.k_to_z || ch.change_id.slice(0, 8)));
      header.appendChild(el("strong", undefined, ch.description || "(untitled change)"));
      if (ch.status) {
        header.appendChild(el("span", "pill", ch.status));
      }

      const matchingRadar = overlaps.filter((o) => String(o.change_id ?? "") === ch.change_id);
      const overlapCount = ch.radar_overlaps?.[0]?.files_count ?? matchingRadar.length;
      if (overlapCount > 0) {
        const peer = ch.radar_overlaps?.[0]?.other_change_id ?? String(matchingRadar[0]?.other_change_id ?? "peer");
        header.appendChild(
          el("span", "pill pill-radar", `Overlaps with Change ${peer} on ${overlapCount} files — compare`),
        );
      }
      card.appendChild(header);

      if (ch.owners && ch.owners.length > 0) {
        const ownersBox = el("div");
        ownersBox.style.marginTop = "0.65rem";
        for (const req of ch.owners) {
          ownersBox.appendChild(
            el(
              "div",
              "mono",
              `OWNERS: ${req.path_prefix} — needs ${req.needed} of ${req.owners.map((o) => `@${o}`).join(", ")}`,
            ),
          );
        }
        card.appendChild(ownersBox);
      }

      if (ch.conflicts && ch.conflicts.length > 0) {
        const cBox = el("div");
        cBox.style.marginTop = "0.75rem";
        for (const cf of ch.conflicts) {
          cBox.appendChild(el("div", "pill pill-radar", `Conflict on ${cf.path}`));
          const threeWay = el("div", "three-way");
          threeWay.style.marginTop = "0.4rem";
          threeWay.appendChild(
            el("div", "card mono", `Your change (${ch.k_to_z || ch.change_id.slice(0, 8)})`),
          );
          threeWay.appendChild(
            el("div", "card mono", `Original (base ${cf.base_rev?.slice(0, 14) ?? "root"})`),
          );
          threeWay.appendChild(
            el("div", "card mono", `Incoming (${cf.incoming_label ?? "main@tip"})`),
          );
          cBox.appendChild(threeWay);
        }
        card.appendChild(cBox);
      }

      row.appendChild(card);
      container.appendChild(row);
    }
  } catch (err) {
    container.appendChild(renderThreePartError(err));
  }
}
