import type { WotRpcClient } from "../api/rpcClient.ts";
import { el, makeKtzPill, renderThreePartError } from "./helpers.ts";

export type ChangeFilterChip =
  | "all"
  | "active_stacks"
  | "mine"
  | "needs_my_approval"
  | "on_train"
  | "conflicts";

export function revsetForFilterChip(chip: ChangeFilterChip, currentUserId: string): string {
  switch (chip) {
    case "all":
      return "all()";
    case "active_stacks":
      return "ancestors(@) & ~ancestors(main)";
    case "mine":
      return currentUserId ? `author(${currentUserId})` : "all()";
    case "needs_my_approval":
      return currentUserId ? `review_requested(${currentUserId})` : "all()";
    case "on_train":
      return "landing_queue()";
    case "conflicts":
      return "conflicts()";
  }
}

export function inferChipFromRevset(
  revsetExpr: string,
  currentUserId: string,
  fallback: ChangeFilterChip,
): ChangeFilterChip {
  const norm = revsetExpr.trim();
  const chips: ChangeFilterChip[] = [
    "all",
    "active_stacks",
    "mine",
    "needs_my_approval",
    "on_train",
    "conflicts",
  ];
  for (const chip of chips) {
    if (revsetForFilterChip(chip, currentUserId) === norm) {
      return chip;
    }
  }
  return fallback;
}

export interface StackChangeItem {
  change_id: string;
  k_to_z: string;
  change_prefix?: string;
  description: string;
  head_rev?: string;
  rev_id?: string;
  parent_change_id?: string;
  status?: string;
  owner?: string;
  by?: string;
  author?: string;
  approvals?: Array<{ by?: string; verdict?: string }>;
  approvals_satisfied?: boolean;
  missing_approvals?: string[];
  changed_paths?: string[];
  owners?: Array<{ path_prefix: string; needed: number; owners: string[] }>;
  conflicts?: Array<{ path: string; your_change_label?: string; base_rev?: string; incoming_label?: string }>;
  radar_overlaps?: Array<{ other_change_id: string; files_count: number }>;
}

function normalizePrincipal(raw: string | undefined): string {
  return (raw ?? "")
    .trim()
    .replace(/^@/, "")
    .replace(/^user:/i, "")
    .toLowerCase();
}

function normalizeStatus(status: string | undefined): string {
  return (status ?? "open").trim().toLowerCase();
}

function isTerminalStatus(status: string | undefined): boolean {
  const st = normalizeStatus(status);
  return st === "landed" || st === "dropped" || st === "closed" || st === "abandoned";
}

function isOnTrainStatus(status: string | undefined): boolean {
  const st = normalizeStatus(status);
  return st === "queued" || st === "testing" || st === "landing" || st === "ejected" || st === "on_train";
}

function hasConflicts(item: StackChangeItem): boolean {
  return Boolean((item.conflicts && item.conflicts.length > 0) || normalizeStatus(item.status) === "conflicted");
}

function itemAuthor(item: StackChangeItem): string {
  return normalizePrincipal(item.owner ?? item.author ?? item.by);
}

function needsReviewFrom(item: StackChangeItem, targetUser: string): boolean {
  const user = normalizePrincipal(targetUser);
  if (!user || isTerminalStatus(item.status) || item.approvals_satisfied === true) {
    return false;
  }
  const alreadyApproved = (item.approvals ?? []).some(
    (a) =>
      normalizePrincipal(a.by) === user &&
      String(a.verdict ?? "").toLowerCase() === "approve",
  );
  if (alreadyApproved) {
    return false;
  }
  if (
    (item.owners ?? []).some(
      (group) =>
        group.needed > 0 &&
        group.owners.some((o) => normalizePrincipal(o) === user),
    )
  ) {
    return true;
  }
  return (item.missing_approvals ?? []).some((entry) => normalizePrincipal(entry) === user);
}

function unquoteArg(arg: string): string {
  const t = arg.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

type RevToken =
  | { kind: "and" }
  | { kind: "or" }
  | { kind: "not" }
  | { kind: "lparen" }
  | { kind: "rparen" }
  | { kind: "atom"; text: string };

function tokenizeRevset(expr: string): RevToken[] {
  const out: RevToken[] = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i]!;
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "&") {
      out.push({ kind: "and" });
      i += 1;
      continue;
    }
    if (ch === "|") {
      out.push({ kind: "or" });
      i += 1;
      continue;
    }
    if (ch === "~") {
      out.push({ kind: "not" });
      i += 1;
      continue;
    }
    if (ch === "(") {
      out.push({ kind: "lparen" });
      i += 1;
      continue;
    }
    if (ch === ")") {
      out.push({ kind: "rparen" });
      i += 1;
      continue;
    }

    let start = i;
    while (i < expr.length && !/[\s&|~()]/.test(expr[i]!)) {
      i += 1;
    }
    let word = expr.slice(start, i);
    if (expr[i] === "(") {
      let depth = 0;
      const callStart = i;
      while (i < expr.length) {
        const c = expr[i]!;
        if (c === '"' || c === "'") {
          const quote = c;
          i += 1;
          while (i < expr.length && expr[i] !== quote) {
            if (expr[i] === "\\") i += 1;
            i += 1;
          }
          i += 1;
          continue;
        }
        if (c === "(") depth += 1;
        else if (c === ")") {
          depth -= 1;
          if (depth === 0) {
            i += 1;
            break;
          }
        }
        i += 1;
      }
      word += expr.slice(callStart, i);
    }
    if (word) {
      out.push({ kind: "atom", text: word });
    }
  }
  return out;
}

function evalAtom(atom: string, item: StackChangeItem, currentUserId: string): boolean {
  const trimmed = atom.trim();
  if (!trimmed) return true;
  const callMatch = /^([a-zA-Z_][a-zA-Z0-9_]*)\(([\s\S]*)\)$/.exec(trimmed);
  if (callMatch) {
    const fnName = callMatch[1]!.toLowerCase();
    const rawArg = unquoteArg(callMatch[2] ?? "");
    switch (fnName) {
      case "all":
        return true;
      case "none":
        return false;
      case "open":
      case "active":
        return !isTerminalStatus(item.status);
      case "landed":
        return normalizeStatus(item.status) === "landed";
      case "ancestors": {
        const target = rawArg.trim().toLowerCase();
        if (target === "main" || target.startsWith("main@")) {
          return normalizeStatus(item.status) === "landed";
        }
        if (target === "@") {
          return !isTerminalStatus(item.status);
        }
        return evalAtom(rawArg, item, currentUserId);
      }
      case "landing_queue":
      case "on_train":
        return isOnTrainStatus(item.status);
      case "conflicts":
        return hasConflicts(item);
      case "mine":
        return currentUserId ? itemAuthor(item) === normalizePrincipal(currentUserId) : true;
      case "author": {
        const who = rawArg === "@" ? currentUserId : rawArg;
        if (!who) return true;
        return itemAuthor(item) === normalizePrincipal(who);
      }
      case "review_requested": {
        const who = rawArg === "@" || !rawArg ? currentUserId : rawArg;
        if (!who) return true;
        return needsReviewFrom(item, who);
      }
      case "status":
        return normalizeStatus(item.status) === rawArg.trim().toLowerCase();
      case "desc":
      case "description":
        return (item.description ?? "").toLowerCase().includes(rawArg.toLowerCase());
      case "file":
      case "files": {
        const needle = rawArg.toLowerCase();
        const paths = [
          ...(item.changed_paths ?? []),
          ...(item.conflicts ?? []).map((c) => c.path),
          ...(item.owners ?? []).map((o) => o.path_prefix),
        ];
        return paths.some((p) => p.toLowerCase().includes(needle));
      }
      case "change":
        return evalAtom(rawArg, item, currentUserId);
      default:
        return true;
    }
  }

  const lower = trimmed.toLowerCase();
  if (lower === "@") {
    return !isTerminalStatus(item.status);
  }
  if (lower === "main" || lower === "main@tip") {
    return normalizeStatus(item.status) === "landed";
  }
  const ktz = (item.k_to_z || item.change_prefix || "").toLowerCase();
  const cid = (item.change_id || "").toLowerCase();
  const rev = (item.head_rev || item.rev_id || "").toLowerCase();
  const desc = (item.description || "").toLowerCase();
  return (
    (ktz.length > 0 && ktz.startsWith(lower)) ||
    (cid.length > 0 && cid.startsWith(lower)) ||
    (rev.length > 0 && (rev.startsWith(lower) || rev.replace(/^blake3:/, "").startsWith(lower))) ||
    desc.includes(lower)
  );
}

export function matchesRevsetExpr(
  item: StackChangeItem,
  revsetExpr: string,
  currentUserId: string,
): boolean {
  const tokens = tokenizeRevset(revsetExpr);
  if (tokens.length === 0) return true;
  let pos = 0;

  const parseOr = (): boolean => {
    let left = parseAnd();
    while (pos < tokens.length && tokens[pos]?.kind === "or") {
      pos += 1;
      const right = parseAnd();
      left = left || right;
    }
    return left;
  };

  const parseAnd = (): boolean => {
    let left = parseUnary();
    while (pos < tokens.length && tokens[pos]?.kind === "and") {
      pos += 1;
      const right = parseUnary();
      left = left && right;
    }
    return left;
  };

  const parseUnary = (): boolean => {
    if (pos < tokens.length && tokens[pos]?.kind === "not") {
      pos += 1;
      return !parseUnary();
    }
    return parsePrimary();
  };

  const parsePrimary = (): boolean => {
    const tok = tokens[pos];
    if (!tok) return true;
    if (tok.kind === "lparen") {
      pos += 1;
      const val = parseOr();
      if (tokens[pos]?.kind === "rparen") {
        pos += 1;
      }
      return val;
    }
    if (tok.kind === "atom") {
      pos += 1;
      return evalAtom(tok.text, item, currentUserId);
    }
    pos += 1;
    return true;
  };

  return parseOr();
}

export function filterChangesByChipAndRevset(
  items: StackChangeItem[],
  activeChip: ChangeFilterChip,
  revsetExpr: string,
  currentUserId: string,
): StackChangeItem[] {
  const effectiveExpr = revsetExpr.trim() || revsetForFilterChip(activeChip, currentUserId);
  return items.filter((item) => matchesRevsetExpr(item, effectiveExpr, currentUserId));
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

  const effectiveRevset = revsetExpr.trim() || revsetForFilterChip(activeChip, userId);

  const filterCard = el("div", "card");
  const chipRow = el("div", "chip-row");
  const chipSpecs: Array<{ id: ChangeFilterChip; label: string }> = [
    { id: "all", label: "All" },
    { id: "active_stacks", label: "Active stacks" },
    { id: "mine", label: "Mine" },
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
  revsetInput.value = effectiveRevset;
  revsetInput.setAttribute("aria-label", "Revset expression");
  const triggerRevset = () => {
    const nextRevset = revsetInput.value.trim() || "all()";
    const nextChip = inferChipFromRevset(nextRevset, userId, activeChip);
    onFilterChange(nextChip, nextRevset);
  };
  revsetInput.addEventListener("keydown", (ev: KeyboardEvent) => {
    if (ev.key === "Enter") {
      triggerRevset();
    }
  });
  const applyBtn = el("button", "btn btn-primary", "Run revset");
  applyBtn.addEventListener("click", triggerRevset);
  revsetRow.append(revsetInput, applyBtn);
  filterCard.appendChild(revsetRow);
  container.appendChild(filterCard);

  try {
    const [statusData, radarData] = await Promise.all([
      client.rpc("status", { repo, revset: effectiveRevset, limit: 100 }),
      client.rpc("radar", { repo, paths: [] }),
    ]);

    const rawChanges = (statusData.changes as StackChangeItem[] | undefined) ?? [];
    const overlaps =
      (radarData.overlaps as Array<Record<string, unknown>> | undefined) ??
      (radarData.active as Array<Record<string, unknown>> | undefined) ??
      [];
    const filtered = filterChangesByChipAndRevset(rawChanges, activeChip, effectiveRevset, userId);
    const ordered = sortStackSpine(filtered);

    if (ordered.length === 0) {
      const empty = el("div", "card");
      empty.appendChild(el("p", undefined, "No open Changes match the current filter."));
      container.appendChild(empty);
      return;
    }

    for (let i = 0; i < ordered.length; i += 1) {
      const ch = ordered[i]!;
      const pillId = ch.k_to_z || ch.change_prefix || ch.change_id.slice(0, 8);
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

      header.appendChild(makeKtzPill(pillId));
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
            el("div", "card mono", `Your change (${pillId})`),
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
