import type { WotRpcClient } from "../api/rpcClient.ts";
import { el, makeKtzPill, renderThreePartError } from "./helpers.ts";

export async function renderLandingTrainView(
  container: HTMLElement,
  client: WotRpcClient,
  repo: string,
): Promise<void> {
  while (container.firstChild) container.removeChild(container.firstChild);
  const intro = el("div", "card");
  intro.appendChild(el("h2", undefined, "Landing Train"));
  intro.appendChild(
    el("p", undefined, "Linear speculative batch verification: Queued -> Testing -> Landed (or Ejected with culprit diagnostics)."),
  );
  container.appendChild(intro);

  try {
    const data = await client.rpc("status", { repo, limit: 50 });
    const changes = (data.changes as Array<Record<string, unknown>> | undefined) ?? [];
    const onTrain = changes.filter((c) => {
      const s = String(c.status ?? "");
      return s === "queued" || s === "testing" || s === "landed" || s === "ejected";
    });
    const listCard = el("div", "card");
    if (onTrain.length === 0) {
      listCard.appendChild(el("p", undefined, "Landing Train is currently idle."));
    } else {
      for (const c of onTrain) {
        const row = el("div");
        row.style.display = "flex";
        row.style.alignItems = "center";
        row.style.gap = "0.6rem";
        row.style.padding = "0.4rem 0";
        row.appendChild(makeKtzPill(String(c.k_to_z ?? String(c.change_id ?? "").slice(0, 8))));
        row.appendChild(el("span", "pill", String(c.status ?? "queued")));
        row.appendChild(el("span", undefined, String(c.description ?? "")));
        listCard.appendChild(row);
      }
    }
    container.appendChild(listCard);
  } catch (err) {
    container.appendChild(renderThreePartError(err));
  }
}
