import type { WotRpcClient } from "../api/rpcClient.ts";
import { el, renderThreePartError } from "./helpers.ts";
import { performPasskeyLogin } from "./webauthnSheet.ts";

export function renderAuthRedeemView(
  client: WotRpcClient,
  onSignedIn: () => void,
): HTMLElement {
  const wrap = el("div", "card");
  wrap.appendChild(el("h2", undefined, "Sign in to Wot Forge"));

  const feedback = el("div");
  feedback.style.marginTop = "0.75rem";

  const passkeyBox = el("div");
  passkeyBox.style.marginBottom = "1rem";
  const passkeyBtn = el("button", "btn btn-primary", "Sign in with Passkey (FIDO2)");
  passkeyBtn.type = "button";
  passkeyBtn.addEventListener("click", async () => {
    while (feedback.firstChild) feedback.removeChild(feedback.firstChild);
    passkeyBtn.disabled = true;
    try {
      await performPasskeyLogin(client);
      onSignedIn();
    } catch (err) {
      feedback.appendChild(renderThreePartError(err));
    } finally {
      passkeyBtn.disabled = false;
    }
  });
  passkeyBox.appendChild(passkeyBtn);
  wrap.appendChild(passkeyBox);

  wrap.appendChild(
    el(
      "p",
      undefined,
      "Or run `wot auth web --origin " +
        window.location.origin +
        "` in a terminal signed in as your human user, then paste the one-time 60-second code below.",
    ),
  );

  const form = el("form");
  form.style.display = "flex";
  form.style.gap = "0.5rem";
  form.style.flexWrap = "wrap";

  const input = el("input", "input mono");
  input.type = "password";
  input.autocomplete = "one-time-code";
  input.placeholder = "wcode_...";
  input.style.minWidth = "260px";

  const submit = el("button", "btn", "Redeem Code");
  submit.type = "submit";

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    while (feedback.firstChild) feedback.removeChild(feedback.firstChild);
    const code = input.value.trim();
    if (!code) {
      feedback.appendChild(el("div", "card error-card", "Paste your one-time `wcode_...` value first."));
      return;
    }
    submit.disabled = true;
    try {
      await client.redeemCliCode(code);
      input.value = "";
      onSignedIn();
    } catch (err) {
      feedback.appendChild(renderThreePartError(err));
    } finally {
      submit.disabled = false;
    }
  });

  form.append(input, submit);
  wrap.append(form, feedback);
  return wrap;
}
