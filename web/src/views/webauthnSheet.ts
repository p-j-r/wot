import type { WotRpcClient } from "../api/rpcClient.ts";
import { el, renderThreePartError } from "./helpers.ts";

export function bufferToBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBuffer(b64u: string): ArrayBuffer {
  const padded = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out.buffer;
}

export function formatStepupSummary(
  action: Record<string, unknown>,
  actionDigest: string,
  requireHardwareBe0: boolean,
): { title: string; digestLine: string; guidance: string } {
  const op = String(action.op ?? "privileged_action");
  const target = String(action.target ?? action.path ?? action.attachment_id ?? action.repo ?? "");
  return {
    title: target ? `Confirm ${op} on ${target}` : `Confirm ${op}`,
    digestLine: `Action digest: ${actionDigest}`,
    guidance: requireHardwareBe0
      ? "Hardware security key required (BE=0). Synced passkeys are blocked for owner actions; touch your security key or click Cancel."
      : "Confirm with your registered passkey or hardware security key to authorize this action.",
  };
}

function assertWebAuthnSupported(): void {
  if (typeof window === "undefined" || !("PublicKeyCredential" in window) || !navigator.credentials) {
    throw new Error(
      "WebAuthn / Passkeys are unavailable in this browser context. Use a modern HTTPS browser or `wot auth web` CLI code sign-in.",
    );
  }
}

export async function performPasskeyRegistration(
  client: WotRpcClient,
  label = "Browser Passkey",
): Promise<void> {
  assertWebAuthnSupported();
  const begin = await client.webauthnRegisterBegin();
  const rp = (begin.rp as { id?: string; name?: string } | undefined) ?? {};
  const user = (begin.user as { id?: string; name?: string; displayName?: string } | undefined) ?? {};
  const challenge = String(begin.challenge ?? "");
  const challengeId = String(begin.challenge_id ?? "");
  const pubKeyParams = (begin.pubKeyCredParams as PublicKeyCredentialParameters[] | undefined) ?? [
    { type: "public-key", alg: -7 },
    { type: "public-key", alg: -8 },
    { type: "public-key", alg: -257 },
  ];

  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { id: rp.id, name: rp.name ?? "Wot Forge" },
      user: {
        id: base64UrlToBuffer(String(user.id ?? "")),
        name: String(user.name ?? "user"),
        displayName: String(user.displayName ?? user.name ?? "user"),
      },
      challenge: base64UrlToBuffer(challenge),
      pubKeyCredParams: pubKeyParams,
      authenticatorSelection: {
        userVerification: "required",
        residentKey: "preferred",
      },
      timeout: 120_000,
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error("Passkey registration was cancelled before completion.");
  }
  const resp = cred.response as AuthenticatorAttestationResponse;
  await client.webauthnRegisterFinish({
    challenge_id: challengeId,
    client_data_json: bufferToBase64Url(resp.clientDataJSON),
    attestation_object: bufferToBase64Url(resp.attestationObject),
    label,
  });
}

export async function performPasskeyLogin(client: WotRpcClient): Promise<void> {
  assertWebAuthnSupported();
  const begin = await client.webauthnLoginBegin();
  const challenge = String(begin.challenge ?? "");
  const challengeId = String(begin.challenge_id ?? "");
  const rpId = String(begin.rpId ?? "");

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: base64UrlToBuffer(challenge),
      rpId,
      userVerification: "required",
      timeout: 120_000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error("Passkey login prompt was cancelled.");
  }
  const resp = assertion.response as AuthenticatorAssertionResponse;
  await client.webauthnLoginFinish({
    challenge_id: challengeId,
    raw_id: bufferToBase64Url(assertion.rawId),
    client_data_json: bufferToBase64Url(resp.clientDataJSON),
    authenticator_data: bufferToBase64Url(resp.authenticatorData),
    signature: bufferToBase64Url(resp.signature),
  });
}

export async function openActionStepUpModal(
  client: WotRpcClient,
  action: Record<string, unknown>,
  onVerified: () => Promise<void> | void,
): Promise<void> {
  const backdrop = el("div", "modal-backdrop");
  const modal = el("div", "card modal-card");
  modal.setAttribute("role", "dialog");
  modal.setAttribute("aria-modal", "true");
  backdrop.appendChild(modal);

  const feedback = el("div");
  feedback.style.marginTop = "0.75rem";
  const close = () => {
    backdrop.remove();
  };

  modal.appendChild(el("h3", undefined, "Action-Bound Hardware Step-Up"));
  const loading = el("p", undefined, "Preparing single-use WebAuthn challenge...");
  modal.append(loading, feedback);
  document.body.appendChild(backdrop);

  try {
    assertWebAuthnSupported();
    const begin = await client.webauthnStepupBegin(action);
    loading.remove();

    const challenge = String(begin.challenge ?? "");
    const challengeId = String(begin.challenge_id ?? "");
    const rpId = String(begin.rpId ?? "");
    const actionDigest = String(begin.action_digest ?? "");
    const requireHardwareBe0 = Boolean(begin.require_hardware_be0);
    const summary = formatStepupSummary(action, actionDigest, requireHardwareBe0);

    modal.appendChild(el("p", undefined, summary.title));
    modal.appendChild(el("div", "pill mono", summary.digestLine));
    modal.appendChild(el("p", undefined, summary.guidance));

    const btnRow = el("div");
    btnRow.style.display = "flex";
    btnRow.style.gap = "0.5rem";
    const verifyBtn = el("button", "btn btn-primary", "Verify with Passkey");
    const cancelBtn = el("button", "btn", "Cancel");
    cancelBtn.addEventListener("click", close);

    verifyBtn.addEventListener("click", async () => {
      while (feedback.firstChild) feedback.removeChild(feedback.firstChild);
      verifyBtn.disabled = true;
      try {
        const assertion = (await navigator.credentials.get({
          publicKey: {
            challenge: base64UrlToBuffer(challenge),
            rpId,
            userVerification: "required",
            timeout: 120_000,
          },
        })) as PublicKeyCredential | null;
        if (!assertion) {
          throw new Error("Step-up verification cancelled.");
        }
        const resp = assertion.response as AuthenticatorAssertionResponse;
        await client.webauthnStepupFinish({
          challenge_id: challengeId,
          raw_id: bufferToBase64Url(assertion.rawId),
          client_data_json: bufferToBase64Url(resp.clientDataJSON),
          authenticator_data: bufferToBase64Url(resp.authenticatorData),
          signature: bufferToBase64Url(resp.signature),
          action,
        });
        close();
        await onVerified();
      } catch (err) {
        feedback.appendChild(renderThreePartError(err));
      } finally {
        verifyBtn.disabled = false;
      }
    });

    btnRow.append(verifyBtn, cancelBtn);
    modal.append(btnRow, feedback);
  } catch (err) {
    loading.remove();
    feedback.appendChild(renderThreePartError(err));
    const cancelBtn = el("button", "btn", "Close");
    cancelBtn.addEventListener("click", close);
    modal.append(feedback, cancelBtn);
  }
}
