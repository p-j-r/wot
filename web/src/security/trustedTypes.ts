import { sanitizeAllowedFragment } from "./markdown.ts";

export interface TrustedHtmlLike {
  toString(): string;
}

interface TrustedTypesPolicy {
  createHTML(input: string): TrustedHtmlLike;
}

interface TrustedTypesApi {
  createPolicy(
    name: string,
    rules: { createHTML?: (input: string) => string },
  ): TrustedTypesPolicy;
}

let cachedPolicy: TrustedTypesPolicy | null | undefined;

export function getWotTrustedTypesPolicy(): TrustedTypesPolicy | null {
  if (cachedPolicy !== undefined) return cachedPolicy;
  const tt = (globalThis as { trustedTypes?: TrustedTypesApi }).trustedTypes;
  if (!tt || typeof tt.createPolicy !== "function") {
    cachedPolicy = null;
    return null;
  }
  cachedPolicy = tt.createPolicy("wot-ui", {
    createHTML: (input: string) => sanitizeAllowedFragment(input),
  });
  return cachedPolicy;
}

export function setSafeInnerHtml(target: Element, rawHtml: string): void {
  const safe = sanitizeAllowedFragment(rawHtml);
  const policy = getWotTrustedTypesPolicy();
  if (policy) {
    (target as unknown as { innerHTML: TrustedHtmlLike }).innerHTML = policy.createHTML(safe);
  } else {
    target.innerHTML = safe;
  }
}
