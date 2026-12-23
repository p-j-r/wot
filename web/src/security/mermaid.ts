// Hydrates sandboxed `<iframe class="mermaid-frame" sandbox="allow-scripts">`
// nodes rendered by Markdown without granting same-origin access.

let listenerAttached = false;
let nextDiagramId = 1;

function decodeBase64Utf8(b64: string): string {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

export function hydrateMermaidSandboxes(container: ParentNode): void {
  if (!listenerAttached) {
    listenerAttached = true;
    window.addEventListener("message", (event) => {
      const data = event.data as { kind?: string; id?: number; height?: number } | null;
      if (!data || data.kind !== "mermaid-height" || typeof data.id !== "number") return;
      const frames = document.querySelectorAll<HTMLIFrameElement>("iframe.mermaid-frame");
      frames.forEach((f) => {
        if (f.contentWindow === event.source && f.dataset.mermaidId === String(data.id)) {
          const h = Math.min(600, Math.max(96, Number(data.height ?? 140)));
          f.style.height = `${h}px`;
        }
      });
    });
  }

  const frames = container.querySelectorAll<HTMLIFrameElement>("iframe.mermaid-frame[data-mermaid-b64]");
  frames.forEach((frame) => {
    // Enforce fail-closed sandbox invariant at runtime before posting any diagram source.
    frame.setAttribute("sandbox", "allow-scripts");
    if (frame.dataset.hydrated === "1") return;
    frame.dataset.hydrated = "1";
    const id = nextDiagramId++;
    frame.dataset.mermaidId = String(id);
    const b64 = frame.dataset.mermaidB64 ?? "";
    const source = decodeBase64Utf8(b64);

    const post = () => {
      frame.contentWindow?.postMessage({ kind: "render-mermaid", id, source }, "*");
    };
    frame.addEventListener("load", post, { once: true });
    if (frame.contentWindow) {
      post();
    }
  });
}
