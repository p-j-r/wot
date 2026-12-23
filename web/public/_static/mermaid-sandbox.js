// Isolated zero-privilege Mermaid flow renderer inside `<iframe sandbox="allow-scripts">`
// Uses pure SVG DOM APIs (never innerHTML) and never holds parent origin privileges.

const SVG_NS = "http://www.w3.org/2000/svg";

window.addEventListener("message", (event) => {
  if (event.source !== window.parent) return;
  const payload = event.data;
  if (!payload || payload.kind !== "render-mermaid" || typeof payload.source !== "string") {
    return;
  }

  const root = document.getElementById("diagram-root");
  if (!root) return;
  while (root.firstChild) root.removeChild(root.firstChild);

  const lines = payload.source
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("%%"));

  const edges = [];
  for (const line of lines) {
    const match = line.match(/^([A-Za-z0-9_-]+)(?:\[([^\]]+)\])?\s*-->\s*([A-Za-z0-9_-]+)(?:\[([^\]]+)\])?/);
    if (match) {
      edges.push({
        from: match[2] || match[1],
        to: match[4] || match[3],
      });
    }
  }

  if (edges.length === 0) {
    const pre = document.createElement("pre");
    pre.textContent = payload.source;
    pre.style.margin = "0";
    pre.style.whiteSpace = "pre-wrap";
    root.appendChild(pre);
  } else {
    const svg = document.createElementNS(SVG_NS, "svg");
    const height = Math.max(80, edges.length * 46 + 24);
    svg.setAttribute("width", "100%");
    svg.setAttribute("height", String(height));
    svg.setAttribute("viewBox", `0 0 640 ${height}`);

    edges.forEach((edge, idx) => {
      const y = 16 + idx * 46;
      appendNodeBox(svg, 20, y, 220, edge.from);
      const arrow = document.createElementNS(SVG_NS, "line");
      arrow.setAttribute("x1", "240");
      arrow.setAttribute("y1", String(y + 16));
      arrow.setAttribute("x2", "370");
      arrow.setAttribute("y2", String(y + 16));
      arrow.setAttribute("stroke", "#58a6ff");
      arrow.setAttribute("stroke-width", "2");
      svg.appendChild(arrow);
      appendNodeBox(svg, 380, y, 220, edge.to);
    });
    root.appendChild(svg);
  }

  const measuredHeight = Math.min(600, Math.max(96, root.scrollHeight + 16));
  window.parent.postMessage({ kind: "mermaid-height", id: payload.id, height: measuredHeight }, "*");
});

function appendNodeBox(svg, x, y, width, label) {
  const rect = document.createElementNS(SVG_NS, "rect");
  rect.setAttribute("x", String(x));
  rect.setAttribute("y", String(y));
  rect.setAttribute("width", String(width));
  rect.setAttribute("height", "32");
  rect.setAttribute("rx", "6");
  rect.setAttribute("fill", "#1f2a36");
  rect.setAttribute("stroke", "#58a6ff");
  svg.appendChild(rect);

  const text = document.createElementNS(SVG_NS, "text");
  text.setAttribute("x", String(x + 12));
  text.setAttribute("y", String(y + 21));
  text.setAttribute("fill", "#e6edf3");
  text.setAttribute("font-size", "13");
  text.setAttribute("font-family", "ui-monospace, monospace");
  text.textContent = label.slice(0, 26);
  svg.appendChild(text);
}
