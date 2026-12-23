// Strict allowlisted AST Markdown renderer + DOM fragment sanitizer.
// Blocks raw HTML injection, javascript:/data: URLs, event handlers, and SVG/script tags.

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function isSafeLinkUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  // Strip control characters and ASCII whitespace used in obfuscation bypasses (`java\tscript:`).
  let normalized = "";
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code <= 32 || code === 127) continue;
    normalized += trimmed[i];
  }
  if (normalized.includes("&#") || normalized.includes("%3a") || normalized.includes("%3A")) {
    // Disallow encoded scheme colons cleanly unless clearly relative/http(s).
    const lower = normalized.toLowerCase();
    if (!lower.startsWith("https://") && !lower.startsWith("http://") && !lower.startsWith("/") && !lower.startsWith("#")) {
      return false;
    }
  }
  const lower = normalized.toLowerCase();
  if (
    lower.startsWith("https://") ||
    lower.startsWith("http://") ||
    lower.startsWith("/") ||
    lower.startsWith("#")
  ) {
    return true;
  }
  return false;
}

function toBase64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

function renderInline(raw: string): string {
  // Tokenize backticks, links, strong, em on raw text, escaping every literal character.
  let out = "";
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === "`") {
      const end = raw.indexOf("`", i + 1);
      if (end > i) {
        out += `<code>${escapeHtml(raw.slice(i + 1, end))}</code>`;
        i = end + 1;
        continue;
      }
    }
    if (raw[i] === "[") {
      const closeBracket = raw.indexOf("]", i + 1);
      if (closeBracket > i && raw[closeBracket + 1] === "(") {
        const closeParen = raw.indexOf(")", closeBracket + 2);
        if (closeParen > closeBracket + 1) {
          const label = raw.slice(i + 1, closeBracket);
          const url = raw.slice(closeBracket + 2, closeParen).trim();
          if (isSafeLinkUrl(url)) {
            out += `<a href="${escapeHtml(url)}" rel="noopener noreferrer nofollow" target="_blank">${escapeHtml(label)}</a>`;
          } else {
            out += `<span>${escapeHtml(label)} [blocked unsafe link]</span>`;
          }
          i = closeParen + 1;
          continue;
        }
      }
    }
    if (raw.startsWith("**", i)) {
      const end = raw.indexOf("**", i + 2);
      if (end > i + 2) {
        out += `<strong>${renderInline(raw.slice(i + 2, end))}</strong>`;
        i = end + 2;
        continue;
      }
    }
    if (raw[i] === "*") {
      const end = raw.indexOf("*", i + 1);
      if (end > i + 1) {
        out += `<em>${renderInline(raw.slice(i + 1, end))}</em>`;
        i = end + 1;
        continue;
      }
    }
    out += escapeHtml(raw[i]!);
    i += 1;
  }
  return out;
}

export function renderMarkdownSafeHtml(markdown: string): string {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const blocks: string[] = [];
  let inList = false;
  let idx = 0;

  const closeList = () => {
    if (inList) {
      blocks.push("</ul>");
      inList = false;
    }
  };

  while (idx < lines.length) {
    const line = lines[idx] ?? "";
    const trimmed = line.trim();

    if (trimmed.startsWith("```")) {
      closeList();
      const lang = trimmed.slice(3).trim().toLowerCase();
      idx += 1;
      const codeLines: string[] = [];
      while (idx < lines.length && !(lines[idx] ?? "").trim().startsWith("```")) {
        codeLines.push(lines[idx] ?? "");
        idx += 1;
      }
      idx += 1; // skip closing fence
      const bodyText = codeLines.join("\n");
      if (lang === "mermaid") {
        const b64 = toBase64Utf8(bodyText);
        // CRITICAL: strict `sandbox="allow-scripts"` WITHOUT `allow-same-origin`!
        blocks.push(
          `<iframe class="mermaid-frame" sandbox="allow-scripts" src="/_static/mermaid-sandbox.html" data-mermaid-b64="${escapeHtml(b64)}" title="Mermaid diagram"></iframe>`,
        );
      } else {
        blocks.push(`<pre><code>${escapeHtml(bodyText)}</code></pre>`);
      }
      continue;
    }

    if (!trimmed) {
      closeList();
      idx += 1;
      continue;
    }

    const heading = trimmed.match(/^(#{1,4})\s+(.*)$/);
    if (heading) {
      closeList();
      const level = heading[1]!.length;
      blocks.push(`<h${level}>${renderInline(heading[2] ?? "")}</h${level}>`);
      idx += 1;
      continue;
    }

    if (trimmed.startsWith("> ")) {
      closeList();
      blocks.push(`<blockquote><p>${renderInline(trimmed.slice(2))}</p></blockquote>`);
      idx += 1;
      continue;
    }

    if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      if (!inList) {
        blocks.push("<ul>");
        inList = true;
      }
      blocks.push(`<li>${renderInline(trimmed.slice(2))}</li>`);
      idx += 1;
      continue;
    }

    closeList();
    blocks.push(`<p>${renderInline(line)}</p>`);
    idx += 1;
  }
  closeList();
  return blocks.join("\n");
}

// Secondary defense-in-depth Trusted Types sanitizer pass stripping any forbidden markup if called with raw strings.
export function sanitizeAllowedFragment(html: string): string {
  return html
    .replace(/<\s*(script|svg|object|embed|style|link|meta|base|form)\b[\s\S]*?>[\s\S]*?<\s*\/\s*\1\s*>/gi, "")
    .replace(/<\s*(script|svg|object|embed|style|link|meta|base|form)\b[^>]*\/?>/gi, "")
    .replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "")
    .replace(/allow-same-origin/gi, "");
}
