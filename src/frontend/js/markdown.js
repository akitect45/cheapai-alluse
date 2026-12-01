// AllUse v1.0.7 — Fast XSS-Safe GFM Markdown & Unified Diff Renderer
// Uses strict text escaping + Element.prototype.setHTML() when natively available.

const ALLOWED_ELEMENTS = [
  "p", "br", "hr", "h1", "h2", "h3", "h4",
  "strong", "em", "del", "code", "pre", "blockquote",
  "ul", "ol", "li", "table", "thead", "tbody", "tr", "th", "td",
  "a", "div", "span", "button",
];

const ALLOWED_ATTRIBUTES = [
  "class", "href", "target", "rel", "type", "title", "aria-hidden",
  "data-code-copy", "data-diff-line", "data-file-path", "data-line-start", "data-line-end",
];

const PREVIEWABLE_EXT_RE = /\.(rs|js|mjs|cjs|ts|mts|tsx|jsx|py|go|css|scss|html|htm|json|toml|ya?ml|md|markdown|sql|sh|bash|ps1|bat|c|h|cpp|hpp|java|cs|txt|png|jpe?g|webp|gif|svg|bmp|ico|mp4|webm|mov|m4v)$/i;

export function getFileBadgeMeta(pathStr) {
  const ext = String(pathStr || "").split(".").pop()?.toLowerCase() || "";
  if (ext === "rs") return { cls: "ext-rs", glyph: "R" };
  if (["js", "mjs", "cjs", "jsx"].includes(ext)) return { cls: "ext-js", glyph: "JS" };
  if (["ts", "mts", "tsx"].includes(ext)) return { cls: "ext-ts", glyph: "TS" };
  if (["css", "scss"].includes(ext)) return { cls: "ext-css", glyph: "#" };
  if (["html", "htm"].includes(ext)) return { cls: "ext-html", glyph: "<>" };
  if (["json", "toml", "yaml", "yml"].includes(ext)) return { cls: "ext-cfg", glyph: "{}" };
  if (["py"].includes(ext)) return { cls: "ext-py", glyph: "PY" };
  if (["png", "jpg", "jpeg", "webp", "gif", "svg", "bmp", "ico"].includes(ext))
    return { cls: "ext-img", glyph: "IMG" };
  if (["mp4", "webm", "mov", "m4v"].includes(ext)) return { cls: "ext-vid", glyph: "▶" };
  if (["md", "markdown", "mdx"].includes(ext)) return { cls: "ext-md", glyph: "MD" };
  return { cls: "ext-file", glyph: "F" };
}

export function countDiffStats(diffText) {
  let adds = 0;
  let dels = 0;
  for (const line of String(diffText || "").split("\n")) {
    if (line.startsWith("+") && !line.startsWith("+++")) adds += 1;
    else if (line.startsWith("-") && !line.startsWith("---")) dels += 1;
  }
  return { adds, dels };
}

function parseFileRef(rawRef) {
  let clean = String(rawRef || "").trim();
  let lineStart = "";
  let lineEnd = "";
  const hashMatch = clean.match(/#L(\d+)(?:-L?(\d+))?$/i);
  if (hashMatch) {
    lineStart = hashMatch[1];
    lineEnd = hashMatch[2] || hashMatch[1];
    clean = clean.slice(0, hashMatch.index);
  }
  if (/^file:\/\/\//i.test(clean)) {
    clean = clean.replace(/^file:\/\/\//i, "");
    try {
      clean = decodeURIComponent(clean);
    } catch {}
  }
  return { path: clean, lineStart, lineEnd };
}

function renderFileLinkButton(labelText, rawPath, lineStart = "", lineEnd = "") {
  const meta = getFileBadgeMeta(rawPath);
  const safeLabel = escapeHtml(labelText);
  const safePath = escapeHtml(rawPath);
  const lineAttrs = lineStart
    ? ` data-line-start="${escapeHtml(lineStart)}" data-line-end="${escapeHtml(lineEnd || lineStart)}"`
    : "";
  return `<button type="button" class="chat-file-link" data-file-path="${safePath}"${lineAttrs} title="${safePath} 미리보기 열기"><span class="chat-file-badge ${meta.cls}" aria-hidden="true">${meta.glyph}</span><span class="chat-file-name">${safeLabel}</span></button>`;
}

function looksLikePreviewableFile(rawText) {
  const s = String(rawText || "").trim();
  if (!s || s.length > 260) return false;
  if (/^https?:\/\//i.test(s) || /^mailto:/i.test(s)) return false;
  const isAbsPath = /^(?:file:\/\/\/|[a-zA-Z]:[\\/]|\/)/.test(s);
  if (/\s/.test(s) && !isAbsPath) return false;
  const { path } = parseFileRef(s);
  return PREVIEWABLE_EXT_RE.test(path);
}

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeHref(raw) {
  const trimmed = String(raw || "").trim();
  if (/^(https?:|mailto:|file:\/\/\/)/i.test(trimmed)) {
    return escapeHtml(trimmed);
  }
  return "#";
}

export function safeSetHtml(el, trustedGeneratedHtml) {
  if (!el) return;
  if ("setHTML" in Element.prototype) {
    try {
      el.setHTML(trustedGeneratedHtml, {
        sanitizer: {
          elements: ALLOWED_ELEMENTS,
          attributes: ALLOWED_ATTRIBUTES,
        },
      });
      return;
    } catch {
      // Fallback below when runtime sanitizer rejects custom data-* attributes
    }
  }
  el.innerHTML = trustedGeneratedHtml;
}

function renderInline(raw) {
  const codeSpans = [];
  let text = escapeHtml(raw);

  // Extract inline code first so markdown tokens inside backticks stay literal
  text = text.replace(/`([^`\n]+)`/g, (_m, code) => {
    const idx = codeSpans.length;
    const unescaped = code
      .replace(/&amp;/g, "&")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'");
    if (looksLikePreviewableFile(unescaped)) {
      const parsed = parseFileRef(unescaped);
      const basename = parsed.path.replace(/\\/g, "/").split("/").pop() || parsed.path;
      const display = parsed.lineStart
        ? `${basename}#L${parsed.lineStart}${parsed.lineEnd && parsed.lineEnd !== parsed.lineStart ? `-L${parsed.lineEnd}` : ""}`
        : unescaped;
      codeSpans.push(renderFileLinkButton(display, parsed.path, parsed.lineStart, parsed.lineEnd));
    } else {
      codeSpans.push(`<code>${code}</code>`);
    }
    return `\u0000CODE${idx}\u0000`;
  });

  // Links [label](url) — intercept file:/// links to open directly in Right Split Preview Canvas
  text = text.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_m, label, url) => {
    const unescUrl = url.replace(/&amp;/g, "&");
    if (/^file:\/\//i.test(unescUrl)) {
      const parsed = parseFileRef(unescUrl);
      const plainLabel = label
        .replace(/&amp;/g, "&")
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'");
      return renderFileLinkButton(plainLabel, parsed.path, parsed.lineStart, parsed.lineEnd);
    }
    const safeUrl = sanitizeHref(url);
    return `<a href="${safeUrl}" target="_blank" rel="noopener noreferrer">${label}</a>`;
  });

  // Bold, italic, strikethrough
  text = text.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  text = text.replace(/~~([^~]+)~~/g, "<del>$1</del>");
  text = text.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, "$1<em>$2</em>");

  // Restore inline code spans
  text = text.replace(/\u0000CODE(\d+)\u0000/g, (_m, i) => codeSpans[Number(i)] || "");
  return text;
}

export function renderUnifiedDiffHtml(diffText, fileLabel = "") {
  const lines = String(diffText || "").replace(/\r\n/g, "\n").split("\n");
  let adds = 0;
  let dels = 0;
  const rows = [];

  for (const line of lines) {
    let cls = "ctx";
    if (line.startsWith("+") && !line.startsWith("+++")) {
      cls = "add";
      adds += 1;
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      cls = "del";
      dels += 1;
    } else if (line.startsWith("@@")) {
      cls = "hunk";
    }
    rows.push(`<div class="diff-line ${cls}">${escapeHtml(line)}</div>`);
  }

  const labelHtml = escapeHtml(fileLabel || "unified diff");
  return `
    <div class="diff-block">
      <div class="diff-head">
        <span>${labelHtml}</span>
        <span class="diff-stats">
          <span class="diff-stat-add">+${adds}</span>
          <span class="diff-stat-del">-${dels}</span>
        </span>
      </div>
      <div class="diff-lines">${rows.join("")}</div>
    </div>
  `;
}

const MD_HTML_CACHE = new Map();
const MAX_MD_CACHE_ENTRIES = 400;
const MAX_MD_CACHE_CHARS = 65536;

export function renderMarkdownHtml(source) {
  const src = String(source || "").replace(/\r\n/g, "\n");
  if (!src.trim()) return "";
  if (src.length <= MAX_MD_CACHE_CHARS) {
    const cached = MD_HTML_CACHE.get(src);
    if (cached !== undefined) return cached;
  }

  const blocks = [];
  const codeBlocks = [];

  // Pull fenced code blocks out before block-level parsing
  const placeholderText = src.replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g, (_m, lang, body) => {
    const idx = codeBlocks.length;
    const cleanLang = (lang || "text").trim().toLowerCase();
    const trimmedBody = body.replace(/\n$/, "");
    if (cleanLang === "diff") {
      codeBlocks.push(renderUnifiedDiffHtml(trimmedBody, "diff"));
    } else {
      const encoded = escapeHtml(trimmedBody);
      codeBlocks.push(`
        <div class="md-code-wrap">
          <div class="md-code-head">
            <span>${escapeHtml(cleanLang)}</span>
            <button type="button" class="md-code-copy" data-code-copy="1">복사</button>
          </div>
          <pre><code>${encoded}</code></pre>
        </div>
      `);
    }
    return `\n\u0000FENCE${idx}\u0000\n`;
  });

  const lines = placeholderText.split("\n");
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    const fenceMatch = trimmed.match(/^\u0000FENCE(\d+)\u0000$/);
    if (fenceMatch) {
      blocks.push(codeBlocks[Number(fenceMatch[1])] || "");
      i += 1;
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      blocks.push("<hr>");
      i += 1;
      continue;
    }

    // Headings
    const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const lvl = hMatch[1].length;
      blocks.push(`<h${lvl}>${renderInline(hMatch[2])}</h${lvl}>`);
      i += 1;
      continue;
    }

    // Blockquote
    if (trimmed.startsWith(">")) {
      const quoteLines = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      blocks.push(`<blockquote>${quoteLines.map(renderInline).join("<br>")}</blockquote>`);
      continue;
    }

    // GFM Table
    if (
      line.includes("|") &&
      i + 1 < lines.length &&
      /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])
    ) {
      const splitRow = (row) =>
        row
          .trim()
          .replace(/^\|/, "")
          .replace(/\|$/, "")
          .split("|")
          .map((c) => c.trim());
      const headers = splitRow(line);
      i += 2;
      const bodyRows = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim()) {
        bodyRows.push(splitRow(lines[i]));
        i += 1;
      }
      const thHtml = headers.map((h) => `<th>${renderInline(h)}</th>`).join("");
      const trHtml = bodyRows
        .map((r) => `<tr>${r.map((c) => `<td>${renderInline(c)}</td>`).join("")}</tr>`)
        .join("");
      blocks.push(
        `<div class="md-table-wrap"><table><thead><tr>${thHtml}</tr></thead><tbody>${trHtml}</tbody></table></div>`,
      );
      continue;
    }

    // Unordered list
    if (/^[-*+]\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
        items.push(`<li>${renderInline(lines[i].trim().replace(/^[-*+]\s+/, ""))}</li>`);
        i += 1;
      }
      blocks.push(`<ul>${items.join("")}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(`<li>${renderInline(lines[i].trim().replace(/^\d+\.\s+/, ""))}</li>`);
        i += 1;
      }
      blocks.push(`<ol>${items.join("")}</ol>`);
      continue;
    }

    // Paragraph (gather until blank line or next block marker)
    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^\u0000FENCE\d+\u0000$/.test(lines[i].trim()) &&
      !/^#{1,4}\s+/.test(lines[i].trim()) &&
      !/^[-*+]\s+/.test(lines[i].trim()) &&
      !/^\d+\.\s+/.test(lines[i].trim()) &&
      !lines[i].trim().startsWith(">") &&
      !/^(-{3,}|\*{3,}|_{3,})$/.test(lines[i].trim())
    ) {
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push(`<p>${paraLines.map(renderInline).join("<br>")}</p>`);
  }

  const rendered = blocks.join("");
  if (src.length <= MAX_MD_CACHE_CHARS) {
    if (MD_HTML_CACHE.size >= MAX_MD_CACHE_ENTRIES) {
      const oldest = MD_HTML_CACHE.keys().next().value;
      MD_HTML_CACHE.delete(oldest);
    }
    MD_HTML_CACHE.set(src, rendered);
  }
  return rendered;
}

export function bindCodeCopyDelegation(container) {
  if (!container || container.dataset.copyBound === "1") return;
  container.dataset.copyBound = "1";
  container.addEventListener("click", async (e) => {
    const btn = e.target.closest?.("[data-code-copy]");
    if (!btn) return;
    const pre = btn.closest(".md-code-wrap")?.querySelector("pre code");
    if (!pre) return;
    try {
      await navigator.clipboard.writeText(pre.textContent || "");
      const prev = btn.textContent;
      btn.textContent = "복사됨";
      window.setTimeout(() => {
        btn.textContent = prev || "복사";
      }, 1400);
    } catch {
      btn.textContent = "복사 실패";
    }
  });
}

export function bindFileLinkDelegation(container, onOpenFile) {
  if (!container || container.dataset.fileLinkBound === "1") return;
  container.dataset.fileLinkBound = "1";
  container.addEventListener("click", (e) => {
    const btn = e.target.closest?.(".chat-file-link[data-file-path]");
    if (!btn) return;
    e.preventDefault();
    const filePath = btn.dataset.filePath || "";
    if (!filePath) return;
    const lineStart = btn.dataset.lineStart ? Number(btn.dataset.lineStart) : 0;
    const lineEnd = btn.dataset.lineEnd ? Number(btn.dataset.lineEnd) : lineStart;
    onOpenFile?.(filePath, { lineStart, lineEnd });
  });
}
