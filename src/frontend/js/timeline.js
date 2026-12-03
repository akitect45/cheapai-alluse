// AllUse v1.0.7 — Thinking Accordion & Antigravity-Style Unified Collapsible Work Group
// All tool actions in a turn fold into ONE clean collapsible group;
// edited/created file rows expose TWO distinct click targets:
//   1. File name  -> opens clean File Preview (no diff markers, Markdown Preview|Raw)
//   2. +N -M badge -> opens focused single-edit Diff in the right canvas

import { countDiffStats, getFileBadgeMeta, renderUnifiedDiffHtml, safeSetHtml } from "./markdown.js";

const FILE_EDIT_TOOLS = new Set([
  "fs_edit_file",
  "fs_write_file",
  "fs_hashline_edit",
  "fs_patch_file",
  "write_file",
  "edit_file",
]);

const FILE_READ_TOOLS = new Set([
  "fs_read_file",
  "fs_outline_file",
  "read_file",
]);

const openWorkGroupState = new Map();

export function formatElapsedCompact(ms) {
  if (!Number.isFinite(ms) || ms < 1000) return "";
  const secs = Math.floor(ms / 1000);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return `${mins}m ${rem}s`;
}

function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const secs = Math.round(ms / 1000);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return `${mins}m ${rem}s`;
}

export function parseToolArgs(tool) {
  const raw = tool?.arguments;
  if (!raw) return {};
  if (typeof raw === "object" && !Array.isArray(raw)) return raw;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return {};
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed;
      }
    } catch {
      // Partial streaming JSON string fallback: extract known primary string fields safely
      const m = trimmed.match(
        /"(path|file_path|target_path|command|cmd|query|url|title|pattern)"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"/,
      );
      if (m) {
        return {
          [m[1]]: m[2].replace(/\\\\/g, "\\").replace(/\\"/g, '"'),
        };
      }
    }
    return {};
  }
  return {};
}

function extractFilePath(tool) {
  const args = parseToolArgs(tool);
  const res = typeof tool?.result === "object" && tool.result ? tool.result : {};
  const raw = args.path || args.file_path || args.target_path || res.path || res.file_path || "";
  return String(raw || "").trim();
}

function getBasename(pathStr) {
  const clean = String(pathStr || "").replace(/\\/g, "/");
  return clean.split("/").filter(Boolean).pop() || clean;
}

function summarizeArg(tool) {
  const args = parseToolArgs(tool);
  const primary =
    args.path ||
    args.file_path ||
    args.target_path ||
    args.command ||
    args.cmd ||
    args.query ||
    args.url ||
    args.title ||
    args.pattern ||
    "";
  if (primary) return String(primary);
  const keys = Object.keys(args).filter((k) => !/^\d+$/.test(k));
  if (!keys.length) return "";
  const firstKey = keys[0];
  const rawVal = args[firstKey];
  let valStr = "";
  if (rawVal !== undefined && rawVal !== null) {
    if (typeof rawVal === "object") {
      try {
        valStr = JSON.stringify(rawVal);
      } catch {
        valStr = "";
      }
    } else {
      valStr = String(rawVal);
    }
  }
  if (!valStr) return "";
  return `${firstKey}=${valStr.slice(0, 60)}`;
}

function extractToolDiff(tool) {
  const res = tool?.result;
  if (typeof res === "object" && res?.unified_diff) return String(res.unified_diff);
  if (typeof tool?.unified_diff === "string" && tool.unified_diff) return tool.unified_diff;
  return "";
}

function extractDiffMetrics(tool, diffText) {
  const res = typeof tool?.result === "object" && tool.result ? tool.result : {};
  if (typeof res.added_lines === "number" || typeof res.removed_lines === "number") {
    return { adds: Number(res.added_lines || 0), dels: Number(res.removed_lines || 0) };
  }
  if (diffText) return countDiffStats(diffText);
  if (tool.name === "fs_write_file" || tool.name === "write_file") {
    const args = parseToolArgs(tool);
    const content = String(args.content || "");
    if (content) {
      return { adds: content.replace(/\r\n/g, "\n").split("\n").length, dels: 0 };
    }
  }
  return null;
}

function isCreatedFileTool(tool, metrics) {
  const res = typeof tool?.result === "object" && tool.result ? tool.result : {};
  if (res.created === true || res.existed === false) return true;
  if (tool.name === "fs_write_file" || tool.name === "write_file") {
    return !metrics || metrics.dels === 0;
  }
  return false;
}

function formatToolOutputText(result) {
  if (result === undefined || result === null) return "";
  let text = "";
  if (typeof result === "string") {
    text = result;
  } else if (typeof result.stdout === "string" || typeof result.stderr === "string") {
    text = [result.stdout, result.stderr].filter(Boolean).join("\n");
  } else if (typeof result.error === "string") {
    text = `Error: ${result.error}`;
  } else if (typeof result.outline === "string") {
    text = result.outline;
  } else if (typeof result.content === "string") {
    text = result.content;
  } else {
    try {
      text = JSON.stringify(result, null, 2);
    } catch {
      text = String(result);
    }
  }
  if (text.length > 1600) {
    text = `${text.slice(0, 1600)}\n… (${text.length} chars)`;
  }
  return text.trim();
}

function getActionLabel(tool) {
  const labels = {
    fs_read_file: "Analyzed",
    fs_outline_file: "Analyzed",
    fs_edit_file: "Edited",
    fs_hashline_edit: "Edited",
    fs_patch_file: "Edited",
    fs_write_file: "Created",
    fs_search_files: "Searched",
    fs_glob: "Found files",
    fs_list_dir: "Listed",
    shell_exec: "Ran",
    browser_navigate: "Opened",
    browser_new_tab: "New tab",
    browser_switch_tab: "Switched tab",
    browser_close_tab: "Closed tab",
    browser_click: "Clicked",
    browser_fill: "Filled",
    browser_snapshot: "Captured",
    update_plan: "Updated plan",
    render_artifact: "Created artifact",
    ask_user_question: "Asked user",
  };
  return labels[tool.name] || tool.name;
}

export function groupToolCalls(tools = []) {
  if (!Array.isArray(tools) || !tools.length) return [];
  return [{ kind: "work_group", items: tools }];
}

function buildWorkGroupHeader(tools, { streaming = false } = {}) {
  const running = tools.find((t) => t.status === "running");
  const errorCount = tools.filter((t) => t.status === "error" || t.ok === false).length;
  const totalMs = tools.reduce((acc, t) => acc + (Number(t.duration_ms) || 0), 0);
  let editFiles = new Set();
  let totalAdds = 0;
  let totalDels = 0;

  for (const t of tools) {
    const diff = extractToolDiff(t);
    const metrics = extractDiffMetrics(t, diff);
    if (FILE_EDIT_TOOLS.has(t.name) || diff) {
      const p = extractFilePath(t);
      if (p) editFiles.add(p);
      if (metrics) {
        totalAdds += metrics.adds;
        totalDels += metrics.dels;
      }
    }
  }

  let headline = "";
  if (streaming || running) {
    const cur = running || tools[tools.length - 1];
    const arg = summarizeArg(cur);
    const shortArg = arg ? getBasename(arg) || arg.slice(0, 42) : "";
    headline = shortArg ? `${getActionLabel(cur)} ${shortArg}` : `작업 진행 중 (${tools.length}건)`;
  } else {
    const dur = formatDuration(totalMs);
    headline = dur ? `Worked for ${dur}` : `작업 ${tools.length}건 완료`;
  }

  const metaParts = [];
  if (tools.length > 0) metaParts.push(`${tools.length}단계`);
  if (editFiles.size > 0) metaParts.push(`파일 ${editFiles.size}개`);
  if (errorCount > 0) metaParts.push(`오류 ${errorCount}`);

  return {
    headline,
    totalMs,
    durText: formatDuration(totalMs),
    metaText: metaParts.join(" · "),
    totalAdds,
    totalDels,
    hasEdits: editFiles.size > 0 || totalAdds > 0 || totalDels > 0,
    hasRunning: Boolean(streaming || running),
    hasError: errorCount > 0,
  };
}

function buildFileRow(tool, { onOpenFile, onOpenDiff }) {
  const args = parseToolArgs(tool);
  const filePath = extractFilePath(tool);
  const diffText = extractToolDiff(tool);
  const isEdit = FILE_EDIT_TOOLS.has(tool.name) || Boolean(diffText);
  const metrics = isEdit ? extractDiffMetrics(tool, diffText) : null;
  const created = isEdit && isCreatedFileTool(tool, metrics);
  const verb = isEdit ? (created ? "Created" : "Edited") : "Analyzed";
  const badge = getFileBadgeMeta(filePath);
  const basename = getBasename(filePath) || summarizeArg(tool) || tool.name;
  const isErr = tool.status === "error" || tool.ok === false;
  const isRun = tool.status === "running";

  const row = document.createElement("div");
  row.className = `work-row work-file-row${isErr ? " is-error" : ""}${isRun ? " is-running" : ""}`;

  const verbEl = document.createElement("span");
  verbEl.className = "work-row-verb";
  verbEl.textContent = verb;

  // Click Target 1: File Name -> Clean File Preview (no diff markers)
  const fileBtn = document.createElement("button");
  fileBtn.type = "button";
  fileBtn.className = "work-file-btn";
  fileBtn.dataset.workFile = filePath;
  fileBtn.title = `${filePath} 미리보기 열기`;

  const badgeEl = document.createElement("span");
  badgeEl.className = `chat-file-badge ${badge.cls}`;
  badgeEl.setAttribute("aria-hidden", "true");
  badgeEl.textContent = badge.glyph;

  const nameEl = document.createElement("span");
  nameEl.className = "work-file-name";
  nameEl.textContent = basename;

  fileBtn.append(badgeEl, nameEl);
  fileBtn.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (!filePath) return;
    const lineStart = Number(args.start_line || args.line_start || 0);
    const lineEnd = Number(args.end_line || args.line_end || lineStart);
    onOpenFile?.(filePath, { lineStart, lineEnd });
  });

  row.append(verbEl, fileBtn);

  // Click Target 2: +N -M Stats -> Focused Single-Edit Diff View in Right Canvas
  if (isEdit && (diffText || metrics)) {
    const adds = metrics?.adds ?? 0;
    const dels = metrics?.dels ?? 0;
    const diffBtn = document.createElement("button");
    diffBtn.type = "button";
    diffBtn.className = "work-diff-btn";
    diffBtn.dataset.workDiffPath = filePath;
    diffBtn.title = `${basename} 수정 내역(Diff) 보기`;

    const addSpan = document.createElement("span");
    addSpan.className = "work-diff-add";
    addSpan.textContent = `+${adds}`;
    const delSpan = document.createElement("span");
    delSpan.className = "work-diff-del";
    delSpan.textContent = `-${dels}`;

    diffBtn.append(addSpan, delSpan);
    diffBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      onOpenDiff?.({
        path: filePath || basename,
        diff: diffText,
        adds,
        dels,
        created,
        toolId: tool.id || "",
        singleEdit: true,
      });
    });
    row.appendChild(diffBtn);
  } else {
    const dur = formatDuration(tool.duration_ms);
    if (dur) {
      const durEl = document.createElement("span");
      durEl.className = "work-row-dur";
      durEl.textContent = dur;
      row.appendChild(durEl);
    }
  }

  return row;
}

function buildStepDetailsRow(tool) {
  const isErr = tool.status === "error" || tool.ok === false;
  const isRun = tool.status === "running";
  const verb = getActionLabel(tool);
  const argText = summarizeArg(tool);
  const dur = formatDuration(tool.duration_ms);
  const outputText = formatToolOutputText(tool.result);
  const diffText = extractToolDiff(tool);

  const details = document.createElement("details");
  details.className = `work-step-details${isErr ? " is-error" : ""}${isRun ? " is-running" : ""}`;
  if (isErr) details.open = true;

  const summary = document.createElement("summary");
  summary.className = "work-row work-step-summary";

  const verbEl = document.createElement("span");
  verbEl.className = "work-row-verb";
  verbEl.textContent = verb;

  const argEl = document.createElement("span");
  argEl.className = "work-step-arg";
  argEl.textContent = argText || tool.name;
  argEl.title = argText || tool.name;

  summary.append(verbEl, argEl);

  if (dur) {
    const durEl = document.createElement("span");
    durEl.className = "work-row-dur";
    durEl.textContent = dur;
    summary.appendChild(durEl);
  }

  if (outputText || diffText) {
    const chev = document.createElement("span");
    chev.className = "work-step-chev";
    chev.setAttribute("aria-hidden", "true");
    chev.textContent = "›";
    summary.appendChild(chev);
  }

  details.appendChild(summary);

  if (outputText || diffText) {
    const body = document.createElement("div");
    body.className = "work-step-body";
    if (diffText) {
      safeSetHtml(body, renderUnifiedDiffHtml(diffText, argText || tool.name));
    } else {
      const pre = document.createElement("pre");
      pre.className = "tool-output-pre";
      pre.textContent = outputText;
      body.appendChild(pre);
    }
    details.appendChild(body);
  }

  return details;
}

export function createPendingIndicatorEl({ elapsedMs = 0, startedAt = 0, lang = "ko" } = {}) {
  const isEn = String(lang || "").trim().toLowerCase().startsWith("en");
  const wrap = document.createElement("div");
  wrap.className = "stream-wait-indicator";
  wrap.setAttribute("role", "status");
  wrap.setAttribute("aria-live", "polite");

  const label = document.createElement("span");
  label.className = "shimmer-text";
  label.textContent = isEn ? "Thinking" : "생각하는 중";
  wrap.appendChild(label);

  const liveMs = elapsedMs > 0 ? elapsedMs : startedAt > 0 ? Math.max(0, Date.now() - startedAt) : 0;
  const elapsedText = formatElapsedCompact(liveMs);
  if (startedAt > 0 || elapsedText) {
    const durEl = document.createElement("span");
    durEl.className = "indicator-elapsed";
    if (startedAt > 0) durEl.dataset.liveElapsedStart = String(startedAt);
    durEl.textContent = elapsedText;
    wrap.appendChild(durEl);
  }

  return wrap;
}

export function createThinkingEl(
  thinkingText,
  { streaming = false, elapsedMs = 0, startedAt = 0, open = false } = {},
) {
  const details = document.createElement("details");
  details.className = `thinking-box${streaming ? " streaming" : ""}`;
  if (open) details.open = true;

  const summary = document.createElement("summary");
  summary.className = "thinking-summary";

  const left = document.createElement("span");
  left.className = "thinking-label";

  const label = document.createElement("span");
  label.className = streaming ? "thinking-title shimmer-text" : "thinking-title";
  label.textContent = streaming ? "생각하는 중" : "생각 과정";
  left.appendChild(label);

  const durText = streaming ? formatElapsedCompact(elapsedMs) : formatDuration(elapsedMs);
  if (streaming || durText) {
    const durEl = document.createElement("span");
    durEl.className = "indicator-elapsed";
    if (streaming && startedAt > 0) {
      durEl.dataset.liveElapsedStart = String(startedAt);
    }
    durEl.textContent = durText;
    left.appendChild(durEl);
  }

  const chev = document.createElement("span");
  chev.className = "thinking-chev";
  chev.setAttribute("aria-hidden", "true");
  chev.textContent = "›";
  left.appendChild(chev);

  const hint = document.createElement("span");
  hint.className = "mono";
  hint.style.fontSize = "11px";
  hint.style.color = "var(--ink-3)";
  hint.textContent = `${thinkingText.length}자`;

  summary.append(left, hint);

  const body = document.createElement("div");
  body.className = "thinking-content";
  body.textContent = thinkingText;

  details.append(summary, body);
  return details;
}

export function createToolTimelineEl(tools = [], opts = {}) {
  const wrap = document.createElement("div");
  wrap.className = "tool-timeline";
  if (!Array.isArray(tools) || !tools.length) return wrap;

  const { streaming = false, groupKey = "", elapsedMs = 0, startedAt = 0, onOpenFile, onOpenDiff } = opts;
  const header = buildWorkGroupHeader(tools, { streaming });
  const key = groupKey || String(tools[0]?.id || `wg-${tools.length}`);

  const details = document.createElement("details");
  details.className = `work-group${header.hasRunning ? " is-running" : ""}${header.hasError ? " is-error" : ""}`;
  details.dataset.workGroupKey = key;

  // Collapsed by default once done (like Antigravity's "Worked for Xs >"),
  // open while actively streaming or on error unless the user manually toggled it.
  const remembered = openWorkGroupState.get(key);
  if (typeof remembered === "boolean") {
    details.open = remembered;
  } else {
    details.open = Boolean(header.hasRunning || header.hasError);
  }
  details.addEventListener("toggle", () => {
    openWorkGroupState.set(key, details.open);
  });

  const summary = document.createElement("summary");
  summary.className = "work-group-summary";

  const left = document.createElement("span");
  left.className = "work-group-left";

  if (!header.hasRunning && header.hasError) {
    const errBadge = document.createElement("span");
    errBadge.className = "tool-status-badge err";
    errBadge.setAttribute("aria-hidden", "true");
    errBadge.textContent = "!";
    left.appendChild(errBadge);
  }

  const title = document.createElement("span");
  title.className = header.hasRunning ? "work-group-title shimmer-text" : "work-group-title";
  title.textContent = header.headline;
  left.appendChild(title);

  if (header.hasRunning) {
    const runningStart =
      startedAt ||
      tools.find((t) => t.startedAt)?.startedAt ||
      0;
    const liveMs =
      elapsedMs > 0
        ? elapsedMs
        : runningStart > 0
          ? Math.max(0, Date.now() - runningStart)
          : header.totalMs;
    const durEl = document.createElement("span");
    durEl.className = "indicator-elapsed";
    if (runningStart > 0) durEl.dataset.liveElapsedStart = String(runningStart);
    durEl.textContent = formatElapsedCompact(liveMs);
    left.appendChild(durEl);
  }

  const chev = document.createElement("span");
  chev.className = "work-group-chev";
  chev.setAttribute("aria-hidden", "true");
  chev.textContent = "›";
  left.appendChild(chev);

  const meta = document.createElement("span");
  meta.className = "work-group-meta";
  if (header.hasEdits) {
    const statsSpan = document.createElement("span");
    statsSpan.className = "work-group-diff-sum";
    statsSpan.innerHTML = `<span class="work-diff-add">+${header.totalAdds}</span><span class="work-diff-del">-${header.totalDels}</span>`;
    meta.appendChild(statsSpan);
  }
  if (header.metaText) {
    const txt = document.createElement("span");
    txt.textContent = header.metaText;
    meta.appendChild(txt);
  }

  summary.append(left, meta);

  const list = document.createElement("div");
  list.className = "work-group-list";

  for (const tool of tools) {
    const filePath = extractFilePath(tool);
    const isFileRow =
      Boolean(filePath) &&
      (FILE_EDIT_TOOLS.has(tool.name) || FILE_READ_TOOLS.has(tool.name) || Boolean(extractToolDiff(tool)));
    if (isFileRow) {
      list.appendChild(buildFileRow(tool, { onOpenFile, onOpenDiff }));
    } else {
      list.appendChild(buildStepDetailsRow(tool));
    }
  }

  details.append(summary, list);
  wrap.appendChild(details);
  return wrap;
}
