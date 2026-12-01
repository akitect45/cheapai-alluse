// AllUse v1.0.7 — Contextual Right Split Canvas (Browser Lifecycle, Multi-Tab, Grouped Diffs, Artifacts, Memory/Vault, Crew)

import { api, isNativeWebView, notifyBrowserViewport, postNativeIpc, withBasePath } from "./api.js";
import { buildArtifactSrcDoc } from "./cards.js";
import {
  paintAllCrewPixelAvatarsNow,
  renderCrewPixelAvatarHtml,
  startCrewPixelAvatarLoop,
} from "./crew-avatars.js";
import { createDropdown } from "./dropdown.js";
import {
  countDiffStats,
  escapeHtml,
  getFileBadgeMeta,
  renderMarkdownHtml,
  renderUnifiedDiffHtml,
  safeSetHtml,
} from "./markdown.js";
import { emitToast, getEffectiveColorScheme, getState, setState } from "./store.js";

function isMarkdownFile(filePath) {
  return /\.(md|markdown|mdx)$/i.test(String(filePath || "").trim());
}

function buildFullBreadcrumbs(pathStr, fallbackCrumbs = null) {
  const raw = String(pathStr || "").trim().replace(/\\/g, "/");
  if (raw) {
    const segs = raw.split("/").filter(Boolean);
    if (segs.length) return segs;
  }
  if (Array.isArray(fallbackCrumbs) && fallbackCrumbs.length) return fallbackCrumbs;
  return ["file"];
}

function renderLineNumberedDiffHtml(diffText, fallbackContent = "") {
  const text = String(diffText || "").replace(/\r\n/g, "\n");
  if (!text.trim()) {
    if (!fallbackContent) {
      return `<div class="preview-empty">표시할 Diff 패치 데이터가 없습니다.</div>`;
    }
    const lines = String(fallbackContent).replace(/\r\n/g, "\n").split("\n");
    return `<div class="diff-editor-view">${lines
      .map(
        (line, idx) =>
          `<div class="diff-ed-row add"><span class="diff-ed-ln">${idx + 1}</span><span class="diff-ed-sign">+</span><span class="diff-ed-src">${escapeHtml(line) || "&nbsp;"}</span></div>`,
      )
      .join("")}</div>`;
  }

  const lines = text.split("\n");
  let oldLn = 0;
  let newLn = 0;
  const rows = [];

  for (const line of lines) {
    if (line.startsWith("--- ") || line.startsWith("+++ ") || line.startsWith("diff --git") || line.startsWith("index ")) {
      continue;
    }
    const hunkMatch = line.match(/^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@(.*)$/);
    if (hunkMatch) {
      oldLn = Number(hunkMatch[1]);
      newLn = Number(hunkMatch[2]);
      rows.push(
        `<div class="diff-ed-row hunk"><span class="diff-ed-ln">…</span><span class="diff-ed-sign"></span><span class="diff-ed-src">${escapeHtml(line)}</span></div>`,
      );
      continue;
    }
    if (line.startsWith("+")) {
      const ln = newLn > 0 ? newLn++ : "";
      rows.push(
        `<div class="diff-ed-row add"><span class="diff-ed-ln">${ln}</span><span class="diff-ed-sign">+</span><span class="diff-ed-src">${escapeHtml(line.slice(1)) || "&nbsp;"}</span></div>`,
      );
    } else if (line.startsWith("-")) {
      const ln = oldLn > 0 ? oldLn++ : "";
      rows.push(
        `<div class="diff-ed-row del"><span class="diff-ed-ln">${ln}</span><span class="diff-ed-sign">-</span><span class="diff-ed-src">${escapeHtml(line.slice(1)) || "&nbsp;"}</span></div>`,
      );
    } else {
      const ln = newLn > 0 ? newLn : oldLn > 0 ? oldLn : "";
      if (oldLn > 0) oldLn += 1;
      if (newLn > 0) newLn += 1;
      const body = line.startsWith(" ") ? line.slice(1) : line;
      rows.push(
        `<div class="diff-ed-row ctx"><span class="diff-ed-ln">${ln}</span><span class="diff-ed-sign"></span><span class="diff-ed-src">${escapeHtml(body) || "&nbsp;"}</span></div>`,
      );
    }
  }
  return `<div class="diff-editor-view">${rows.join("")}</div>`;
}

function groupSessionDiffs(diffs = []) {
  const byFile = new Map();
  for (const item of diffs) {
    const rawPath = String(item?.path || "unknown").replace(/\\/g, "/");
    const stats =
      typeof item.adds === "number" && typeof item.dels === "number"
        ? { adds: item.adds, dels: item.dels }
        : countDiffStats(item.diff);
    let grp = byFile.get(rawPath);
    if (!grp) {
      grp = { path: rawPath, edits: [], totalAdds: 0, totalDels: 0 };
      byFile.set(rawPath, grp);
    }
    grp.edits.push({
      rev: grp.edits.length + 1,
      diff: item.diff || "",
      adds: stats.adds,
      dels: stats.dels,
      ts: item.ts || 0,
    });
    grp.totalAdds += stats.adds;
    grp.totalDels += stats.dels;
  }
  return Array.from(byFile.values());
}

export function initCanvas() {
  const body = document.getElementById("workspaceBody");
  const rightCanvas = document.getElementById("rightCanvas");
  const canvasScrim = document.getElementById("canvasScrim");
  const splitHandle = document.getElementById("splitHandle");
  const closeCanvasBtn = document.getElementById("closeCanvasBtn");
  const canvasTabsEl = document.getElementById("canvasTabs");

  // Browser controls
  const browserTabsBar = document.getElementById("browserTabsBar");
  const browserUrlForm = document.getElementById("browserUrlForm");
  const browserUrlInput = document.getElementById("browserUrlInput");
  const browserBackBtn = document.getElementById("browserBackBtn");
  const browserForwardBtn = document.getElementById("browserForwardBtn");
  const browserReloadBtn = document.getElementById("browserReloadBtn");
  const browserTakeoverBtn = document.getElementById("browserTakeoverBtn");
  const browserViewportSlot = document.getElementById("browserViewportSlot");

  // Artifact controls
  const artifactHeaderBar = document.getElementById("artifactCanvasBar");
  const artifactStage = document.getElementById("artifactCanvasStage");
  let artifactViewMode = "preview"; // "preview" | "code"

  // File & Media Preview controls
  const previewTabsBar = document.getElementById("previewTabsBar");
  const previewMetaBar = document.getElementById("previewMetaBar");
  const previewStage = document.getElementById("previewStage");
  let previewImageZoomActual = false;
  const previewMdModeByPath = new Map(); // path -> "preview" | "raw"
  let lastRenderedPreviewSig = "";

  // Diff pane
  const diffCanvasBody = document.getElementById("diffCanvasBody");
  let selectedDiffFile = "__all__";
  let diffHistoryMode = "all"; // "all" | "latest"
  let focusedSingleDiff = null; // { path, diff, adds, dels, created, toolId } | null

  // Memory & Vault pane
  const memoryTextarea = document.getElementById("memoryEditor");
  const saveMemoryBtn = document.getElementById("saveMemoryBtn");
  const vaultListEl = document.getElementById("vaultList");

  // Crew pane
  const crewStatusBody = document.getElementById("crewStatusBody");
  const crewPostForm = document.getElementById("crewPostForm");
  const crewPostInput = document.getElementById("crewPostInput");

  let lastRenderedArtifactSig = "";
  let lastRenderedDiffSig = "";
  let lastRenderedBrowserSig = "";
  let lastRenderedCrewSig = "";
  const codeHighlightCache = new Map();
  const MAX_CODE_CACHE = 24;
  let viewportSyncRaf = 0;
  let sidebarTransitionTimer = 0;

  function syncNativeBrowserViewport(force = false) {
    if (!isNativeWebView()) return;
    const st = getState();
    const isBrowserActive = Boolean(st.canvasOpen && st.canvasTab === "browser");
    const hasOpenModal = Boolean(document.querySelector("dialog[open]"));
    const compactSidebarOpen = window.innerWidth <= 780 && !st.sidebarCollapsed;
    if (!isBrowserActive || hasOpenModal || compactSidebarOpen || !browserViewportSlot) {
      notifyBrowserViewport(null, force);
      return;
    }
    const r = browserViewportSlot.getBoundingClientRect();
    if (r.width >= 8 && r.height >= 8) {
      notifyBrowserViewport(
        { active: true, x: r.left, y: r.top, width: r.width, height: r.height },
        force,
      );
    } else {
      notifyBrowserViewport(null, force);
    }
  }

  function scheduleNativeBrowserViewportSync(force = false) {
    if (!isNativeWebView()) return;
    if (force) {
      if (viewportSyncRaf) {
        window.cancelAnimationFrame(viewportSyncRaf);
        viewportSyncRaf = 0;
      }
      syncNativeBrowserViewport(true);
      return;
    }
    if (viewportSyncRaf) return;
    viewportSyncRaf = window.requestAnimationFrame(() => {
      viewportSyncRaf = 0;
      syncNativeBrowserViewport(false);
    });
  }

  if (isNativeWebView()) {
    const sidebarEl = document.querySelector(".sidebar");
    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(() => scheduleNativeBrowserViewportSync(false));
      if (browserViewportSlot) ro.observe(browserViewportSlot);
      if (rightCanvas) ro.observe(rightCanvas);
      if (body) ro.observe(body);
      if (sidebarEl) ro.observe(sidebarEl);
    }
    window.addEventListener("resize", () => scheduleNativeBrowserViewportSync(false));
    window.addEventListener("alluse:overlay-change", () => scheduleNativeBrowserViewportSync(true));
    window.addEventListener("focus", () => scheduleNativeBrowserViewportSync(true));
    document.addEventListener("visibilitychange", () => scheduleNativeBrowserViewportSync(true));
    sidebarEl?.addEventListener("transitionend", () => scheduleNativeBrowserViewportSync(true));
    // Immediately report initial closed/active viewport so native WebView never renders stale legacy geometry
    scheduleNativeBrowserViewportSync(true);
  }

  function syncNativeSplit(open, ratio) {
    const isBrowserTab = open && getState().canvasTab === "browser";
    // Immediately push synchronous DOM viewport visibility before async HTTP persistence
    if (!isBrowserTab) {
      notifyBrowserViewport(null, true);
    } else {
      scheduleNativeBrowserViewportSync(true);
    }
    api.browserAction({
      action: "set_split",
      open: isBrowserTab,
      ratio,
      thread_id: getState().activeThreadId,
    }).catch(() => {});
    api.saveConfig({ split_browser_open: isBrowserTab, browser_width_ratio: ratio }).catch(() => {});
  }

  function openCanvas(tab = "browser", { fromAgent = false } = {}) {
    const st = getState();
    const tid = st.activeThreadId;
    if (fromAgent) {
      // Agent auto-open NEVER re-opens after user dismissed during this turn,
      // and NEVER hijacks an already-open non-browser tab (Diff/Artifact/Memory/Crew).
      if (st.browserSplitDismissedByThread[tid]) return false;
      if (st.canvasOpen && st.canvasTab !== "browser") return false;
      if (st.canvasOpen && st.canvasTab === "browser") return true;
      setState({ canvasOpen: true, canvasTab: "browser" });
      refreshBrowser();
      return true;
    }

    // Explicit user action updates sticky dismissal policy
    const nextDismissed = tab !== "browser";
    const autoCollapseRail = window.innerWidth <= 1180 && !st.sidebarCollapsed;
    setState((s) => ({
      ...s,
      canvasOpen: true,
      canvasTab: tab,
      sidebarCollapsed: autoCollapseRail ? true : s.sidebarCollapsed,
      browserSplitDismissedByThread: {
        ...s.browserSplitDismissedByThread,
        [tid]: nextDismissed,
      },
    }));
    syncNativeSplit(true, st.canvasRatio);
    if (tab === "memory") refreshMemoryAndVault();
    if (tab === "crew") refreshCrew();
    if (tab === "browser") refreshBrowser();
    return true;
  }

  function closeCanvas() {
    const st = getState();
    const tid = st.activeThreadId;
    setState((s) => ({
      ...s,
      canvasOpen: false,
      browserSplitDismissedByThread: {
        ...s.browserSplitDismissedByThread,
        [tid]: true,
      },
    }));
    syncNativeSplit(false, st.canvasRatio);
  }

  function toggleCanvas(tab) {
    const st = getState();
    if (st.canvasOpen && (!tab || st.canvasTab === tab)) {
      closeCanvas();
    } else {
      openCanvas(tab || st.canvasTab || "browser");
    }
  }

  closeCanvasBtn?.addEventListener("click", closeCanvas);
  canvasScrim?.addEventListener("click", closeCanvas);

  canvasTabsEl?.addEventListener("click", (e) => {
    const btn = e.target.closest?.("[data-canvas-tab]");
    if (!btn) return;
    openCanvas(btn.dataset.canvasTab);
  });
  canvasTabsEl?.addEventListener(
    "wheel",
    (e) => {
      if (Math.abs(e.deltaY) > Math.abs(e.deltaX) && canvasTabsEl.scrollWidth > canvasTabsEl.clientWidth) {
        canvasTabsEl.scrollLeft += e.deltaY;
        e.preventDefault();
      }
    },
    { passive: false },
  );

  // Resizable Split Handle
  splitHandle?.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    splitHandle.classList.add("dragging");
    splitHandle.setPointerCapture(e.pointerId);
    postNativeIpc({ kind: "split_drag_mode", active: true });

    const onMove = (ev) => {
      const rect = body.getBoundingClientRect();
      if (rect.width <= 0) return;
      const rightPx = rect.right - ev.clientX;
      const ratio = Math.min(0.72, Math.max(0.28, rightPx / rect.width));
      setState({ canvasRatio: ratio });
      if (rightCanvas) rightCanvas.style.setProperty("--canvas-w", `${(ratio * 100).toFixed(2)}%`);
      if (getState().canvasTab === "browser") {
        scheduleNativeBrowserViewportSync(false);
        postNativeIpc({ kind: "set_split_ratio", ratio });
      }
    };

    const onUp = () => {
      splitHandle.classList.remove("dragging");
      postNativeIpc({ kind: "split_drag_mode", active: false });
      syncNativeSplit(getState().canvasOpen, getState().canvasRatio);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  });

  // Browser Actions
  async function refreshBrowser() {
    try {
      const res = await api.getBrowserState(getState().activeThreadId);
      if (res && typeof res === "object") {
        setState({ browser: { ...getState().browser, ...res } });
      }
    } catch {}
  }

  function applyBrowserResponse(res) {
    if (res && Array.isArray(res.tabs)) {
      setState({ browser: { ...getState().browser, ...res } });
    } else {
      refreshBrowser();
    }
  }

  browserUrlForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = (browserUrlInput?.value || "").trim();
    if (!raw) return;
    const url = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    try {
      const res = await api.browserAction({
        action: "navigate",
        url,
        thread_id: getState().activeThreadId,
      });
      applyBrowserResponse(res);
    } catch (err) {
      emitToast(`이동 실패: ${err.message}`, "err");
    }
  });

  browserBackBtn?.addEventListener("click", () =>
    api
      .browserAction({ action: "history", direction: "back", thread_id: getState().activeThreadId })
      .then(applyBrowserResponse)
      .catch(() => {}),
  );
  browserForwardBtn?.addEventListener("click", () =>
    api
      .browserAction({ action: "history", direction: "forward", thread_id: getState().activeThreadId })
      .then(applyBrowserResponse)
      .catch(() => {}),
  );
  browserReloadBtn?.addEventListener("click", () =>
    api
      .browserAction({ action: "history", direction: "reload", thread_id: getState().activeThreadId })
      .then(applyBrowserResponse)
      .catch(() => {}),
  );
  browserTakeoverBtn?.addEventListener("click", async () => {
    const next = !(getState().browser.takeover || getState().browser.user_takeover);
    setState((s) => ({
      ...s,
      browser: { ...s.browser, takeover: next, user_takeover: next },
    }));
    await api
      .browserAction({ action: "takeover", enabled: next, thread_id: getState().activeThreadId })
      .catch(() => {});
    emitToast(next ? "직접 조작 모드 활성화" : "에이전트 제어로 복귀했습니다.", "ok");
  });

  // Memory & Vault Actions
  async function refreshMemoryAndVault() {
    try {
      const [memRes, vaultRes] = await Promise.all([
        api.getMemory().catch(() => ({ content: "" })),
        api.getVault().catch(() => ({ logins: [], cards: [], identities: [], secrets: [] })),
      ]);
      setState({
        memoryContent: memRes?.content ?? "",
        vault: {
          logins: vaultRes?.logins || [],
          cards: vaultRes?.cards || [],
          identities: vaultRes?.identities || [],
          secrets: vaultRes?.secrets || [],
        },
      });
      if (memoryTextarea && document.activeElement !== memoryTextarea) {
        memoryTextarea.value = memRes?.content ?? "";
      }
    } catch {}
  }

  saveMemoryBtn?.addEventListener("click", async () => {
    const text = memoryTextarea?.value ?? "";
    try {
      await api.saveMemory(text);
      setState({ memoryContent: text });
      emitToast("MEMORY.md가 저장되었습니다.", "ok");
    } catch (err) {
      emitToast(`메모리 저장 실패: ${err.message}`, "err");
    }
  });

  // Crew Actions
  async function refreshCrew() {
    const tid = getState().activeThreadId;
    try {
      const [stRes, bdRes] = await Promise.all([
        api.getCrewStatus(tid).catch(() => ({})),
        api.getCrewBoard(tid).catch(() => ({})),
      ]);
      setState({
        crew: {
          members: stRes?.members || stRes?.roster || [],
          board: bdRes?.messages || bdRes?.posts || [],
        },
      });
    } catch {}
  }

  crewPostForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = (crewPostInput?.value || "").trim();
    if (!text) return;
    crewPostInput.value = "";
    await api.postCrewMessage(getState().activeThreadId, text).catch(() => {});
    refreshCrew();
  });

  function renderBrowserPane(st) {
    const br = st.browser || {};
    const tabs = Array.isArray(br.tabs) ? br.tabs : [];
    const activeTab = tabs.find((t) => t.id === br.active_tab_id || t.active) || tabs[0];
    const isTakeover = Boolean(br.takeover || br.user_takeover);
    const sig = `${activeTab?.id || ""}:${isTakeover ? 1 : 0}:${tabs.map((t) => `${t.id}|${t.title || ""}|${t.url || ""}`).join(";")}`;
    if (sig === lastRenderedBrowserSig) return;
    lastRenderedBrowserSig = sig;

    if (browserTabsBar) {
      browserTabsBar.innerHTML = "";
      for (const tab of tabs) {
        const chip = document.createElement("div");
        chip.className = `browser-tab-chip${tab.id === activeTab?.id ? " active" : ""}`;
        chip.setAttribute("role", "tab");
        chip.setAttribute("tabindex", "0");
        chip.dataset.tabId = tab.id;

        const titleSpan = document.createElement("span");
        titleSpan.className = "browser-tab-title";
        titleSpan.textContent = tab.title || tab.url || "새 탭";

        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.className = "browser-tab-close";
        closeBtn.dataset.closeTab = tab.id;
        closeBtn.title = "탭 닫기";
        closeBtn.setAttribute("aria-label", "탭 닫기");
        closeBtn.textContent = "×";
        closeBtn.addEventListener("click", (e) => {
          e.stopPropagation();
          api
            .browserAction({
              action: "close_tab",
              tab_id: tab.id,
              thread_id: getState().activeThreadId,
            })
            .then(applyBrowserResponse)
            .catch(() => {});
        });

        chip.append(titleSpan, closeBtn);
        chip.addEventListener("click", () => {
          api
            .browserAction({
              action: "switch_tab",
              tab_id: tab.id,
              thread_id: getState().activeThreadId,
            })
            .then(applyBrowserResponse)
            .catch(() => {});
        });
        chip.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            chip.click();
          }
        });
        browserTabsBar.appendChild(chip);
      }

      const addBtn = document.createElement("button");
      addBtn.type = "button";
      addBtn.id = "browserNewTabBtn";
      addBtn.className = "icon-btn";
      addBtn.style.width = "24px";
      addBtn.style.height = "24px";
      addBtn.title = "새 탭";
      addBtn.setAttribute("aria-label", "새 탭");
      addBtn.textContent = "+";
      addBtn.addEventListener("click", () => {
        api
          .browserAction({
            action: "new_tab",
            url: "https://example.com",
            thread_id: getState().activeThreadId,
          })
          .then(applyBrowserResponse)
          .catch(() => {});
      });
      browserTabsBar.appendChild(addBtn);
    }

    if (browserUrlInput && document.activeElement !== browserUrlInput) {
      browserUrlInput.value = activeTab?.url || "";
    }

    if (browserTakeoverBtn) {
      browserTakeoverBtn.classList.toggle("active", isTakeover);
      browserTakeoverBtn.textContent = isTakeover ? "제어권 반환" : "직접 조작";
    }

    if (browserViewportSlot) {
      if (isNativeWebView()) {
        browserViewportSlot.innerHTML = "";
        browserViewportSlot.style.background = "var(--bg-canvas)";
        browserViewportSlot.style.padding = "0";
      } else {
        const activeUrl = activeTab?.url || "http://127.0.0.1:3010/";
        browserViewportSlot.innerHTML = `
          <div class="browser-preview-card">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
              <span style="font-size:12px;font-weight:600;color:var(--ink-2)">내장 브라우저 · 탭 ${tabs.length}개</span>
              <span style="font-size:11.5px;color:var(--ink-3)">${isTakeover ? "직접 조작 중" : "대기"}</span>
            </div>
            <div style="font-size:14px;font-weight:600;text-align:left">${escapeHtml(activeTab?.title || "AllUse 내장 브라우저")}</div>
            <div class="mono" style="font-size:12px;color:var(--ink-2);text-align:left;word-break:break-all">${escapeHtml(activeUrl)}</div>
            <p style="margin:0;font-size:12.5px;color:var(--ink-3);text-align:left">
              데스크톱 앱 실행 시 이 영역에 네이티브 브라우저 화면이 바로 표시됩니다.
            </p>
          </div>
        `;
      }
    }
  }

  function renderArtifactPane(st) {
    const list = st.artifactsByThread[st.activeThreadId] || [];
    const active = list.find((a) => a.id === st.activeArtifactId) || list[list.length - 1] || null;
    const scheme = getEffectiveColorScheme();
    const sig = active
      ? `${active.id}:${active.version}:${artifactViewMode}:${scheme}:${(active.content || "").length}`
      : "empty";

    if (sig === lastRenderedArtifactSig) return;
    lastRenderedArtifactSig = sig;

    if (!active) {
      if (artifactHeaderBar) artifactHeaderBar.innerHTML = "";
      if (artifactStage) {
        artifactStage.innerHTML = `
          <div class="canvas-scroll" style="align-items:center;justify-content:center;color:var(--ink-3);text-align:center">
            아직 생성된 아티팩트가 없습니다.<br>대화에서 HTML · SVG · 문서를 생성하면 이 캔버스에서 실시간으로 미리볼 수 있습니다.
          </div>
        `;
      }
      return;
    }

    if (artifactHeaderBar) {
      artifactHeaderBar.innerHTML = "";
      const selectHost = document.createElement("div");
      selectHost.className = "au-dd-slot";
      const artDd = createDropdown(selectHost, {
        id: "artifact-picker",
        ariaLabel: "아티팩트 선택",
        variant: "pill",
        placement: "bottom",
        placeholder: "아티팩트",
        onChange: (val) => setState({ activeArtifactId: val }),
      });
      artDd?.setOptions(
        list.map((item) => ({
          value: item.id,
          label: `${item.title} (v${item.version || 1})`,
          triggerLabel: `${item.title} (v${item.version || 1})`,
          sub: item.mime_type || item.kind || "artifact",
        })),
        active.id,
      );

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "btn btn-ghost";
      toggleBtn.style.height = "27px";
      toggleBtn.style.fontSize = "11.5px";
      toggleBtn.textContent = artifactViewMode === "preview" ? "소스 코드" : "미리보기";
      toggleBtn.addEventListener("click", () => {
        artifactViewMode = artifactViewMode === "preview" ? "code" : "preview";
        lastRenderedArtifactSig = "";
        renderArtifactPane(getState());
      });

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-ghost";
      copyBtn.style.height = "27px";
      copyBtn.style.fontSize = "11.5px";
      copyBtn.textContent = "복사";
      copyBtn.addEventListener("click", async () => {
        await navigator.clipboard.writeText(active.content || "").catch(() => {});
        emitToast("아티팩트 소스를 복사했습니다.", "ok");
      });

      artifactHeaderBar.append(selectHost, toggleBtn, copyBtn);
    }

    if (artifactStage) {
      if (artifactViewMode === "code") {
        artifactStage.innerHTML = `<div class="canvas-scroll"><pre class="tool-output-pre" style="max-height:none">${escapeHtml(active.content || "")}</pre></div>`;
      } else {
        const iframe = document.createElement("iframe");
        iframe.className = "artifact-full-frame";
        iframe.setAttribute("sandbox", "allow-scripts");
        iframe.setAttribute("title", active.title || "Artifact Preview");
        iframe.srcdoc = buildArtifactSrcDoc(active, scheme);
        artifactStage.replaceChildren(iframe);
      }
    }
  }

  function openDiffView(diffInfo = null) {
    if (diffInfo && typeof diffInfo === "object") {
      const cleanPath = String(diffInfo.path || "").replace(/\\/g, "/").trim();
      let resolvedDiff = String(diffInfo.diff || "");
      if (!resolvedDiff && cleanPath) {
        const st = getState();
        const threadDiffs = st.diffsByThread[st.activeThreadId] || [];
        const matched = [...threadDiffs]
          .reverse()
          .find((d) => String(d.path || "").replace(/\\/g, "/") === cleanPath);
        if (matched?.diff) resolvedDiff = matched.diff;
      }
      const stats = resolvedDiff
        ? countDiffStats(resolvedDiff)
        : { adds: Number(diffInfo.adds || 0), dels: Number(diffInfo.dels || 0) };
      focusedSingleDiff = {
        path: cleanPath || "edit",
        rawPath: String(diffInfo.path || cleanPath || ""),
        diff: resolvedDiff,
        adds: stats.adds,
        dels: stats.dels,
        created: Boolean(diffInfo.created),
        toolId: String(diffInfo.toolId || ""),
      };
      selectedDiffFile = cleanPath || "__all__";
    } else {
      focusedSingleDiff = null;
    }
    lastRenderedDiffSig = "";
    openCanvas("diff");
    renderDiffPane(getState());
  }

  function renderDiffPane(st) {
    const diffs = st.diffsByThread[st.activeThreadId] || [];
    const groups = groupSessionDiffs(diffs);
    if (!focusedSingleDiff && selectedDiffFile !== "__all__" && !groups.some((g) => g.path === selectedDiffFile)) {
      selectedDiffFile = "__all__";
    }
    const singleSig = focusedSingleDiff
      ? `single:${focusedSingleDiff.path}:${focusedSingleDiff.toolId}:${focusedSingleDiff.diff.length}`
      : "list";
    const sig = `${st.activeThreadId}:${diffs.length}:${selectedDiffFile}:${diffHistoryMode}:${singleSig}`;
    if (sig === lastRenderedDiffSig) return;
    lastRenderedDiffSig = sig;
    if (!diffCanvasBody) return;

    // Antigravity-style Focused Single-Edit Diff View (when clicking +N -M on a file row)
    if (focusedSingleDiff) {
      const frag = document.createDocumentFragment();
      const headBar = document.createElement("div");
      headBar.className = "diff-single-bar";

      const crumbs = document.createElement("div");
      crumbs.className = "preview-breadcrumbs";
      const parts = buildFullBreadcrumbs(focusedSingleDiff.rawPath || focusedSingleDiff.path);
      const badge = getFileBadgeMeta(focusedSingleDiff.path);
      parts.forEach((seg, idx) => {
        if (idx > 0) {
          const sep = document.createElement("span");
          sep.className = "preview-crumb-sep";
          sep.textContent = "›";
          crumbs.appendChild(sep);
        }
        if (idx === parts.length - 1) {
          const b = document.createElement("span");
          b.className = `chat-file-badge ${badge.cls}`;
          b.setAttribute("aria-hidden", "true");
          b.textContent = badge.glyph;
          crumbs.appendChild(b);
        }
        const sp = document.createElement("span");
        sp.className = idx === parts.length - 1 ? "preview-crumb-leaf" : "preview-crumb-dir";
        sp.textContent = seg;
        crumbs.appendChild(sp);
      });

      const rightCtrl = document.createElement("div");
      rightCtrl.className = "diff-single-actions";

      const tag = document.createElement("span");
      tag.className = "diff-single-tag mono";
      tag.textContent = focusedSingleDiff.created ? "(created)" : "(single edit)";

      const stats = document.createElement("span");
      stats.className = "diff-stats mono";
      stats.innerHTML = `<span class="diff-stat-add">+${focusedSingleDiff.adds}</span><span class="diff-stat-del">-${focusedSingleDiff.dels}</span>`;

      const previewBtn = document.createElement("button");
      previewBtn.type = "button";
      previewBtn.className = "btn btn-ghost preview-mini-btn";
      previewBtn.textContent = "미리보기";
      previewBtn.addEventListener("click", () => {
        openFilePreview(focusedSingleDiff.rawPath || focusedSingleDiff.path);
      });

      const allBtn = document.createElement("button");
      allBtn.type = "button";
      allBtn.className = "btn btn-ghost preview-mini-btn";
      allBtn.textContent = "전체 변경";
      allBtn.addEventListener("click", () => {
        focusedSingleDiff = null;
        selectedDiffFile = "__all__";
        lastRenderedDiffSig = "";
        renderDiffPane(getState());
      });

      rightCtrl.append(tag, stats, previewBtn, allBtn);
      headBar.append(crumbs, rightCtrl);
      frag.appendChild(headBar);

      const bodyWrap = document.createElement("div");
      bodyWrap.className = "diff-single-stage";
      safeSetHtml(bodyWrap, renderLineNumberedDiffHtml(focusedSingleDiff.diff));
      frag.appendChild(bodyWrap);

      diffCanvasBody.replaceChildren(frag);
      return;
    }

    if (!groups.length) {
      diffCanvasBody.innerHTML = `<div style="color:var(--ink-3);font-size:13px;padding:12px 0">이 스레드에서 아직 수정된 파일 변경사항이 없습니다.</div>`;
      return;
    }

    const totalAdds = groups.reduce((s, g) => s + g.totalAdds, 0);
    const totalDels = groups.reduce((s, g) => s + g.totalDels, 0);

    const frag = document.createDocumentFragment();

    // Summary & view toggle bar
    const summaryBar = document.createElement("div");
    summaryBar.className = "diff-summary-bar";
    summaryBar.innerHTML = `
      <span class="diff-summary-meta">
        <span>${groups.length}개 파일 · ${diffs.length}회 수정</span>
        <span class="diff-stats">
          <span class="diff-stat-add">+${totalAdds}</span>
          <span class="diff-stat-del">-${totalDels}</span>
        </span>
      </span>
    `;
    const modeBtn = document.createElement("button");
    modeBtn.type = "button";
    modeBtn.className = "btn btn-ghost";
    modeBtn.dataset.diffModeToggle = "1";
    modeBtn.style.height = "25px";
    modeBtn.style.fontSize = "11.5px";
    modeBtn.textContent = diffHistoryMode === "all" ? "최신 패치만" : "전체 이력 보기";
    modeBtn.addEventListener("click", () => {
      diffHistoryMode = diffHistoryMode === "all" ? "latest" : "all";
      lastRenderedDiffSig = "";
      renderDiffPane(getState());
    });
    summaryBar.appendChild(modeBtn);
    frag.appendChild(summaryBar);

    // File filter pills
    const pills = document.createElement("div");
    pills.className = "diff-file-pills";

    const allPill = document.createElement("button");
    allPill.type = "button";
    allPill.className = `diff-file-pill${selectedDiffFile === "__all__" ? " active" : ""}`;
    allPill.dataset.diffFile = "__all__";
    allPill.textContent = `전체 (${groups.length})`;
    allPill.addEventListener("click", () => {
      selectedDiffFile = "__all__";
      lastRenderedDiffSig = "";
      renderDiffPane(getState());
    });
    pills.appendChild(allPill);

    for (const grp of groups) {
      const p = document.createElement("button");
      p.type = "button";
      p.className = `diff-file-pill${selectedDiffFile === grp.path ? " active" : ""}`;
      p.dataset.diffFile = grp.path;
      const base = grp.path.split("/").pop() || grp.path;
      p.title = grp.path;
      p.textContent = grp.edits.length > 1 ? `${base} (${grp.edits.length})` : base;
      p.addEventListener("click", () => {
        selectedDiffFile = grp.path;
        lastRenderedDiffSig = "";
        renderDiffPane(getState());
      });
      pills.appendChild(p);
    }
    frag.appendChild(pills);

    // Per-file grouped diffs
    const visibleGroups =
      selectedDiffFile === "__all__"
        ? groups
        : groups.filter((g) => g.path === selectedDiffFile);

    for (const grp of visibleGroups) {
      const box = document.createElement("div");
      box.className = "diff-file-group";
      box.dataset.fileGroup = grp.path;

      const head = document.createElement("div");
      head.className = "diff-file-group-head";
      head.innerHTML = `
        <span>${escapeHtml(grp.path)}</span>
        <span>${grp.edits.length}회 수정 · +${grp.totalAdds} -${grp.totalDels}</span>
      `;
      box.appendChild(head);

      const editsToShow =
        diffHistoryMode === "latest" ? [grp.edits[grp.edits.length - 1]] : grp.edits;
      const html = editsToShow
        .map((ed) =>
          renderUnifiedDiffHtml(
            ed.diff,
            grp.edits.length > 1 ? `${grp.path} · #${ed.rev}` : grp.path,
          ),
        )
        .join("");
      const contentDiv = document.createElement("div");
      contentDiv.style.display = "flex";
      contentDiv.style.flexDirection = "column";
      contentDiv.style.gap = "8px";
      safeSetHtml(contentDiv, html);
      box.appendChild(contentDiv);
      frag.appendChild(box);
    }

    diffCanvasBody.replaceChildren(frag);
  }

  function renderVaultPane(st) {
    if (!vaultListEl) return;
    const logins = st.vault.logins || [];
    const secrets = st.vault.secrets || [];
    const items = [
      ...logins.map((l) => ({ title: l.label || l.site || "로그인", sub: l.username || l.domain || "로컬 보호됨", query: l.label || l.site })),
      ...secrets.map((s) => ({ title: s.name || s.label || "시크릿", sub: "기기 내부 암호화 보관", query: s.name || s.label })),
    ];
    if (!items.length) {
      vaultListEl.innerHTML = `<div style="font-size:12.5px;color:var(--ink-3)">저장된 로컬 금고 항목이 없습니다. 모든 자격 증명은 OS DPAPI로 보호되며 AI 프롬프트에 전송되지 않습니다.</div>`;
      return;
    }
    vaultListEl.innerHTML = "";
    for (const item of items) {
      const row = document.createElement("div");
      row.className = "vault-item";
      row.innerHTML = `
        <div class="vault-item-main">
          <span class="vault-item-title">${escapeHtml(item.title)}</span>
          <span class="vault-item-sub">${escapeHtml(item.sub)}</span>
        </div>
      `;
      const totpBtn = document.createElement("button");
      totpBtn.type = "button";
      totpBtn.className = "btn btn-ghost";
      totpBtn.style.height = "26px";
      totpBtn.style.fontSize = "11px";
      totpBtn.textContent = "TOTP 복사";
      totpBtn.addEventListener("click", async () => {
        try {
          const r = await api.getTotp(item.query);
          if (r?.code) {
            await navigator.clipboard.writeText(r.code);
            emitToast(`TOTP ${r.code} 복사됨`, "ok");
          } else {
            emitToast("등록된 TOTP 시크릿이 없습니다.", "info");
          }
        } catch {
          emitToast("TOTP 조회 실패", "err");
        }
      });
      row.appendChild(totpBtn);
      vaultListEl.appendChild(row);
    }
  }

  function formatBytes(n) {
    const v = Number(n || 0);
    if (v < 1024) return `${v} B`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
    return `${(v / (1024 * 1024)).toFixed(2)} MB`;
  }

  function highlightCodeLine(rawLine, lang) {
    let html = escapeHtml(rawLine);
    if (!html) return "&nbsp;";
    const tokens = [];
    const stash = (cls, text) => {
      const idx = tokens.length;
      tokens.push(`<span class="tok-${cls}">${text}</span>`);
      return `\u0001T${idx}\u0001`;
    };
    const isHashComment = ["python", "bash", "powershell", "yaml", "toml"].includes(lang);
    // 1. Line comments
    if (isHashComment) {
      html = html.replace(/(^|\s)(#.*)$/, (_m, pre, c) => `${pre}${stash("cmt", c)}`);
    } else {
      html = html.replace(/(\/\/.*)$/, (_m, c) => stash("cmt", c));
    }
    // 2. Quoted strings
    html = html.replace(/(&quot;(?:\\.|[^&]|&(?!quot;))*?&quot;|&#39;(?:\\.|[^&]|&(?!#39;))*?&#39;)/g, (m) =>
      stash("str", m),
    );
    // 3. Attributes / macros / decorators
    html = html.replace(/(#\[[^\]]+\]|@[A-Za-z_][A-Za-z0-9_]*|\b[a-z_][a-z0-9_]*!)/g, (m) =>
      stash("attr", m),
    );
    // 4. Language keywords
    html = html.replace(
      /\b(pub|fn|let|mut|const|static|struct|enum|impl|trait|use|mod|async|await|match|if|else|for|while|loop|return|break|continue|move|ref|type|where|crate|self|Self|super|true|false|None|Some|Ok|Err|import|export|from|default|function|class|extends|new|try|catch|finally|throw|switch|case|var|def|elif|pass|yield|lambda|with|as|in|not|and|or|null|undefined|SELECT|FROM|WHERE|INSERT|UPDATE|DELETE|CREATE|TABLE|JOIN|ORDER|BY|GROUP)\b/g,
      (m) => stash("kw", m),
    );
    // 5. Capitalized Types / Primitives
    html = html.replace(
      /\b(String|str|Vec|Option|Result|Value|HashMap|HashSet|PathBuf|Mutex|LazyLock|Arc|Box|bool|usize|isize|u8|u16|u32|u64|i32|i64|f32|f64|Promise|Array|Object|Map|Set|Error|URL)\b/g,
      (m) => stash("typ", m),
    );
    // 6. Numbers
    html = html.replace(/\b(0x[0-9a-fA-F_]+|\d+(?:\.\d+)?)\b/g, (m) => stash("num", m));
    return html.replace(/\u0001T(\d+)\u0001/g, (_m, i) => tokens[Number(i)] || "");
  }

  async function openFilePreview(filePath, { lineStart = 0, lineEnd = 0 } = {}) {
    const cleanPath = String(filePath || "").trim();
    if (!cleanPath) return;
    const st = getState();
    const activeThread = st.threads.find((t) => t.id === st.activeThreadId);
    const workspace = activeThread?.workspace_path || st.config.default_workspace || "";

    openCanvas("preview");
    previewImageZoomActual = false;

    const existing = st.previewTabs.find(
      (t) => t.requestPath === cleanPath || t.path === cleanPath,
    );
    if (existing && !existing.error) {
      setState((s) => ({
        ...s,
        activePreviewPath: existing.path,
        previewTabs: s.previewTabs.map((t) =>
          t.path === existing.path ? { ...t, lineStart, lineEnd } : t,
        ),
      }));
      return;
    }

    const tempKey = cleanPath;
    const tempName = cleanPath.replace(/\\/g, "/").split("/").pop() || cleanPath;
    setState((s) => ({
      ...s,
      activePreviewPath: tempKey,
      previewTabs: [
        ...s.previewTabs.filter((t) => t.path !== tempKey && t.requestPath !== cleanPath),
        {
          path: tempKey,
          requestPath: cleanPath,
          name: tempName,
          kind: "loading",
          loading: true,
          lineStart,
          lineEnd,
        },
      ],
    }));

    try {
      const res = await api.getFilePreview(cleanPath, workspace);
      const tabObj = {
        ...res,
        requestPath: cleanPath,
        path: res.path || cleanPath,
        name: res.name || tempName,
        lineStart,
        lineEnd,
        loading: false,
        error: "",
      };
      setState((s) => ({
        ...s,
        activePreviewPath: tabObj.path,
        previewTabs: [
          ...s.previewTabs.filter((t) => t.path !== tempKey && t.path !== tabObj.path),
          tabObj,
        ],
      }));
    } catch (err) {
      setState((s) => ({
        ...s,
        activePreviewPath: tempKey,
        previewTabs: s.previewTabs.map((t) =>
          t.path === tempKey
            ? { ...t, loading: false, kind: "error", error: err?.message || "파일을 불러올 수 없습니다." }
            : t,
        ),
      }));
      emitToast(`미리보기 열기 실패: ${err?.message || "오류"}`, "err");
    }
  }

  function closePreviewTab(targetPath) {
    const st = getState();
    const idx = st.previewTabs.findIndex((t) => t.path === targetPath);
    if (idx < 0) return;
    const nextTabs = st.previewTabs.filter((t) => t.path !== targetPath);
    const nextActive =
      st.activePreviewPath === targetPath
        ? nextTabs[Math.min(idx, nextTabs.length - 1)]?.path || ""
        : st.activePreviewPath;
    setState({ previewTabs: nextTabs, activePreviewPath: nextActive });
  }

  function renderPreviewPane(st) {
    if (!previewTabsBar || !previewMetaBar || !previewStage) return;
    const tabs = st.previewTabs || [];
    const active = tabs.find((t) => t.path === st.activePreviewPath) || tabs[tabs.length - 1] || null;
    const activeIsMd = Boolean(active && active.kind === "code" && isMarkdownFile(active.path || active.name));
    const mdMode = activeIsMd ? previewMdModeByPath.get(active.path) || "preview" : "raw";
    const sig = `${tabs.map((t) => `${t.path}:${t.loading ? 1 : 0}:${t.error ? 1 : 0}`).join("|")}::${active?.path || ""}::${active?.lineStart || 0}-${active?.lineEnd || 0}::${previewImageZoomActual ? 1 : 0}::${mdMode}`;
    if (sig === lastRenderedPreviewSig) return;
    lastRenderedPreviewSig = sig;

    previewTabsBar.innerHTML = "";
    if (!tabs.length || !active) {
      previewMetaBar.innerHTML = "";
      previewStage.innerHTML = `<div class="preview-empty">채팅에서 파란색 파일 링크(코드·이미지·영상)나 작업 목록의 파일명을 클릭하면 이곳에 깔끔한 미리보기가 열립니다.</div>`;
      return;
    }

    for (const tab of tabs) {
      const chip = document.createElement("div");
      chip.className = `browser-tab-chip preview-file-tab${tab.path === active.path ? " active" : ""}`;
      chip.dataset.previewPath = tab.path;
      const titleSpan = document.createElement("span");
      titleSpan.className = "browser-tab-title";
      titleSpan.textContent = tab.name || tab.path;
      titleSpan.title = tab.path;
      const closeBtn = document.createElement("button");
      closeBtn.type = "button";
      closeBtn.className = "browser-tab-close";
      closeBtn.textContent = "×";
      closeBtn.title = "탭 닫기";
      closeBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        closePreviewTab(tab.path);
      });
      chip.addEventListener("click", () => {
        setState({ activePreviewPath: tab.path });
      });
      chip.append(titleSpan, closeBtn);
      previewTabsBar.appendChild(chip);
    }

    // Breadcrumb & action toolbar (with Preview | Raw toggle for Markdown files)
    previewMetaBar.innerHTML = "";
    const crumbs = document.createElement("div");
    crumbs.className = "preview-breadcrumbs";
    const parts = buildFullBreadcrumbs(active.path, active.breadcrumbs);
    const leafBadge = getFileBadgeMeta(active.path || active.name);
    parts.forEach((seg, idx) => {
      if (idx > 0) {
        const sep = document.createElement("span");
        sep.className = "preview-crumb-sep";
        sep.textContent = "›";
        crumbs.appendChild(sep);
      }
      if (idx === parts.length - 1) {
        const b = document.createElement("span");
        b.className = `chat-file-badge ${leafBadge.cls}`;
        b.setAttribute("aria-hidden", "true");
        b.textContent = leafBadge.glyph;
        crumbs.appendChild(b);
      }
      const sp = document.createElement("span");
      sp.className = idx === parts.length - 1 ? "preview-crumb-leaf" : "preview-crumb-dir";
      sp.textContent = seg;
      crumbs.appendChild(sp);
    });

    const actions = document.createElement("div");
    actions.className = "preview-actions";

    if (activeIsMd && !active.loading && !active.error) {
      const segWrap = document.createElement("div");
      segWrap.className = "preview-mode-seg";
      segWrap.setAttribute("role", "group");
      segWrap.setAttribute("aria-label", "마크다운 보기 전환");

      const prevBtn = document.createElement("button");
      prevBtn.type = "button";
      prevBtn.className = `preview-seg-btn${mdMode === "preview" ? " active" : ""}`;
      prevBtn.textContent = "Preview";
      prevBtn.addEventListener("click", () => {
        previewMdModeByPath.set(active.path, "preview");
        lastRenderedPreviewSig = "";
        renderPreviewPane(getState());
      });

      const rawBtn = document.createElement("button");
      rawBtn.type = "button";
      rawBtn.className = `preview-seg-btn${mdMode === "raw" ? " active" : ""}`;
      rawBtn.textContent = "Raw";
      rawBtn.addEventListener("click", () => {
        previewMdModeByPath.set(active.path, "raw");
        lastRenderedPreviewSig = "";
        renderPreviewPane(getState());
      });

      segWrap.append(prevBtn, rawBtn);
      actions.appendChild(segWrap);
    }

    if (active.size_bytes != null) {
      const sz = document.createElement("span");
      sz.className = "preview-size-pill mono";
      sz.textContent = active.line_count ? `${active.line_count}줄 · ${formatBytes(active.size_bytes)}` : formatBytes(active.size_bytes);
      actions.appendChild(sz);
    }
    if (active.kind === "image") {
      const zoomBtn = document.createElement("button");
      zoomBtn.type = "button";
      zoomBtn.className = "btn btn-ghost preview-mini-btn";
      zoomBtn.textContent = previewImageZoomActual ? "화면에 맞춤" : "원본 크기";
      zoomBtn.addEventListener("click", () => {
        previewImageZoomActual = !previewImageZoomActual;
        lastRenderedPreviewSig = "";
        renderPreviewPane(getState());
      });
      actions.appendChild(zoomBtn);
    }
    if (active.kind === "code" && active.content) {
      const copyCodeBtn = document.createElement("button");
      copyCodeBtn.type = "button";
      copyCodeBtn.className = "btn btn-ghost preview-mini-btn";
      copyCodeBtn.textContent = "복사";
      copyCodeBtn.addEventListener("click", async () => {
        await navigator.clipboard.writeText(active.content || "").catch(() => {});
        emitToast("파일 내용을 복사했습니다.", "ok");
      });
      actions.appendChild(copyCodeBtn);
    }
    const copyPathBtn = document.createElement("button");
    copyPathBtn.type = "button";
    copyPathBtn.className = "btn btn-ghost preview-mini-btn";
    copyPathBtn.textContent = "경로";
    copyPathBtn.title = active.path;
    copyPathBtn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(active.path || "").catch(() => {});
      emitToast("파일 경로를 복사했습니다.", "ok");
    });
    actions.appendChild(copyPathBtn);
    previewMetaBar.append(crumbs, actions);

    // Body content
    previewStage.innerHTML = "";
    if (active.loading) {
      previewStage.innerHTML = `<div class="preview-empty">불러오는 중…</div>`;
      return;
    }
    if (active.error) {
      previewStage.innerHTML = `<div class="preview-empty">${escapeHtml(active.error)}</div>`;
      return;
    }

    if (active.kind === "image") {
      const wrap = document.createElement("div");
      wrap.className = `preview-media-wrap${previewImageZoomActual ? " actual" : ""}`;
      const img = document.createElement("img");
      img.className = "preview-image";
      img.src = withBasePath(active.media_url);
      img.alt = active.name || "미리보기 이미지";
      wrap.appendChild(img);
      previewStage.appendChild(wrap);
      return;
    }

    if (active.kind === "video") {
      const wrap = document.createElement("div");
      wrap.className = "preview-media-wrap";
      const vid = document.createElement("video");
      vid.className = "preview-video";
      vid.src = withBasePath(active.media_url);
      vid.controls = true;
      vid.playsInline = true;
      vid.preload = "metadata";
      wrap.appendChild(vid);
      previewStage.appendChild(wrap);
      return;
    }

    if (active.kind === "binary") {
      previewStage.innerHTML = `<div class="preview-empty">${escapeHtml(active.message || "바이너리 파일은 텍스트 미리보기를 지원하지 않습니다.")}</div>`;
      return;
    }

    // Rendered Markdown Preview (default for .md/.markdown files)
    if (activeIsMd && mdMode === "preview") {
      const mdDoc = document.createElement("div");
      mdDoc.className = "md-preview-doc md-prose";
      safeSetHtml(mdDoc, renderMarkdownHtml(String(active.content || "")));
      previewStage.appendChild(mdDoc);
      return;
    }

    // Syntax-highlighted Code Viewer with Line Numbers, #L highlight & LRU cache
    const codeWrap = document.createElement("div");
    codeWrap.className = "code-viewer";
    const lStart = Number(active.lineStart || 0);
    const lEnd = Number(active.lineEnd || lStart);
    const contentStr = String(active.content || "");
    const cacheKey = `${active.path}|${contentStr.length}|${active.language || "text"}|${lStart}-${lEnd}`;
    let rowsHtml = codeHighlightCache.get(cacheKey);
    if (rowsHtml === undefined) {
      const lines = contentStr.replace(/\r\n/g, "\n").split("\n");
      rowsHtml = lines
        .map((line, i) => {
          const ln = i + 1;
          const hl = lStart > 0 && ln >= lStart && ln <= lEnd ? " highlighted" : "";
          return `<div class="code-line${hl}" data-line="${ln}"><span class="code-ln">${ln}</span><span class="code-src">${highlightCodeLine(line, active.language || "text")}</span></div>`;
        })
        .join("");
      if (codeHighlightCache.size >= MAX_CODE_CACHE) {
        const oldest = codeHighlightCache.keys().next().value;
        codeHighlightCache.delete(oldest);
      }
      codeHighlightCache.set(cacheKey, rowsHtml);
    }
    codeWrap.innerHTML = rowsHtml;
    if (active.truncated) {
      const note = document.createElement("div");
      note.className = "preview-trunc-note";
      note.textContent = "파일이 커서 앞 512KB만 표시합니다.";
      codeWrap.appendChild(note);
    }
    previewStage.appendChild(codeWrap);
    if (lStart > 0) {
      const targetRow = codeWrap.querySelector(`.code-line[data-line="${lStart}"]`);
      targetRow?.scrollIntoView({ block: "center" });
    }
  }

  function renderCrewPane(st) {
    if (!crewStatusBody) return;
    const members = st.crew.members || [];
    const board = st.crew.board || [];
    const sig = `${members.map((m) => `${m.name || m.id}:${m.state || ""}`).join(",")}|${board.length}:${board[board.length - 1]?.seq || 0}`;
    if (sig === lastRenderedCrewSig) return;
    lastRenderedCrewSig = sig;
    if (!members.length && !board.length) {
      crewStatusBody.innerHTML = `<div style="font-size:12.5px;color:var(--ink-3)">활성 서브에이전트가 없습니다. 컴포저 모드를 <strong>Crew</strong>로 바꾸면 팀 보드가 여기에 표시됩니다.</div>`;
      return;
    }
    const memberHtml = members
      .map(
        (m) => `
        <div class="vault-item">
          <div style="display:flex;align-items:center;gap:10px;min-width:0">
            ${renderCrewPixelAvatarHtml(m.name || m.id || "worker", m.role || "", m.state || "waiting", m.current_tool || m.tool_summary || "", m.last_error || "")}
            <div class="vault-item-main">
              <span class="vault-item-title">${escapeHtml(m.name || m.id || "worker")}</span>
              <span class="vault-item-sub">${escapeHtml(m.model || "")} · ${escapeHtml(m.state || "idle")}</span>
            </div>
          </div>
          <span class="risk-pill medium">${escapeHtml(m.state || "ready")}</span>
        </div>
      `,
      )
      .join("");
    const boardHtml = board
      .slice(-15)
      .map(
        (p) => `
        <div class="tool-call-row">
          <div class="tool-call-head">
            <span class="tool-call-name">${escapeHtml(p.sender || p.author || "agent")}</span>
            <span class="tool-call-dur">#${escapeHtml(String(p.seq || ""))}</span>
          </div>
          <div style="font-size:12.5px;color:var(--ink-2)">${escapeHtml(p.text || p.message || "")}</div>
        </div>
      `,
      )
      .join("");
    safeSetHtml(crewStatusBody, `${memberHtml}${boardHtml}`);
    startCrewPixelAvatarLoop();
    paintAllCrewPixelAvatarsNow();
  }

  let lastSidebarCollapsed = getState().sidebarCollapsed;

  function syncUI(st) {
    body?.classList.toggle("canvas-open", Boolean(st.canvasOpen));
    if (rightCanvas && st.canvasOpen) {
      rightCanvas.style.setProperty("--canvas-w", `${(st.canvasRatio * 100).toFixed(2)}%`);
    }
    if (st.sidebarCollapsed !== lastSidebarCollapsed) {
      lastSidebarCollapsed = st.sidebarCollapsed;
      if (isNativeWebView() && st.canvasOpen && st.canvasTab === "browser") {
        // Track smooth CSS sidebar transition so native browser stays flush with #browserViewportSlot
        if (sidebarTransitionTimer) window.clearTimeout(sidebarTransitionTimer);
        const startTs = performance.now();
        const pump = () => {
          syncNativeBrowserViewport(false);
          if (performance.now() - startTs < 280) {
            window.requestAnimationFrame(pump);
          } else {
            syncNativeBrowserViewport(true);
          }
        };
        window.requestAnimationFrame(pump);
        sidebarTransitionTimer = window.setTimeout(() => syncNativeBrowserViewport(true), 300);
      }
    }

    const artifactsCount = (st.artifactsByThread[st.activeThreadId] || []).length;
    const diffFileCount = groupSessionDiffs(st.diffsByThread[st.activeThreadId] || []).length;
    const previewCount = (st.previewTabs || []).length;

    canvasTabsEl?.querySelectorAll("[data-canvas-tab]").forEach((btn) => {
      const tab = btn.dataset.canvasTab;
      btn.classList.toggle("active", tab === st.canvasTab);
      const badge = btn.querySelector(".canvas-tab-count");
      if (badge) {
        const count =
          tab === "preview"
            ? previewCount
            : tab === "artifact"
              ? artifactsCount
              : tab === "diff"
                ? diffFileCount
                : 0;
        badge.textContent = count > 0 ? String(count) : "";
        badge.hidden = count === 0;
      }
    });

    document.querySelectorAll(".canvas-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.dataset.pane === st.canvasTab);
    });

    if (st.canvasOpen) {
      if (st.canvasTab === "browser") renderBrowserPane(st);
      if (st.canvasTab === "preview") renderPreviewPane(st);
      if (st.canvasTab === "artifact") renderArtifactPane(st);
      if (st.canvasTab === "diff") renderDiffPane(st);
      if (st.canvasTab === "memory") renderVaultPane(st);
      if (st.canvasTab === "crew") renderCrewPane(st);
    }

    if (isNativeWebView()) {
      if (!st.canvasOpen || st.canvasTab !== "browser") {
        notifyBrowserViewport(null, false);
      } else {
        scheduleNativeBrowserViewportSync(false);
      }
    }
  }

  return {
    openCanvas,
    openFilePreview,
    openDiffView,
    closeCanvas,
    toggleCanvas,
    refreshMemoryAndVault,
    refreshBrowser,
    refreshCrew,
    syncUI,
  };
}
