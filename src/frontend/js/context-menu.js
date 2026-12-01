// AllUse v1.0.7 — Concise Custom Context Menu (Antigravity-style minimal matte popover)
// Follows modern-web-guidance `context-menu` & `menu`: cursor-anchored invisible anchor +
// popover="auto" + nested focusgroup="menu nomemory" + CSS Anchor Positioning with JS fallback.

import { api, notifyOverlayCutout } from "./api.js";
import { emitToast, getState, setState } from "./store.js";

const SUPPORTS_FOCUSGROUP =
  typeof HTMLElement !== "undefined" && "focusGroup" in HTMLElement.prototype;
const SUPPORTS_ANCHOR =
  typeof CSS !== "undefined" &&
  CSS.supports?.("position-area: block-end") &&
  typeof ToggleEvent !== "undefined" &&
  "source" in ToggleEvent.prototype;

async function copyToClipboard(text) {
  const value = String(text ?? "");
  if (!value) return false;
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.style.cssText = "position:fixed;left:-9999px;top:-9999px;opacity:0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}

async function readFromClipboard() {
  try {
    return await navigator.clipboard.readText();
  } catch {
    return null;
  }
}

function isEditableInput(el) {
  if (!el) return false;
  if (el.tagName === "TEXTAREA") return !el.disabled && !el.readOnly;
  if (el.tagName === "INPUT") {
    const type = (el.type || "text").toLowerCase();
    return (
      ["text", "search", "url", "email", "password", "tel", "number"].includes(type) &&
      !el.disabled &&
      !el.readOnly
    );
  }
  return Boolean(el.isContentEditable);
}

function replaceInputSelection(el, replacement) {
  el.focus();
  const start = typeof el.selectionStart === "number" ? el.selectionStart : el.value.length;
  const end = typeof el.selectionEnd === "number" ? el.selectionEnd : el.value.length;
  const before = el.value.slice(0, start);
  const after = el.value.slice(end);
  el.value = `${before}${replacement}${after}`;
  const cursor = start + replacement.length;
  try {
    el.setSelectionRange(cursor, cursor);
  } catch {}
  el.dispatchEvent(new Event("input", { bubbles: true }));
}

function positionAtPointFallback(popover, clientX, clientY) {
  popover.style.left = "0px";
  popover.style.top = "0px";
  const rect = popover.getBoundingClientRect();
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const pad = 8;
  const w = rect.width || 184;
  const h = rect.height || 160;
  const left = clientX + w + pad <= vw ? clientX : Math.max(pad, clientX - w);
  const top = clientY + h + pad <= vh ? clientY : Math.max(pad, clientY - h);
  popover.style.left = `${Math.round(Math.min(Math.max(pad, left), vw - w - pad))}px`;
  popover.style.top = `${Math.round(Math.min(Math.max(pad, top), vh - h - pad))}px`;
}

export function initContextMenu({
  onRenameThread,
  onDuplicateThread,
  onDeleteThread,
  onNewThread,
  onClearThread,
  onOpenSettings,
  onRewindMessage,
  onOpenArtifact,
  onRefreshBrowserTab,
  onCloseBrowserTab,
  onCloseCanvas,
} = {}) {
  // Invisible cursor anchor directly before the popover (per `context-menu` guide)
  const anchor = document.createElement("span");
  anchor.className = "au-ctx-anchor";
  anchor.setAttribute("aria-hidden", "true");

  const popover = document.createElement("div");
  popover.id = "alluseContextMenu";
  popover.className = "au-ctx-popover";
  popover.setAttribute("popover", "auto");

  const menuEl = document.createElement("div");
  menuEl.className = "au-ctx-menu";
  menuEl.setAttribute("focusgroup", "menu nomemory");
  menuEl.setAttribute("aria-label", "컨텍스트 메뉴");
  if (!SUPPORTS_FOCUSGROUP) {
    menuEl.setAttribute("role", "menu");
  }
  popover.appendChild(menuEl);
  document.body.append(anchor, popover);

  let lastPoint = { x: 0, y: 0 };
  let returnFocusEl = null;

  const isOpen = () => {
    try {
      return popover.matches(":popover-open");
    } catch {
      return popover.classList.contains("is-open");
    }
  };

  function restoreOverlayAfterClose() {
    const openDialog = document.querySelector("dialog[open]");
    if (openDialog) {
      notifyOverlayCutout(openDialog, { fullscreen: true });
    } else {
      notifyOverlayCutout(null);
    }
  }

  function closeMenu({ restoreFocus = false } = {}) {
    try {
      if (typeof popover.hidePopover === "function" && isOpen()) {
        popover.hidePopover();
      } else {
        popover.classList.remove("is-open");
        restoreOverlayAfterClose();
      }
    } catch {
      popover.classList.remove("is-open");
      restoreOverlayAfterClose();
    }
    menuEl.innerHTML = "";
    if (restoreFocus && returnFocusEl && typeof returnFocusEl.focus === "function") {
      try {
        returnFocusEl.focus({ preventScroll: true });
      } catch {}
    }
    returnFocusEl = null;
  }

  function getEnabledItems() {
    return Array.from(menuEl.querySelectorAll("button.au-ctx-item:not(:disabled)"));
  }

  popover.addEventListener("toggle", (e) => {
    if (e.newState === "open") {
      if (!SUPPORTS_ANCHOR) {
        positionAtPointFallback(popover, lastPoint.x, lastPoint.y);
      }
      notifyOverlayCutout(popover);
      const first = getEnabledItems()[0];
      first?.focus({ preventScroll: true });
    } else {
      menuEl.innerHTML = "";
      restoreOverlayAfterClose();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && isOpen()) {
      e.preventDefault();
      closeMenu({ restoreFocus: true });
    }
  });

  menuEl.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      closeMenu({ restoreFocus: true });
      return;
    }
    if (e.key === "Tab") {
      closeMenu();
      return;
    }
    if (!SUPPORTS_FOCUSGROUP && ["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) {
      const items = getEnabledItems();
      if (!items.length) return;
      const idx = items.indexOf(document.activeElement);
      let next = 0;
      if (e.key === "Home") next = 0;
      else if (e.key === "End") next = items.length - 1;
      else if (e.key === "ArrowDown") next = idx < 0 ? 0 : (idx + 1) % items.length;
      else if (e.key === "ArrowUp") next = idx <= 0 ? items.length - 1 : idx - 1;
      e.preventDefault();
      e.stopImmediatePropagation();
      items[next]?.focus({ preventScroll: true });
    }
  });

  function renderEntries(entries) {
    menuEl.innerHTML = "";
    for (const entry of entries) {
      if (entry === "sep") {
        const hr = document.createElement("hr");
        hr.className = "au-ctx-sep";
        menuEl.appendChild(hr);
        continue;
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `au-ctx-item${entry.danger ? " danger" : ""}`;
      if (!SUPPORTS_FOCUSGROUP) {
        btn.setAttribute("role", "menuitem");
      }
      if (entry.disabled) btn.disabled = true;

      const labelSpan = document.createElement("span");
      labelSpan.className = "au-ctx-label";
      labelSpan.textContent = entry.label;
      btn.appendChild(labelSpan);

      if (entry.hint) {
        const hintSpan = document.createElement("span");
        hintSpan.className = "hint";
        hintSpan.setAttribute("aria-hidden", "true");
        hintSpan.textContent = entry.hint;
        btn.appendChild(hintSpan);
      }

      btn.addEventListener("pointermove", () => {
        if (!btn.disabled && document.activeElement !== btn) {
          btn.focus({ preventScroll: true });
        }
      });

      btn.addEventListener("click", async () => {
        if (btn.disabled) return;
        closeMenu();
        try {
          await entry.action?.();
        } catch (err) {
          emitToast(`실행 실패: ${err?.message || "오류"}`, "err");
        }
      });

      menuEl.appendChild(btn);
    }
  }

  function buildContextEntries(target) {
    if (!target || !(target instanceof Element)) return [];

    // 1. Editable text input / textarea (Composer, Search, URL bar, Memory editor, Settings)
    const editable = target.closest('textarea, input:not([type="checkbox"]):not([type="radio"]):not([type="file"]):not([type="button"]):not([type="submit"])');
    if (editable && isEditableInput(editable)) {
      const isPassword = editable.tagName === "INPUT" && editable.type === "password";
      const start = typeof editable.selectionStart === "number" ? editable.selectionStart : 0;
      const end = typeof editable.selectionEnd === "number" ? editable.selectionEnd : 0;
      const hasSel = end > start;
      const selText = hasSel ? editable.value.slice(start, end) : "";
      const hasVal = Boolean(editable.value);

      return [
        {
          label: "잘라내기",
          hint: "Ctrl+X",
          disabled: !hasSel || isPassword,
          action: async () => {
            if (await copyToClipboard(selText)) {
              replaceInputSelection(editable, "");
            }
          },
        },
        {
          label: "복사",
          hint: "Ctrl+C",
          disabled: !hasSel || isPassword,
          action: async () => {
            await copyToClipboard(selText);
          },
        },
        {
          label: "붙여넣기",
          hint: "Ctrl+V",
          action: async () => {
            const clip = await readFromClipboard();
            if (clip === null) {
              emitToast("클립보드 권한이 필요해 Ctrl+V를 사용해 주세요.", "info");
              editable.focus();
              return;
            }
            replaceInputSelection(editable, clip);
          },
        },
        "sep",
        {
          label: "모두 선택",
          hint: "Ctrl+A",
          disabled: !hasVal,
          action: () => {
            editable.focus();
            editable.select?.();
          },
        },
        {
          label: "삭제",
          danger: true,
          disabled: !hasSel,
          action: () => replaceInputSelection(editable, ""),
        },
      ];
    }

    // 2. Sidebar Thread Item (mirrors Antigravity concise thread menu)
    const threadRow = target.closest(".thread-item[data-thread-id]");
    if (threadRow) {
      const tid = threadRow.dataset.threadId;
      const thread = getState().threads.find((t) => t.id === tid);
      if (thread) {
        return [
          {
            label: "이름 변경",
            action: () => onRenameThread?.(thread),
          },
          {
            label: "대화 복제",
            action: () => onDuplicateThread?.(thread),
          },
          "sep",
          {
            label: "제목 복사",
            action: async () => {
              if (await copyToClipboard(thread.title || "새 대화")) {
                emitToast("대화 제목을 복사했습니다.", "ok");
              }
            },
          },
          "sep",
          {
            label: "삭제",
            danger: true,
            action: () => onDeleteThread?.(thread),
          },
        ];
      }
    }

    // 3. Embedded Browser Tab Chip
    const browserTab = target.closest(".browser-tab-chip[data-tab-id]");
    if (browserTab) {
      const tabId = browserTab.dataset.tabId;
      const tab = (getState().browser?.tabs || []).find((t) => t.id === tabId);
      return [
        {
          label: "새로고침",
          action: () => onRefreshBrowserTab?.(tabId),
        },
        {
          label: "URL 복사",
          disabled: !tab?.url,
          action: async () => {
            if (tab?.url && (await copyToClipboard(tab.url))) {
              emitToast("주소를 복사했습니다.", "ok");
            }
          },
        },
        "sep",
        {
          label: "탭 닫기",
          danger: true,
          action: () => onCloseBrowserTab?.(tabId),
        },
      ];
    }

    // 4. Artifact Card
    const artifactCard = target.closest(".artifact-inline-card[data-artifact-id]");
    if (artifactCard) {
      const aid = artifactCard.dataset.artifactId;
      const st = getState();
      const art = (st.artifactsByThread[st.activeThreadId] || []).find((a) => a.id === aid);
      return [
        {
          label: "캔버스에서 열기",
          action: () => onOpenArtifact?.(aid),
        },
        {
          label: "내용 복사",
          disabled: !art?.content,
          action: async () => {
            if (art?.content && (await copyToClipboard(art.content))) {
              emitToast("아티팩트 내용을 복사했습니다.", "ok");
            }
          },
        },
      ];
    }

    // 5. Diff File Card
    const diffCard = target.closest("[data-file-group]");
    if (diffCard) {
      const filePath = diffCard.dataset.fileGroup || "";
      const diffText = diffCard.querySelector("pre, .diff-code")?.textContent || "";
      return [
        {
          label: "파일 경로 복사",
          disabled: !filePath,
          action: async () => {
            if (await copyToClipboard(filePath)) emitToast("파일 경로를 복사했습니다.", "ok");
          },
        },
        {
          label: "Diff 복사",
          disabled: !diffText,
          action: async () => {
            if (await copyToClipboard(diffText)) emitToast("Diff를 복사했습니다.", "ok");
          },
        },
      ];
    }

    // 6. Code Block inside Chat
    const codeBlock = target.closest("pre");
    if (codeBlock && target.closest(".chat-stage")) {
      const sel = String(window.getSelection?.() || "").trim();
      const codeText = codeBlock.querySelector("code")?.textContent || codeBlock.textContent || "";
      const items = [
        {
          label: "코드 복사",
          action: async () => {
            if (await copyToClipboard(codeText)) emitToast("코드를 복사했습니다.", "ok");
          },
        },
      ];
      if (sel) {
        items.push({
          label: "선택 텍스트 복사",
          hint: "Ctrl+C",
          action: async () => {
            if (await copyToClipboard(sel)) emitToast("복사했습니다.", "ok");
          },
        });
      }
      return items;
    }

    // 7. Chat Message Turn (User / Assistant)
    const msgTurn = target.closest(".msg-turn");
    if (msgTurn) {
      const msgId = msgTurn.dataset.msgId || "";
      const hasRealId = Boolean(msgId && !msgId.startsWith("idx-"));
      const sel = String(window.getSelection?.() || "").trim();
      const st = getState();
      const msgObj = (st.messagesByThread[st.activeThreadId] || []).find((m) => m.id === msgId);
      const copyTarget =
        sel ||
        msgObj?.content ||
        msgTurn.querySelector(".user-bubble, .md-body")?.textContent?.trim() ||
        "";

      const items = [
        {
          label: sel ? "선택 텍스트 복사" : "메시지 복사",
          hint: "Ctrl+C",
          disabled: !copyTarget,
          action: async () => {
            if (await copyToClipboard(copyTarget)) emitToast("복사했습니다.", "ok");
          },
        },
      ];

      if (hasRealId) {
        items.push({
          label: "북마크",
          action: async () => {
            await api.bookmarkMessage(msgId);
            emitToast("북마크에 저장했습니다.", "ok");
          },
        });
        items.push("sep");
        items.push({
          label: "이 시점으로 되돌리기",
          danger: true,
          action: () => onRewindMessage?.(msgId),
        });
      }
      return items;
    }

    // 8. Any Selected Text Elsewhere
    const selectedText = String(window.getSelection?.() || "").trim();
    if (selectedText) {
      return [
        {
          label: "복사",
          hint: "Ctrl+C",
          action: async () => {
            if (await copyToClipboard(selectedText)) emitToast("복사했습니다.", "ok");
          },
        },
      ];
    }

    // 8.5. Right Split Canvas (File/Media Preview, Artifact, Diff, Memory, Crew)
    if (target.closest("#rightCanvas")) {
      const st = getState();
      const activePreview = (st.previewTabs || []).find((t) => t.path === st.activePreviewPath);
      const items = [];
      if (st.canvasTab === "preview" && activePreview) {
        if (activePreview.content) {
          items.push({
            label: "파일 내용 복사",
            action: async () => {
              if (await copyToClipboard(activePreview.content)) {
                emitToast("파일 내용을 복사했습니다.", "ok");
              }
            },
          });
        }
        if (activePreview.path) {
          items.push({
            label: "파일 경로 복사",
            action: async () => {
              if (await copyToClipboard(activePreview.path)) {
                emitToast("파일 경로를 복사했습니다.", "ok");
              }
            },
          });
        }
      }
      if (items.length) items.push("sep");
      items.push({
        label: "캔버스 닫기",
        hint: "Ctrl+\\",
        action: () => onCloseCanvas?.(),
      });
      return items;
    }

    // 9. Chat Canvas Empty Background
    if (target.closest(".chat-stage")) {
      return [
        {
          label: "새 대화",
          hint: "Ctrl+N",
          action: () => onNewThread?.(),
        },
        {
          label: "설정",
          action: () => onOpenSettings?.(),
        },
        "sep",
        {
          label: "대화 비우기",
          danger: true,
          action: () => onClearThread?.(),
        },
      ];
    }

    return [];
  }

  function openAt(x, y, entries, sourceEl) {
    if (!entries.length) return;
    returnFocusEl = sourceEl || document.activeElement;
    lastPoint = { x, y };
    renderEntries(entries);

    if (SUPPORTS_ANCHOR) {
      anchor.style.left = `${x}px`;
      anchor.style.top = `${y}px`;
    }

    if (isOpen()) {
      try {
        popover.hidePopover?.();
      } catch {}
    }

    try {
      if (typeof popover.showPopover === "function") {
        try {
          popover.showPopover({ source: anchor });
        } catch {
          popover.showPopover();
          if (!SUPPORTS_ANCHOR) positionAtPointFallback(popover, x, y);
        }
      } else {
        popover.classList.add("is-open");
        positionAtPointFallback(popover, x, y);
        notifyOverlayCutout(popover);
        getEnabledItems()[0]?.focus({ preventScroll: true });
      }
    } catch {
      popover.classList.add("is-open");
      positionAtPointFallback(popover, x, y);
    }
  }

  document.addEventListener("contextmenu", (e) => {
    // Allow Shift+RightClick to escape to native DevTools menu when debugging
    if (e.shiftKey) return;
    // Never hijack right-click inside our own context menu or custom dropdowns
    if (e.target?.closest?.(".au-ctx-popover, .au-dd-popover")) {
      e.preventDefault();
      return;
    }
    const entries = buildContextEntries(e.target);
    e.preventDefault();
    if (!entries.length) {
      closeMenu();
      return;
    }
    openAt(e.clientX, e.clientY, entries, e.target);
  });

  window.addEventListener("blur", () => closeMenu());
  window.addEventListener("resize", () => closeMenu());
  document.addEventListener(
    "scroll",
    () => {
      if (isOpen()) closeMenu();
    },
    true,
  );

  return {
    close: closeMenu,
    openAt,
  };
}
