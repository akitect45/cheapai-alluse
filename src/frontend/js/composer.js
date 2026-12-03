// AllUse v1.0.7 — IME-Safe Composer, Slash & @ Popovers, Steer/Queue, Prompt Stash & 2xESC Abort

import { api } from "./api.js";
import { createDropdown } from "./dropdown.js";
import { emitToast, getState, setState } from "./store.js";

const EFFORT_META = {
  none: { label: "추론 끔", trigger: "추론 끔", sub: "추론 없이 즉시 응답" },
  minimal: { label: "추론 최소", trigger: "추론 최소", sub: "가장 빠른 가벼운 추론" },
  low: { label: "추론 낮음", trigger: "추론 낮음", sub: "빠른 응답 · 가벼운 사고" },
  medium: { label: "추론 보통", trigger: "추론 보통", sub: "속도와 깊이의 균형" },
  high: { label: "추론 높음", trigger: "추론 높음", sub: "복잡한 코딩·분석 권장" },
  xhigh: { label: "추론 매우 높음", trigger: "매우 높음", sub: "최대 심층 추론" },
  max: { label: "추론 최대", trigger: "추론 최대", sub: "최고 정밀 추론" },
};

const PROVIDER_DISPLAY_MAP = {
  openai: "OpenAI",
  "openai-oauth": "OpenAI",
  anthropic: "Anthropic",
  "claude-oauth": "Anthropic",
  claude: "Anthropic",
  google: "Google",
  gemini: "Google",
  alibaba: "Alibaba",
  qwen: "Alibaba",
  moonshot: "Moonshot",
  kimi: "Moonshot",
  xai: "xAI",
  grok: "xAI",
  deepseek: "DeepSeek",
  meta: "Meta",
  mistral: "Mistral",
  cheapai: "CheapAI",
  "openai-oauth": "OpenAI OAuth",
  "claude-oauth": "Claude OAuth",
  alluse: "AllUse",
  zhipu: "Zhipu",
  glm: "Zhipu",
  minimax: "MiniMax",
};

function formatProviderName(raw) {
  const key = String(raw || "").trim().toLowerCase();
  if (!key || key === "custom" || key === "default") return "";
  if (PROVIDER_DISPLAY_MAP[key]) return PROVIDER_DISPLAY_MAP[key];
  return key.charAt(0).toUpperCase() + key.slice(1);
}

function inferProviderFromModelId(id) {
  const lower = String(id || "").toLowerCase();
  if (/^(gpt-|o1|o3|o4|chatgpt|codex)/.test(lower)) return "OpenAI";
  if (/^claude/.test(lower)) return "Anthropic";
  if (/^(gemini|imagen|veo)/.test(lower)) return "Google";
  if (/^qwen/.test(lower)) return "Alibaba";
  if (/^kimi/.test(lower)) return "Moonshot";
  if (/^grok/.test(lower)) return "xAI";
  if (/^deepseek/.test(lower)) return "DeepSeek";
  if (/^llama/.test(lower)) return "Meta";
  if (/^mistral/.test(lower)) return "Mistral";
  if (/^glm/.test(lower)) return "Zhipu";
  if (/^openai-oauth\//.test(lower)) return "OpenAI OAuth";
  if (/^claude-oauth\//.test(lower)) return "Claude OAuth";
  return "";
}

export function formatModelDisplay(modelObj) {
  const id = String(modelObj?.id || "").trim();
  let rawName = String(modelObj?.name || modelObj?.label || id).trim();
  let extractedVendor = "";

  // Strip any legacy "(OPENAI · PRO · $8/$40)" or "(Custom)" / "(OpenAI OAuth)" parenthetical suffix
  const parenMatch = rawName.match(/\s+\(([^)]+)\)\s*$/);
  if (parenMatch) {
    const inner = parenMatch[1];
    if (inner.includes("$") || inner.includes("·") || /oauth|custom/i.test(inner)) {
      const firstToken = inner.split("·")[0].replace(/\boauth\b/i, "").trim();
      if (firstToken && !firstToken.startsWith("$") && !/^pro$/i.test(firstToken)) {
        extractedVendor = firstToken;
      }
      rawName = rawName.slice(0, parenMatch.index).trim();
    }
  }
  // Remove any remaining inline dollar price fragments just in case
  rawName = rawName.replace(/\s*·?\s*\$\d+(?:\.\d+)?(?:\/\$\d+(?:\.\d+)?)?(?:\/img)?/gi, "").trim() || id;

  const kicker =
    formatProviderName(modelObj?.owned_by || modelObj?.ownedBy) ||
    formatProviderName(extractedVendor) ||
    formatProviderName(modelObj?.provider) ||
    inferProviderFromModelId(id) ||
    "Model";

  return {
    kicker,
    label: rawName,
    triggerLabel: rawName,
  };
}

const MODE_OPTIONS = [
  { value: "auto", label: "Auto", triggerLabel: "Auto", sub: "단일 자율 에이전트 실행" },
  { value: "crew", label: "Crew", triggerLabel: "Crew", sub: "다중 에이전트 팀 협업 실행" },
];

export function resolveModelEfforts(modelObj) {
  if (!modelObj) {
    return { reasoning: true, locked: false, defaultEffort: "high", efforts: ["low", "medium", "high"] };
  }
  const rawList = Array.isArray(modelObj.variants)
    ? modelObj.variants
    : Array.isArray(modelObj.reasoning_efforts)
      ? modelObj.reasoning_efforts
      : null;
  if (modelObj.reasoning === false || (rawList && rawList.length === 0)) {
    return { reasoning: false, locked: true, defaultEffort: "none", efforts: [] };
  }
  const efforts = rawList && rawList.length ? rawList : ["low", "medium", "high"];
  const defaultEffort =
    modelObj.default_effort && efforts.includes(modelObj.default_effort)
      ? modelObj.default_effort
      : efforts.includes("high")
        ? "high"
        : efforts[0];
  return {
    reasoning: true,
    locked: Boolean(modelObj.effort_locked) && efforts.length === 1,
    defaultEffort,
    efforts,
  };
}

export function buildEffortOptions(efforts, locked = false) {
  return (efforts || []).map((val) => {
    const m = EFFORT_META[val] || { label: `추론 ${val}`, trigger: `추론 ${val}`, sub: "" };
    return {
      value: val,
      label: m.label,
      triggerLabel: locked ? `${m.trigger} · 고정` : m.trigger,
      sub: locked ? "서버 모델 라우트에서 고정된 추론 등급" : m.sub,
      badge: locked ? "고정" : "",
    };
  });
}

export const SLASH_COMMANDS = [
  { cmd: "/yolo", desc: "Yolo 모드 — 모든 도구·명령 승인 없이 즉시 실행" },
  { cmd: "/auto", desc: "Auto 모드 — 일반 작업 자동 실행, 파괴적 명령만 승인" },
  { cmd: "/plan", desc: "Plan 모드 — 읽기·분석·계획만 허용" },
  { cmd: "/goal", desc: "완료 조건까지 자율 반복·검증하는 목표 실행 시작" },
  { cmd: "/compact", desc: "현재 대화 컨텍스트를 핵심 요약으로 압축" },
  { cmd: "/memorize", desc: "중요 사실·선호를 장기 메모리(MEMORY.md)에 저장" },
  { cmd: "/browser", desc: "우측 내장 브라우저 분할 캔버스 열기" },
  { cmd: "/review", desc: "현재 변경된 Diff와 코드 품질·보안 검토" },
  { cmd: "/clear", desc: "현재 스레드 메시지 초기화" },
  { cmd: "/settings", desc: "모델 · 테마 · 권한 설정 창 열기" },
];

const MENTION_ITEMS = [
  { cmd: "@memory", desc: "장기 메모리(MEMORY.md) 참조 포함" },
  { cmd: "@browser", desc: "현재 열린 내장 브라우저 탭 상태 참조" },
  { cmd: "@diff", desc: "이번 세션에서 수정된 Unified Diff 참조" },
  { cmd: "@vault", desc: "로컬 DPAPI 금고 항목 이름 검색(비밀번호 미전송)" },
];

export function initComposer({
  onSend,
  onSteer,
  onInterruptSend,
  onQueueNext,
  onPromoteQueued,
  onCancelQueued,
  onStop,
  onSlashAction,
  onOpenSettings,
}) {
  const textarea = document.getElementById("composerInput");
  const sendBtn = document.getElementById("sendBtn");
  const popover = document.getElementById("composerPopover");
  const attStrip = document.getElementById("composerAttachments");
  const attInput = document.getElementById("fileAttachInput");
  const attachBtn = document.getElementById("attachBtn");
  const modelSelectHost = document.getElementById("modelSelectHost");
  const effortSelectHost = document.getElementById("effortSelectHost");
  const modeSelectHost = document.getElementById("modeSelectHost");
  const steerBanner = document.getElementById("steerBanner");
  const steerNowBtn = document.getElementById("steerNowBtn");
  const interruptSendBtn = document.getElementById("interruptSendBtn");
  const queueNextBtn = document.getElementById("queueNextBtn");
  const queueBar = document.getElementById("queueBar");
  const stashBar = document.getElementById("stashBar");
  const escHint = document.getElementById("escAbortHint");
  const ctxMeterBtn = document.getElementById("ctxMeter");
  const ctxRingCircle = document.getElementById("ctxRingProgress");
  const ctxMeterPct = document.getElementById("ctxMeterPct");

  ctxMeterBtn?.addEventListener("click", () => {
    const label = ctxMeterBtn.dataset.ctxSummary || "컨텍스트 0 / 128k tok";
    emitToast(`${label} · /compact 로 대화를 압축할 수 있습니다.`, "info", 3400);
  });

  let isComposing = false;
  let popoverItems = [];
  let popoverIndex = 0;
  let popoverTrigger = null; // "/" | "@"
  let escArmedUntil = 0;
  let escTimer = null;
  let lastStashVal = null;
  let lastAttSig = "";
  let lastQueueSig = "";
  let lastModelsRef = null;
  let lastModelId = "";
  let lastEffortSig = "";

  function resizeTextareaFallback() {
    if (!textarea) return;
    if (CSS.supports?.("field-sizing: content")) return;
    textarea.style.height = "auto";
    textarea.style.height = `${Math.min(textarea.scrollHeight, 200)}px`;
  }

  function closePopover() {
    popoverItems = [];
    popoverIndex = 0;
    popoverTrigger = null;
    popover?.classList.remove("open");
    if (popover) popover.innerHTML = "";
  }

  function renderPopover() {
    if (!popover || !popoverItems.length) {
      closePopover();
      return;
    }
    popover.innerHTML = "";
    popoverItems.forEach((item, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `pop-item${idx === popoverIndex ? " selected" : ""}`;
      btn.innerHTML = `
        <span class="pop-item-cmd">${item.cmd}</span>
        <span class="pop-item-desc">${item.desc}</span>
      `;
      btn.addEventListener("mousedown", (e) => {
        e.preventDefault();
        applyPopoverItem(item);
      });
      popover.appendChild(btn);
    });
    popover.classList.add("open");
  }

  function applyPopoverItem(item) {
    if (!textarea) return;
    if (popoverTrigger === "/") {
      if (["/browser", "/settings", "/clear", "/yolo", "/auto", "/plan"].includes(item.cmd)) {
        textarea.value = "";
        closePopover();
        resizeTextareaFallback();
        syncUI(getState());
        if (item.cmd === "/settings") {
          onOpenSettings?.();
        } else {
          onSlashAction?.(item.cmd);
        }
        return;
      }
      textarea.value = `${item.cmd} `;
    } else if (popoverTrigger === "@") {
      textarea.value = textarea.value.replace(/@[^\s]*$/, `${item.cmd} `);
    }
    closePopover();
    resizeTextareaFallback();
    syncUI(getState());
    textarea.focus();
  }

  function updatePopoverFromInput() {
    const val = textarea?.value || "";
    if (val.startsWith("/") && !val.includes(" ")) {
      const q = val.toLowerCase();
      popoverTrigger = "/";
      popoverItems = SLASH_COMMANDS.filter((c) => c.cmd.startsWith(q));
      popoverIndex = 0;
      renderPopover();
      return;
    }
    const atMatch = val.match(/(?:^|\s)(@[^\s]*)$/);
    if (atMatch) {
      const q = atMatch[1].toLowerCase();
      popoverTrigger = "@";
      popoverItems = MENTION_ITEMS.filter((m) => m.cmd.startsWith(q));
      popoverIndex = 0;
      renderPopover();
      return;
    }
    closePopover();
  }

  function isActiveThreadStreaming() {
    const st = getState();
    return Boolean(st.streamingByThread[st.activeThreadId]?.active);
  }

  function hasDraftText() {
    return Boolean((textarea?.value || "").trim());
  }

  function hasComposerInput(st = getState()) {
    return hasDraftText() || Boolean(st.attachments?.length);
  }

  async function submitPrompt({
    forceQueue = false,
    forceSteer = false,
    forceInterruptSend = false,
    fromBanner = false,
  } = {}) {
    const raw = (textarea?.value || "").trim();
    const st = getState();
    if (!raw && !st.attachments.length) {
      if (fromBanner) {
        textarea?.focus();
        emitToast("먼저 보낼 메시지를 입력해 주세요.", "info", 2400);
      }
      return;
    }
    if (forceSteer && !raw) {
      if (fromBanner) {
        textarea?.focus();
        emitToast("바로 보내기는 텍스트 메시지를 입력해 주세요.", "info", 2400);
      }
      return;
    }

    if (raw === "/settings") {
      textarea.value = "";
      closePopover();
      resizeTextareaFallback();
      syncUI(getState());
      onOpenSettings?.();
      return;
    }
    if (["/browser", "/clear", "/yolo", "/auto", "/plan"].includes(raw)) {
      textarea.value = "";
      closePopover();
      resizeTextareaFallback();
      syncUI(getState());
      onSlashAction?.(raw);
      return;
    }

    const streaming = isActiveThreadStreaming();
    textarea.value = "";
    closePopover();
    resizeTextareaFallback();
    syncUI(getState());

    if (streaming && forceInterruptSend) {
      await onInterruptSend?.(raw);
      return;
    }
    if (streaming && forceQueue) {
      await (onQueueNext ? onQueueNext(raw) : onSend?.(raw));
      return;
    }
    if (streaming && forceSteer) {
      await onSteer?.(raw);
      return;
    }
    if (streaming) {
      // Default mid-turn Enter = live steer when text is present; attachments-only queues cleanly
      if (raw) {
        await onSteer?.(raw);
      } else {
        await (onQueueNext ? onQueueNext(raw) : onSend?.(raw));
      }
      return;
    }
    await onSend?.(raw);
  }

  function stashCurrentDraft() {
    const val = (textarea?.value || "").trim();
    if (!val) {
      const prev = getState().stashedPrompt;
      if (prev) {
        textarea.value = prev;
        setState({ stashedPrompt: "" });
        resizeTextareaFallback();
        syncUI(getState());
        emitToast("임시 저장한 프롬프트를 복원했습니다.", "ok");
      }
      return;
    }
    setState({ stashedPrompt: val });
    textarea.value = "";
    resizeTextareaFallback();
    syncUI(getState());
    emitToast("프롬프트를 임시 보관했습니다 (Ctrl+S로 복원).", "ok");
  }

  function handleEscWhileStreaming() {
    const now = Date.now();
    if (now < escArmedUntil) {
      escArmedUntil = 0;
      if (escTimer) clearTimeout(escTimer);
      if (escHint) escHint.hidden = true;
      onStop?.();
      return;
    }
    escArmedUntil = now + 2000;
    if (escHint) escHint.hidden = false;
    if (escTimer) clearTimeout(escTimer);
    escTimer = window.setTimeout(() => {
      escArmedUntil = 0;
      if (escHint) escHint.hidden = true;
    }, 2000);
  }

  textarea?.addEventListener("compositionstart", () => {
    isComposing = true;
  });
  textarea?.addEventListener("compositionend", () => {
    isComposing = false;
    syncUI(getState());
  });

  textarea?.addEventListener("input", () => {
    resizeTextareaFallback();
    updatePopoverFromInput();
    syncUI(getState());
  });

  textarea?.addEventListener("keydown", (e) => {
    // STRICT Korean/CJK IME composition guard — NEVER submit while composing!
    if (isComposing || e.isComposing || e.keyCode === 229) {
      return;
    }

    if (popover?.classList.contains("open") && popoverItems.length) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        popoverIndex = (popoverIndex + 1) % popoverItems.length;
        renderPopover();
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        popoverIndex = (popoverIndex - 1 + popoverItems.length) % popoverItems.length;
        renderPopover();
        return;
      }
      if (e.key === "Enter" || e.key === "Tab") {
        e.preventDefault();
        applyPopoverItem(popoverItems[popoverIndex]);
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        closePopover();
        return;
      }
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
      e.preventDefault();
      stashCurrentDraft();
      return;
    }

    if (e.key === "Escape" && isActiveThreadStreaming()) {
      e.preventDefault();
      handleEscWhileStreaming();
      return;
    }

    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      submitPrompt();
    }
  });

  sendBtn?.addEventListener("click", () => {
    if (isActiveThreadStreaming() && !hasComposerInput()) {
      onStop?.();
    } else {
      submitPrompt();
    }
  });

  steerNowBtn?.addEventListener("click", () => submitPrompt({ forceSteer: true, fromBanner: true }));
  interruptSendBtn?.addEventListener("click", () => submitPrompt({ forceInterruptSend: true, fromBanner: true }));
  queueNextBtn?.addEventListener("click", () => submitPrompt({ forceQueue: true, fromBanner: true }));

  attachBtn?.addEventListener("click", () => attInput?.click());
  attInput?.addEventListener("change", async () => {
    const files = Array.from(attInput.files || []);
    attInput.value = "";
    for (const file of files) {
      await stageLocalFile(file);
    }
    syncUI(getState());
  });

  // Paste image/file support
  textarea?.addEventListener("paste", async (e) => {
    const items = Array.from(e.clipboardData?.files || []);
    if (!items.length) {
      window.setTimeout(() => {
        resizeTextareaFallback();
        syncUI(getState());
      }, 0);
      return;
    }
    for (const file of items) {
      await stageLocalFile(file);
    }
    syncUI(getState());
  });

  async function stageLocalFile(file) {
    try {
      const dataUrl = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ""));
        reader.onerror = () => reject(new Error("파일 읽기 실패"));
        reader.readAsDataURL(file);
      });
      const res = await api.stageAttachment({
        name: file.name,
        mime: file.type || "application/octet-stream",
        size: file.size,
        data_url: dataUrl,
      }).catch(() => ({
        ok: true,
        attachment: { id: `local-${Date.now()}`, name: file.name, mime: file.type, size: file.size },
      }));
      const att = res.attachment || {
        id: res.id || `att-${Date.now()}`,
        name: file.name,
        mime: file.type,
        size: file.size,
      };
      const cur = getState().attachments;
      setState({ attachments: [...cur, att] });
    } catch (err) {
      emitToast(`첨부 실패: ${err.message}`, "err");
    }
  }

  const modelDd = createDropdown(modelSelectHost, {
    id: "composer-model",
    ariaLabel: "모델 선택",
    variant: "pill",
    placement: "top",
    placeholder: "AllUse Pro",
    onChange: async (model) => {
      const st = getState();
      const targetModel = (st.config.models || []).find((m) => m.id === model);
      const effInfo = resolveModelEfforts(targetModel);
      let nextEffort = st.config.effort;
      if (!effInfo.reasoning) {
        nextEffort = "none";
      } else if (!effInfo.efforts.includes(nextEffort)) {
        nextEffort = effInfo.defaultEffort;
      }
      setState((s) => ({
        ...s,
        config: { ...s.config, model, effort: nextEffort },
      }));
      await api.saveConfig({ model, effort: nextEffort }).catch(() => {});
    },
  });

  const effortDd = createDropdown(effortSelectHost, {
    id: "composer-effort",
    ariaLabel: "추론 강도",
    variant: "pill",
    placement: "top",
    placeholder: "추론 높음",
    onChange: async (effort) => {
      setState((s) => ({ ...s, config: { ...s.config, effort } }));
      await api.saveConfig({ effort }).catch(() => {});
    },
  });

  const modeDd = createDropdown(modeSelectHost, {
    id: "composer-mode",
    ariaLabel: "에이전트 실행 방식",
    variant: "pill",
    placement: "top",
    placeholder: "Auto",
    onChange: (mode) => {
      setState({ mode });
    },
  });
  modeDd?.setOptions(MODE_OPTIONS, "auto");

  function syncUI(st) {
    const streaming = Boolean(st.streamingByThread[st.activeThreadId]?.active);
    const hasText = hasDraftText();
    const hasDraft = hasComposerInput(st);

    if (steerBanner) {
      steerBanner.hidden = !(streaming && hasDraft);
      steerBanner.dataset.hasDraft = hasDraft ? "true" : "false";
    }
    if (steerNowBtn) {
      steerNowBtn.disabled = !hasText;
    }

    if (sendBtn) {
      if (streaming && !hasDraft) {
        sendBtn.classList.add("stop");
        sendBtn.title = "실행 중단 (ESC 2회)";
        sendBtn.setAttribute("aria-label", "실행 중단");
        sendBtn.innerHTML = `<svg class="icon icon-sm" viewBox="0 0 16 16" aria-hidden="true"><rect x="4" y="4" width="8" height="8" rx="1.5" fill="currentColor" stroke="none"/></svg>`;
      } else {
        sendBtn.classList.remove("stop");
        sendBtn.title = streaming ? "바로 보내기 (Enter)" : "전송 (Enter)";
        sendBtn.setAttribute("aria-label", streaming ? "바로 보내기" : "전송");
        sendBtn.innerHTML = `<svg class="icon icon-sm" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 12.5V3.5M4 7.5L8 3.5l4 4"/></svg>`;
      }
    }

    const queuedList = Array.isArray(st.queuedPromptsByThread?.[st.activeThreadId])
      ? st.queuedPromptsByThread[st.activeThreadId]
      : [];
    const queueSig = `${st.activeThreadId}|${queuedList
      .map((q) => `${q.queue_id || ""}:${(q.prompt || q.content || "").length}:${q.attachments?.length || 0}`)
      .join(";")}`;
    if (queueBar && queueSig !== lastQueueSig) {
      lastQueueSig = queueSig;
      if (!queuedList.length) {
        queueBar.hidden = true;
        queueBar.innerHTML = "";
      } else {
        queueBar.hidden = false;
        queueBar.innerHTML = "";

        const head = document.createElement("div");
        head.className = "queue-bar-head";
        const headLabel = document.createElement("span");
        headLabel.textContent = `다음 턴 예약 대기열 (${queuedList.length}건)`;
        head.appendChild(headLabel);
        queueBar.appendChild(head);

        const listEl = document.createElement("div");
        listEl.className = "queue-bar-list";
        queuedList.forEach((item, idx) => {
          const row = document.createElement("div");
          row.className = "queue-item";
          if (item.queue_id) row.dataset.queueId = item.queue_id;

          const main = document.createElement("div");
          main.className = "queue-item-main";

          const tag = document.createElement("span");
          tag.className = "queue-item-tag";
          tag.textContent = queuedList.length > 1 ? `예약 #${idx + 1}` : "예약됨";

          const textEl = document.createElement("span");
          textEl.className = "queue-item-text";
          const rawText = String(item.prompt || item.content || "").trim();
          const attCount = Array.isArray(item.attachments) ? item.attachments.length : 0;
          const displayText = rawText || (attCount ? `첨부파일 ${attCount}개` : "(빈 메시지)");
          textEl.textContent = attCount && rawText ? `${displayText} (첨부 ${attCount})` : displayText;
          textEl.title = rawText || displayText;

          main.append(tag, textEl);

          const actions = document.createElement("span");
          actions.className = "queue-item-actions";

          const runNowBtn = document.createElement("button");
          runNowBtn.type = "button";
          runNowBtn.className = "btn btn-primary btn-compact";
          runNowBtn.textContent = "바로 실행";
          runNowBtn.dataset.queuePromote = item.queue_id || "";
          runNowBtn.addEventListener("click", () => onPromoteQueued?.(item));

          const cancelBtn = document.createElement("button");
          cancelBtn.type = "button";
          cancelBtn.className = "btn btn-ghost btn-compact";
          cancelBtn.textContent = "취소";
          cancelBtn.dataset.queueCancel = item.queue_id || "";
          cancelBtn.addEventListener("click", () => onCancelQueued?.(item));

          actions.append(runNowBtn, cancelBtn);
          row.append(main, actions);
          listEl.appendChild(row);
        });
        queueBar.appendChild(listEl);
      }
    }

    if (stashBar && st.stashedPrompt !== lastStashVal) {
      lastStashVal = st.stashedPrompt;
      if (st.stashedPrompt) {
        stashBar.hidden = false;
        const preview = st.stashedPrompt.slice(0, 56);
        stashBar.innerHTML = "";
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "stash-chip";
        chip.textContent = `임시 보관: ${preview}${st.stashedPrompt.length > 56 ? "…" : ""} (복원)`;
        chip.addEventListener("click", () => {
          textarea.value = st.stashedPrompt;
          setState({ stashedPrompt: "" });
          resizeTextareaFallback();
          syncUI(getState());
          textarea.focus();
        });
        stashBar.appendChild(chip);
      } else {
        stashBar.hidden = true;
        stashBar.innerHTML = "";
      }
    }

    const attSig = st.attachments.map((a) => `${a.id}:${a.name || ""}`).join("|");
    if (attStrip && attSig !== lastAttSig) {
      lastAttSig = attSig;
      attStrip.innerHTML = "";
      for (const att of st.attachments) {
        const pill = document.createElement("span");
        pill.className = "att-pill";
        pill.textContent = att.name || "파일";
        const rm = document.createElement("button");
        rm.type = "button";
        rm.textContent = "×";
        rm.setAttribute("aria-label", "첨부 제거");
        rm.addEventListener("click", () => {
          setState({ attachments: getState().attachments.filter((x) => x.id !== att.id) });
          api.removeAttachment(att.id).catch(() => {});
        });
        pill.appendChild(rm);
        attStrip.appendChild(pill);
      }
    }

    // Sync custom Model & Per-Model Reasoning Effort dropdowns
    const models = st.config.models?.length
      ? st.config.models
      : [
          {
            id: st.config.model || "gpt-6-astra",
            name: "GPT-6 Astra",
            owned_by: "openai",
            reasoning: true,
            variants: ["low", "medium", "high", "xhigh"],
            default_effort: "high",
          },
          {
            id: "gpt-6.1-sol",
            name: "GPT-6.1 Sol",
            owned_by: "openai",
            reasoning: true,
            variants: ["low", "medium", "high", "xhigh"],
            default_effort: "high",
          },
        ];

    const activeModelId = st.config.model || models[0]?.id || "gpt-6-astra";
    const activeModelObj = models.find((m) => m.id === activeModelId) || models[0];

    if (modelDd && (models !== lastModelsRef || activeModelId !== lastModelId)) {
      lastModelsRef = models;
      lastModelId = activeModelId;
      const modelOptions = models.map((m) => {
        const eff = resolveModelEfforts(m);
        const disp = formatModelDisplay(m);
        return {
          value: m.id,
          kicker: disp.kicker,
          label: disp.label,
          triggerLabel: disp.triggerLabel,
          badge: eff.reasoning ? (eff.locked ? eff.defaultEffort : "") : "Fast",
        };
      });
      modelDd.setOptions(modelOptions, activeModelId);
    }

    const effSig = `${activeModelId}:${st.config.effort || ""}:${(activeModelObj?.variants || []).join(",")}:${activeModelObj?.reasoning ? 1 : 0}:${activeModelObj?.effort_locked ? 1 : 0}`;
    if (effortDd && effSig !== lastEffortSig) {
      lastEffortSig = effSig;
      const effInfo = resolveModelEfforts(activeModelObj);
      if (!effInfo.reasoning || !effInfo.efforts.length) {
        effortDd.setOptions([], "none");
        effortDd.setDisabled(true, "추론 미지원");
      } else {
        const opts = buildEffortOptions(effInfo.efforts, effInfo.locked);
        const curEffort = effInfo.efforts.includes(st.config.effort)
          ? st.config.effort
          : effInfo.defaultEffort;
        effortDd.setOptions(opts, curEffort);
        effortDd.setDisabled(effInfo.locked);
      }
    }

    if (modeDd) {
      modeDd.setValue(st.mode || "auto");
    }

    // Update Context Window Ring (prefer live LLM turn usage, fallback to DB context_stats)
    const ctx = st.contextStatsByThread[st.activeThreadId];
    const usage = st.usageByThread[st.activeThreadId];
    const realUsageTokens = usage
      ? Number(usage.context_tokens || usage.input_tokens || 0) + Number(usage.output_tokens || 0)
      : 0;
    const estTokens =
      ctx && (Number(ctx.message_count || 0) > 0 || Number(ctx.total_chars || 0) > 0)
        ? Number(ctx.estimated_tokens || 0)
        : 0;
    const usedTokens = realUsageTokens > 0 ? realUsageTokens : estTokens;
    const maxTokens = Math.max(
      1000,
      Number(activeModelObj?.context_limit || usage?.max_context_tokens || ctx?.max_context_tokens || 128000),
    );
    const rawPct = Math.min(100, Math.max(0, (usedTokens / maxTokens) * 100));
    const displayPct =
      usedTokens <= 0
        ? "0%"
        : rawPct < 1
          ? `${Math.max(0.1, rawPct).toFixed(1)}%`
          : `${Math.round(rawPct)}%`;
    const visualPct = usedTokens <= 0 ? 0 : Math.min(100, Math.max(2.5, rawPct));
    const fmtTok = (n) =>
      n >= 1_000_000
        ? `${(n / 1_000_000).toFixed(n % 1_000_000 === 0 ? 0 : 1)}M`
        : n >= 1000
          ? `${(n / 1000).toFixed(1)}k`
          : String(Math.round(n));
    const summaryText = `컨텍스트 ${fmtTok(usedTokens)} / ${fmtTok(maxTokens)} tok (${displayPct})`;

    if (ctxRingCircle) {
      const circ = 31.4; // 2 * pi * 5
      ctxRingCircle.style.strokeDashoffset = (circ - (circ * visualPct) / 100).toFixed(2);
      ctxRingCircle.style.stroke =
        rawPct >= 88 ? "var(--danger)" : rawPct >= 70 ? "var(--warn)" : "var(--accent)";
    }
    if (ctxMeterPct) {
      ctxMeterPct.textContent = displayPct;
    }
    if (ctxMeterBtn) {
      ctxMeterBtn.classList.toggle("warn", rawPct >= 70 && rawPct < 88);
      ctxMeterBtn.classList.toggle("danger", rawPct >= 88);
      ctxMeterBtn.title = `${summaryText} · 클릭하여 상세 확인`;
      ctxMeterBtn.dataset.ctxSummary = summaryText;
    }
  }

  return {
    syncUI,
    focus: () => textarea?.focus(),
    setPrompt: (text) => {
      if (!textarea) return;
      textarea.value = text;
      resizeTextareaFallback();
      syncUI(getState());
      textarea.focus();
    },
    stashCurrentDraft,
    handleEscWhileStreaming,
  };
}
