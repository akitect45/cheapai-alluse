// AllUse v1.0.7 — Application Bootloader, Streaming Feed & Global Shortcuts

import {
  api,
  connectSse,
  createResyncCoalescer,
  isNativeWebView,
  mergeThreadMessagesFromSnapshot,
  reconcileThreadStreamFromSnapshot,
  withBasePath,
} from "./api.js";
import { initCanvas } from "./canvas.js";
import {
  buildApprovalCard,
  buildArtifactInlineCard,
  buildFollowupBar,
  buildQuestionCard,
  normalizeFollowupList,
  renderPlanStrip,
} from "./cards.js";
import { initComposer } from "./composer.js";
import { initContextMenu } from "./context-menu.js";
import { bindCodeCopyDelegation, bindFileLinkDelegation, escapeHtml, renderMarkdownHtml, safeSetHtml } from "./markdown.js";
import { initDialogs } from "./palette.js";
import {
  emitToast,
  ensureThreadStream,
  getActiveThread,
  getState,
  saveStoredThreadId,
  setState,
  subscribe,
  updateThreadStream,
} from "./store.js";
import {
  createPendingIndicatorEl,
  createThinkingEl,
  createToolTimelineEl,
  formatElapsedCompact,
  parseToolArgs,
} from "./timeline.js";

let planExpanded = false;
let userPinnedToBottom = true;
let renderScheduled = false;
let sseHasConnectedOnce = false;
let lastSidebarSig = "";
let lastHistorySig = "";

function scheduleFeedRender() {
  if (renderScheduled) return;
  renderScheduled = true;
  window.requestAnimationFrame(() => {
    renderScheduled = false;
    renderChatFeed(getState());
  });
}

function isNearBottom(el) {
  if (!el) return true;
  return el.scrollHeight - el.scrollTop - el.clientHeight < 96;
}

function scrollToBottom(force = false) {
  const scroller = document.getElementById("chatScroll");
  if (!scroller) return;
  if (force || userPinnedToBottom) {
    scroller.scrollTop = scroller.scrollHeight;
  }
}

function buildUsageBadgeHtml(usage) {
  if (!usage) return "";
  const promptTok = Number(usage.context_tokens || usage.input_tokens || 0);
  const total = promptTok + Number(usage.output_tokens || 0);
  if (!total) return "";
  const totalLabel = total >= 1000 ? `${(total / 1000).toFixed(1)}k tok` : `${total} tok`;
  const ratio =
    typeof usage.cache_hit_ratio === "number"
      ? usage.cache_hit_ratio
      : promptTok > 0 && usage.cache_read_tokens > 0
        ? usage.cache_read_tokens / promptTok
        : 0;
  const hitPct = Math.round(Math.min(1, Math.max(0, ratio)) * 100);
  const text = hitPct > 0 ? `${totalLabel} · 캐시 ${hitPct}%` : totalLabel;
  return `<span class="usage-badge">${escapeHtml(text)}</span>`;
}

function renderSidebar(st) {
  const shell = document.getElementById("appShell");
  shell?.classList.toggle("sidebar-collapsed", Boolean(st.sidebarCollapsed));

  const railAccBtn = document.getElementById("railAccountBtn");
  const railAccLabel = document.getElementById("railAccountLabel");
  const railAccMeta = document.getElementById("railAccountMeta");
  if (railAccBtn && railAccLabel && railAccMeta) {
    const auth = st.auth || {};
    const oaConnected = Boolean(st.oauthProviders?.openai?.connected || st.oauthProviders?.claude?.connected);
    const signedIn = Boolean(auth.signedIn || st.config.has_api_key || oaConnected);
    railAccBtn.classList.toggle("signed-in", signedIn);
    if (signedIn) {
      railAccLabel.textContent = auth.username || auth.keyName || (oaConnected ? "OAuth 연결됨" : "CheapAI 계정");
      railAccMeta.textContent = "연결됨";
    } else {
      railAccLabel.textContent = "CheapAI · OAuth 연결";
      railAccMeta.textContent = "계정";
    }
  }

  const listEl = document.getElementById("threadList");
  if (!listEl) return;

  const q = (st.threadFilter || "").trim().toLowerCase();
  const sidebarSig = `${q}|${st.activeThreadId}|${st.threads
    .map((t) => `${t.id}:${t.title || ""}:${st.streamingByThread[t.id]?.active ? 1 : 0}`)
    .join(";")}`;
  if (sidebarSig === lastSidebarSig) return;
  lastSidebarSig = sidebarSig;

  const visible = st.threads.filter((t) =>
    !q || String(t.title || "").toLowerCase().includes(q),
  );

  listEl.innerHTML = "";
  if (!visible.length) {
    const empty = document.createElement("div");
    empty.style.cssText = "padding:14px 10px;font-size:12px;color:var(--ink-3)";
    empty.textContent = q ? "검색 결과가 없습니다." : "아직 대화가 없습니다.";
    listEl.appendChild(empty);
    return;
  }

  for (const thread of visible) {
    const isActive = thread.id === st.activeThreadId;
    const isStreaming = Boolean(st.streamingByThread[thread.id]?.active);

    const row = document.createElement("div");
    row.className = `thread-item${isActive ? " active" : ""}${isStreaming ? " streaming" : ""}`;
    row.setAttribute("role", "button");
    row.setAttribute("tabindex", "0");
    row.dataset.threadId = thread.id;

    const title = document.createElement("span");
    title.className = "thread-item-title";
    title.textContent = thread.title || "새 대화";

    const actions = document.createElement("span");
    actions.className = "thread-item-actions";

    const dupBtn = document.createElement("button");
    dupBtn.type = "button";
    dupBtn.className = "thread-mini-btn";
    dupBtn.title = "대화 복제";
    dupBtn.textContent = "⧉";
    dupBtn.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        const res = await api.duplicateThread(thread.id);
        await reloadThreads(res?.thread?.id || res?.id);
        emitToast("대화를 복제했습니다.", "ok");
      } catch {
        emitToast("대화 복제 실패", "err");
      }
    });

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "thread-mini-btn danger";
    delBtn.title = "대화 삭제";
    delBtn.textContent = "×";
    delBtn.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        await api.deleteThread(thread.id);
        const remaining = getState().threads.filter((t) => t.id !== thread.id);
        setState({ threads: remaining });
        if (getState().activeThreadId === thread.id) {
          if (remaining[0]) await selectThread(remaining[0].id);
          else await createNewThread();
        }
        emitToast("대화를 삭제했습니다.", "ok");
      } catch {
        emitToast("대화 삭제 실패", "err");
      }
    });

    actions.append(dupBtn, delBtn);
    if (isStreaming) {
      const liveDot = document.createElement("span");
      liveDot.className = "thread-live-dot";
      liveDot.setAttribute("aria-hidden", "true");
      row.append(liveDot, title, actions);
    } else {
      row.append(title, actions);
    }

    row.addEventListener("click", () => selectThread(thread.id));
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        selectThread(thread.id);
      }
    });

    listEl.appendChild(row);
  }
}

function renderTopbar(st) {
  const titleBtn = document.getElementById("activeThreadTitle");
  const active = getActiveThread();
  if (titleBtn) {
    titleBtn.textContent = active?.title || "새 대화";
  }

  const wsChip = document.getElementById("workspaceChip");
  if (wsChip) {
    const ws = active?.workspace_path || st.config.default_workspace || "";
    if (ws) {
      const parts = ws.replace(/\\/g, "/").split("/").filter(Boolean);
      wsChip.textContent = parts[parts.length - 1] || ws;
      wsChip.title = ws;
      wsChip.hidden = false;
    } else {
      wsChip.hidden = true;
    }
  }

  document.querySelectorAll(".perm-seg-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.mode === st.config.permission_mode);
  });

  const canvasBtn = document.getElementById("toggleCanvasBtn");
  canvasBtn?.classList.toggle("active", Boolean(st.canvasOpen));

  const offlineBanner = document.getElementById("offlineBanner");
  if (offlineBanner) {
    offlineBanner.hidden = st.connected || !sseHasConnectedOnce;
  }

  const winControls = document.getElementById("winControls");
  if (winControls) {
    winControls.hidden = !isNativeWebView();
  }
}

function renderChatFeed(st) {
  const feed = document.getElementById("chatColumn");
  const planHost = document.getElementById("planStripHost");
  if (!feed) return;

  const tid = st.activeThreadId;
  const plan = st.plansByThread[tid];
  renderPlanStrip(planHost, plan, planExpanded, () => {
    planExpanded = !planExpanded;
    renderChatFeed(getState());
  });

  const messages = st.messagesByThread[tid] || [];
  const stream = st.streamingByThread[tid];
  const approvals = st.approvalsByThread[tid] || [];
  const questions = st.questionsByThread[tid] || [];
  const artifacts = st.artifactsByThread[tid] || [];
  const followups = st.followupsByThread[tid] || [];
  const usage = st.usageByThread[tid];

  const hasContent =
    messages.length > 0 ||
    stream?.active ||
    Boolean(stream?.text) ||
    Boolean(stream?.tools?.length) ||
    approvals.length > 0 ||
    questions.length > 0;

  if (!hasContent) {
    lastHistorySig = "";
    const welcome = document.createElement("section");
    welcome.className = "welcome-stage";
    welcome.innerHTML = `
      <div class="welcome-emblem" aria-hidden="true">
        <svg class="icon icon-lg" viewBox="0 0 24 24">
          <circle cx="12" cy="12" r="8.5" stroke-width="1.5"/>
          <circle cx="12" cy="12" r="2.2" fill="currentColor" stroke="none"/>
        </svg>
      </div>
      <h1 class="welcome-heading">무엇을 도와드릴까요?</h1>
    `;
    feed.replaceChildren(welcome);
    return;
  }

  // Persistent two-region feed: finalized history stays untouched at 60fps while live turn streams
  let historyHost = feed.querySelector(":scope > .chat-history-host");
  let liveHost = feed.querySelector(":scope > .chat-live-host");
  if (!historyHost || !liveHost) {
    historyHost = document.createElement("div");
    historyHost.className = "chat-history-host";
    liveHost = document.createElement("div");
    liveHost.className = "chat-live-host";
    feed.replaceChildren(historyHost, liveHost);
    lastHistorySig = "";
  }

  const historySig = `${tid}|${st.resolvedScheme}|${stream?.active ? 1 : 0}|${usage?.context_tokens || usage?.input_tokens || 0}:${usage?.output_tokens || 0}|${messages
    .map((m, idx) => `${m.id || idx}:${m.role}:${(m.content || "").length}:${m.tools?.length || 0}:${m.bookmarked ? 1 : 0}:${isSteerMessage(m) ? 1 : 0}:${m.steer_status || ""}`)
    .join(";")}`;

  if (historySig !== lastHistorySig) {
    lastHistorySig = historySig;
    const historyFrag = document.createDocumentFragment();

    messages.forEach((msg, idx) => {
      const role = msg.role === "user" ? "user" : "assistant";
      const turn = document.createElement("article");
      turn.className = `msg-turn ${role}`;
      turn.dataset.msgId = msg.id || `idx-${idx}`;

      if (role === "user") {
        const steerMsg = isSteerMessage(msg);
        if (steerMsg) {
          turn.dataset.steer = "true";
          const metaRow = document.createElement("div");
          metaRow.className = "user-msg-meta";
          const badge = document.createElement("span");
          const status = msg.steer_status || "";
          badge.className = `steer-msg-badge${status === "queued" ? " is-queued" : status === "applied" ? " is-applied" : ""}`;
          badge.textContent =
            status === "queued"
              ? "방향 전환 · 전달 중"
              : status === "applied"
                ? "방향 전환 · 반영됨"
                : "방향 전환";
          metaRow.appendChild(badge);
          turn.appendChild(metaRow);
        }
        if (Array.isArray(msg.attachments) && msg.attachments.length) {
          const attRow = document.createElement("div");
          attRow.className = "user-attachments";
          for (const a of msg.attachments) {
            const pill = document.createElement("span");
            pill.className = "att-pill";
            pill.textContent = a.name || "첨부";
            attRow.appendChild(pill);
          }
          turn.appendChild(attRow);
        }
        const bubble = document.createElement("div");
        bubble.className = `user-bubble${steerMsg ? " is-steer" : ""}`;
        bubble.textContent = msg.content || "";
        turn.appendChild(bubble);

        const foot = document.createElement("div");
        foot.className = "turn-footer";
        foot.innerHTML = `<span class="turn-actions"></span>`;
        const actWrap = foot.querySelector(".turn-actions");

        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "turn-act-btn";
        copyBtn.textContent = "복사";
        copyBtn.addEventListener("click", () => {
          navigator.clipboard?.writeText(msg.content || "").catch(() => {});
          emitToast("메시지를 복사했습니다.", "ok");
        });

        const rewindBtn = document.createElement("button");
        rewindBtn.type = "button";
        rewindBtn.className = "turn-act-btn";
        rewindBtn.textContent = "여기서 되감기";
        rewindBtn.addEventListener("click", async () => {
          if (!msg.id) return;
          try {
            await api.rewindMessage(tid, msg.id);
            await loadThreadMessages(tid);
            emitToast("선택한 시점으로 되감았습니다.", "ok");
          } catch {
            emitToast("되감기 실패", "err");
          }
        });

        actWrap.append(copyBtn, rewindBtn);
        turn.appendChild(foot);
      } else {
        if (msg.thinking) {
          turn.appendChild(createThinkingEl(msg.thinking, { streaming: false, open: false }));
        }
        if (Array.isArray(msg.tools) && msg.tools.length) {
          turn.appendChild(
            createToolTimelineEl(msg.tools, {
              groupKey: msg.id || `msg-${idx}`,
              streaming: false,
              onOpenFile: (filePath, opts) => canvasApi.openFilePreview(filePath, opts),
              onOpenDiff: (diffInfo) => canvasApi.openDiffView(diffInfo),
            }),
          );
        }

        const prose = document.createElement("div");
        prose.className = "md-prose";
        safeSetHtml(prose, renderMarkdownHtml(msg.content || ""));
        turn.appendChild(prose);

        const isLatestAssistant = idx === messages.length - 1 && !stream?.active;
        const turnUsage = msg.usage || (isLatestAssistant ? usage : null);

        const foot = document.createElement("div");
        foot.className = "turn-footer";
        const actWrap = document.createElement("span");
        actWrap.className = "turn-actions";

        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "turn-act-btn";
        copyBtn.textContent = "복사";
        copyBtn.addEventListener("click", () => {
          navigator.clipboard?.writeText(msg.content || "").catch(() => {});
          emitToast("응답을 복사했습니다.", "ok");
        });

        const bmBtn = document.createElement("button");
        bmBtn.type = "button";
        bmBtn.className = `turn-act-btn${msg.bookmarked ? " bookmarked" : ""}`;
        bmBtn.textContent = msg.bookmarked ? "★ 저장됨" : "☆ 북마크";
        bmBtn.addEventListener("click", async () => {
          if (!msg.id) return;
          await api.bookmarkMessage(msg.id).catch(() => {});
          msg.bookmarked = !msg.bookmarked;
          scheduleFeedRender();
        });

        actWrap.append(copyBtn, bmBtn);
        foot.appendChild(actWrap);

        if (turnUsage) {
          const usageSpan = document.createElement("span");
          usageSpan.innerHTML = buildUsageBadgeHtml(turnUsage);
          foot.appendChild(usageSpan);
        }

        turn.appendChild(foot);
      }

      historyFrag.appendChild(turn);
    });

    historyHost.replaceChildren(historyFrag);
  }

  const frag = document.createDocumentFragment();

  // Live Streaming Turn
  if (stream && (stream.active || stream.thinking || stream.text || stream.tools?.length)) {
    const liveTurn = document.createElement("article");
    liveTurn.className = "msg-turn assistant live-turn";

    const hasActiveThinking = Boolean(stream.active && stream.thinking && !stream.thinkingDone);
    const hasTools = Boolean(stream.tools?.length);
    const hasActiveTopIndicator = Boolean(stream.active && (hasActiveThinking || hasTools));
    const streamStartedAt = Number(stream.startedAt || Date.now());

    if (stream.thinking) {
      liveTurn.appendChild(
        createThinkingEl(stream.thinking, {
          streaming: hasActiveThinking,
          elapsedMs: stream.thinkingElapsedMs || Math.max(0, Date.now() - streamStartedAt),
          startedAt: streamStartedAt,
          open: Boolean(stream.thinkingOpen),
        }),
      );
    }

    if (hasTools) {
      liveTurn.appendChild(
        createToolTimelineEl(stream.tools, {
          groupKey: `live-${tid}-${streamStartedAt}`,
          streaming: Boolean(stream.active),
          startedAt: streamStartedAt,
          elapsedMs: Math.max(0, Date.now() - streamStartedAt),
          onOpenFile: (filePath, opts) => canvasApi.openFilePreview(filePath, opts),
          onOpenDiff: (diffInfo) => canvasApi.openDiffView(diffInfo),
        }),
      );
    }

    if (stream.text) {
      const prose = document.createElement("div");
      prose.className = "md-prose";
      const html = renderMarkdownHtml(stream.text);
      safeSetHtml(prose, html);
      if (stream.active && !hasActiveTopIndicator) {
        const cursor = document.createElement("span");
        cursor.className = "stream-cursor";
        cursor.setAttribute("aria-hidden", "true");
        prose.appendChild(cursor);
      }
      liveTurn.appendChild(prose);
    } else if (stream.active && !hasActiveTopIndicator) {
      liveTurn.appendChild(
        createPendingIndicatorEl({
          startedAt: streamStartedAt,
          elapsedMs: Math.max(0, Date.now() - streamStartedAt),
          lang: st.config?.language || "ko",
        }),
      );
    }

    frag.appendChild(liveTurn);
  }

  // Inline Sandboxed Artifact Preview Card (latest artifact in thread)
  if (artifacts.length) {
    const latestArt = artifacts[artifacts.length - 1];
    frag.appendChild(
      buildArtifactInlineCard(latestArt, (artifactId) => {
        setState({ activeArtifactId: artifactId });
        canvasApi.openCanvas("artifact");
      }),
    );
  }

  // Inline Approval Cards (always pinned near composer for immediate action)
  for (const ap of approvals) {
    frag.appendChild(
      buildApprovalCard(ap, async (id, decision) => {
        try {
          await api.respondApproval(id, decision);
          setState((s) => ({
            ...s,
            approvalsByThread: {
              ...s.approvalsByThread,
              [tid]: (s.approvalsByThread[tid] || []).map((x) =>
                x.id === id ? { ...x, decision } : x,
              ),
            },
          }));
          scheduleFeedRender();
          emitToast(decision === "deny" ? "도구 실행을 거부했습니다." : "도구 실행을 승인했습니다.", "ok");
        } catch (err) {
          emitToast(`승인 응답 실패: ${err.message}`, "err");
        }
      }),
    );
  }

  // Inline Interactive Question & Media Model Picker Cards
  for (const q of questions) {
    frag.appendChild(
      buildQuestionCard(q, async (id, answers, customText, cancelled, rememberDefault = false) => {
        try {
          await api.respondQuestion(id, answers, customText, cancelled, rememberDefault);
          setState((s) => ({
            ...s,
            questionsByThread: {
              ...s.questionsByThread,
              [tid]: (s.questionsByThread[tid] || []).map((x) =>
                (x.id || x.question_id) === id
                  ? {
                      ...x,
                      resolved: true,
                      answers,
                      selected: answers,
                      custom_text: customText,
                      cancelled,
                      dismissed: cancelled,
                      remember_default: rememberDefault,
                    }
                  : x,
              ),
            },
          }));
          scheduleFeedRender();
          emitToast(
            cancelled
              ? "선택을 취소했습니다."
              : rememberDefault
                ? "선택한 모델을 기본값으로 저장하고 생성을 시작합니다."
                : "선택을 전달했습니다.",
            "ok",
          );
        } catch (err) {
          emitToast(`응답 전송 실패: ${err.message}`, "err");
        }
      }),
    );
  }

  // Post-Turn Follow-Up Chips
  if (!stream?.active && followups.length) {
    const bar = buildFollowupBar(followups, (promptText) => sendUserPrompt(promptText));
    if (bar) frag.appendChild(bar);
  }

  liveHost.replaceChildren(frag);
  bindCodeCopyDelegation(feed);
  bindFileLinkDelegation(feed, (filePath, opts) => canvasApi.openFilePreview(filePath, opts));
  scrollToBottom(false);
}

// ── Thread & Chat Actions ───────────────────────────────────────────────────
async function reloadThreads(preferredId) {
  const requestedId = preferredId || getState().activeThreadId || "";
  const res = await api.listThreads(requestedId).catch(() => ({}));
  const threads = Array.isArray(res?.threads) ? res.threads : [];
  const activeId =
    preferredId ||
    res?.selected_thread?.id ||
    threads[0]?.id ||
    getState().activeThreadId ||
    "thread-main";
  saveStoredThreadId(activeId);
  setState({ threads, activeThreadId: activeId });
  return activeId;
}

function tryParseJson(raw, fallback = null) {
  if (raw && typeof raw === "object") return raw;
  if (typeof raw !== "string" || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function isSteerMessage(msg) {
  if (!msg || typeof msg !== "object") return false;
  if (msg.is_steer || msg.steer || msg.tool_name === "user_steer") return true;
  const meta = tryParseJson(msg.meta_json, null);
  return Boolean(meta?.steer);
}

function normalizeUserMessage(msg) {
  const meta = tryParseJson(msg?.meta_json, {}) || {};
  const steer = isSteerMessage(msg);
  return {
    ...msg,
    role: "user",
    is_steer: steer,
    steer_id: msg?.steer_id || meta.steer_id || "",
  };
}

function upsertThreadMessage(tid, rawMsg) {
  if (!tid || !rawMsg) return;
  const incoming = rawMsg.role === "user" ? normalizeUserMessage(rawMsg) : rawMsg;
  setState((s) => {
    const existing = [...(s.messagesByThread[tid] || [])];
    const incomingText = String(incoming.content || "").trim();
    const incomingSteer = isSteerMessage(incoming);

    let matchIdx = -1;
    if (incoming.id) {
      matchIdx = existing.findIndex((m) => m.id && m.id === incoming.id);
    }
    if (matchIdx === -1 && incoming.steer_id) {
      matchIdx = existing.findIndex((m) => m.steer_id && m.steer_id === incoming.steer_id);
    }
    if (matchIdx === -1 && incoming.role === "user") {
      matchIdx = existing.findIndex(
        (m) =>
          m.role === "user" &&
          String(m.id || "").startsWith("local-") &&
          String(m.content || "").trim() === incomingText &&
          isSteerMessage(m) === incomingSteer,
      );
    }

    if (matchIdx !== -1) {
      const prev = existing[matchIdx];
      existing[matchIdx] = {
        ...prev,
        ...incoming,
        is_steer: isSteerMessage(prev) || incomingSteer,
        steer_id: incoming.steer_id || prev.steer_id || "",
        steer_status: incoming.steer_status || prev.steer_status || "",
      };
    } else {
      existing.push(incoming);
    }

    return {
      ...s,
      messagesByThread: {
        ...s.messagesByThread,
        [tid]: existing,
      },
    };
  });
}

function replaceOptimisticMessage(tid, tempId, persistedMsg) {
  if (!tid || !persistedMsg) return;
  const incoming = persistedMsg.role === "user" ? normalizeUserMessage(persistedMsg) : persistedMsg;
  setState((s) => {
    const cur = [...(s.messagesByThread[tid] || [])];
    const existingPersistedIdx = incoming.id
      ? cur.findIndex((m) => m.id === incoming.id)
      : -1;
    const tempIdx = tempId ? cur.findIndex((m) => m.id === tempId) : -1;

    if (existingPersistedIdx !== -1 && tempIdx !== -1 && existingPersistedIdx !== tempIdx) {
      const prevTemp = cur[tempIdx];
      cur[existingPersistedIdx] = {
        ...prevTemp,
        ...cur[existingPersistedIdx],
        ...incoming,
        steer_status: cur[existingPersistedIdx].steer_status || incoming.steer_status || prevTemp.steer_status || "",
      };
      cur.splice(tempIdx, 1);
    } else if (tempIdx !== -1) {
      const prevTemp = cur[tempIdx];
      cur[tempIdx] = {
        ...prevTemp,
        ...incoming,
        steer_status: incoming.steer_status || prevTemp.steer_status || "",
      };
    } else if (existingPersistedIdx !== -1) {
      cur[existingPersistedIdx] = {
        ...cur[existingPersistedIdx],
        ...incoming,
      };
    } else {
      cur.push(incoming);
    }
    return {
      ...s,
      messagesByThread: {
        ...s.messagesByThread,
        [tid]: cur,
      },
    };
  });
}

function removeThreadMessage(tid, msgId) {
  if (!tid || !msgId) return;
  setState((s) => ({
    ...s,
    messagesByThread: {
      ...s.messagesByThread,
      [tid]: (s.messagesByThread[tid] || []).filter((m) => m.id !== msgId),
    },
  }));
}

/**
 * Normalizes both flat SQLite ChatMessage rows (role === "tool" with tool_name/tool_args/content)
 * and pre-grouped assistant messages (msg.tools) into clean renderable turns.
 * Drops internal "system" rows so they never leak into the chat feed.
 */
function normalizePersistedMessages(rawMessages = []) {
  const out = [];
  let pendingTools = [];

  for (const m of rawMessages) {
    if (!m || typeof m !== "object") continue;
    const role = String(m.role || "").toLowerCase();
    if (role === "system") continue;

    if (role === "tool") {
      const argsObj = tryParseJson(m.tool_args, {}) || {};
      const parsedRes = tryParseJson(m.content, null);
      const result = parsedRes !== null ? parsedRes : { content: String(m.content || "") };
      const meta = tryParseJson(m.meta_json, {}) || {};
      pendingTools.push({
        id: m.id || `tool-${pendingTools.length}`,
        name: m.tool_name || meta.tool_name || "tool",
        arguments: argsObj,
        status: result?.ok === false ? "error" : "done",
        ok: result?.ok !== false,
        duration_ms: Number(meta.duration_ms || result?.duration_ms || 0),
        result,
        created_at: m.created_at || 0,
      });
      continue;
    }

    if (role === "user") {
      if (pendingTools.length) {
        out.push({
          id: `tool-group-${pendingTools[0].id}`,
          thread_id: m.thread_id,
          role: "assistant",
          content: "",
          thinking: "",
          tools: pendingTools,
          created_at: pendingTools[0].created_at || m.created_at || 0,
        });
        pendingTools = [];
      }
      out.push(normalizeUserMessage(m));
      continue;
    }

    // Assistant message: attach any preceding SQLite tool rows + existing msg.tools
    const existingTools = Array.isArray(m.tools) ? m.tools : [];
    const mergedTools = pendingTools.length ? [...pendingTools, ...existingTools] : existingTools;
    pendingTools = [];
    out.push({ ...m, tools: mergedTools });
  }

  if (pendingTools.length) {
    out.push({
      id: `tool-group-tail-${pendingTools[0].id}`,
      role: "assistant",
      content: "",
      thinking: "",
      tools: pendingTools,
      created_at: pendingTools[0].created_at || 0,
    });
  }
  return out;
}

function extractDiffsFromMessages(messages = []) {
  const diffs = [];
  for (const m of messages) {
    if (!Array.isArray(m.tools)) continue;
    for (const t of m.tools) {
      const udiff = t?.result?.unified_diff || t?.unified_diff;
      if (udiff) {
        diffs.push({
          path: t?.arguments?.path || t?.result?.path || t.name || "file",
          diff: udiff,
          ts: (m.created_at || 0) * 1000,
        });
      }
    }
  }
  return diffs;
}

async function loadThreadMessages(
  threadId,
  { preserveScroll = false, snapshotStartedAt = Date.now() } = {},
) {
  const [msgSettle, planSettle, artSettle, apSettle, qSettle] = await Promise.allSettled([
    api.listMessages(threadId),
    api.getPlan(threadId),
    api.getArtifacts(threadId),
    api.getApprovals(threadId),
    api.getQuestions(threadId),
  ]);

  const msgFetchOk =
    msgSettle.status === "fulfilled" &&
    Boolean(msgSettle.value) &&
    typeof msgSettle.value === "object";
  const msgRes = msgFetchOk ? msgSettle.value : null;
  const planOk =
    planSettle.status === "fulfilled" &&
    Boolean(planSettle.value) &&
    typeof planSettle.value === "object";
  const artOk =
    artSettle.status === "fulfilled" && Array.isArray(artSettle.value?.artifacts);
  const apOk =
    apSettle.status === "fulfilled" && Array.isArray(apSettle.value?.approvals);
  const qOk =
    qSettle.status === "fulfilled" && Array.isArray(qSettle.value?.questions);

  const rawMsgs = Array.isArray(msgRes?.messages) ? msgRes.messages : [];
  const msgs = normalizePersistedMessages(rawMsgs);
  const queuedPrompts = Array.isArray(msgRes?.queued_prompts)
    ? msgRes.queued_prompts
    : Array.isArray(msgRes?.live_stream?.queued_prompts)
      ? msgRes.live_stream.queued_prompts
      : [];
  const liveStream = msgRes?.live_stream;

  setState((s) => {
    const prevStream = s.streamingByThread[threadId];
    const nextStream = reconcileThreadStreamFromSnapshot(prevStream, liveStream, {
      fetchedOk: msgFetchOk,
      snapshotStartedAt,
    });
    const nextStreamingByThread =
      nextStream !== prevStream
        ? {
            ...s.streamingByThread,
            [threadId]: nextStream,
          }
        : s.streamingByThread;

    const mergedMsgs = msgFetchOk
      ? mergeThreadMessagesFromSnapshot(s.messagesByThread[threadId] || [], msgs, {
          snapshotStartedAt,
        })
      : s.messagesByThread[threadId] || [];
    const hydratedDiffs = msgFetchOk
      ? extractDiffsFromMessages(mergedMsgs)
      : s.diffsByThread[threadId] || [];

    return {
      ...s,
      messagesByThread: msgFetchOk
        ? { ...s.messagesByThread, [threadId]: mergedMsgs }
        : s.messagesByThread,
      queuedPromptsByThread: msgFetchOk
        ? { ...s.queuedPromptsByThread, [threadId]: queuedPrompts }
        : s.queuedPromptsByThread,
      streamingByThread: nextStreamingByThread,
      diffsByThread: msgFetchOk
        ? { ...s.diffsByThread, [threadId]: hydratedDiffs }
        : s.diffsByThread,
      plansByThread: planOk
        ? { ...s.plansByThread, [threadId]: planSettle.value.plan || null }
        : s.plansByThread,
      artifactsByThread: artOk
        ? { ...s.artifactsByThread, [threadId]: artSettle.value.artifacts }
        : s.artifactsByThread,
      approvalsByThread: apOk
        ? { ...s.approvalsByThread, [threadId]: apSettle.value.approvals }
        : s.approvalsByThread,
      questionsByThread: qOk
        ? { ...s.questionsByThread, [threadId]: qSettle.value.questions }
        : s.questionsByThread,
      contextStatsByThread: msgRes?.context_stats
        ? { ...s.contextStatsByThread, [threadId]: msgRes.context_stats }
        : s.contextStatsByThread,
    };
  });
  renderChatFeed(getState());
  if (!preserveScroll) {
    scrollToBottom(true);
  }
}

async function resyncStateAfterSseGap(_ev) {
  const snapshotStartedAt = Date.now();
  const activeTid = getState().activeThreadId;
  const tasks = [api.listThreads(activeTid || "").catch(() => null)];
  if (activeTid) {
    tasks.push(
      loadThreadMessages(activeTid, {
        preserveScroll: true,
        snapshotStartedAt,
      }).catch(() => {}),
    );
  }
  const [threadsRes] = await Promise.all(tasks);
  if (threadsRes && Array.isArray(threadsRes.threads)) {
    const activeByThread = new Map();
    if (Array.isArray(threadsRes.active_streams)) {
      for (const st of threadsRes.active_streams) {
        if (st?.thread_id) activeByThread.set(st.thread_id, st);
      }
    }
    setState((s) => {
      let nextStreaming = s.streamingByThread;
      for (const [tid, prevStream] of Object.entries(s.streamingByThread)) {
        if (tid === activeTid) continue;
        const live = activeByThread.get(tid) || null;
        const reconciled = reconcileThreadStreamFromSnapshot(prevStream, live, {
          fetchedOk: true,
          snapshotStartedAt,
        });
        if (reconciled !== prevStream) {
          if (nextStreaming === s.streamingByThread) nextStreaming = { ...s.streamingByThread };
          nextStreaming[tid] = reconciled;
        }
      }
      return {
        ...s,
        threads: threadsRes.threads,
        streamingByThread: nextStreaming,
      };
    });
  }
  scheduleFeedRender();
}

const sseResync = createResyncCoalescer(resyncStateAfterSseGap, { minIntervalMs: 250 });

async function selectThread(threadId) {
  if (!threadId) return;
  planExpanded = false;
  saveStoredThreadId(threadId);
  setState({ activeThreadId: threadId });
  if (window.innerWidth <= 780) {
    setState({ sidebarCollapsed: true });
  }
  renderChatFeed(getState());
  await loadThreadMessages(threadId);
}

async function createNewThread() {
  try {
    const res = await api.createThread({ title: "새 대화", mode: getState().mode });
    const newId = res?.thread?.id || res?.id;
    await reloadThreads(newId);
    if (newId) await loadThreadMessages(newId);
    composerApi.focus();
  } catch (err) {
    emitToast(`새 대화 생성 실패: ${err.message}`, "err");
  }
}

async function sendUserPrompt(rawPrompt) {
  const prompt = String(rawPrompt || "").trim();
  const st = getState();
  const tid = st.activeThreadId || "thread-main";
  if (!prompt && !st.attachments.length) return;

  // Never wipe an active streaming turn if sendUserPrompt is somehow invoked mid-stream
  if (st.streamingByThread[tid]?.active) {
    return handleQueueNext(prompt);
  }

  const attachments = [...st.attachments];
  const optimisticId = `local-u-${Date.now()}`;
  const optimisticMsg = {
    id: optimisticId,
    thread_id: tid,
    role: "user",
    content: prompt,
    attachments,
    created_at: Math.floor(Date.now() / 1000),
    _clientAddedAt: Date.now(),
  };

  setState((s) => ({
    ...s,
    attachments: [],
    browserSplitDismissedByThread: {
      ...s.browserSplitDismissedByThread,
      [tid]: false,
    },
    followupsByThread: { ...s.followupsByThread, [tid]: [] },
  }));
  upsertThreadMessage(tid, optimisticMsg);

  updateThreadStream(tid, (prev) => ({
    active: true,
    optimistic: true,
    runId: prev?.runId || 0,
    lastCompletedRunId: Math.max(
      Number(prev?.lastCompletedRunId || 0),
      !prev?.active ? Number(prev?.runId || 0) : 0,
    ),
    completedAt: Number(prev?.completedAt || 0),
    step: 1,
    startedAt: Date.now(),
    thinking: "",
    thinkingOpen: true,
    thinkingDone: false,
    thinkingElapsedMs: 0,
    text: "",
    tools: [],
  }));

  userPinnedToBottom = true;
  renderChatFeed(getState());
  scrollToBottom(true);

  try {
    const res = await api.sendChat({
      thread_id: tid,
      prompt,
      mode: st.mode || "auto",
      permission_mode: st.config.permission_mode || "auto",
      model: st.config.model || st.config.models?.[0]?.id || "",
      effort: st.config.effort,
      attachments,
    });
    if (res?.queued) {
      removeThreadMessage(tid, optimisticId);
      setState((s) => ({
        ...s,
        queuedPromptsByThread: {
          ...s.queuedPromptsByThread,
          [tid]: Array.isArray(res.queued_prompts)
            ? res.queued_prompts
            : s.queuedPromptsByThread[tid] || [],
        },
      }));
      renderChatFeed(getState());
      emitToast("다음 턴으로 예약했습니다.", "ok");
      return;
    }
    if (res?.run_id) {
      updateThreadStream(tid, (prev) => ({
        ...prev,
        active: true,
        optimistic: false,
        runId: Math.max(Number(prev?.runId || 0), Number(res.run_id)),
      }));
    }
  } catch (err) {
    updateThreadStream(tid, (prev) => ({
      ...prev,
      active: false,
      optimistic: false,
      text: prev.text || `요청 전송 실패: ${err.message}`,
    }));
    emitToast(`전송 실패: ${err.message}`, "err");
  }
}

async function handleQueueNext(rawPrompt) {
  const prompt = String(rawPrompt || "").trim();
  const st = getState();
  const tid = st.activeThreadId || "thread-main";
  if (!prompt && !st.attachments.length) return;

  if (!st.streamingByThread[tid]?.active) {
    return sendUserPrompt(prompt);
  }

  const attachments = [...st.attachments];
  setState({ attachments: [] });

  try {
    const res = await api.sendChat({
      thread_id: tid,
      prompt,
      mode: st.mode || "auto",
      permission_mode: st.config.permission_mode || "auto",
      model: st.config.model || st.config.models?.[0]?.id || "",
      effort: st.config.effort,
      attachments,
    });
    if (res?.queued) {
      const nextQueue = Array.isArray(res.queued_prompts)
        ? res.queued_prompts
        : [
            ...(getState().queuedPromptsByThread[tid] || []),
            {
              queue_id: res.queue_id || `q-local-${Date.now()}`,
              thread_id: tid,
              prompt,
              attachments,
              queued_at: Math.floor(Date.now() / 1000),
            },
          ];
      setState((s) => ({
        ...s,
        queuedPromptsByThread: { ...s.queuedPromptsByThread, [tid]: nextQueue },
      }));
      emitToast(
        nextQueue.length > 1
          ? `다음 턴으로 예약했습니다 (대기 ${nextQueue.length}건).`
          : "다음 턴으로 예약했습니다.",
        "ok",
      );
      return;
    }

    // Edge case: active turn finished right before the request landed, so backend started it immediately
    const optimisticMsg = {
      id: `local-u-${Date.now()}`,
      thread_id: tid,
      role: "user",
      content: prompt,
      attachments,
      created_at: Math.floor(Date.now() / 1000),
      _clientAddedAt: Date.now(),
    };
    upsertThreadMessage(tid, optimisticMsg);
    setState((s) => ({
      ...s,
      followupsByThread: { ...s.followupsByThread, [tid]: [] },
    }));
    updateThreadStream(tid, (prev) => ({
      active: true,
      optimistic: !res?.run_id,
      runId: Math.max(Number(prev?.runId || 0), Number(res?.run_id || 0)),
      lastCompletedRunId: Math.max(
        Number(prev?.lastCompletedRunId || 0),
        !prev?.active ? Number(prev?.runId || 0) : 0,
      ),
      completedAt: Number(prev?.completedAt || 0),
      step: 1,
      startedAt: Date.now(),
      thinking: "",
      thinkingOpen: true,
      thinkingDone: false,
      thinkingElapsedMs: 0,
      text: "",
      tools: [],
    }));
    userPinnedToBottom = true;
    renderChatFeed(getState());
    scrollToBottom(true);
  } catch (err) {
    setState({ attachments });
    emitToast(`다음 턴 예약 실패: ${err.message}`, "err");
  }
}

async function handleLiveSteer(text) {
  const prompt = String(text || "").trim();
  const tid = getState().activeThreadId || "thread-main";
  if (!prompt) return;

  const optimisticId = `local-steer-${Date.now()}`;
  const optimisticMsg = {
    id: optimisticId,
    thread_id: tid,
    role: "user",
    content: prompt,
    tool_name: "user_steer",
    is_steer: true,
    steer_status: "queued",
    created_at: Math.floor(Date.now() / 1000),
    _clientAddedAt: Date.now(),
  };

  upsertThreadMessage(tid, optimisticMsg);
  userPinnedToBottom = true;
  renderChatFeed(getState());
  scrollToBottom(true);

  try {
    const res = await api.steerChat(tid, prompt);
    if (res?.message?.id) {
      replaceOptimisticMessage(tid, optimisticId, {
        ...res.message,
        is_steer: true,
        steer_id: res?.steer?.id || "",
        steer_status: "queued",
      });
      renderChatFeed(getState());
    }
    emitToast("실행 중인 에이전트에 방향 전환 지시를 전달했습니다.", "ok");
  } catch (err) {
    removeThreadMessage(tid, optimisticId);
    renderChatFeed(getState());
    emitToast(`방향 전환 실패: ${err.message}`, "err");
  }
}

async function handleInterruptAndSend(rawPrompt, { queueId = "", attachmentsOverride = null } = {}) {
  const prompt = String(rawPrompt || "").trim();
  const st = getState();
  const tid = st.activeThreadId || "thread-main";
  const attachments = Array.isArray(attachmentsOverride)
    ? [...attachmentsOverride]
    : [...st.attachments];
  if (!prompt && !attachments.length && !queueId) return;

  const optimisticId = `local-u-${Date.now()}`;
  const optimisticMsg = {
    id: optimisticId,
    thread_id: tid,
    role: "user",
    content: prompt,
    attachments,
    created_at: Math.floor(Date.now() / 1000),
    _clientAddedAt: Date.now(),
  };

  setState((s) => ({
    ...s,
    attachments: attachmentsOverride ? s.attachments : [],
    browserSplitDismissedByThread: {
      ...s.browserSplitDismissedByThread,
      [tid]: false,
    },
    followupsByThread: { ...s.followupsByThread, [tid]: [] },
    queuedPromptsByThread: queueId
      ? {
          ...s.queuedPromptsByThread,
          [tid]: (s.queuedPromptsByThread[tid] || []).filter((q) => q.queue_id !== queueId),
        }
      : s.queuedPromptsByThread,
  }));
  upsertThreadMessage(tid, optimisticMsg);

  // Atomically swap local live stream to a fresh turn (prevents stale deltas from rendering while request is in flight)
  const prevStreamSnap = st.streamingByThread[tid];
  const prevRunId = Number(prevStreamSnap?.runId || 0);
  updateThreadStream(tid, () => ({
    active: true,
    optimistic: true,
    runId: prevRunId + 1,
    lastCompletedRunId: Math.max(Number(prevStreamSnap?.lastCompletedRunId || 0), prevRunId),
    completedAt: Number(prevStreamSnap?.completedAt || 0),
    step: 1,
    startedAt: Date.now(),
    thinking: "",
    thinkingOpen: true,
    thinkingDone: false,
    thinkingElapsedMs: 0,
    text: "",
    tools: [],
  }));

  userPinnedToBottom = true;
  renderChatFeed(getState());
  scrollToBottom(true);

  try {
    const res = await api.interruptSendChat({
      thread_id: tid,
      prompt,
      ...(queueId ? { queue_id: queueId } : {}),
      mode: st.mode || "auto",
      permission_mode: st.config.permission_mode || "auto",
      model: st.config.model || st.config.models?.[0]?.id || "",
      effort: st.config.effort,
      attachments,
    });
    if (res?.run_id) {
      updateThreadStream(tid, (prev) => ({
        ...prev,
        active: true,
        optimistic: false,
        runId: Math.max(Number(prev?.runId || 0), Number(res.run_id)),
      }));
    }
    if (Array.isArray(res?.queued_prompts)) {
      setState((s) => ({
        ...s,
        queuedPromptsByThread: {
          ...s.queuedPromptsByThread,
          [tid]: res.queued_prompts,
        },
      }));
    }
    emitToast(
      queueId ? "예약된 메시지를 즉시 실행합니다." : "현재 작업을 중단하고 새 메시지를 바로 실행합니다.",
      "ok",
    );
  } catch (err) {
    removeThreadMessage(tid, optimisticId);
    updateThreadStream(tid, (prev) => ({
      ...prev,
      active: false,
      optimistic: false,
    }));
    renderChatFeed(getState());
    emitToast(`중단 후 바로 보내기 실패: ${err.message}`, "err");
  }
}

async function handlePromoteQueuedPrompt(item) {
  if (!item) return;
  await handleInterruptAndSend(item.prompt || item.content || "", {
    queueId: item.queue_id || "",
    attachmentsOverride: Array.isArray(item.attachments) ? item.attachments : [],
  });
}

async function handleCancelQueuedPrompt(item) {
  if (!item?.queue_id) return;
  const tid = getState().activeThreadId || "thread-main";
  try {
    const res = await api.cancelQueuedPrompt(tid, item.queue_id);
    const nextQueue = Array.isArray(res?.queued_prompts)
      ? res.queued_prompts
      : (getState().queuedPromptsByThread[tid] || []).filter((q) => q.queue_id !== item.queue_id);
    setState((s) => ({
      ...s,
      queuedPromptsByThread: {
        ...s.queuedPromptsByThread,
        [tid]: nextQueue,
      },
    }));
    emitToast("예약된 메시지를 취소했습니다.", "info");
  } catch (err) {
    emitToast(`예약 취소 실패: ${err.message}`, "err");
  }
}

async function handleStopTurn() {
  const tid = getState().activeThreadId;
  try {
    await api.stopChat(tid);
    updateThreadStream(tid, (prev) => ({ ...prev, active: false }));
    setState((s) => ({
      ...s,
      queuedPromptsByThread: { ...s.queuedPromptsByThread, [tid]: [] },
    }));
    emitToast("에이전트 실행을 중단했습니다.", "info");
  } catch {}
}

async function setPermissionMode(mode) {
  const normalized = mode === "yolo" || mode === "plan" ? mode : "auto";
  setState((s) => ({ ...s, config: { ...s.config, permission_mode: normalized } }));
  await api.saveConfig({ permission_mode: normalized }).catch(() => {});
  const labels = { yolo: "Yolo (전체 권한)", auto: "Auto", plan: "Plan (계획 전용)" };
  emitToast(`권한 모드: ${labels[normalized] || normalized}`, "ok");
}

async function handleSlashAction(cmd) {
  const tid = getState().activeThreadId;
  if (cmd === "/browser") {
    canvasApi.openCanvas("browser");
    return;
  }
  if (cmd === "/yolo") {
    await setPermissionMode("yolo");
    composerApi.focus();
    return;
  }
  if (cmd === "/auto") {
    await setPermissionMode("auto");
    composerApi.focus();
    return;
  }
  if (cmd === "/plan") {
    await setPermissionMode("plan");
    composerApi.focus();
    return;
  }
  if (cmd === "/clear") {
    await api.clearThread(tid).catch(() => {});
    setState((s) => ({
      ...s,
      messagesByThread: { ...s.messagesByThread, [tid]: [] },
      queuedPromptsByThread: { ...s.queuedPromptsByThread, [tid]: [] },
      plansByThread: { ...s.plansByThread, [tid]: null },
      approvalsByThread: { ...s.approvalsByThread, [tid]: [] },
      questionsByThread: { ...s.questionsByThread, [tid]: [] },
      artifactsByThread: { ...s.artifactsByThread, [tid]: [] },
      diffsByThread: { ...s.diffsByThread, [tid]: [] },
      followupsByThread: { ...s.followupsByThread, [tid]: [] },
      usageByThread: { ...s.usageByThread, [tid]: null },
      contextStatsByThread: {
        ...s.contextStatsByThread,
        [tid]: { estimated_tokens: 0, message_count: 0, total_chars: 0 },
      },
    }));
    renderChatFeed(getState());
    emitToast("현재 대화를 비웠습니다.", "ok");
    return;
  }
  if (cmd === "/settings") {
    dialogsApi.openSettings();
    return;
  }
  composerApi.setPrompt(`${cmd} `);
}

// ── SSE Real-Time Event Processor ───────────────────────────────────────────
function handleSseEvent(ev) {
  if (!ev || typeof ev !== "object") return;
  const type = ev.type;
  const tid = ev.thread_id || getState().activeThreadId;

  if (type === "connected" || type === "ping") {
    setState({ connected: true });
    return;
  }

  if (type === "resync_required") {
    setState({ connected: true });
    sseResync.trigger(ev);
    return;
  }

  if (type === "config_updated") {
    const { type: _t, ts: _ts, ...cfgPatch } = ev.config || ev;
    setState((s) => ({ ...s, config: { ...s.config, ...cfgPatch } }));
    return;
  }

  if (type === "auth_updated") {
    const { type: _t, ts: _ts, ...authPatch } = ev;
    setState((s) => ({ ...s, auth: { ...s.auth, ...authPatch } }));
    if (authPatch.signedIn || authPatch.connected) {
      emitToast(`${authPatch.username || authPatch.keyName || "CheapAI 계정"} 연결 완료`, "ok", 3400);
    }
    return;
  }

  if (type === "auth_revoked") {
    setState((s) => ({
      ...s,
      auth: { ...s.auth, signedIn: false, username: "", keyName: "" },
      config: { ...s.config, signed_in: false, has_api_key: false, auth_source: "none" },
    }));
    emitToast(ev.message || "계정 연결이 해제되었습니다. 다시 로그인해 주세요.", "err", 5500);
    return;
  }

  if (type === "oauth_updated") {
    const prevProviders = getState().oauthProviders || {};
    const providers = ev.providers || ev;
    const nextOpenai = providers?.openai || prevProviders.openai;
    const nextClaude = providers?.claude || prevProviders.claude;
    setState((s) => ({
      ...s,
      oauthProviders: {
        openai: nextOpenai,
        claude: nextClaude,
      },
    }));
    dialogsApi.syncAuthUI(getState());
    dialogsApi.clearPendingOAuthIfConnected({ openai: nextOpenai, claude: nextClaude });
    const newlyConnected = [];
    if (!prevProviders?.openai?.connected && nextOpenai?.connected) newlyConnected.push("OpenAI");
    if (!prevProviders?.claude?.connected && nextClaude?.connected) newlyConnected.push("Claude");
    if (newlyConnected.length) {
      emitToast(`${newlyConnected.join(" / ")} OAuth 연결 완료`, "ok", 3400);
    }
    api
      .refreshModels()
      .then((cat) => {
        if (Array.isArray(cat?.chatModels) && cat.chatModels.length) {
          setState((s) => ({
            ...s,
            config: { ...s.config, models: cat.chatModels },
          }));
        }
      })
      .catch(() => {});
    return;
  }

  const curStream = getState().streamingByThread[tid];
  const evRunId = Number(ev.run_id || 0);
  const isStaleRun =
    evRunId > 0 && Number(curStream?.runId || 0) > 0 && evRunId < Number(curStream.runId);

  if (type === "browser_update") {
    // Respect AllUse background-browser no-autoopen policy (cbab2c7/33501b5):
    // update browser state cleanly without forcibly popping open a closed canvas.
    setState((s) => ({ ...s, browser: { ...s.browser, ...ev } }));
    return;
  }

  if (type === "user_message") {
    const addedAt = Date.now();
    if (ev.queue_id && curStream?.active && (curStream.text || curStream.tools?.length)) {
      const priorAssistant = {
        id: `asst-preq-${addedAt}`,
        thread_id: tid,
        role: "assistant",
        content: curStream.text || "",
        thinking: curStream.thinking || "",
        tools: curStream.tools || [],
        usage: getState().usageByThread[tid] || null,
        created_at: Math.floor(addedAt / 1000),
        _clientAddedAt: addedAt,
      };
      upsertThreadMessage(tid, priorAssistant);
      updateThreadStream(tid, (prev) => ({
        ...prev,
        active: true,
        optimistic: false,
        thinking: "",
        thinkingOpen: true,
        thinkingDone: false,
        thinkingElapsedMs: 0,
        text: "",
        tools: [],
      }));
    }
    const normalized = normalizeUserMessage(ev);
    normalized._clientAddedAt = addedAt;
    if (normalized.is_steer && !normalized.steer_status) {
      normalized.steer_status = "queued";
    }
    upsertThreadMessage(tid, normalized);
    if (ev.queue_id) {
      setState((s) => ({
        ...s,
        followupsByThread: { ...s.followupsByThread, [tid]: [] },
        queuedPromptsByThread: {
          ...s.queuedPromptsByThread,
          [tid]: (s.queuedPromptsByThread[tid] || []).filter((q) => q.queue_id !== ev.queue_id),
        },
      }));
    }
    scheduleFeedRender();
    return;
  }

  if (type === "steer_queued") {
    const steerId = ev.id || ev.steer_id || "";
    const msgText = String(ev.message || "").trim();
    if (steerId || msgText) {
      setState((s) => {
        const list = s.messagesByThread[tid] || [];
        let changed = false;
        const nextList = list.map((m) => {
          if (
            m.role === "user" &&
            isSteerMessage(m) &&
            ((steerId && m.steer_id === steerId) || (!m.steer_id && msgText && String(m.content || "").trim() === msgText))
          ) {
            changed = true;
            return { ...m, steer_id: steerId || m.steer_id || "", steer_status: m.steer_status || "queued" };
          }
          return m;
        });
        if (!changed) return s;
        return { ...s, messagesByThread: { ...s.messagesByThread, [tid]: nextList } };
      });
      scheduleFeedRender();
    }
    return;
  }

  if (type === "steer_applied") {
    const appliedIds = new Set(Array.isArray(ev.steer_ids) ? ev.steer_ids : []);
    const appliedTexts = new Set(
      Array.isArray(ev.messages) ? ev.messages.map((x) => String(x || "").trim()) : [],
    );
    setState((s) => {
      const list = s.messagesByThread[tid] || [];
      let changed = false;
      const nextList = list.map((m) => {
        if (m.role !== "user" || !isSteerMessage(m)) return m;
        const matchesId = appliedIds.size > 0 && m.steer_id && appliedIds.has(m.steer_id);
        const matchesText = appliedTexts.size > 0 && appliedTexts.has(String(m.content || "").trim());
        if (matchesId || matchesText || m.steer_status === "queued") {
          changed = true;
          return { ...m, steer_status: "applied" };
        }
        return m;
      });
      if (!changed) return s;
      return { ...s, messagesByThread: { ...s.messagesByThread, [tid]: nextList } };
    });
    scheduleFeedRender();
    return;
  }

  if (type === "queue_updated") {
    const nextQueue = Array.isArray(ev.queued_prompts) ? ev.queued_prompts : [];
    setState((s) => ({
      ...s,
      queuedPromptsByThread: { ...s.queuedPromptsByThread, [tid]: nextQueue },
    }));
    return;
  }

  if (type === "user_message_queued") {
    const nextQueue = Array.isArray(ev.queued_prompts)
      ? ev.queued_prompts
      : [
          ...(getState().queuedPromptsByThread[tid] || []).filter((q) => q.queue_id !== ev.queue_id),
          {
            queue_id: ev.queue_id || `q-${Date.now()}`,
            thread_id: tid,
            prompt: ev.content || ev.prompt || "",
            attachments: Array.isArray(ev.attachments) ? ev.attachments : [],
            queued_at: ev.queued_at || Math.floor(Date.now() / 1000),
          },
        ];
    setState((s) => ({
      ...s,
      queuedPromptsByThread: { ...s.queuedPromptsByThread, [tid]: nextQueue },
    }));
    return;
  }

  if (type === "user_message_dequeued") {
    setState((s) => ({
      ...s,
      queuedPromptsByThread: {
        ...s.queuedPromptsByThread,
        [tid]: (s.queuedPromptsByThread[tid] || []).filter((q) => q.queue_id !== ev.queue_id),
      },
    }));
    return;
  }

  if (type === "user_queue_cleared") {
    setState((s) => ({
      ...s,
      queuedPromptsByThread: { ...s.queuedPromptsByThread, [tid]: [] },
    }));
    return;
  }

  if (type === "thread_run_state") {
    if (isStaleRun) return;
    if (ev.running) {
      if ((getState().followupsByThread[tid] || []).length) {
        setState((s) => ({
          ...s,
          followupsByThread: { ...s.followupsByThread, [tid]: [] },
        }));
      }
      updateThreadStream(tid, (prev) => ({
        ...prev,
        active: true,
        optimistic: false,
        runId: evRunId > 0 ? Math.max(Number(prev?.runId || 0), evRunId) : prev?.runId || 0,
        step: Number(ev.step || prev?.step || 1),
        startedAt: prev?.startedAt || Date.now(),
      }));
      scheduleFeedRender();
    } else if (evRunId === 0 || evRunId >= Number(curStream?.runId || 0)) {
      updateThreadStream(tid, (prev) => {
        const doneRunId = Math.max(Number(prev?.runId || 0), evRunId);
        return {
          ...prev,
          active: false,
          optimistic: false,
          runId: doneRunId,
          lastCompletedRunId: Math.max(Number(prev?.lastCompletedRunId || 0), doneRunId),
          completedAt: Date.now(),
        };
      });
      scheduleFeedRender();
    }
    return;
  }

  if (type === "emergency_stop") {
    const stoppedRunId = Number(ev.stopped_run_id || ev.run_id || 0);
    if (stoppedRunId > 0 && Number(curStream?.runId || 0) > 0 && stoppedRunId < Number(curStream.runId)) {
      return;
    }
    if (!ev.thread_id || ev.thread_id === tid) {
      updateThreadStream(tid, (prev) => {
        const doneRunId = Math.max(Number(prev?.runId || 0), stoppedRunId);
        return {
          ...prev,
          active: false,
          optimistic: false,
          runId: doneRunId,
          lastCompletedRunId: Math.max(Number(prev?.lastCompletedRunId || 0), doneRunId),
          completedAt: Date.now(),
        };
      });
      scheduleFeedRender();
    }
    return;
  }

  if (type === "thinking_delta") {
    if (isStaleRun) return;
    const evStep = Number(ev.step || 0);
    updateThreadStream(tid, (prev) => ({
      ...prev,
      active: true,
      optimistic: false,
      runId: evRunId > 0 ? Math.max(Number(prev?.runId || 0), evRunId) : prev?.runId || 0,
      step: evStep > 0 ? Math.max(Number(prev?.step || 0), evStep) : prev?.step || 1,
      thinking: prev.thinking + (ev.delta || ""),
      thinkingElapsedMs: Date.now() - (prev.startedAt || Date.now()),
    }));
    scheduleFeedRender();
    return;
  }

  if (type === "text_delta") {
    if (isStaleRun) return;
    const evStep = Number(ev.step || 0);
    updateThreadStream(tid, (prev) => ({
      ...prev,
      active: true,
      optimistic: false,
      runId: evRunId > 0 ? Math.max(Number(prev?.runId || 0), evRunId) : prev?.runId || 0,
      step: evStep > 0 ? Math.max(Number(prev?.step || 0), evStep) : prev?.step || 1,
      thinkingDone: true,
      thinkingOpen: false,
      text: prev.text + (ev.delta || ""),
    }));
    scheduleFeedRender();
    return;
  }

  if (type === "tool_start") {
    if (isStaleRun) return;
    const toolName = ev.name || ev.tool_name || "tool";
    const call = {
      id: ev.tool_call_id || `tc-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      name: toolName,
      arguments: ev.arguments || {},
      status: "running",
      startedAt: Date.now(),
    };
    updateThreadStream(tid, (prev) => ({
      ...prev,
      active: true,
      thinkingDone: true,
      thinkingOpen: false,
      tools: [...prev.tools, call],
    }));
    // Background browser tools must never forcibly open a closed canvas (AllUse policy cbab2c7/33501b5).
    scheduleFeedRender();
    return;
  }

  if (type === "tool_done") {
    if (isStaleRun) return;
    const name = ev.name || ev.tool_name || "";
    const result = ev.result ?? ev.output ?? null;
    const ok = ev.ok !== false && result?.ok !== false;
    const duration_ms = Number(ev.duration_ms || 0);
    const unifiedDiff = result?.unified_diff || ev.unified_diff || "";

    updateThreadStream(tid, (prev) => {
      const tools = [...prev.tools];
      let idx = tools.findLastIndex(
        (t) =>
          (ev.tool_call_id && t.id === ev.tool_call_id) ||
          (t.name === name && t.status === "running"),
      );
      if (idx === -1) {
        tools.push({
          id: ev.tool_call_id || `tc-${Date.now()}`,
          name,
          arguments: ev.arguments || {},
          status: ok ? "done" : "error",
          ok,
          result,
          duration_ms,
        });
      } else {
        tools[idx] = {
          ...tools[idx],
          status: ok ? "done" : "error",
          ok,
          result,
          duration_ms: duration_ms || Date.now() - (tools[idx].startedAt || Date.now()),
        };
      }
      return { ...prev, tools };
    });

    if (unifiedDiff) {
      const parsedArgs = parseToolArgs(ev);
      const path = parsedArgs.path || parsedArgs.file_path || result?.path || name;
      setState((s) => ({
        ...s,
        diffsByThread: {
          ...s.diffsByThread,
          [tid]: [...(s.diffsByThread[tid] || []), { path, diff: unifiedDiff, ts: Date.now() }],
        },
      }));
    }
    scheduleFeedRender();
    return;
  }

  if (type === "plan_updated") {
    setState((s) => ({
      ...s,
      plansByThread: {
        ...s.plansByThread,
        [tid]: ev.plan || { title: ev.title || "작업 계획", steps: ev.steps || [] },
      },
    }));
    scheduleFeedRender();
    return;
  }

  if (type === "approval_request") {
    const ap = ev.approval || ev;
    setState((s) => {
      const existing = s.approvalsByThread[tid] || [];
      if (existing.some((x) => x.id === ap.id)) return s;
      return {
        ...s,
        approvalsByThread: { ...s.approvalsByThread, [tid]: [...existing, ap] },
      };
    });
    scheduleFeedRender();
    return;
  }

  if (type === "approval_resolved") {
    setState((s) => ({
      ...s,
      approvalsByThread: {
        ...s.approvalsByThread,
        [tid]: (s.approvalsByThread[tid] || []).map((x) =>
          x.id === ev.id ? { ...x, decision: ev.decision } : x,
        ),
      },
    }));
    scheduleFeedRender();
    return;
  }

  if (type === "question_request") {
    const rawQ = ev.question_card || ev;
    const q = { ...rawQ, id: rawQ.id || rawQ.question_id };
    setState((s) => {
      const existing = s.questionsByThread[tid] || [];
      if (existing.some((x) => (x.id || x.question_id) === q.id)) return s;
      return {
        ...s,
        questionsByThread: { ...s.questionsByThread, [tid]: [...existing, q] },
      };
    });
    scheduleFeedRender();
    scrollToBottom();
    return;
  }

  if (type === "question_resolved") {
    const qid = ev.id || ev.question_id;
    const ans = ev.answer || ev;
    setState((s) => ({
      ...s,
      questionsByThread: {
        ...s.questionsByThread,
        [tid]: (s.questionsByThread[tid] || []).map((x) =>
          (x.id || x.question_id) === qid
            ? {
                ...x,
                resolved: true,
                answers: ans.selected || ans.answers || [],
                selected: ans.selected || ans.answers || [],
                custom_text: ans.custom_text || "",
                cancelled: Boolean(ans.dismissed || ans.cancelled),
                remember_default: Boolean(ans.remember_default),
              }
            : x,
        ),
      },
    }));
    scheduleFeedRender();
    return;
  }

  if (type === "media_generated") {
    const fname = ev.filename || "생성 파일";
    emitToast(`${ev.kind === "video" ? "영상" : "이미지"} 생성 완료 · ${fname}`, "ok", 3600);
    if (ev.file_path && tid === getState().activeThreadId) {
      const norm = String(ev.file_path).replace(/\\/g, "/");
      const linkMd = `\n\n생성 완료: [${fname}](file:///${norm.replace(/^\/+/, "")})\n`;
      updateThreadStream(tid, (prev) => ({
        ...prev,
        text: prev.text.includes(norm) ? prev.text : `${prev.text}${linkMd}`,
      }));
      scheduleFeedRender();
    }
    return;
  }

  if (type === "artifact_upsert") {
    const art = ev.artifact || ev;
    if (!art?.id) return;
    setState((s) => {
      const cur = s.artifactsByThread[tid] || [];
      const next = cur.some((a) => a.id === art.id)
        ? cur.map((a) => (a.id === art.id ? art : a))
        : [...cur, art];
      return {
        ...s,
        activeArtifactId: art.id,
        artifactsByThread: { ...s.artifactsByThread, [tid]: next },
      };
    });
    scheduleFeedRender();
    return;
  }

  if (type === "turn_usage") {
    setState((s) => ({
      ...s,
      usageByThread: { ...s.usageByThread, [tid]: ev },
      contextStatsByThread: ev.context_stats
        ? { ...s.contextStatsByThread, [tid]: ev.context_stats }
        : s.contextStatsByThread,
    }));
    scheduleFeedRender();
    return;
  }

  if (type === "context_compacted") {
    setState((s) => ({
      ...s,
      usageByThread: { ...s.usageByThread, [tid]: null },
      contextStatsByThread: ev.context_stats
        ? { ...s.contextStatsByThread, [tid]: ev.context_stats }
        : s.contextStatsByThread,
    }));
    if (ev.compacted !== false) {
      emitToast("대화 컨텍스트를 핵심 요약으로 압축했습니다.", "ok");
    }
    return;
  }

  if (type === "followup_suggestions") {
    const list = normalizeFollowupList(ev.suggestions);
    setState((s) => ({
      ...s,
      followupsByThread: { ...s.followupsByThread, [tid]: list },
    }));
    scheduleFeedRender();
    return;
  }

  if (type === "turn_done" || type === "turn_error") {
    if (isStaleRun) return;
    const stream = ensureThreadStream(tid);
    const finalizedAt = Date.now();
    const doneRunId = Math.max(Number(stream.runId || 0), evRunId);
    const finalText = ev.content || ev.final_text || stream.text || (ev.error ? `오류: ${ev.error}` : "");
    const finalizedMsg = {
      id: ev.message_id || `asst-${finalizedAt}`,
      thread_id: tid,
      role: "assistant",
      content: finalText,
      thinking: stream.thinking,
      tools: stream.tools,
      usage: getState().usageByThread[tid] || null,
      created_at: Math.floor(finalizedAt / 1000),
      _clientAddedAt: finalizedAt,
    };

    setState((s) => ({
      ...s,
      contextStatsByThread: ev.context_stats
        ? { ...s.contextStatsByThread, [tid]: ev.context_stats }
        : s.contextStatsByThread,
      messagesByThread: finalText || stream.tools.length
        ? {
            ...s.messagesByThread,
            [tid]: [...(s.messagesByThread[tid] || []), finalizedMsg],
          }
        : s.messagesByThread,
      streamingByThread: {
        ...s.streamingByThread,
        [tid]: {
          active: false,
          optimistic: false,
          runId: doneRunId,
          lastCompletedRunId: Math.max(Number(stream.lastCompletedRunId || 0), doneRunId),
          completedAt: finalizedAt,
          step: 0,
          startedAt: 0,
          thinking: "",
          thinkingOpen: false,
          thinkingDone: true,
          thinkingElapsedMs: 0,
          text: "",
          tools: [],
        },
      },
    }));
    scheduleFeedRender();
  }
}

// ── Initialize Modules & Global Event Listeners ─────────────────────────────
const canvasApi = initCanvas();
const dialogsApi = initDialogs({
  onNewThread: createNewThread,
  onSelectThread: selectThread,
  onToggleCanvas: (tab) => canvasApi.toggleCanvas(tab),
  onSlashAction: handleSlashAction,
  onSetPermissionMode: setPermissionMode,
});
const composerApi = initComposer({
  onSend: sendUserPrompt,
  onSteer: handleLiveSteer,
  onInterruptSend: handleInterruptAndSend,
  onQueueNext: handleQueueNext,
  onPromoteQueued: handlePromoteQueuedPrompt,
  onCancelQueued: handleCancelQueuedPrompt,
  onStop: handleStopTurn,
  onSlashAction: handleSlashAction,
  onOpenSettings: () => dialogsApi.openSettings(),
});

initContextMenu({
  onRenameThread: async (thread) => {
    const next = window.prompt("스레드 이름을 입력하세요:", thread.title || "");
    if (next === null || !next.trim() || next.trim() === thread.title) return;
    try {
      await api.renameThread(thread.id, next.trim());
      setState((s) => ({
        ...s,
        threads: s.threads.map((t) => (t.id === thread.id ? { ...t, title: next.trim() } : t)),
      }));
      emitToast("스레드 이름을 변경했습니다.", "ok");
    } catch {
      emitToast("이름 변경 실패", "err");
    }
  },
  onDuplicateThread: async (thread) => {
    try {
      const res = await api.duplicateThread(thread.id);
      await reloadThreads(res?.thread?.id || res?.id);
      emitToast("대화를 복제했습니다.", "ok");
    } catch {
      emitToast("대화 복제 실패", "err");
    }
  },
  onDeleteThread: async (thread) => {
    try {
      await api.deleteThread(thread.id);
      const remaining = getState().threads.filter((t) => t.id !== thread.id);
      setState({ threads: remaining });
      if (getState().activeThreadId === thread.id) {
        if (remaining[0]) await selectThread(remaining[0].id);
        else await createNewThread();
      }
      emitToast("대화를 삭제했습니다.", "ok");
    } catch {
      emitToast("대화 삭제 실패", "err");
    }
  },
  onNewThread: createNewThread,
  onClearThread: () => handleSlashAction("/clear"),
  onOpenSettings: () => dialogsApi.openSettings(),
  onRewindMessage: async (msgId) => {
    const tid = getState().activeThreadId;
    try {
      await api.rewindMessage(tid, msgId);
      await loadThreadMessages(tid);
      renderChatFeed(getState());
      emitToast("선택한 시점으로 되돌렸습니다.", "ok");
    } catch {
      emitToast("되돌리기 실패", "err");
    }
  },
  onOpenArtifact: (artifactId) => {
    setState({ activeArtifactId: artifactId });
    canvasApi.openCanvas("artifact");
  },
  onRefreshBrowserTab: async (tabId) => {
    const tid = getState().activeThreadId;
    await api.browserAction({ thread_id: tid, action: "switch_tab", tab_id: tabId }).catch(() => {});
    await api.browserAction({ thread_id: tid, action: "reload" }).catch(() => {});
  },
  onCloseBrowserTab: async (tabId) => {
    const tid = getState().activeThreadId;
    const res = await api.browserAction({ thread_id: tid, action: "close_tab", tab_id: tabId }).catch(() => null);
    if (res) {
      setState((s) => ({ ...s, browser: { ...s.browser, ...res } }));
    }
  },
  onCloseCanvas: () => canvasApi.closeCanvas(),
});

let lastObservedScheme = getState().resolvedScheme;
subscribe((st) => {
  renderTopbar(st);
  renderSidebar(st);
  composerApi.syncUI(st);
  canvasApi.syncUI(st);
  dialogsApi.syncAuthUI(st);
  if (st.resolvedScheme !== lastObservedScheme) {
    lastObservedScheme = st.resolvedScheme;
    scheduleFeedRender();
  }
});

// Bind delegated chat feed interactions once at startup so file links & copy buttons work in all states
const chatColumnEl = document.getElementById("chatColumn");
if (chatColumnEl) {
  bindCodeCopyDelegation(chatColumnEl);
  bindFileLinkDelegation(chatColumnEl, (filePath, opts) => canvasApi.openFilePreview(filePath, opts));
}

// Live 1s elapsed-time ticker for streaming Thinking / Work-Group indicators (zero full re-renders)
window.setInterval(() => {
  const nodes = document.querySelectorAll("[data-live-elapsed-start]");
  if (!nodes.length) return;
  const now = Date.now();
  for (const el of nodes) {
    const start = Number(el.dataset.liveElapsedStart || 0);
    if (start > 0) {
      const formatted = formatElapsedCompact(Math.max(0, now - start));
      if (el.textContent !== formatted) el.textContent = formatted;
    }
  }
}, 1000);

// Auto-collapse sidebar on narrow viewport resize and restore cleanly on expand
let lastWasCompact = window.innerWidth <= 780;
let sidebarAutoCollapsed = false;
window.addEventListener("resize", () => {
  const st = getState();
  const isCompact = window.innerWidth <= 780;
  const needsCanvasRoom = st.canvasOpen && window.innerWidth <= 1180;
  if ((isCompact || needsCanvasRoom) && !st.sidebarCollapsed) {
    sidebarAutoCollapsed = true;
    setState({ sidebarCollapsed: true });
  } else if (!isCompact && !needsCanvasRoom && sidebarAutoCollapsed && st.sidebarCollapsed) {
    sidebarAutoCollapsed = false;
    setState({ sidebarCollapsed: false });
  }
  lastWasCompact = isCompact;
});

// Wire Chrome Buttons
document.getElementById("sidebarToggleBtn")?.addEventListener("click", () => {
  sidebarAutoCollapsed = false;
  const st = getState();
  const nextCollapsed = !st.sidebarCollapsed;
  if (!nextCollapsed && st.canvasOpen && window.innerWidth <= 980) {
    canvasApi.closeCanvas();
  }
  setState({ sidebarCollapsed: nextCollapsed });
});
document.getElementById("sidebarScrim")?.addEventListener("click", () => {
  setState({ sidebarCollapsed: true });
});
document.getElementById("newChatBtn")?.addEventListener("click", createNewThread);
document.getElementById("threadSearchInput")?.addEventListener("input", (e) => {
  setState({ threadFilter: e.target.value });
});
document.getElementById("toggleCanvasBtn")?.addEventListener("click", () => {
  canvasApi.toggleCanvas();
});
document.getElementById("openPaletteBtn")?.addEventListener("click", () => {
  dialogsApi.openPalette();
});
let latestBackgroundUpdate = null;

function syncUpdateBadge(info) {
  const btn = document.getElementById("updateAvailableBtn");
  const verEl = document.getElementById("updateAvailableVer");
  const hasUpdate = Boolean(info && info.ok !== false && (info.update_available || info.hasUpdate));
  if (!hasUpdate) {
    latestBackgroundUpdate = null;
    if (btn) btn.hidden = true;
    return;
  }
  latestBackgroundUpdate = info;
  const ver = String(info.latest_version || info.latestVersion || "").replace(/^v/i, "").trim();
  if (verEl) verEl.textContent = ver ? `v${ver}` : "";
  if (btn) {
    btn.title = ver ? `새 버전 v${ver} 업데이트 가능 — 클릭하여 확인` : "새 업데이트가 있습니다";
    btn.setAttribute("aria-label", ver ? `새 버전 v${ver} 업데이트` : "새 업데이트 확인");
    btn.hidden = false;
  }
  dialogsApi.setUpdateInfo(info);
}

window.addEventListener("alluse:update-info", (e) => {
  syncUpdateBadge(e?.detail || null);
});

document.getElementById("updateAvailableBtn")?.addEventListener("click", () => {
  dialogsApi.openSettings({ focusUpdate: true, updateInfo: latestBackgroundUpdate });
});

document.getElementById("openSettingsBtn")?.addEventListener("click", () => {
  dialogsApi.openSettings();
});
document.getElementById("railBrowserBtn")?.addEventListener("click", () => {
  canvasApi.openCanvas("browser");
});
document.getElementById("railMemoryBtn")?.addEventListener("click", () => {
  canvasApi.openCanvas("memory");
});
document.getElementById("railCrewBtn")?.addEventListener("click", () => {
  canvasApi.openCanvas("crew");
});
document.getElementById("railAccountBtn")?.addEventListener("click", () => {
  dialogsApi.openSettings();
});

document.querySelectorAll(".perm-seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => setPermissionMode(btn.dataset.mode));
});

// Inline Thread Rename
document.getElementById("activeThreadTitle")?.addEventListener("click", async () => {
  const active = getActiveThread();
  if (!active) return;
  const next = window.prompt("스레드 이름을 입력하세요:", active.title || "");
  if (next === null || !next.trim() || next.trim() === active.title) return;
  try {
    await api.renameThread(active.id, next.trim());
    setState((s) => ({
      ...s,
      threads: s.threads.map((t) => (t.id === active.id ? { ...t, title: next.trim() } : t)),
    }));
  } catch {
    emitToast("이름 변경 실패", "err");
  }
});

// Native Frameless Window Drag & Controls
document.getElementById("topbarDrag")?.addEventListener("pointerdown", (e) => {
  if (e.button === 0 && isNativeWebView()) api.windowControl("drag");
});
document.getElementById("winMinBtn")?.addEventListener("click", () => api.windowControl("minimize"));
document.getElementById("winMaxBtn")?.addEventListener("click", () => api.windowControl("toggle_maximize"));
document.getElementById("winCloseBtn")?.addEventListener("click", () => api.windowControl("close"));

// Smart Scroll-to-Bottom Pill
const chatScroll = document.getElementById("chatScroll");
const scrollBottomBtn = document.getElementById("scrollBottomBtn");
chatScroll?.addEventListener("scroll", () => {
  userPinnedToBottom = isNearBottom(chatScroll);
  scrollBottomBtn?.classList.toggle("visible", !userPinnedToBottom);
});
scrollBottomBtn?.addEventListener("click", () => {
  userPinnedToBottom = true;
  scrollToBottom(true);
  scrollBottomBtn.classList.remove("visible");
});

// Global Keyboard Shortcuts
window.addEventListener("keydown", (e) => {
  if (e.isComposing || e.keyCode === 229) return;
  const mod = e.ctrlKey || e.metaKey;
  if (mod && e.key.toLowerCase() === "k") {
    e.preventDefault();
    dialogsApi.openPalette();
  } else if (mod && e.key.toLowerCase() === "n") {
    e.preventDefault();
    createNewThread();
  } else if (mod && e.key.toLowerCase() === "b") {
    e.preventDefault();
    setState((s) => ({ ...s, sidebarCollapsed: !s.sidebarCollapsed }));
  } else if (mod && e.key === "\\") {
    e.preventDefault();
    canvasApi.toggleCanvas();
  }
});

// Boot Sequence
async function boot() {
  // Collapse sidebar cleanly on compact initial viewport
  if (window.innerWidth <= 780) {
    sidebarAutoCollapsed = true;
    setState({ sidebarCollapsed: true });
  }

  const legacyLink = document.getElementById("legacyWorkbenchLink");
  if (legacyLink) {
    legacyLink.setAttribute("href", withBasePath("/legacy"));
  }

  try {
    const status = await api.getStatus();
    if (status?.config) {
      const resolvedVersion = status.version || getState().version || "1.0.7";
      const verEl = document.getElementById("settingsVersionText");
      if (verEl) verEl.textContent = `Version ${resolvedVersion}`;
      document.title = `${status.product_name || "AllUse"} — Desktop Agent Workbench v${resolvedVersion}`;
      setState((s) => ({
        ...s,
        connected: true,
        productName: status.product_name || "AllUse",
        version: resolvedVersion,
        platformBadge: status.platform_badge || "",
        config: { ...s.config, ...status.config },
        browser: status.browser ? { ...s.browser, ...status.browser } : s.browser,
        canvasRatio: Number(status.config.browser_width_ratio || 0.46),
        canvasOpen: Boolean(status.config.split_browser_open && isNativeWebView()),
      }));
    }
    const [authStatus, oauthStatus, ghStatus] = await Promise.all([
      api.getAuthStatus().catch(() => null),
      api.getOAuthStatus().catch(() => null),
      api.getGithubStatus().catch(() => null),
    ]);
    setState((s) => {
      const providers = oauthStatus?.providers || oauthStatus || {};
      return {
        ...s,
        auth: authStatus && typeof authStatus === "object" ? { ...s.auth, ...authStatus } : s.auth,
        oauthProviders: {
          openai: providers?.openai || s.oauthProviders.openai,
          claude: providers?.claude || s.oauthProviders.claude,
        },
        githubAuth: ghStatus
          ? { connected: Boolean(ghStatus.connected || ghStatus.authenticated), username: ghStatus.username || ghStatus.account || "" }
          : s.githubAuth,
      };
    });
    const curCfg = getState().config;
    if (curCfg.base_url || curCfg.has_api_key) {
      api
        .refreshModels()
        .then((cat) => {
          if (Array.isArray(cat?.chatModels) && cat.chatModels.length) {
            setState((s) => ({
              ...s,
              config: { ...s.config, models: cat.chatModels },
            }));
          }
        })
        .catch(() => {});
    }
    dialogsApi.openOnboardingIfNeeded();
  } catch (err) {
    console.warn("[AllUse boot] status fetch error:", err);
  }

  const activeId = await reloadThreads();
  await loadThreadMessages(activeId);
  renderChatFeed(getState());

  let sseWasDisconnected = false;
  connectSse({
    onEvent: handleSseEvent,
    onResync: (ev) => {
      setState({ connected: true });
      sseResync.trigger(ev);
    },
    onStatus: (ok) => {
      if (!ok) {
        if (sseHasConnectedOnce) sseWasDisconnected = true;
        setState({ connected: false });
        return;
      }
      const needsResync = sseHasConnectedOnce && sseWasDisconnected;
      sseHasConnectedOnce = true;
      sseWasDisconnected = false;
      setState({ connected: true });
      if (needsResync) {
        sseResync.trigger({ type: "resync_required", reason: "sse_reconnected" });
      }
    },
  });

  // Non-blocking background update check 1.5s after boot (silent when offline or already latest)
  window.setTimeout(() => {
    api
      .checkUpdate({ silent: true })
      .then((res) => {
        if (res && res.ok !== false && (res.update_available || res.hasUpdate)) {
          syncUpdateBadge(res);
        }
      })
      .catch(() => {});
  }, 1500);
}

boot();
