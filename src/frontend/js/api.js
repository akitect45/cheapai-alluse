// AllUse v1.0.7 — Loopback REST Client, Resilient SSE Stream & Native WebView2 IPC Bridge

export function detectBasePath(
  pathname = typeof window !== "undefined" ? window.location.pathname : "",
) {
  const match = String(pathname || "").match(/^(\/__erp_dev\/\d+)/);
  return match ? match[1].replace(/\/+$/, "") : "";
}

export const BASE_PATH = detectBasePath();

export function withBasePath(path) {
  const raw = String(path || "");
  if (!raw) return BASE_PATH || "/";
  if (/^(?:https?:|data:|blob:|mailto:|javascript:)/i.test(raw)) return raw;
  if (BASE_PATH && (raw === BASE_PATH || raw.startsWith(`${BASE_PATH}/`))) return raw;
  if (raw.startsWith("/")) return `${BASE_PATH}${raw}`;
  return BASE_PATH ? `${BASE_PATH}/${raw.replace(/^\.\//, "")}` : raw;
}

export function isNativeWebView() {
  return typeof window.ipc?.postMessage === "function";
}

export function postNativeIpc(payload) {
  try {
    if (typeof window.ipc?.postMessage === "function") {
      window.ipc.postMessage(JSON.stringify(payload));
      return true;
    }
  } catch (err) {
    console.warn("[AllUse IPC] postMessage failed", err);
  }
  return false;
}

let lastViewportSig = "";

export function notifyBrowserViewport(rect, force = false) {
  if (!isNativeWebView()) return;
  const active = Boolean(rect && rect.active && rect.width >= 8 && rect.height >= 8);
  const payload = active
    ? {
        kind: "browser_viewport_rect",
        active: true,
        x: Math.round(rect.x),
        y: Math.round(rect.y),
        width: Math.round(rect.width),
        height: Math.round(rect.height),
      }
    : { kind: "browser_viewport_rect", active: false, x: 0, y: 0, width: 0, height: 0 };
  const sig = `${payload.active ? 1 : 0}:${payload.x},${payload.y},${payload.width},${payload.height}`;
  if (!force && sig === lastViewportSig) return;
  lastViewportSig = sig;
  postNativeIpc(payload);
}

export function notifyOverlayCutout(el, { fullscreen = false } = {}) {
  if (!isNativeWebView()) return;
  if (!el) {
    postNativeIpc({ kind: "ui_overlay_rect", active: false, x: 0, y: 0, width: 0, height: 0 });
    window.dispatchEvent(new CustomEvent("alluse:overlay-change", { detail: { active: false } }));
    return;
  }
  if (fullscreen) {
    postNativeIpc({
      kind: "ui_overlay_rect",
      active: true,
      x: 0,
      y: 0,
      width: Math.max(window.innerWidth || 0, 1),
      height: Math.max(window.innerHeight || 0, 1),
      radius: 0,
    });
    window.dispatchEvent(new CustomEvent("alluse:overlay-change", { detail: { active: true, fullscreen: true } }));
    return;
  }
  const r = el.getBoundingClientRect();
  postNativeIpc({
    kind: "ui_overlay_rect",
    active: r.width > 0 && r.height > 0,
    x: r.left,
    y: r.top,
    width: r.width,
    height: r.height,
    radius: 14,
  });
  window.dispatchEvent(new CustomEvent("alluse:overlay-change", { detail: { active: r.width > 0 && r.height > 0 } }));
}

async function request(url, options = {}) {
  const init = {
    method: options.method || "GET",
    headers: { Accept: "application/json", ...(options.headers || {}) },
  };
  if (options.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.body);
  }
  const resp = await fetch(withBasePath(url), init);
  let data = {};
  try {
    data = await resp.json();
  } catch {
    data = { ok: resp.ok };
  }
  if (!resp.ok) {
    const msg = data?.error || `HTTP ${resp.status}`;
    throw new Error(msg);
  }
  return data;
}

export const api = {
  getStatus: () => request("/api/status"),
  getConfig: () => request("/api/config"),
  saveConfig: (patch) => request("/api/config", { method: "POST", body: patch }),
  refreshModels: () => request("/api/media/models"),
  testApi: (body) => request("/api/config/test-api", { method: "POST", body }),
  checkUpdate: (opts = {}) =>
    request(`/api/app/check-update${opts?.silent ? "?silent=1" : ""}`),
  applyUpdate: (body = {}) => request("/api/app/apply-update", { method: "POST", body }),
  getUsageDashboard: (model = "") =>
    request(`/api/app/usage-dashboard${model ? `?model=${encodeURIComponent(model)}` : ""}`),

  // CheapAI Device OAuth & API Key Auth
  getAuthStatus: () => request("/api/auth/status"),
  startDeviceAuth: (webOrigin = "", openBrowser = true) =>
    request("/api/auth/device/start", {
      method: "POST",
      body: { web_origin: webOrigin || undefined, open_browser: openBrowser },
    }),
  pollDeviceAuth: (requestId) =>
    request("/api/auth/device/poll", { method: "POST", body: { requestId, request_id: requestId } }),
  cancelDeviceAuth: (requestId = "") =>
    request("/api/auth/device/cancel", { method: "POST", body: { requestId, request_id: requestId } }),
  connectApiKey: (body) => request("/api/auth/api-key", { method: "POST", body }),
  logoutAuth: () => request("/api/auth/logout", { method: "POST", body: {} }),
  openExternalUrl: (url) => request("/api/auth/open-url", { method: "POST", body: { url } }),

  // OpenAI Codex & Claude OAuth
  getOAuthStatus: () => request("/api/oauth/status"),
  startOAuth: (provider, openBrowser = true) =>
    request(`/api/oauth/${encodeURIComponent(provider)}/start`, {
      method: "POST",
      body: { open_browser: openBrowser },
    }),
  exchangeOAuth: (provider, codeOrUrl, sessionId = "") =>
    request(`/api/oauth/${encodeURIComponent(provider)}/exchange`, {
      method: "POST",
      body: {
        code: codeOrUrl,
        ...(sessionId ? { sessionId } : {}),
      },
    }),
  refreshOAuth: (provider) =>
    request(`/api/oauth/${encodeURIComponent(provider)}/refresh`, { method: "POST", body: {} }),
  disconnectOAuth: (provider) =>
    request(`/api/oauth/${encodeURIComponent(provider)}/disconnect`, { method: "POST", body: {} }),

  // GitHub CLI OAuth
  getGithubStatus: () => request("/api/github/status"),
  connectGithub: () => request("/api/github/connect", { method: "POST", body: {} }),
  disconnectGithub: () => request("/api/github/disconnect", { method: "POST", body: {} }),

  // Rules, Skills & Subagent Model Defaults
  getRulesStatus: (workspace = "") =>
    request(`/api/rules/status${workspace ? `?workspace=${encodeURIComponent(workspace)}` : ""}`),
  setRuleSelection: (pathKey, selected) =>
    request("/api/rules/selection", { method: "POST", body: { pathKey, selected: Boolean(selected) } }),
  getSkillsStatus: (workspace = "") =>
    request(`/api/skills/status${workspace ? `?workspace=${encodeURIComponent(workspace)}` : ""}`),
  getSubagentModels: () => request("/api/subagents/models"),

  windowControl: (action) => {
    if (!postNativeIpc({ kind: "window_control", action })) {
      return request("/api/window/control", { method: "POST", body: { action } }).catch(() => ({}));
    }
    return Promise.resolve({ ok: true });
  },

  listThreads: (includeId = "") =>
    request(`/api/threads${includeId ? `?include_id=${encodeURIComponent(includeId)}` : ""}`),
  createThread: (body = {}) => request("/api/threads", { method: "POST", body }),
  renameThread: (id, title) =>
    request("/api/threads/rename", { method: "POST", body: { id, thread_id: id, title } }),
  deleteThread: (id) =>
    request("/api/threads/delete", { method: "POST", body: { id, thread_id: id } }),
  duplicateThread: (id) =>
    request("/api/threads/duplicate", { method: "POST", body: { id, thread_id: id } }),
  clearThread: (id) =>
    request("/api/threads/clear", { method: "POST", body: { id, thread_id: id } }),

  listMessages: (threadId, limit = 80) =>
    request(`/api/messages?thread_id=${encodeURIComponent(threadId)}&limit=${limit}`),
  rewindMessage: (threadId, messageId) =>
    request("/api/messages/rewind", {
      method: "POST",
      body: { thread_id: threadId, message_id: messageId },
    }),
  bookmarkMessage: (messageId) =>
    request("/api/messages/bookmark", {
      method: "POST",
      body: { id: messageId, message_id: messageId },
    }),
  searchMessages: (q) => request(`/api/search?q=${encodeURIComponent(q)}`),

  sendChat: (body) => request("/api/chat", { method: "POST", body }),
  interruptSendChat: (body) =>
    request("/api/chat/interrupt-send", { method: "POST", body }),
  steerChat: (threadId, message) =>
    request("/api/chat/steer", { method: "POST", body: { thread_id: threadId, message } }),
  cancelQueuedPrompt: (threadId, queueId = "") =>
    request("/api/chat/queue/cancel", {
      method: "POST",
      body: queueId ? { thread_id: threadId, queue_id: queueId } : { thread_id: threadId },
    }),
  stopChat: (threadId) =>
    request("/api/stop", { method: "POST", body: { thread_id: threadId } }),

  stageAttachment: (body) =>
    request("/api/chat/attachments/stage", { method: "POST", body }),
  removeAttachment: (id) =>
    request("/api/chat/attachments/remove", { method: "POST", body: { id } }),

  getPlan: (threadId) =>
    request(`/api/plan?thread_id=${encodeURIComponent(threadId)}`),
  getApprovals: (threadId) =>
    request(`/api/approvals?thread_id=${encodeURIComponent(threadId)}`),
  respondApproval: (id, decision) =>
    request("/api/approvals/respond", { method: "POST", body: { id, decision } }),
  getQuestions: (threadId) =>
    request(`/api/questions?thread_id=${encodeURIComponent(threadId)}`),
  respondQuestion: (id, answers, customText = "", cancelled = false, rememberDefault = false) =>
    request("/api/questions/respond", {
      method: "POST",
      body: {
        id,
        question_id: id,
        selected: answers,
        answers,
        custom_text: customText,
        dismissed: cancelled,
        cancelled,
        remember_default: Boolean(rememberDefault),
      },
    }),
  getFilePreview: (filePath, workspace = "") => {
    const qs = new URLSearchParams({ path: filePath });
    if (workspace) qs.set("workspace", workspace);
    return request(`/api/files/preview?${qs.toString()}`);
  },
  getArtifacts: (threadId) =>
    request(`/api/artifacts?thread_id=${encodeURIComponent(threadId)}`),
  getFollowups: (body) =>
    request("/api/chat/followups", { method: "POST", body }),

  getBrowserState: (threadId) =>
    request(`/api/browser/state?thread_id=${encodeURIComponent(threadId)}`),
  browserAction: (body) =>
    request("/api/browser/action", { method: "POST", body }),

  getMemory: () => request("/api/memory"),
  saveMemory: (content) => request("/api/memory", { method: "POST", body: { content } }),
  getVault: () => request("/api/vault"),
  getTotp: (query) => request("/api/vault/totp", { method: "POST", body: { query } }),

  getCrewStatus: (threadId) =>
    request(`/api/crew/status?thread_id=${encodeURIComponent(threadId)}`),
  getCrewBoard: (threadId) =>
    request(`/api/crew/board?thread_id=${encodeURIComponent(threadId)}`),
  postCrewMessage: (threadId, text) =>
    request("/api/crew/post", { method: "POST", body: { thread_id: threadId, text } }),
};

export function createResyncCoalescer(resyncFn, { minIntervalMs = 250 } = {}) {
  let inFlight = false;
  let pendingEvent = null;
  let timer = null;
  let lastRunAt = 0;
  let disposed = false;

  async function run(ev) {
    if (disposed) return;
    inFlight = true;
    lastRunAt = Date.now();
    try {
      await resyncFn(ev);
    } catch {
      // Caller handles or ignores transient resync errors
    } finally {
      inFlight = false;
      if (!disposed && pendingEvent !== null) {
        const nextEv = pendingEvent;
        pendingEvent = null;
        schedule(nextEv);
      }
    }
  }

  function schedule(ev) {
    if (disposed) return;
    if (inFlight) {
      pendingEvent = ev;
      return;
    }
    const elapsed = Date.now() - lastRunAt;
    const wait = lastRunAt > 0 && elapsed < minIntervalMs ? minIntervalMs - elapsed : 0;
    if (wait <= 0) {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      run(ev);
      return;
    }
    pendingEvent = ev;
    if (!timer) {
      timer = globalThis.setTimeout(() => {
        timer = null;
        if (disposed) return;
        const nextEv = pendingEvent;
        pendingEvent = null;
        if (nextEv !== null) run(nextEv);
      }, wait);
    }
  }

  return {
    trigger(ev = { type: "resync_required" }) {
      schedule(ev);
    },
    dispose() {
      disposed = true;
      pendingEvent = null;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    },
  };
}

export function reconcileThreadStreamFromSnapshot(
  prevStream,
  liveStream,
  { fetchedOk = true, snapshotStartedAt = 0, lastCompletedRunId = 0 } = {},
) {
  if (!fetchedOk) return prevStream;

  const prevActive = Boolean(prevStream?.active);
  const prevRunId = Number(prevStream?.runId || 0);
  const prevStep = Number(prevStream?.step || 0);
  const prevStartedAt = Number(prevStream?.startedAt || 0);
  const prevCompletedAt = Number(prevStream?.completedAt || 0);
  const completedRunId = Math.max(
    Number(lastCompletedRunId || 0),
    Number(prevStream?.lastCompletedRunId || 0),
    !prevActive ? prevRunId : 0,
  );

  if (liveStream?.running) {
    const liveRunId = Number(liveStream.run_id || 0);
    const liveStep = Math.max(1, Number(liveStream.step || 1));
    const liveThinking = typeof liveStream.thinking_buffer === "string" ? liveStream.thinking_buffer : "";
    const liveText = typeof liveStream.text_buffer === "string" ? liveStream.text_buffer : "";

    // Guard 1: Never revive a turn that already completed locally while the snapshot was in flight.
    if (liveRunId > 0 && completedRunId > 0 && liveRunId <= completedRunId) {
      return prevStream;
    }
    if (
      !prevActive &&
      snapshotStartedAt > 0 &&
      prevCompletedAt >= snapshotStartedAt &&
      (liveRunId === 0 || prevRunId === 0 || liveRunId <= completedRunId)
    ) {
      return prevStream;
    }

    // Guard 2: Never regress runId or clobber a newer/optimistic turn started after snapshotStartedAt.
    if (liveRunId > 0 && prevRunId > 0 && liveRunId < prevRunId) {
      return prevStream;
    }
    if (
      prevActive &&
      prevStream?.optimistic &&
      snapshotStartedAt > 0 &&
      prevStartedAt >= snapshotStartedAt &&
      (liveRunId === 0 || liveRunId <= prevRunId)
    ) {
      return prevStream;
    }

    // Guard 3: Monotonic (runId, step) merge for an already-active run.
    const sameActiveRun =
      prevActive &&
      !prevStream?.optimistic &&
      (liveRunId === 0 || prevRunId === 0 || liveRunId === prevRunId);

    if (sameActiveRun) {
      if (prevStep > 0 && liveStep < prevStep) {
        return prevStream;
      }
      if (liveStep === prevStep) {
        const prevThinking = typeof prevStream?.thinking === "string" ? prevStream.thinking : "";
        const prevText = typeof prevStream?.text === "string" ? prevStream.text : "";
        const mergedThinking = liveThinking.length > prevThinking.length ? liveThinking : prevThinking;
        const mergedText = liveText.length > prevText.length ? liveText : prevText;
        return {
          ...prevStream,
          active: true,
          optimistic: false,
          runId: Math.max(liveRunId, prevRunId),
          lastCompletedRunId: completedRunId,
          completedAt: prevCompletedAt,
          step: prevStep || liveStep,
          startedAt: prevStartedAt || Number(liveStream.started_at || 0) * 1000 || Date.now(),
          thinking: mergedThinking,
          thinkingOpen: prevStream?.thinkingOpen ?? !mergedText,
          thinkingDone: Boolean(mergedText || prevStream?.thinkingDone),
          thinkingElapsedMs: prevStream?.thinkingElapsedMs || 0,
          text: mergedText,
          tools: Array.isArray(prevStream?.tools) ? prevStream.tools : [],
        };
      }
      // Backend cleanly advanced to a newer step (server resets step buffers on step transition).
      return {
        ...prevStream,
        active: true,
        optimistic: false,
        runId: Math.max(liveRunId, prevRunId),
        lastCompletedRunId: completedRunId,
        completedAt: prevCompletedAt,
        step: liveStep,
        startedAt: prevStartedAt || Number(liveStream.started_at || 0) * 1000 || Date.now(),
        thinking: liveThinking,
        thinkingOpen: !liveText,
        thinkingDone: Boolean(liveText),
        thinkingElapsedMs: prevStream?.thinkingElapsedMs || 0,
        text: liveText,
        tools: Array.isArray(prevStream?.tools) ? prevStream.tools : [],
      };
    }

    // Hydrate a newly discovered or genuinely newer active run from snapshot.
    return {
      active: true,
      optimistic: false,
      runId: Math.max(liveRunId, prevRunId),
      lastCompletedRunId: completedRunId,
      completedAt: prevCompletedAt,
      step: liveStep,
      startedAt: Number(liveStream.started_at || 0) * 1000 || Date.now(),
      thinking: liveThinking,
      thinkingOpen: !liveText,
      thinkingDone: Boolean(liveText),
      thinkingElapsedMs: 0,
      text: liveText,
      tools: [],
    };
  }

  // Snapshot reports no running turn: protect newer/optimistic active turns started after snapshotStartedAt.
  const liveRunId = Number(liveStream?.run_id || 0);
  if (prevActive) {
    if (prevStream?.optimistic) {
      return prevStream;
    }
    if (snapshotStartedAt > 0 && prevStartedAt >= snapshotStartedAt) {
      return prevStream;
    }
    if (liveRunId > 0 && prevRunId > 0 && liveRunId < prevRunId) {
      return prevStream;
    }
  }

  if (
    prevStream &&
    (prevStream.active ||
      prevStream.text ||
      prevStream.thinking ||
      (Array.isArray(prevStream.tools) && prevStream.tools.length > 0))
  ) {
    const resolvedRunId = Math.max(prevRunId, liveRunId);
    return {
      active: false,
      optimistic: false,
      runId: resolvedRunId,
      lastCompletedRunId: Math.max(completedRunId, resolvedRunId),
      completedAt: prevCompletedAt || Date.now(),
      step: 0,
      startedAt: 0,
      thinking: "",
      thinkingOpen: false,
      thinkingDone: true,
      thinkingElapsedMs: 0,
      text: "",
      tools: [],
    };
  }
  return prevStream;
}

export function mergeThreadMessagesFromSnapshot(
  prevMessages = [],
  snapshotMessages = [],
  { snapshotStartedAt = 0 } = {},
) {
  const base = Array.isArray(snapshotMessages) ? [...snapshotMessages] : [];
  if (!Array.isArray(prevMessages) || prevMessages.length === 0) {
    return base;
  }

  const seenIds = new Set(base.map((m) => m?.id).filter(Boolean));
  const tailSinceOppositeRole = (list, role) => {
    const opposite = role === "user" ? "assistant" : "user";
    let startIdx = 0;
    for (let i = list.length - 1; i >= 0; i -= 1) {
      if (String(list[i]?.role || "").toLowerCase() === opposite) {
        startIdx = i + 1;
        break;
      }
    }
    return list.slice(startIdx);
  };

  for (const m of prevMessages) {
    if (!m || typeof m !== "object") continue;
    const idStr = String(m.id || "");
    const isOptimistic = idStr.startsWith("local-u-") || idStr.startsWith("local-steer-");
    const addedAfterSnapshot =
      snapshotStartedAt > 0 && Number(m._clientAddedAt || 0) >= snapshotStartedAt;

    if (!isOptimistic && !addedAfterSnapshot) continue;
    if (idStr && seenIds.has(idStr)) continue;

    const role = String(m.role || "").toLowerCase();
    const trimmed = String(m.content || "").trim();
    const tail = tailSinceOppositeRole(base, role);

    const alreadyPersisted = tail.some((existing) => {
      if (!existing || String(existing.role || "").toLowerCase() !== role) return false;
      if (m.steer_id && existing.steer_id && m.steer_id === existing.steer_id) return true;
      if (Boolean(m.is_steer) !== Boolean(existing.is_steer)) return false;
      const existingTrimmed = String(existing.content || "").trim();
      if (trimmed && existingTrimmed === trimmed) return true;
      if (
        !trimmed &&
        role === "assistant" &&
        Array.isArray(m.tools) &&
        m.tools.length > 0 &&
        Array.isArray(existing.tools) &&
        existing.tools.length >= m.tools.length
      ) {
        return true;
      }
      return false;
    });

    if (alreadyPersisted) continue;
    base.push(m);
    if (idStr) seenIds.add(idStr);
  }

  return base;
}

export function connectSse({ onEvent, onStatus, onResync }) {
  let es = null;
  let retryDelay = 700;
  let closed = false;
  let retryTimer = null;

  function open() {
    if (closed) return;
    try {
      const EventSourceCtor = globalThis.EventSource;
      es = new EventSourceCtor(withBasePath("/api/events"));
    } catch {
      scheduleReconnect();
      return;
    }

    es.onopen = () => {
      retryDelay = 700;
      onStatus?.(true);
    };

    es.onmessage = (msg) => {
      if (!msg?.data) return;
      try {
        const parsed = JSON.parse(msg.data);
        if (parsed?.type === "resync_required" && typeof onResync === "function") {
          onResync(parsed);
          return;
        }
        onEvent?.(parsed);
      } catch {
        // Ignore malformed ping/comment payload
      }
    };

    es.onerror = () => {
      onStatus?.(false);
      try {
        es?.close();
      } catch {}
      es = null;
      scheduleReconnect();
    };
  }

  function scheduleReconnect() {
    if (closed || retryTimer) return;
    retryTimer = globalThis.setTimeout(() => {
      retryTimer = null;
      retryDelay = Math.min(retryDelay * 1.6, 6000);
      open();
    }, retryDelay);
  }

  open();

  return () => {
    closed = true;
    if (retryTimer) clearTimeout(retryTimer);
    try {
      es?.close();
    } catch {}
  };
}
