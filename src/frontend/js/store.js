// AllUse v1.0.7 — Unidirectional Reactive State Store & Monochrome Skin/Color-Scheme Manager

const THEME_STORAGE_KEY = "color-scheme";
const ACTIVE_THREAD_STORAGE_KEY = "alluse.activeThreadId";

function readStoredThreadId() {
  try {
    return String(localStorage.getItem(ACTIVE_THREAD_STORAGE_KEY) || "").trim();
  } catch {
    return "";
  }
}

export function saveStoredThreadId(threadId) {
  try {
    const clean = String(threadId || "").trim();
    if (clean) localStorage.setItem(ACTIVE_THREAD_STORAGE_KEY, clean);
    else localStorage.removeItem(ACTIVE_THREAD_STORAGE_KEY);
  } catch {}
}

function readStoredScheme() {
  try {
    const val = localStorage.getItem(THEME_STORAGE_KEY);
    return val === "dark" || val === "light" ? val : null;
  } catch {
    return null;
  }
}

export function getEffectiveColorScheme() {
  const stored = readStoredScheme();
  if (stored) return stored;
  return window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export function getStoredColorScheme() {
  return readStoredScheme();
}

function syncRootSkinAttr(resolved) {
  document.documentElement.dataset.skin = resolved === "light" ? "light" : "obsidian";
}

export function applyColorScheme(mode) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const normalized = mode === "dark" || mode === "light" ? mode : "system";
  try {
    if (normalized === "system") {
      localStorage.removeItem(THEME_STORAGE_KEY);
    } else {
      localStorage.setItem(THEME_STORAGE_KEY, normalized);
    }
  } catch {}
  if (meta) {
    meta.content = normalized === "system" ? "light dark" : normalized;
  }
  const resolved = getEffectiveColorScheme();
  syncRootSkinAttr(resolved);
  setState({
    themeOverride: normalized === "system" ? null : normalized,
    resolvedScheme: resolved,
  });
}

window.addEventListener("storage", (e) => {
  if (e.key === THEME_STORAGE_KEY) {
    const val = readStoredScheme();
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.content = val ?? "light dark";
    const resolved = getEffectiveColorScheme();
    syncRootSkinAttr(resolved);
    setState({ themeOverride: val, resolvedScheme: resolved });
  }
});

window.matchMedia?.("(prefers-color-scheme: dark)")?.addEventListener?.("change", () => {
  const resolved = getEffectiveColorScheme();
  syncRootSkinAttr(resolved);
  setState({ resolvedScheme: resolved });
});

const schemeMetaEl = document.querySelector('meta[name="color-scheme"]');
if (schemeMetaEl && typeof MutationObserver !== "undefined") {
  new MutationObserver(() => {
    const resolved = getEffectiveColorScheme();
    syncRootSkinAttr(resolved);
    if (state.resolvedScheme !== resolved) {
      setState({ themeOverride: readStoredScheme(), resolvedScheme: resolved });
    }
  }).observe(schemeMetaEl, { attributes: true, attributeFilter: ["content"] });
}

const initialState = {
  connected: false,
  productName: "AllUse",
  version: "1.0.7",
  platformBadge: "",
  config: {
    provider_name: "cheapai",
    base_url: "https://api.cheapai.im/v1",
    model: "gpt-6-astra",
    subagent_model: "",
    effort: "high",
    permission_mode: "auto",
    skin: "obsidian",
    language: "ko",
    split_browser_open: false,
    browser_width_ratio: 0.46,
    has_api_key: false,
    signed_in: false,
    auth_source: "none",
    web_origin: "https://cheapai.im",
    models: [],
    auto_load_user_rules: true,
    artex_enabled: true,
    ai_self_heal_enabled: true,
    onboarding_completed: true,
    default_image_model: "",
    default_image_model_pinned: false,
    default_video_model: "",
    default_video_model_pinned: false,
  },
  auth: {
    signedIn: false,
    username: "",
    keyName: "",
    authSource: "none",
    webOrigin: "https://cheapai.im",
  },
  oauthProviders: {
    openai: { connected: false, email: "", accountId: "" },
    claude: { connected: false, email: "", accountId: "" },
  },
  githubAuth: {
    connected: false,
    username: "",
  },
  rulesStatus: { enabled: true, globalRules: [], workspaceRules: [] },
  skillsStatus: { enabled: true, globalSkills: [], workspaceSkills: [] },
  subagentModels: [],
  themeOverride: readStoredScheme(),
  resolvedScheme: getEffectiveColorScheme(),
  sidebarCollapsed: false,
  canvasOpen: false,
  canvasTab: "browser",
  canvasRatio: 0.46,
  browserSplitDismissedByThread: {},
  previewTabs: [],
  activePreviewPath: "",
  threads: [],
  threadFilter: "",
  activeThreadId: readStoredThreadId(),
  messagesByThread: {},
  streamingByThread: {},
  queuedPromptsByThread: {},
  plansByThread: {},
  approvalsByThread: {},
  questionsByThread: {},
  artifactsByThread: {},
  activeArtifactId: null,
  diffsByThread: {},
  followupsByThread: {},
  usageByThread: {},
  contextStatsByThread: {},
  attachments: [],
  stashedPrompt: "",
  mode: "auto",
  browser: {
    tabs: [],
    active_tab_id: "",
    can_go_back: false,
    can_go_forward: false,
    takeover: false,
    zoom: 1,
  },
  memoryContent: "",
  vault: { logins: [], cards: [], identities: [], secrets: [] },
  crew: { members: [], board: [] },
};

syncRootSkinAttr(initialState.resolvedScheme);

let state = initialState;
const listeners = new Set();

export function getState() {
  return state;
}

export function setState(patch) {
  const next = typeof patch === "function" ? patch(state) : { ...state, ...patch };
  if (next === state) return state;
  state = next;
  for (const fn of listeners) {
    try {
      fn(state);
    } catch (err) {
      console.error("[AllUse store subscriber error]", err);
    }
  }
  return state;
}

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function getActiveThread() {
  return (
    state.threads.find((t) => t.id === state.activeThreadId) ||
    state.threads[0] ||
    null
  );
}

export function ensureThreadStream(threadId) {
  const existing = state.streamingByThread[threadId];
  if (existing) return existing;
  return {
    active: false,
    runId: 0,
    step: 0,
    startedAt: Date.now(),
    thinking: "",
    thinkingOpen: true,
    thinkingDone: false,
    thinkingElapsedMs: 0,
    text: "",
    tools: [],
  };
}

export function updateThreadStream(threadId, updater) {
  const prev = ensureThreadStream(threadId);
  const next = typeof updater === "function" ? updater(prev) : { ...prev, ...updater };
  setState({
    streamingByThread: {
      ...state.streamingByThread,
      [threadId]: next,
    },
  });
  return next;
}

export function emitToast(message, kind = "info", durationMs = 2800) {
  const host = document.getElementById("toastHost");
  if (!host) return;
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.role = "status";
  el.textContent = message;
  host.appendChild(el);
  window.setTimeout(() => {
    el.remove();
  }, durationMs);
}
