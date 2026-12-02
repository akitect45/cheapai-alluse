// AllUse v1.0.7 — Native <dialog closedby="any"> Command Palette (Ctrl+K), Settings & Onboarding Modal
// Preserves CheapAI / OpenAI / Claude / GitHub OAuth, Rules individual selection, Skills inspector & Subagent defaults.

import { api, BASE_PATH, notifyOverlayCutout } from "./api.js";
import { buildEffortOptions, resolveModelEfforts, SLASH_COMMANDS } from "./composer.js";
import { createDropdown } from "./dropdown.js";
import { escapeHtml } from "./markdown.js";
import {
  applyColorScheme,
  emitToast,
  getEffectiveColorScheme,
  getState,
  getStoredColorScheme,
  setState,
} from "./store.js";

function installLightDismissFallback(dialog) {
  if (!dialog) return;
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) dialog.close();
    });
  }
  dialog.addEventListener("close", () => notifyOverlayCutout(null));
}

export function initDialogs({
  onNewThread,
  onSelectThread,
  onToggleCanvas,
  onSlashAction,
  onSetPermissionMode,
}) {
  const cmdDialog = document.getElementById("cmdDialog");
  const paletteInput = document.getElementById("paletteInput");
  const paletteList = document.getElementById("paletteList");

  const settingsDialog = document.getElementById("settingsDialog");
  const settingsForm = document.getElementById("settingsForm");
  const cheapaiAuthTitle = document.getElementById("cheapaiAuthTitle");
  const cheapaiAuthSub = document.getElementById("cheapaiAuthSub");
  const cheapaiLoginBtn = document.getElementById("cheapaiLoginBtn");
  const cheapaiUsageBtn = document.getElementById("cheapaiUsageBtn");
  const cheapaiLogoutBtn = document.getElementById("cheapaiLogoutBtn");
  const openaiOAuthStatus = document.getElementById("openaiOAuthStatus");
  const openaiOAuthBtn = document.getElementById("openaiOAuthBtn");
  const openaiOAuthDisconnectBtn = document.getElementById("openaiOAuthDisconnectBtn");
  const claudeOAuthStatus = document.getElementById("claudeOAuthStatus");
  const claudeOAuthBtn = document.getElementById("claudeOAuthBtn");
  const claudeOAuthDisconnectBtn = document.getElementById("claudeOAuthDisconnectBtn");
  const githubOAuthStatus = document.getElementById("githubOAuthStatus");
  const githubOAuthBtn = document.getElementById("githubOAuthBtn");
  const githubOAuthDisconnectBtn = document.getElementById("githubOAuthDisconnectBtn");
  const oauthManualBox = document.getElementById("oauthManualBox");
  const oauthManualTitle = document.getElementById("oauthManualTitle");
  const oauthManualHint = document.getElementById("oauthManualHint");
  const oauthManualCodeInput = document.getElementById("oauthManualCodeInput");
  const oauthManualSubmitBtn = document.getElementById("oauthManualSubmitBtn");
  const oauthManualCancelBtn = document.getElementById("oauthManualCancelBtn");
  const setBaseUrl = document.getElementById("setBaseUrl");
  const setApiKey = document.getElementById("setApiKey");
  const setModel = document.getElementById("setModel");
  const setEffortHost = document.getElementById("setEffortHost");
  const setSubagentModelHost = document.getElementById("setSubagentModelHost");
  const setPermModeHost = document.getElementById("setPermModeHost");
  const setAutoRules = document.getElementById("setAutoRules");
  const setArtexEnabled = document.getElementById("setArtexEnabled");
  const setSelfHeal = document.getElementById("setSelfHeal");
  const rulesInspectorList = document.getElementById("rulesInspectorList");
  const skillsInspectorList = document.getElementById("skillsInspectorList");
  const testApiBtn = document.getElementById("testApiBtn");
  const mediaPinRow = document.getElementById("mediaPinRow");
  const mediaPinList = document.getElementById("mediaPinList");
  const checkUpdateBtn = document.getElementById("checkUpdateBtn");
  const applyUpdateBtn = document.getElementById("applyUpdateBtn");
  const updateResultEl = document.getElementById("updateResult");
  const settingsUpdateGroup = document.getElementById("settingsUpdateGroup");
  const themeGroup = document.getElementById("triThemeGroup");

  const onboardingDialog = document.getElementById("onboardingDialog");
  const onboardThemeGroup = document.getElementById("onboardThemeGroup");
  const onboardCheapAiBtn = document.getElementById("onboardCheapAiBtn");
  const onboardGithubBtn = document.getElementById("onboardGithubBtn");
  const onboardingCloseBtn = document.getElementById("onboardingCloseBtn");
  const onboardingDoneBtn = document.getElementById("onboardingDoneBtn");

  let latestUpdateInfo = null;
  let devicePollTimer = null;
  let pendingOAuth = null;

  const setEffortDd = createDropdown(setEffortHost, {
    id: "setEffortHost",
    ariaLabel: "기본 추론 강도",
    variant: "field",
    placement: "bottom",
    placeholder: "추론 높음",
  });

  const setSubagentModelDd = createDropdown(setSubagentModelHost, {
    id: "setSubagentModelHost",
    ariaLabel: "서브에이전트 기본 모델",
    variant: "field",
    placement: "bottom",
    placeholder: "자동 선택 (호출 가능 모델)",
  });

  const setPermModeDd = createDropdown(setPermModeHost, {
    id: "setPermModeHost",
    ariaLabel: "기본 권한 모드",
    variant: "field",
    placement: "bottom",
    placeholder: "Auto",
  });
  setPermModeDd?.setOptions(
    [
      { value: "yolo", label: "Yolo", sub: "모든 도구·명령 승인 없이 즉시 실행" },
      { value: "auto", label: "Auto", sub: "일반 작업 자동 실행, 파괴적 명령만 길게 눌러 승인" },
      { value: "plan", label: "Plan", sub: "읽기·분석·계획만 허용" },
    ],
    "auto",
  );

  installLightDismissFallback(cmdDialog);
  installLightDismissFallback(settingsDialog);
  installLightDismissFallback(onboardingDialog);

  let paletteEntries = [];
  let paletteIdx = 0;

  function buildPaletteEntries(query) {
    const q = (query || "").trim().toLowerCase();
    const st = getState();
    const quick = [
      { group: "빠른 작업", title: "새 대화 시작", kbd: "Ctrl+N", run: () => onNewThread?.() },
      { group: "빠른 작업", title: "브라우저 분할 캔버스 토글", kbd: "Ctrl+\\", run: () => onToggleCanvas?.("browser") },
      { group: "빠른 작업", title: "아티팩트 캔버스 열기", kbd: "", run: () => onToggleCanvas?.("artifact") },
      { group: "빠른 작업", title: "메모리 · 로컬 금고 열기", kbd: "", run: () => onToggleCanvas?.("memory") },
      { group: "빠른 작업", title: "AllCrew 팀 보드 열기", kbd: "", run: () => onToggleCanvas?.("crew") },
      { group: "빠른 작업", title: "다크 / 라이트 테마 전환", kbd: "", run: () => {
        const next = getEffectiveColorScheme() === "dark" ? "light" : "dark";
        applyColorScheme(next);
        api.saveConfig({ skin: next === "light" ? "light" : "obsidian" }).catch(() => {});
        emitToast(`${next === "dark" ? "Obsidian 다크" : "Pure 라이트"} 테마로 전환했습니다.`, "ok");
      }},
      { group: "빠른 작업", title: "권한 모드: Yolo (전체 권한)", kbd: "", run: () => onSetPermissionMode?.("yolo") },
      { group: "빠른 작업", title: "권한 모드: Auto (기본)", kbd: "", run: () => onSetPermissionMode?.("auto") },
      { group: "빠른 작업", title: "권한 모드: Plan (계획 전용)", kbd: "", run: () => onSetPermissionMode?.("plan") },
      { group: "빠른 작업", title: "설정 열기", kbd: "", run: () => openSettings() },
    ];

    const cmds = SLASH_COMMANDS.map((c) => ({
      group: "슬래시 명령",
      title: `${c.cmd} — ${c.desc}`,
      kbd: "",
      run: () => onSlashAction?.(c.cmd),
    }));

    const threads = st.threads.slice(0, 12).map((t) => ({
      group: "최근 스레드",
      title: t.title || "제목 없는 대화",
      kbd: "",
      run: () => onSelectThread?.(t.id),
    }));

    const all = [...quick, ...cmds, ...threads];
    if (!q) return all.slice(0, 16);
    return all.filter((item) => item.title.toLowerCase().includes(q));
  }

  function renderPalette() {
    if (!paletteList) return;
    paletteEntries = buildPaletteEntries(paletteInput?.value || "");
    if (paletteIdx >= paletteEntries.length) paletteIdx = 0;

    paletteList.innerHTML = "";
    if (!paletteEntries.length) {
      paletteList.innerHTML = `<div style="padding:18px;text-align:center;color:var(--ink-3);font-size:13px">일치하는 명령이나 대화가 없습니다.</div>`;
      return;
    }

    let lastGroup = "";
    paletteEntries.forEach((entry, idx) => {
      if (entry.group !== lastGroup) {
        lastGroup = entry.group;
        const grp = document.createElement("div");
        grp.className = "palette-group";
        grp.textContent = lastGroup;
        paletteList.appendChild(grp);
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `pop-item${idx === paletteIdx ? " selected" : ""}`;
      btn.innerHTML = `
        <span>${escapeHtml(entry.title)}</span>
        ${entry.kbd ? `<span class="kbd-hint">${escapeHtml(entry.kbd)}</span>` : ""}
      `;
      btn.addEventListener("click", () => {
        cmdDialog?.close();
        entry.run?.();
      });
      paletteList.appendChild(btn);
    });
  }

  function openPalette() {
    if (!cmdDialog) return;
    if (cmdDialog.open) {
      cmdDialog.close();
      return;
    }
    if (paletteInput) paletteInput.value = "";
    paletteIdx = 0;
    renderPalette();
    cmdDialog.showModal();
    notifyOverlayCutout(cmdDialog, { fullscreen: true });
    paletteInput?.focus();
  }

  paletteInput?.addEventListener("input", () => {
    paletteIdx = 0;
    renderPalette();
  });

  paletteInput?.addEventListener("keydown", (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (paletteEntries.length) {
        paletteIdx = (paletteIdx + 1) % paletteEntries.length;
        renderPalette();
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (paletteEntries.length) {
        paletteIdx = (paletteIdx - 1 + paletteEntries.length) % paletteEntries.length;
        renderPalette();
      }
    } else if (e.key === "Enter") {
      e.preventDefault();
      const target = paletteEntries[paletteIdx];
      if (target) {
        cmdDialog?.close();
        target.run?.();
      }
    }
  });

  function syncThemeButtons() {
    if (!themeGroup) return;
    const stored = getStoredColorScheme() || "system";
    const sysDark = window.matchMedia?.("(prefers-color-scheme: dark)").matches;
    themeGroup.querySelectorAll("[data-theme-opt]").forEach((btn) => {
      const val = btn.dataset.themeOpt;
      btn.classList.toggle("active", val === stored);
      if (val === "system") {
        btn.textContent = `시스템 (${sysDark ? "다크" : "라이트"})`;
      }
    });
  }

  themeGroup?.addEventListener("click", (e) => {
    const btn = e.target.closest?.("[data-theme-opt]");
    if (!btn) return;
    const mode = btn.dataset.themeOpt;
    applyColorScheme(mode);
    syncThemeButtons();
    const resolved = getEffectiveColorScheme();
    api.saveConfig({ skin: resolved === "light" ? "light" : "obsidian" }).catch(() => {});
  });

  function syncSettingsEffortOptions(modelId, currentEffort) {
    if (!setEffortDd) return;
    const cfg = getState().config;
    const modelObj = (cfg.models || []).find((m) => m.id === modelId);
    const info = resolveModelEfforts(modelObj);
    if (!info.reasoning || !info.efforts.length) {
      setEffortDd.setOptions([{ value: "none", label: "추론 미지원", sub: "이 모델은 추론 등급을 사용하지 않습니다" }], "none");
      setEffortDd.setDisabled(true, "추론 미지원");
    } else {
      const opts = buildEffortOptions(info.efforts, info.locked);
      const val = info.efforts.includes(currentEffort) ? currentEffort : info.defaultEffort;
      setEffortDd.setOptions(opts, val);
      setEffortDd.setDisabled(info.locked);
    }
  }

  function syncAuthUI(st = getState()) {
    const auth = st.auth || {};
    const signedIn = Boolean(auth.signedIn || st.config.has_api_key);
    if (cheapaiAuthTitle) {
      cheapaiAuthTitle.textContent = signedIn
        ? `${auth.username || auth.keyName || "CheapAI 계정"} · 연결됨`
        : "CheapAI 연결 안 됨";
    }
    if (cheapaiAuthSub) {
      cheapaiAuthSub.textContent = signedIn
        ? `${st.config.base_url || "https://api.cheapai.im/v1"} · 키 안전 보관 중`
        : "CheapAI 계정으로 로그인하면 모델 카탈로그와 사용량을 자동 동기화합니다.";
    }
    if (cheapaiLoginBtn) cheapaiLoginBtn.hidden = signedIn;
    if (cheapaiUsageBtn) cheapaiUsageBtn.hidden = !signedIn;
    if (cheapaiLogoutBtn) cheapaiLogoutBtn.hidden = !signedIn;

    const oa = st.oauthProviders?.openai || {};
    if (openaiOAuthStatus) openaiOAuthStatus.textContent = oa.connected ? (oa.email || "연결됨") : "미연결";
    if (openaiOAuthBtn) openaiOAuthBtn.hidden = Boolean(oa.connected);
    if (openaiOAuthDisconnectBtn) openaiOAuthDisconnectBtn.hidden = !oa.connected;

    const cl = st.oauthProviders?.claude || {};
    if (claudeOAuthStatus) claudeOAuthStatus.textContent = cl.connected ? (cl.email || "연결됨") : "미연결";
    if (claudeOAuthBtn) claudeOAuthBtn.hidden = Boolean(cl.connected);
    if (claudeOAuthDisconnectBtn) claudeOAuthDisconnectBtn.hidden = !cl.connected;

    const gh = st.githubAuth || {};
    if (githubOAuthStatus) githubOAuthStatus.textContent = gh.connected ? (gh.username || "연결됨") : "미연결";
    if (githubOAuthBtn) githubOAuthBtn.hidden = Boolean(gh.connected);
    if (githubOAuthDisconnectBtn) githubOAuthDisconnectBtn.hidden = !gh.connected;
  }

  function syncPinnedMediaUI(cfg = getState().config) {
    if (!mediaPinRow || !mediaPinList) return;
    const pinned = [];
    if (cfg.default_image_model_pinned && cfg.default_image_model) {
      pinned.push({ kind: "image", label: "기본 이미지 모델", model: cfg.default_image_model });
    }
    if (cfg.default_video_model_pinned && cfg.default_video_model) {
      pinned.push({ kind: "video", label: "기본 영상 모델", model: cfg.default_video_model });
    }
    mediaPinRow.hidden = pinned.length === 0;
    mediaPinList.innerHTML = "";
    for (const item of pinned) {
      const row = document.createElement("div");
      row.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:10px";
      const copy = document.createElement("div");
      copy.innerHTML = `<div style="font-size:12px;color:var(--ink-3)">${escapeHtml(item.label)} (고정됨)</div><div class="mono" style="font-size:12.5px;color:var(--ink-1)">${escapeHtml(item.model)}</div>`;
      const unpinBtn = document.createElement("button");
      unpinBtn.type = "button";
      unpinBtn.className = "btn btn-ghost";
      unpinBtn.style.height = "26px";
      unpinBtn.style.fontSize = "11.5px";
      unpinBtn.textContent = "고정 해제";
      unpinBtn.addEventListener("click", async () => {
        const patch =
          item.kind === "video"
            ? { default_video_model_pinned: false }
            : { default_image_model_pinned: false };
        try {
          await api.saveConfig(patch);
          setState((s) => ({ ...s, config: { ...s.config, ...patch } }));
          syncPinnedMediaUI(getState().config);
          emitToast(`${item.label} 고정을 해제했습니다.`, "ok");
        } catch (err) {
          emitToast(`고정 해제 실패: ${err.message}`, "err");
        }
      });
      row.append(copy, unpinBtn);
      mediaPinList.appendChild(row);
    }
  }

  function renderRulesInspector(rulesData) {
    if (!rulesInspectorList) return;
    const allRules = [
      ...(rulesData?.globalRules || []).map((r) => ({ ...r, scope: "글로벌" })),
      ...(rulesData?.workspaceRules || []).map((r) => ({ ...r, scope: "워크스페이스" })),
    ];
    rulesInspectorList.innerHTML = "";
    if (!allRules.length) {
      rulesInspectorList.innerHTML = `<span style="font-size:12px;color:var(--ink-3)">감지된 규칙 파일이 없습니다.</span>`;
      return;
    }
    for (const r of allRules) {
      const ruleKey = r.pathKey || r.canonicalPath || r.path || "";
      const row = document.createElement("label");
      row.className = "q-option-label";
      row.style.fontSize = "12px";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = r.selected !== false;
      cb.dataset.pathKey = ruleKey;
      cb.addEventListener("change", async () => {
        try {
          await api.setRuleSelection(ruleKey, cb.checked);
          emitToast(`규칙 ${cb.checked ? "활성화" : "제외"} 적용됨`, "ok");
        } catch (err) {
          cb.checked = !cb.checked;
          emitToast(`규칙 변경 실패: ${err.message}`, "err");
        }
      });
      const txt = document.createElement("span");
      txt.className = "mono";
      txt.textContent = `[${r.scope}] ${r.label || r.name || r.path}`;
      row.append(cb, txt);
      rulesInspectorList.appendChild(row);
    }
  }

  function renderSkillsInspector(skillsData) {
    if (!skillsInspectorList) return;
    const allSkills = [
      ...(skillsData?.globalSkills || []).map((s) => ({ ...s, scope: "글로벌" })),
      ...(skillsData?.workspaceSkills || []).map((s) => ({ ...s, scope: "워크스페이스" })),
    ];
    if (!allSkills.length) {
      skillsInspectorList.innerHTML = `<span style="font-size:12px;color:var(--ink-3)">감지된 SKILL.md 스킬이 없습니다.</span>`;
      return;
    }
    skillsInspectorList.innerHTML = allSkills
      .map(
        (sk) => `<div style="display:flex;justify-content:space-between;gap:8px;font-size:12px">
          <strong class="mono">${escapeHtml(sk.name || "")}</strong>
          <span style="color:var(--ink-3);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(sk.description || sk.scope)}</span>
        </div>`,
      )
      .join("");
  }

  function refreshSettingsInspectors() {
    const st = getState();
    const activeThread = st.threads.find((t) => t.id === st.activeThreadId);
    const ws = activeThread?.workspace_path || st.config.default_workspace || "";

    // Decoupled non-blocking panel refreshes: local Rules & Skills render immediately
    // without waiting for external OAuth/GitHub/subagent network probes.
    const rulesTask = api
      .getRulesStatus(ws)
      .then((rulesRes) => {
        if (rulesRes) renderRulesInspector(rulesRes);
      })
      .catch(() => {
        renderRulesInspector({ globalRules: [], workspaceRules: [] });
      });

    const skillsTask = api
      .getSkillsStatus(ws)
      .then((skillsRes) => {
        if (skillsRes) renderSkillsInspector(skillsRes);
      })
      .catch(() => {
        renderSkillsInspector({ globalSkills: [], workspaceSkills: [] });
      });

    const subTask = api
      .getSubagentModels()
      .then((subRes) => {
        if (!subRes || !setSubagentModelDd) return;
        const opts = [{ value: "", label: "자동 선택 (기본)", sub: "호출 가능한 최적 모델 자동 선택" }];
        for (const m of subRes.models || []) {
          const id = typeof m === "string" ? m : m.id;
          const label = typeof m === "string" ? m : m.name || m.id;
          if (id) opts.push({ value: id, label, sub: typeof m === "object" ? m.provider || "" : "" });
        }
        setSubagentModelDd.setOptions(opts, subRes.configuredModel || getState().config.subagent_model || "");
      })
      .catch(() => {});

    const oauthTask = api
      .getOAuthStatus()
      .then((oauthRes) => {
        if (!oauthRes) return;
        const providers = oauthRes.providers || oauthRes;
        setState((s) => ({
          ...s,
          oauthProviders: {
            openai: providers?.openai || s.oauthProviders.openai,
            claude: providers?.claude || s.oauthProviders.claude,
          },
        }));
        syncAuthUI(getState());
      })
      .catch(() => {});

    const ghTask = api
      .getGithubStatus()
      .then((ghRes) => {
        if (!ghRes) return;
        setState((s) => ({
          ...s,
          githubAuth: {
            connected: Boolean(ghRes.connected || ghRes.authenticated),
            username: ghRes.username || ghRes.account || "",
          },
        }));
        syncAuthUI(getState());
      })
      .catch(() => {});

    return Promise.allSettled([rulesTask, skillsTask, subTask, oauthTask, ghTask]);
  }

  function renderUpdateInfo(res) {
    latestUpdateInfo = res || null;
    const hasUpdate = Boolean(res?.ok !== false && (res?.update_available || res?.hasUpdate));
    const ver = res?.latest_version || res?.latestVersion || getState().version;
    if (updateResultEl) {
      if (!res) {
        updateResultEl.textContent = "";
      } else {
        updateResultEl.textContent = hasUpdate
          ? `새 버전 v${ver} 사용 가능${res?.sha256 ? " · SHA-256 검증 지원" : ""}`
          : `최신 버전 (AllUse v${getState().version}) 사용 중`;
      }
    }
    if (applyUpdateBtn) {
      applyUpdateBtn.hidden = !hasUpdate;
      applyUpdateBtn.disabled = false;
      applyUpdateBtn.textContent = hasUpdate ? `v${ver} 업데이트 적용` : "업데이트 적용";
    }
    return hasUpdate;
  }

  function openSettings({ focusUpdate = false, updateInfo = null } = {}) {
    if (!settingsDialog) return;
    if (onboardingDialog?.open) onboardingDialog.close();
    const st = getState();
    const cfg = st.config;
    if (setBaseUrl) setBaseUrl.value = cfg.base_url || "";
    if (setApiKey) setApiKey.value = "";
    if (setModel) setModel.value = cfg.model || "";
    syncSettingsEffortOptions(cfg.model, cfg.effort || "high");
    setPermModeDd?.setValue(cfg.permission_mode || "auto");
    if (setAutoRules) setAutoRules.checked = Boolean(cfg.auto_load_user_rules);
    if (setArtexEnabled) setArtexEnabled.checked = cfg.artex_enabled !== false;
    if (setSelfHeal) setSelfHeal.checked = Boolean(cfg.ai_self_heal_enabled);
    if (updateInfo) {
      renderUpdateInfo(updateInfo);
    } else if (latestUpdateInfo && (latestUpdateInfo.update_available || latestUpdateInfo.hasUpdate)) {
      renderUpdateInfo(latestUpdateInfo);
    } else {
      if (updateResultEl) updateResultEl.textContent = "";
      if (applyUpdateBtn) {
        applyUpdateBtn.hidden = true;
        applyUpdateBtn.disabled = false;
        applyUpdateBtn.textContent = "업데이트 적용";
      }
    }
    syncThemeButtons();
    syncAuthUI(st);
    syncPinnedMediaUI(cfg);
    settingsDialog.showModal();
    notifyOverlayCutout(settingsDialog, { fullscreen: true });
    if (focusUpdate && settingsUpdateGroup) {
      window.requestAnimationFrame(() => {
        settingsUpdateGroup.scrollIntoView({ block: "nearest", behavior: "smooth" });
      });
    }
    refreshSettingsInspectors();
  }

  function openOnboardingIfNeeded() {
    const st = getState();
    if (!onboardingDialog || st.config.onboarding_completed || settingsDialog?.open || onboardingDialog.open) return;
    onboardingDialog.showModal();
    notifyOverlayCutout(onboardingDialog, { fullscreen: true });
  }

  async function finishOnboarding() {
    if (onboardingDialog?.open) onboardingDialog.close();
    try {
      await api.saveConfig({ onboarding_completed: true });
      setState((s) => ({ ...s, config: { ...s.config, onboarding_completed: true } }));
    } catch {}
  }

  onboardThemeGroup?.addEventListener("click", (e) => {
    const btn = e.target.closest?.("[data-onboard-theme]");
    if (!btn) return;
    const mode = btn.dataset.onboardTheme;
    applyColorScheme(mode);
    onboardThemeGroup.querySelectorAll("[data-onboard-theme]").forEach((b) => {
      b.classList.toggle("active", b === btn);
    });
    api.saveConfig({ skin: mode === "light" ? "light" : "obsidian" }).catch(() => {});
  });
  onboardingCloseBtn?.addEventListener("click", finishOnboarding);
  onboardingDoneBtn?.addEventListener("click", finishOnboarding);

  async function startCheapAiDeviceLogin() {
    try {
      const res = await api.startDeviceAuth(getState().config.web_origin || "", true);
      emitToast(`브라우저에서 코드(${res.userCode || ""})를 승인해 주세요.`, "info", 5000);
      if (devicePollTimer) window.clearInterval(devicePollTimer);
      const reqId = res.requestId;
      let attempts = 0;
      devicePollTimer = window.setInterval(async () => {
        attempts += 1;
        if (attempts > 90) {
          window.clearInterval(devicePollTimer);
          devicePollTimer = null;
          return;
        }
        try {
          const pr = await api.pollDeviceAuth(reqId);
          if (pr?.status === "approved" || pr?.signedIn) {
            window.clearInterval(devicePollTimer);
            devicePollTimer = null;
            const cfg = await api.getConfig().catch(() => null);
            const auth = await api.getAuthStatus().catch(() => null);
            setState((s) => ({
              ...s,
              config: cfg ? { ...s.config, ...cfg } : s.config,
              auth: auth ? { ...s.auth, ...auth } : s.auth,
            }));
            syncAuthUI(getState());
            emitToast("CheapAI 계정이 연결되었습니다.", "ok");
          }
        } catch {}
      }, 2500);
    } catch (err) {
      emitToast(`CheapAI 로그인 시작 실패: ${err.message}`, "err");
    }
  }

  cheapaiLoginBtn?.addEventListener("click", startCheapAiDeviceLogin);
  onboardCheapAiBtn?.addEventListener("click", startCheapAiDeviceLogin);

  cheapaiUsageBtn?.addEventListener("click", async () => {
    try {
      const target = await api.getUsageDashboard(getState().config.model || "");
      const url = target?.url || `${(getState().config.web_origin || "https://cheapai.im").replace(/\/+$/, "")}/api/dashboard`;
      await api.openExternalUrl(url).catch(() => window.open(url, "_blank", "noopener"));
    } catch {
      emitToast("사용량 대시보드를 열 수 없습니다.", "err");
    }
  });

  cheapaiLogoutBtn?.addEventListener("click", async () => {
    try {
      await api.logoutAuth();
      const cfg = await api.getConfig().catch(() => null);
      setState((s) => ({
        ...s,
        config: cfg ? { ...s.config, ...cfg } : { ...s.config, has_api_key: false, signed_in: false },
        auth: { ...s.auth, signedIn: false, username: "", keyName: "" },
      }));
      syncAuthUI(getState());
      emitToast("CheapAI 연결을 해제했습니다.", "ok");
    } catch (err) {
      emitToast(`로그아웃 실패: ${err.message}`, "err");
    }
  });

  function hideOAuthManualBox() {
    pendingOAuth = null;
    if (oauthManualBox) oauthManualBox.hidden = true;
    if (oauthManualCodeInput) oauthManualCodeInput.value = "";
  }

  function clearPendingOAuthIfConnected(providers) {
    if (!pendingOAuth || !providers) return;
    const p = providers[pendingOAuth.provider];
    if (p?.connected) hideOAuthManualBox();
  }

  async function connectOAuthProvider(provider) {
    try {
      const openHostBrowser = !BASE_PATH;
      const res = await api.startOAuth(provider, openHostBrowser);
      const label = provider === "claude" ? "Claude" : "OpenAI";
      const sessionId = res?.sessionId || "";
      const loopbackListening = res?.loopbackListening !== false;
      const manualFallbackSupported = res?.manualFallbackSupported !== false;
      const authUrl = typeof res?.authUrl === "string" && /^https?:\/\//i.test(res.authUrl) ? res.authUrl : "";

      if (manualFallbackSupported || !loopbackListening || !openHostBrowser) {
        pendingOAuth = { provider, sessionId, authUrl };
        if (oauthManualTitle) oauthManualTitle.textContent = `${label} OAuth 수동 코드 완료`;
        if (oauthManualHint) {
          const hintText = !openHostBrowser
            ? "원격 프리뷰에서는 아래 인증 페이지에서 승인 후 콜백 URL 또는 인증 코드를 붙여넣어 주세요."
            : loopbackListening
              ? "브라우저 승인 시 자동으로 연결됩니다. 자동 연결이 안 되면 콜백 URL 또는 인증 코드를 붙여넣으세요."
              : "로컬 콜백 포트를 열 수 없어 브라우저 승인 후 콜백 URL 또는 인증 코드를 직접 붙여넣어 주세요.";
          oauthManualHint.textContent = hintText;
          if (authUrl) {
            const link = document.createElement("a");
            link.href = authUrl;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = " 인증 페이지 열기 ↗";
            link.style.marginLeft = "6px";
            oauthManualHint.appendChild(link);
          }
        }
        if (oauthManualCodeInput) oauthManualCodeInput.value = "";
        if (oauthManualBox) oauthManualBox.hidden = false;
      }

      emitToast(
        !openHostBrowser
          ? `${label} OAuth 인증 링크를 준비했습니다. 승인 후 코드를 붙여넣어 주세요.`
          : loopbackListening
            ? `${label} OAuth 브라우저 승인 창을 열었습니다.`
            : `${label} OAuth 브라우저 승인 후 아래 수동 코드 입력란에 붙여넣어 주세요.`,
        "info",
        4600,
      );
    } catch (err) {
      emitToast(`${provider.toUpperCase()} OAuth 실패: ${err.message}`, "err");
    }
  }

  oauthManualSubmitBtn?.addEventListener("click", async () => {
    if (!pendingOAuth) return;
    const raw = (oauthManualCodeInput?.value || "").trim();
    if (!raw) {
      emitToast("인증 코드 또는 콜백 URL을 입력해 주세요.", "err");
      oauthManualCodeInput?.focus();
      return;
    }
    const { provider, sessionId } = pendingOAuth;
    oauthManualSubmitBtn.disabled = true;
    try {
      const res = await api.exchangeOAuth(provider, raw, sessionId);
      const providers = res?.status?.providers || res?.providers;
      if (providers) {
        setState((s) => ({
          ...s,
          oauthProviders: {
            openai: providers?.openai || s.oauthProviders.openai,
            claude: providers?.claude || s.oauthProviders.claude,
          },
        }));
      }
      hideOAuthManualBox();
      syncAuthUI(getState());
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
      emitToast(`${provider === "claude" ? "Claude" : "OpenAI"} OAuth 연결 완료`, "ok");
    } catch (err) {
      emitToast(`수동 OAuth 코드 교환 실패: ${err.message}`, "err");
    } finally {
      oauthManualSubmitBtn.disabled = false;
    }
  });

  oauthManualCancelBtn?.addEventListener("click", hideOAuthManualBox);

  openaiOAuthBtn?.addEventListener("click", () => connectOAuthProvider("openai"));
  claudeOAuthBtn?.addEventListener("click", () => connectOAuthProvider("claude"));
  openaiOAuthDisconnectBtn?.addEventListener("click", async () => {
    await api.disconnectOAuth("openai").catch(() => {});
    await refreshSettingsInspectors();
    emitToast("OpenAI OAuth 연결을 해제했습니다.", "ok");
  });
  claudeOAuthDisconnectBtn?.addEventListener("click", async () => {
    await api.disconnectOAuth("claude").catch(() => {});
    await refreshSettingsInspectors();
    emitToast("Claude OAuth 연결을 해제했습니다.", "ok");
  });

  async function handleGithubConnect() {
    try {
      await api.connectGithub();
      await refreshSettingsInspectors();
      emitToast("GitHub CLI 연결 요청을 시작했습니다.", "info");
    } catch (err) {
      emitToast(`GitHub 연결 실패: ${err.message}`, "err");
    }
  }
  githubOAuthBtn?.addEventListener("click", handleGithubConnect);
  onboardGithubBtn?.addEventListener("click", handleGithubConnect);
  githubOAuthDisconnectBtn?.addEventListener("click", async () => {
    await api.disconnectGithub().catch(() => {});
    await refreshSettingsInspectors();
    emitToast("GitHub 연결을 해제했습니다.", "ok");
  });

  setModel?.addEventListener("input", () => {
    syncSettingsEffortOptions(setModel.value.trim(), setEffortDd?.value || "high");
  });

  settingsForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const patch = {
      base_url: (setBaseUrl?.value || "").trim(),
      model: (setModel?.value || "").trim(),
      effort: setEffortDd?.value || "high",
      subagent_model: setSubagentModelDd?.value || "",
      permission_mode: setPermModeDd?.value || "auto",
      auto_load_user_rules: Boolean(setAutoRules?.checked),
      artex_enabled: Boolean(setArtexEnabled?.checked),
      ai_self_heal_enabled: Boolean(setSelfHeal?.checked),
    };
    const keyVal = (setApiKey?.value || "").trim();
    if (keyVal) patch.api_key = keyVal;
    try {
      const res = await api.saveConfig(patch);
      const merged = res?.config && typeof res.config === "object" ? res.config : { ...patch, ...(res || {}) };
      setState((s) => ({ ...s, config: { ...s.config, ...merged } }));
      emitToast("설정이 저장되었습니다.", "ok");
      settingsDialog?.close();
    } catch (err) {
      emitToast(`설정 저장 실패: ${err.message}`, "err");
    }
  });

  testApiBtn?.addEventListener("click", async () => {
    testApiBtn.disabled = true;
    try {
      const res = await api.testApi({
        base_url: (setBaseUrl?.value || "").trim(),
        api_key: (setApiKey?.value || "").trim() || undefined,
        model: (setModel?.value || "").trim(),
      });
      emitToast(res?.ok ? "API 연결 테스트 성공!" : `연결 실패: ${res?.error || "오류"}`, res?.ok ? "ok" : "err");
    } catch (err) {
      emitToast(`API 연결 실패: ${err.message}`, "err");
    } finally {
      testApiBtn.disabled = false;
    }
  });

  checkUpdateBtn?.addEventListener("click", async () => {
    const origLabel = checkUpdateBtn.textContent || "업데이트 확인";
    checkUpdateBtn.disabled = true;
    checkUpdateBtn.textContent = "확인 중…";
    if (updateResultEl) updateResultEl.textContent = "업데이트 확인 중…";
    if (applyUpdateBtn) applyUpdateBtn.hidden = true;
    try {
      const res = await api.checkUpdate();
      renderUpdateInfo(res);
      window.dispatchEvent(new CustomEvent("alluse:update-info", { detail: res }));
    } catch {
      if (updateResultEl) updateResultEl.textContent = "업데이트 서버에 연결할 수 없습니다.";
    } finally {
      checkUpdateBtn.disabled = false;
      checkUpdateBtn.textContent = origLabel;
    }
  });

  applyUpdateBtn?.addEventListener("click", async () => {
    if (!latestUpdateInfo) return;
    const origLabel = applyUpdateBtn.textContent || "업데이트 적용";
    applyUpdateBtn.disabled = true;
    applyUpdateBtn.textContent = "다운로드 · 검증 중…";
    if (updateResultEl) {
      updateResultEl.textContent = "업데이트 패키지를 다운로드하고 무결성을 검증하는 중…";
    }
    try {
      const res = await api.applyUpdate({
        download_url: latestUpdateInfo.download_url || latestUpdateInfo.downloadUrl || "",
        version: latestUpdateInfo.latest_version || latestUpdateInfo.latestVersion || "",
        sha256: latestUpdateInfo.sha256 || "",
        file_name: latestUpdateInfo.asset_name || latestUpdateInfo.file_name || "",
      });
      if (res?.already_latest) {
        if (updateResultEl) {
          updateResultEl.textContent = `최신 버전 (AllUse v${getState().version}) 사용 중`;
        }
        applyUpdateBtn.hidden = true;
        window.dispatchEvent(new CustomEvent("alluse:update-info", { detail: { ok: true, update_available: false } }));
        emitToast("이미 최신 버전을 사용 중입니다.", "info");
      } else {
        const ver = res?.latest_version || latestUpdateInfo.latest_version || latestUpdateInfo.latestVersion || "";
        const verifiedNote = res?.sha256_verified ? " · SHA-256 검증 완료" : "";
        if (updateResultEl) {
          updateResultEl.textContent = res?.launched
            ? `v${ver} 설치 프로그램을 실행했습니다${verifiedNote}. 안내에 따라 업데이트를 완료하세요.`
            : `v${ver} 업데이트 패키지를 준비했습니다${verifiedNote}.`;
        }
        emitToast(
          res?.launched
            ? `v${ver} 업데이트 설치를 시작했습니다${verifiedNote}.`
            : `v${ver} 업데이트 패키지를 다운로드했습니다${verifiedNote}.`,
          "ok",
          4200,
        );
      }
    } catch (err) {
      if (updateResultEl) {
        updateResultEl.textContent = `업데이트 적용 실패: ${err.message}`;
      }
      emitToast(`업데이트 적용 실패: ${err.message}`, "err", 4500);
    } finally {
      applyUpdateBtn.disabled = false;
      applyUpdateBtn.textContent = origLabel;
    }
  });

  return {
    openPalette,
    openSettings,
    openOnboardingIfNeeded,
    setUpdateInfo: renderUpdateInfo,
    syncThemeButtons,
    syncAuthUI,
    clearPendingOAuthIfConnected,
  };
}
