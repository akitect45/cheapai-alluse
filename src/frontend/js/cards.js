// AllUse v1.0.7 — Live Plan Strip, 500ms Hold-to-Arm Approval Card, Interactive Question Card,
// Sandboxed Artifact Preview & Post-Turn Follow-Up Chips

import { escapeHtml, renderMarkdownHtml } from "./markdown.js";
import { getEffectiveColorScheme } from "./store.js";

export function renderPlanStrip(hostEl, plan, expanded, onToggle) {
  if (!hostEl) return;
  const steps = Array.isArray(plan?.steps) ? plan.steps : [];
  if (!steps.length) {
    hostEl.innerHTML = "";
    return;
  }

  const doneCount = steps.filter((s) => s.status === "completed").length;
  const activeStep = steps.find((s) => s.status === "in_progress") || steps[steps.length - 1];

  const card = document.createElement("div");
  card.className = "plan-strip";

  const headBtn = document.createElement("button");
  headBtn.type = "button";
  headBtn.className = "plan-strip-head";
  headBtn.setAttribute("aria-expanded", String(Boolean(expanded)));
  headBtn.innerHTML = `
    <span class="plan-strip-left">
      <span class="plan-progress-badge">${doneCount}/${steps.length}</span>
      <span class="plan-strip-title">${escapeHtml(plan.title || activeStep?.title || "진행 중인 작업 계획")}</span>
    </span>
    <span class="mono" style="font-size:11px;color:var(--ink-3)">${expanded ? "접기" : "펼치기"}</span>
  `;
  headBtn.addEventListener("click", () => onToggle?.());
  card.appendChild(headBtn);

  if (expanded) {
    const list = document.createElement("div");
    list.className = "plan-step-list";
    for (const step of steps) {
      const st = step.status || "pending";
      const row = document.createElement("div");
      row.className = `plan-step-row ${st}`;
      const glyph = st === "completed" ? "✓" : st === "in_progress" ? "●" : "";
      row.innerHTML = `
        <span class="plan-step-dot" aria-hidden="true">${glyph}</span>
        <span>${escapeHtml(step.title || "")}</span>
      `;
      list.appendChild(row);
    }
    card.appendChild(list);
  }

  hostEl.replaceChildren(card);
}

export function buildApprovalCard(approval, onDecide) {
  const risk = String(approval.risk_level || "medium").toLowerCase();
  const holdRequired = Boolean(approval.requires_hold_to_arm);
  const resolved = approval.decision;

  const card = document.createElement("section");
  card.className = `agent-card risk-${risk}`;
  card.dataset.approvalId = approval.id;

  const riskLabelMap = {
    destructive: "주의 필요",
    high: "높은 위험",
    medium: "실행 확인",
  };
  const head = document.createElement("div");
  head.className = "agent-card-head";
  head.innerHTML = `
    <div class="agent-card-title-row">
      <span class="risk-pill ${escapeHtml(risk)}">${escapeHtml(riskLabelMap[risk] || "실행 확인")}</span>
      <span class="agent-card-title">${escapeHtml(approval.title || `${approval.tool_name} 실행 승인`)}</span>
    </div>
    <span class="mono" style="font-size:11px;color:var(--ink-3)">${escapeHtml(approval.tool_name || "")}</span>
  `;
  card.appendChild(head);

  if (approval.reason) {
    const p = document.createElement("p");
    p.className = "agent-card-reason";
    p.textContent = approval.reason;
    card.appendChild(p);
  }

  if (approval.arguments && Object.keys(approval.arguments).length > 0) {
    const pre = document.createElement("pre");
    pre.className = "tool-output-pre";
    pre.textContent = JSON.stringify(approval.arguments, null, 2);
    card.appendChild(pre);
  }

  const actions = document.createElement("div");
  actions.className = "agent-card-actions";

  if (resolved) {
    const note = document.createElement("span");
    note.className = "card-resolved-note";
    const labelMap = {
      allow_once: "1회 실행 승인됨",
      allow_session: "이번 세션 항상 허용됨",
      deny: "실행 거부됨",
    };
    note.textContent = `결정 완료 · ${labelMap[resolved] || resolved}`;
    actions.appendChild(note);
  } else {
    if (holdRequired) {
      const holdBtn = document.createElement("button");
      holdBtn.type = "button";
      holdBtn.className = "btn btn-hold";
      holdBtn.innerHTML = `
        <span class="btn-hold-fill" aria-hidden="true"></span>
        <span class="btn-hold-label">길게 눌러 실행</span>
      `;
      let timer = null;
      let armed = false;
      const startHold = () => {
        if (armed) return;
        holdBtn.classList.add("holding");
        timer = window.setTimeout(() => {
          armed = true;
          holdBtn.classList.remove("holding");
          onDecide?.(approval.id, "allow_once");
        }, 500);
      };
      const cancelHold = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        holdBtn.classList.remove("holding");
      };
      holdBtn.addEventListener("pointerdown", startHold);
      holdBtn.addEventListener("pointerup", cancelHold);
      holdBtn.addEventListener("pointerleave", cancelHold);
      holdBtn.addEventListener("pointercancel", cancelHold);
      holdBtn.addEventListener("keydown", (e) => {
        if ((e.key === " " || e.key === "Enter") && !e.repeat) {
          e.preventDefault();
          startHold();
        }
      });
      holdBtn.addEventListener("keyup", (e) => {
        if (e.key === " " || e.key === "Enter") cancelHold();
      });
      actions.appendChild(holdBtn);
    } else {
      const allowBtn = document.createElement("button");
      allowBtn.type = "button";
      allowBtn.className = "btn btn-primary";
      allowBtn.textContent = "허용 (1회)";
      allowBtn.addEventListener("click", () => onDecide?.(approval.id, "allow_once"));
      actions.appendChild(allowBtn);

      const sessBtn = document.createElement("button");
      sessBtn.type = "button";
      sessBtn.className = "btn";
      sessBtn.textContent = "이번 세션 항상 허용";
      sessBtn.addEventListener("click", () => onDecide?.(approval.id, "allow_session"));
      actions.appendChild(sessBtn);
    }

    const denyBtn = document.createElement("button");
    denyBtn.type = "button";
    denyBtn.className = "btn btn-ghost";
    denyBtn.textContent = "거부";
    denyBtn.addEventListener("click", () => onDecide?.(approval.id, "deny"));
    actions.appendChild(denyBtn);
  }

  card.appendChild(actions);
  return card;
}

export function buildQuestionCard(question, onAnswer) {
  const isMediaPicker = question.kind === "media_model_picker";
  const card = document.createElement("section");
  card.className = `agent-card${isMediaPicker ? " media-picker-card" : ""}`;
  card.dataset.questionId = question.id || question.question_id || "";

  const qid = question.id || question.question_id || "";
  const isMulti = Boolean(question.multi_select || question.allow_multiple);
  const rawOptions = Array.isArray(question.options) ? question.options : [];
  const options = rawOptions.map((o) =>
    typeof o === "string"
      ? { label: o, value: o, description: "", badge: "", recommended: false }
      : {
          label: o.label || o.value || "",
          value: o.value || o.label || "",
          description: o.description || "",
          badge: o.badge || "",
          recommended: Boolean(o.recommended),
        },
  );

  const head = document.createElement("div");
  head.className = "agent-card-head";
  if (isMediaPicker) {
    const isVideo = question.media_kind === "video";
    head.innerHTML = `
      <div class="agent-card-title-row">
        <span class="media-picker-icon" aria-hidden="true">${isVideo ? "▶" : "✦"}</span>
        <span class="agent-card-title">${escapeHtml(question.question || (isVideo ? "어떤 영상 모델로 생성할까요?" : "어떤 이미지 모델로 생성할까요?"))}</span>
      </div>
      <span class="risk-pill medium">${isVideo ? "영상 모델" : "이미지 모델"} · ${options.length}개</span>
    `;
  } else {
    head.innerHTML = `
      <span class="agent-card-title">${escapeHtml(question.question || "선택이 필요합니다")}</span>
      <span class="risk-pill medium">${isMulti ? "복수 선택" : "단일 선택"}</span>
    `;
  }
  card.appendChild(head);

  if (question.resolved) {
    const note = document.createElement("span");
    note.className = "card-resolved-note";
    const summary =
      question.cancelled || question.dismissed
        ? "선택 취소됨"
        : [...(question.answers || question.selected || []), question.custom_text]
            .filter(Boolean)
            .join(", ");
    const defTag = question.remember_default ? " · 기본값 저장됨" : "";
    note.textContent = `응답 완료 · ${summary}${defTag}`;
    card.appendChild(note);
    return card;
  }

  const form = document.createElement("form");
  form.className = isMediaPicker ? "media-model-grid" : "q-options";
  const inputType = isMulti ? "checkbox" : "radio";
  const groupName = `q_${qid}`;

  const defaultSelectedIdx = isMediaPicker
    ? Math.max(0, options.findIndex((o) => o.recommended))
    : -1;

  options.forEach((opt, idx) => {
    const label = document.createElement("label");
    label.className = isMediaPicker ? "media-model-option" : "q-option-label";
    const input = document.createElement("input");
    input.type = inputType;
    input.name = groupName;
    input.value = opt.value;
    if (isMediaPicker && idx === defaultSelectedIdx) {
      input.checked = true;
    }

    if (isMediaPicker) {
      const main = document.createElement("span");
      main.className = "media-model-main";
      const titleRow = document.createElement("span");
      titleRow.className = "media-model-title";
      titleRow.textContent = opt.label;
      if (opt.recommended) {
        const rec = document.createElement("span");
        rec.className = "media-rec-tag";
        rec.textContent = "추천";
        titleRow.appendChild(rec);
      }
      main.appendChild(titleRow);
      if (opt.description && opt.description !== opt.label) {
        const desc = document.createElement("span");
        desc.className = "media-model-desc mono";
        desc.textContent = opt.description;
        main.appendChild(desc);
      }
      label.append(input, main);
      if (opt.badge) {
        const badge = document.createElement("span");
        badge.className = "media-model-badge mono";
        badge.textContent = opt.badge;
        label.appendChild(badge);
      }
    } else {
      const main = document.createElement("span");
      main.className = "q-option-text";
      main.textContent = opt.description ? `${opt.label} — ${opt.description}` : opt.label;
      label.append(input, main);
    }

    form.appendChild(label);
  });

  let defaultCheck = null;
  if (isMediaPicker) {
    const defWrap = document.createElement("label");
    defWrap.className = "media-default-toggle";
    defaultCheck = document.createElement("input");
    defaultCheck.type = "checkbox";
    defaultCheck.className = "media-default-checkbox";
    const defCopy = document.createElement("span");
    defCopy.className = "media-default-copy";
    defCopy.innerHTML = `<strong>${escapeHtml(question.default_checkbox_label || "이 모델을 기본값으로 설정")}</strong><small>다음 생성 요청부터 묻지 않고 이 모델로 바로 실행합니다</small>`;
    defWrap.append(defaultCheck, defCopy);
    form.appendChild(defWrap);
  }

  let customInput = null;
  if (!isMediaPicker && question.allow_custom !== false) {
    customInput = document.createElement("input");
    customInput.type = "text";
    customInput.className = "q-custom-input";
    customInput.placeholder = "직접 입력 (선택 사항)…";
    form.appendChild(customInput);
  }

  const actions = document.createElement("div");
  actions.className = "agent-card-actions";

  const submitBtn = document.createElement("button");
  submitBtn.type = "submit";
  submitBtn.className = "btn btn-primary";
  submitBtn.textContent = isMediaPicker ? "선택한 모델로 생성" : "선택 완료";

  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.className = "btn btn-ghost";
  cancelBtn.textContent = isMediaPicker ? "취소" : "건너뛰기";
  cancelBtn.addEventListener("click", () => onAnswer?.(qid, [], "", true, false));

  actions.append(submitBtn, cancelBtn);
  form.appendChild(actions);

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const checked = Array.from(form.querySelectorAll(`input[name="${groupName}"]:checked`)).map(
      (el) => el.value,
    );
    const custom = customInput ? customInput.value.trim() : "";
    if (!checked.length && !custom) {
      customInput?.focus();
      return;
    }
    onAnswer?.(qid, checked, custom, false, Boolean(defaultCheck?.checked));
  });

  card.appendChild(form);
  return card;
}

export function buildArtifactSrcDoc(artifact, forcedScheme) {
  const scheme = forcedScheme || getEffectiveColorScheme();
  const isDark = scheme === "dark";
  const bg = isDark ? "#0d0d0d" : "#f7f7f7";
  const ink = isDark ? "#ececec" : "#141414";
  const border = isDark ? "rgba(255,255,255,0.10)" : "rgba(0,0,0,0.12)";
  const accent = isDark ? "#ffffff" : "#141414";
  const kind = String(artifact?.kind || "html").toLowerCase();
  const raw = String(artifact?.content || "");

  if (kind === "html" && /<!doctype|<html/i.test(raw)) {
    return raw;
  }

  let bodyInner = raw;
  if (kind === "markdown" || kind === "md") {
    bodyInner = `<article class="md-wrap">${renderMarkdownHtml(raw)}</article>`;
  } else if (kind === "svg") {
    bodyInner = `<div class="svg-stage">${raw}</div>`;
  } else if (kind === "code") {
    bodyInner = `<pre><code>${escapeHtml(raw)}</code></pre>`;
  }

  return `<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="color-scheme" content="${scheme}">
<style>
  :root { color-scheme: ${scheme}; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 18px;
    background: ${bg};
    color: ${ink};
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-size: 14px;
    line-height: 1.6;
  }
  a { color: ${accent}; }
  pre {
    padding: 12px;
    border-radius: 10px;
    border: 1px solid ${border};
    overflow: auto;
    font-family: ui-monospace, Consolas, monospace;
    font-size: 12.5px;
  }
  .svg-stage {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 180px;
  }
  .svg-stage svg { max-width: 100%; height: auto; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 8px 10px; border-bottom: 1px solid ${border}; text-align: left; }
</style>
</head>
<body>${bodyInner}</body>
</html>`;
}

export function buildArtifactInlineCard(artifact, onOpenCanvas) {
  const card = document.createElement("section");
  card.className = "artifact-inline-card";
  card.dataset.artifactId = artifact.id;

  const head = document.createElement("div");
  head.className = "artifact-inline-head";
  head.innerHTML = `
    <div class="artifact-inline-title">
      <span class="artifact-kind-pill">${escapeHtml(artifact.kind || "html")}</span>
      <span>${escapeHtml(artifact.title || "Untitled Artifact")}</span>
      <span class="mono" style="font-size:11px;color:var(--ink-3)">v${Number(artifact.version || 1)}</span>
    </div>
  `;

  const openBtn = document.createElement("button");
  openBtn.type = "button";
  openBtn.className = "btn btn-ghost";
  openBtn.style.height = "26px";
  openBtn.style.fontSize = "11.5px";
  openBtn.textContent = "우측 캔버스에서 열기";
  openBtn.addEventListener("click", () => onOpenCanvas?.(artifact.id));
  head.appendChild(openBtn);

  const iframe = document.createElement("iframe");
  iframe.className = "artifact-inline-frame";
  iframe.setAttribute("sandbox", "allow-scripts");
  iframe.setAttribute("title", artifact.title || "AllUse Artifact");
  iframe.srcdoc = buildArtifactSrcDoc(artifact);

  card.append(head, iframe);
  return card;
}

export function normalizeFollowupItem(item) {
  if (typeof item === "string") {
    const text = item.trim();
    if (!text || text === "[object Object]") return null;
    return { label: text, prompt: text, category: "" };
  }
  if (item && typeof item === "object") {
    const rawLabel = typeof item.label === "string" ? item.label.trim() : "";
    const rawPrompt = typeof item.prompt === "string" ? item.prompt.trim() : "";
    const rawText = typeof item.text === "string" ? item.text.trim() : "";
    const label = rawLabel || rawPrompt || rawText;
    const prompt = rawPrompt || rawLabel || rawText;
    const category = typeof item.category === "string" ? item.category.trim() : "";
    if (!label || !prompt || label === "[object Object]" || prompt === "[object Object]") {
      return null;
    }
    return { label, prompt, category };
  }
  return null;
}

export function normalizeFollowupList(followups = []) {
  if (!Array.isArray(followups)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of followups) {
    const item = normalizeFollowupItem(raw);
    if (!item) continue;
    const key = `${item.label}\0${item.prompt}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
    if (out.length >= 4) break;
  }
  return out;
}

export function buildFollowupBar(followups = [], onSelect) {
  const items = normalizeFollowupList(followups);
  if (!items.length) return null;
  const bar = document.createElement("div");
  bar.className = "followup-bar";
  for (const item of items) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "followup-chip";
    btn.textContent = item.label;
    btn.title = item.prompt;
    if (item.category) btn.dataset.category = item.category;
    btn.addEventListener("click", () => onSelect?.(item.prompt, item));
    bar.appendChild(btn);
  }
  return bar;
}
