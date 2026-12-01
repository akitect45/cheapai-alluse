// AllUse v1.0.7 — Accessible Custom Popover Dropdown Menu Component
// Implements Popover API (popover="auto"), Invoker commands (commandfor) with fallback,
// nested focusgroup="menu nomemory" with keyboard fallback, CSS Anchor Positioning with
// @supports viewport-aware JS fallback, and pixel-centered trigger typography.

import { notifyOverlayCutout } from "./api.js";

const SUPPORTS_FOCUSGROUP =
  typeof HTMLElement !== "undefined" && "focusGroup" in HTMLElement.prototype;
const SUPPORTS_COMMAND =
  typeof HTMLButtonElement !== "undefined" && "commandForElement" in HTMLButtonElement.prototype;
const SUPPORTS_ANCHOR =
  typeof CSS !== "undefined" && CSS.supports?.("position-area: block-end");

let dropdownSeq = 0;

function positionMenuFallback(trigger, popover, preferredPlacement = "top") {
  const rect = trigger.getBoundingClientRect();
  popover.style.left = "0px";
  popover.style.top = "0px";
  const popRect = popover.getBoundingClientRect();
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const gap = 6;
  const pad = 8;

  const width = Math.max(popRect.width || 180, Math.min(rect.width, 320));
  let left = rect.left;
  if (left + width > vw - pad) {
    left = Math.max(pad, rect.right - width);
  }
  left = Math.max(pad, Math.min(left, vw - width - pad));

  const height = popRect.height || 180;
  const spaceAbove = rect.top - gap - pad;
  const spaceBelow = vh - rect.bottom - gap - pad;
  const openAbove =
    preferredPlacement === "top"
      ? spaceAbove >= height || spaceAbove >= spaceBelow
      : spaceBelow < height && spaceAbove > spaceBelow;

  let top = openAbove ? rect.top - height - gap : rect.bottom + gap;
  top = Math.max(pad, Math.min(top, vh - height - pad));

  popover.style.left = `${Math.round(left)}px`;
  popover.style.top = `${Math.round(top)}px`;
  popover.style.minWidth = `${Math.round(Math.max(152, rect.width))}px`;
}

export function createDropdown(hostEl, {
  id = "",
  ariaLabel = "선택",
  variant = "pill", // "pill" | "field"
  placement = "top", // "top" | "bottom"
  placeholder = "선택",
  onChange = null,
} = {}) {
  if (!hostEl) return null;

  const uid = id || `au-dd-${++dropdownSeq}`;
  const triggerId = `${uid}-trigger`;
  const menuId = `${uid}-menu`;

  hostEl.classList.add("au-dd", variant === "field" ? "au-dd-field" : "au-dd-pill");
  hostEl.dataset.placement = placement;

  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.id = triggerId;
  trigger.className = "au-dd-trigger";
  trigger.setAttribute("aria-haspopup", "menu");
  trigger.setAttribute("aria-expanded", "false");
  trigger.setAttribute("aria-label", ariaLabel);
  if (SUPPORTS_COMMAND) {
    trigger.setAttribute("commandfor", menuId);
    trigger.setAttribute("command", "toggle-popover");
  }

  const labelEl = document.createElement("span");
  labelEl.className = "au-dd-label";
  labelEl.textContent = placeholder;

  const chevronEl = document.createElement("span");
  chevronEl.className = "au-dd-chevron";
  chevronEl.setAttribute("aria-hidden", "true");
  chevronEl.innerHTML =
    '<svg viewBox="0 0 12 12" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M2.75 4.5L6 7.75L9.25 4.5"/></svg>';

  trigger.append(labelEl, chevronEl);

  const popover = document.createElement("div");
  popover.id = menuId;
  popover.className = `au-dd-popover placement-${placement}`;
  popover.setAttribute("popover", "auto");

  // Nested focusgroup container per modern-web-guidance `menu` spec
  const menuGroup = document.createElement("div");
  menuGroup.className = "au-dd-menu";
  menuGroup.setAttribute("focusgroup", "menu nomemory");
  menuGroup.setAttribute("aria-labelledby", triggerId);
  if (!SUPPORTS_FOCUSGROUP) {
    menuGroup.setAttribute("role", "menu");
  }
  popover.appendChild(menuGroup);

  hostEl.replaceChildren(trigger, popover);

  let items = [];
  let currentValue = "";
  let disabled = false;
  let enterOnNextOpen = false;
  let pointerDownOnTrigger = false;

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

  function hideMenu() {
    try {
      if (typeof popover.hidePopover === "function" && isOpen()) {
        popover.hidePopover();
      } else {
        popover.classList.remove("is-open");
        trigger.setAttribute("aria-expanded", "false");
        restoreOverlayAfterClose();
      }
    } catch {
      popover.classList.remove("is-open");
      trigger.setAttribute("aria-expanded", "false");
      restoreOverlayAfterClose();
    }
  }

  function openMenu(enterFirst = false) {
    if (disabled || !items.length) return;
    enterOnNextOpen = enterFirst;
    try {
      if (typeof popover.showPopover === "function") {
        try {
          popover.showPopover({ source: trigger });
        } catch {
          popover.showPopover();
        }
      } else {
        popover.classList.add("is-open");
        onMenuOpened();
      }
    } catch {
      popover.classList.add("is-open");
      onMenuOpened();
    }
  }

  function getEnabledButtons() {
    return Array.from(menuGroup.querySelectorAll("button.au-dd-item:not(:disabled)"));
  }

  function onMenuOpened() {
    trigger.setAttribute("aria-expanded", "true");
    if (variant === "field") {
      try {
        trigger.scrollIntoView({ block: "nearest", inline: "nearest" });
      } catch {}
    }
    if (!SUPPORTS_ANCHOR) {
      positionMenuFallback(trigger, popover, placement);
    } else if (variant === "field") {
      popover.style.minWidth = `${Math.round(trigger.getBoundingClientRect().width)}px`;
    }
    notifyOverlayCutout(popover);
    if (enterOnNextOpen) {
      enterOnNextOpen = false;
      const btns = getEnabledButtons();
      const checked = btns.find((b) => b.getAttribute("aria-checked") === "true") || btns[0];
      checked?.focus({ preventScroll: true });
    }
  }

  function onMenuClosed() {
    trigger.setAttribute("aria-expanded", "false");
    restoreOverlayAfterClose();
  }

  popover.addEventListener("toggle", (e) => {
    if (e.newState === "open") {
      onMenuOpened();
    } else {
      onMenuClosed();
    }
  });

  trigger.addEventListener("pointerdown", () => {
    pointerDownOnTrigger = true;
    window.setTimeout(() => {
      pointerDownOnTrigger = false;
    }, 250);
  });

  if (!SUPPORTS_COMMAND) {
    trigger.addEventListener("click", (e) => {
      e.preventDefault();
      if (isOpen()) {
        hideMenu();
      } else {
        openMenu(!pointerDownOnTrigger);
      }
    });
  } else {
    trigger.addEventListener("click", () => {
      if (!pointerDownOnTrigger && !isOpen()) {
        enterOnNextOpen = true;
      }
    });
  }

  trigger.addEventListener("keydown", (e) => {
    if (disabled) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!isOpen()) {
        openMenu(true);
      } else {
        const btns = getEnabledButtons();
        const target = e.key === "ArrowUp" ? btns[btns.length - 1] : btns[0];
        target?.focus({ preventScroll: true });
      }
    } else if (e.key === "Escape" && isOpen()) {
      e.preventDefault();
      hideMenu();
      trigger.focus();
    }
  });

  menuGroup.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      hideMenu();
      trigger.focus();
      return;
    }
    if (e.key === "Tab") {
      hideMenu();
      return;
    }
    if (!SUPPORTS_FOCUSGROUP && ["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) {
      const btns = getEnabledButtons();
      if (!btns.length) return;
      const idx = btns.indexOf(document.activeElement);
      let nextIdx = 0;
      if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = btns.length - 1;
      else if (e.key === "ArrowDown") nextIdx = idx < 0 ? 0 : (idx + 1) % btns.length;
      else if (e.key === "ArrowUp") nextIdx = idx <= 0 ? btns.length - 1 : idx - 1;
      e.preventDefault();
      e.stopImmediatePropagation();
      btns[nextIdx]?.focus({ preventScroll: true });
    }
  });

  function renderItems() {
    menuGroup.innerHTML = "";
    const groupWrap = document.createElement("div");
    groupWrap.setAttribute("role", "group");
    groupWrap.setAttribute("aria-label", ariaLabel);

    for (const item of items) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "au-dd-item";
      btn.setAttribute("role", "menuitemradio");
      const checked = item.value === currentValue;
      btn.setAttribute("aria-checked", checked ? "true" : "false");
      btn.dataset.value = item.value;
      if (item.disabled) btn.disabled = true;

      const textCol = document.createElement("span");
      textCol.className = "au-dd-item-main";

      if (item.kicker) {
        const kickerSpan = document.createElement("span");
        kickerSpan.className = "au-dd-item-kicker";
        kickerSpan.textContent = item.kicker;
        textCol.appendChild(kickerSpan);
      }

      const titleSpan = document.createElement("span");
      titleSpan.className = "au-dd-item-title";
      titleSpan.textContent = item.label || item.value;
      textCol.appendChild(titleSpan);

      if (item.sub) {
        const subSpan = document.createElement("span");
        subSpan.className = "au-dd-item-sub";
        subSpan.textContent = item.sub;
        textCol.appendChild(subSpan);
      }

      btn.appendChild(textCol);

      if (item.badge) {
        const badgeSpan = document.createElement("span");
        badgeSpan.className = "hint au-dd-item-badge";
        badgeSpan.setAttribute("aria-hidden", "true");
        badgeSpan.textContent = item.badge;
        btn.appendChild(badgeSpan);
      }

      btn.addEventListener("pointermove", () => {
        if (!btn.disabled && document.activeElement !== btn) {
          btn.focus({ preventScroll: true });
        }
      });

      btn.addEventListener("click", () => {
        if (btn.disabled) return;
        const changed = currentValue !== item.value;
        setValue(item.value, { emit: changed });
        hideMenu();
        trigger.focus({ preventScroll: true });
      });

      groupWrap.appendChild(btn);
    }

    menuGroup.appendChild(groupWrap);
    updateTriggerLabel();
  }

  function updateTriggerLabel() {
    const active = items.find((it) => it.value === currentValue) || items[0];
    labelEl.textContent = active ? active.triggerLabel || active.label || active.value : placeholder;
    if (active?.kicker) {
      trigger.title = `${active.kicker} · ${active.label || active.value}`;
    } else {
      trigger.title = active?.sub ? `${active.label} — ${active.sub}` : active?.label || ariaLabel;
    }
  }

  function setOptions(nextItems, nextValue = undefined) {
    const normalized = Array.isArray(nextItems) ? nextItems : [];
    const sig = normalized
      .map((i) => `${i.value}:${i.kicker || ""}:${i.label}:${i.triggerLabel || ""}:${i.sub || ""}:${i.badge || ""}:${i.disabled ? 1 : 0}`)
      .join("|");
    const changedItems = hostEl.dataset.optSig !== sig;
    items = normalized;
    if (nextValue !== undefined) {
      currentValue = String(nextValue);
    } else if (!items.some((i) => i.value === currentValue) && items.length) {
      currentValue = items[0].value;
    }
    if (changedItems) {
      hostEl.dataset.optSig = sig;
      renderItems();
    } else {
      syncCheckedState();
    }
  }

  function syncCheckedState() {
    menuGroup.querySelectorAll("button.au-dd-item").forEach((btn) => {
      btn.setAttribute("aria-checked", btn.dataset.value === currentValue ? "true" : "false");
    });
    updateTriggerLabel();
  }

  function setValue(val, { emit = false } = {}) {
    currentValue = String(val ?? "");
    syncCheckedState();
    if (emit && typeof onChange === "function") {
      onChange(currentValue, items.find((i) => i.value === currentValue) || null);
    }
  }

  function setDisabled(flag, fallbackText = null) {
    disabled = Boolean(flag);
    trigger.disabled = disabled;
    hostEl.classList.toggle("is-disabled", disabled);
    if (disabled && fallbackText) {
      labelEl.textContent = fallbackText;
    } else {
      updateTriggerLabel();
    }
    if (disabled && isOpen()) hideMenu();
  }

  return {
    get value() {
      return currentValue;
    },
    setOptions,
    setValue,
    setDisabled,
    open: () => openMenu(false),
    close: hideMenu,
    trigger,
    popover,
  };
}
