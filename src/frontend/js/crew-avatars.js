// AllUse v1.0.6 — 32x32 HiDPI Crew Pixel Avatar Engine (8 Distinct Action Animations)
import { escapeHtml } from "./markdown.js";

let crewPixelFrameTick = 0;

export function classifyCrewAvatarMotion(state, toolRaw, errorRaw) {
  const s = String(state || "waiting").toLowerCase();
  if (s === "killed") return "killed";
  if (s === "error" || s === "failed") return "error";
  if (s === "stopped" && String(errorRaw || "").trim()) return "error";
  if (s !== "working") return "waiting";
  const t = String(toolRaw || "").toLowerCase();
  if (/err|fail|panic|timeout|410|403|401|abort/.test(t)) return "error";
  if (/edit|write|patch|create|delete|build|code|diff/.test(t)) return "coding";
  if (/read|search|grep|find|list|glob|board|check|inspect/.test(t) && !/post/.test(t)) return "reading";
  if (/shell|run|cargo|cmd|exec|pwsh|terminal|test|npm|node|vitest/.test(t)) return "running";
  if (/post|message|send|mention|callback|reply/.test(t)) return "posting";
  return "thinking";
}

function pickCrewAvatarPalette(name, role) {
  const key = (String(name || "") + " " + String(role || "")).toLowerCase();
  if (/director|coordinator|orch|lead|dir-/.test(key)) {
    return { hi: "#fef08a", body: "#f59e0b", shade: "#b45309", face: "#fffbeb", trim: "#fde047", cheek: "#fb7185", hat: "crown" };
  }
  if (/verif|qa|review|test|audit|sec/.test(key)) {
    return { hi: "#ddd6fe", body: "#8b5cf6", shade: "#5b21b6", face: "#f5f3ff", trim: "#c4b5fd", cheek: "#f472b6", hat: "shield" };
  }
  if (/research|analy|invest|data|search|explor/.test(key)) {
    return { hi: "#a7f3d0", body: "#10b981", shade: "#047857", face: "#ecfdf5", trim: "#6ee7b7", cheek: "#fb7185", hat: "lens" };
  }
  if (/coder|eng|core|ui|front|back|dev|build/.test(key)) {
    return { hi: "#bae6fd", body: "#0ea5e9", shade: "#0369a1", face: "#f0f9ff", trim: "#7dd3fc", cheek: "#fb7185", hat: "headset" };
  }
  const presets = [
    { hi: "#fbcfe8", body: "#ec4899", shade: "#9d174d", face: "#fdf2f8", trim: "#f9a8d4", cheek: "#fda4af", hat: "antenna" },
    { hi: "#99f6e4", body: "#14b8a6", shade: "#0f766e", face: "#f0fdfa", trim: "#5eead4", cheek: "#fb7185", hat: "antenna" },
    { hi: "#fed7aa", body: "#f97316", shade: "#c2410c", face: "#fff7ed", trim: "#fdba74", cheek: "#fb7185", hat: "headset" },
    { hi: "#c7d2fe", body: "#6366f1", shade: "#4338ca", face: "#eef2ff", trim: "#a5b4fc", cheek: "#f472b6", hat: "antenna" },
  ];
  let h = 0;
  for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) >>> 0;
  return presets[h % presets.length];
}

export function drawCrewPixelAvatarCanvas(canvas, tick) {
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const GRID = 32;
  const cssW = Math.max(32, Math.round(canvas.clientWidth || parseInt(canvas.getAttribute("width"), 10) || 40));
  const dpr = Math.max(1, Number(window.devicePixelRatio || 1));
  const scale = Math.max(2, Math.round((cssW * dpr) / GRID));
  const backingPx = GRID * scale;
  if (canvas.width !== backingPx || canvas.height !== backingPx) {
    canvas.width = backingPx;
    canvas.height = backingPx;
  }

  const name = canvas.getAttribute("data-crew-avatar") || "crew";
  const role = canvas.getAttribute("data-crew-role") || "";
  const state = canvas.getAttribute("data-crew-state") || "waiting";
  const tool = canvas.getAttribute("data-crew-tool") || "";
  const err = canvas.getAttribute("data-crew-error") || "";
  const action = classifyCrewAvatarMotion(state, tool, err);
  canvas.setAttribute("data-crew-action", action);

  const palRaw = pickCrewAvatarPalette(name, role);
  const isKilled = action === "killed";
  const pal = isKilled
    ? { hi: "#d4d4d8", body: "#71717a", shade: "#3f3f46", face: "#e4e4e7", trim: "#a1a1aa", cheek: "#a1a1aa", hat: palRaw.hat }
    : palRaw;

  const INK = "#18181b";
  const WHT = "#ffffff";
  ctx.clearRect(0, 0, backingPx, backingPx);
  ctx.imageSmoothingEnabled = false;

  const px = (x, y, c, w = 1, h = 1) => {
    if (!c) return;
    const x0 = Math.round(x);
    const y0 = Math.round(y);
    if (x0 + w <= 0 || y0 + h <= 0 || x0 >= GRID || y0 >= GRID) return;
    ctx.fillStyle = c;
    ctx.fillRect(x0 * scale, y0 * scale, w * scale, h * scale);
  };
  const stamp = (ox, oy, rows, map) => {
    for (let r = 0; r < rows.length; r++) {
      const line = rows[r];
      for (let c = 0; c < line.length; c++) {
        const ch = line[c];
        if (ch !== "." && map[ch]) px(ox + c, oy + r, map[ch]);
      }
    }
  };

  const t = Math.abs(Math.trunc(tick || 0));
  const f = t % 4;
  const bodyBounce =
    action === "running"
      ? f % 2 === 1 ? -1 : 0
      : action === "posting"
        ? f === 1 ? -1 : 0
        : action === "waiting"
          ? t % 4 >= 2 ? 1 : 0
          : action === "error"
            ? 0
            : action === "killed"
              ? 1
              : f === 2 ? 1 : 0;
  const shakeX = action === "error" ? (f % 2 === 0 ? -1 : 0) : 0;
  const cx = 3 + shakeX;
  const cy = 2 + bodyBounce;

  stamp(cx + 1, cy + 4, [
    "....OOOOOOOO....",
    "..OOHHHHHHHHOO..",
    ".OHHHBBBBBBBBHO.",
    ".OHBBBBBBBBBBBO.",
    "OOBFFFFFFFFFBBOO",
    "OBFFFFFFFFFFFBBO",
    "OBFFFFFFFFFFFBBO",
    "OBFFFFFFFFFFFBBO",
    "OBFFFFFFFFFFFBBO",
    ".OBBFFFFFFFFBBO.",
    ".OSSBBBBBBBBSSO.",
    "..OOOOOOOOOOOO..",
  ], { O: INK, H: pal.hi, B: pal.body, S: pal.shade, F: pal.face });

  if (pal.hat === "crown") {
    stamp(cx + 4, cy, [
      ".O...O..O...O.",
      "OYO.OYOOYO.OYO",
      "OYYOYYYYYYOYYO",
      "OYTRYYYYYYRTYO",
      ".OOOOOOOOOOOO.",
    ], {
      O: INK,
      Y: isKilled ? "#a1a1aa" : "#facc15",
      T: isKilled ? "#d4d4d8" : "#fef08a",
      R: isKilled ? "#71717a" : "#ef4444",
    });
  } else if (pal.hat === "shield") {
    stamp(cx + 4, cy + 1, ["...OOOOOO...", "..OSSSSSSO..", ".OSSHGGHSSO.", "..OOOOOOOO.."], {
      O: INK,
      S: isKilled ? "#71717a" : "#a78bfa",
      H: isKilled ? "#d4d4d8" : "#ede9fe",
      G: isKilled ? "#a1a1aa" : "#38bdf8",
    });
  } else if (pal.hat === "lens") {
    stamp(cx + 2, cy + 1, ["..OOOOOOOOOOOO..", ".OGGCCCCCCCCGGO.", "OGWWGGGGGGGGWWGO", ".OOOOOOOOOOOOOO."], {
      O: INK,
      G: isKilled ? "#52525b" : "#475569",
      C: isKilled ? "#a1a1aa" : "#38bdf8",
      W: isKilled ? "#d4d4d8" : "#e0f2fe",
    });
  } else if (pal.hat === "headset") {
    stamp(cx, cy + 2, [
      "....OOOOOOOOOO....",
      "..OOTTTTTTTTTTOO..",
      ".OOH..........HOO.",
      "OOCO..........OCOO",
      "OOCO..........OCOO",
      "OOCO..........OCOO",
      ".OOO..........OOO.",
    ], { O: INK, T: pal.trim, H: pal.hi, C: isKilled ? "#a1a1aa" : "#38bdf8" });
  } else {
    stamp(cx + 6, cy, ["..OO..", ".OGGO.", "..OO..", ".OSSO."], {
      O: INK,
      G: isKilled ? "#a1a1aa" : pal.trim,
      S: isKilled ? "#71717a" : pal.hi,
    });
  }

  if (!isKilled) {
    px(cx + 4, cy + 12, pal.cheek, 2, 1);
    px(cx + 12, cy + 12, pal.cheek, 2, 1);
  }
  const blink = (action === "waiting" && t % 12 === 11) || (action !== "error" && !isKilled && t % 20 === 13);
  if (isKilled) {
    px(cx + 5, cy + 11, INK, 3, 1);
    px(cx + 10, cy + 11, INK, 3, 1);
  } else if (action === "error") {
    if (f % 2 === 0) {
      stamp(cx + 5, cy + 9, ["O.O", ".O.", "O.O"], { O: INK });
      stamp(cx + 10, cy + 9, ["O.O", ".O.", "O.O"], { O: INK });
    } else {
      stamp(cx + 5, cy + 9, ["OO.", "..O", "OO."], { O: INK });
      stamp(cx + 10, cy + 9, [".OO", "O..", ".OO"], { O: INK });
    }
    px(cx + 8, cy + 13, "#ef4444", 2, 1);
  } else if (blink) {
    px(cx + 5, cy + 11, INK, 3, 1);
    px(cx + 10, cy + 11, INK, 3, 1);
  } else {
    const exOff = action === "reading" ? (f === 1 || f === 2 ? 1 : 0) : 0;
    const eyOff = action === "thinking" ? -1 : 0;
    px(cx + 5 + exOff, cy + 9 + eyOff, INK, 2, 3);
    px(cx + 5 + exOff, cy + 9 + eyOff, WHT, 1, 1);
    px(cx + 11 + exOff, cy + 9 + eyOff, INK, 2, 3);
    px(cx + 11 + exOff, cy + 9 + eyOff, WHT, 1, 1);
    px(cx + 8, cy + 13, INK, 2, 1);
    if (action === "posting") px(cx + 8, cy + 14, "#fb7185", 2, 1);
  }

  stamp(cx + 1, cy + 16, [
    "...OOOOOOOOOO...",
    "..OBBHHHHHHBBO..",
    ".OOBBBBBBBBBBOO.",
    ".OBBTTBBBBTTBBO.",
    ".OBBBBBBBBBBBBO.",
    ".OSSBBBBBBBBSSO.",
    "..OOOOOOOOOOOO..",
    "...OOOB..BOOO...",
    "...OSS....SSO...",
    "...OOO....OOO...",
  ], { O: INK, B: pal.body, H: pal.hi, S: pal.shade, T: pal.trim });
  if ((action === "running" || action === "posting") && f % 2 === 1) {
    px(cx + 4, cy + 25, INK, 3, 1);
    px(cx + 11, cy + 24, pal.shade, 2, 1);
  }

  if (action === "thinking") {
    stamp(cx, cy + 18, ["OO", "OB", "OS", "OO"], { O: INK, B: pal.body, S: pal.shade });
    stamp(cx + 10, cy + 14, ["..OO", ".OBO", "OBO.", "OO.."], { O: INK, B: pal.hi });
    const glow = f % 2 === 0;
    stamp(21, 2 + (f === 1 || f === 2 ? -1 : 0), [
      glow ? "..Y.Y.Y.." : ".Y.....Y.",
      ".Y.OOO.Y.",
      "..OYYYO..",
      ".OYYYYYO.",
      ".OYWYYYO.",
      "..OYYYO..",
      "...OOO...",
      "...GGG...",
      "...OOO...",
    ], { O: INK, Y: glow ? "#fde047" : "#facc15", W: WHT, G: "#94a3b8" });
  } else if (action === "coding") {
    const tap = f % 2;
    stamp(cx + 12, cy + 18 + tap, ["OOOO", "OBBO", "OOOO"], { O: INK, B: pal.hi });
    stamp(cx + 14, cy + 21 - tap, ["OOOO", "OBBO", "OOOO"], { O: INK, B: pal.body });
    stamp(19, 16, [
      "..MMMMMMMMMM.",
      ".MCCCCCCCCCM.",
      ".MCWWCCCGCCM.",
      ".MCGCCCWWCCM.",
      ".MCWWGCCWCCM.",
      ".MCCCCCCCCCM.",
      ".MMMMMMMMMMM.",
      "MKKKKKKKKKKM.",
      ".MMMMMMMMMM..",
    ], { M: "#64748b", C: "#0f172a", W: "#38bdf8", G: "#4ade80", K: "#cbd5e1" });
    px(22 + tap * 2, 12 - tap, "#38bdf8", 2, 1);
    px(27 - tap * 2, 11 + tap, "#4ade80", 1, 2);
  } else if (action === "reading") {
    stamp(cx + 11, cy + 19, ["OOO", "OBO", "OOO"], { O: INK, B: pal.hi });
    stamp(18, 20, [".OOOO.OOOO.", "OWWWWOWWWWO", "OWLLWOWLLWO", "OWWWWOWWWWO", "OWLLWOWLLWO", "OBBBBOOOOOB", ".BBBB.BBBB."], {
      O: INK, W: WHT, L: "#64748b", B: "#4f46e5",
    });
    const lx = 21 + (f === 1 || f === 2 ? 2 : 0);
    const ly = 11 + (f === 2 ? 1 : 0);
    stamp(lx, ly, [".MMMM.", "MCCCCM", "MCWWCM", "MCCCCM", ".MMMM.", "....AA", ".....AA"], {
      M: "#475569", C: "#7dd3fc", W: WHT, A: "#d97706",
    });
  } else if (action === "running") {
    stamp(cx, cy + 18, ["OO", "OB", "OO"], { O: INK, B: pal.body });
    stamp(cx + 15, cy + 17 + (f % 2), ["OOO", "OBO", "OOO"], { O: INK, B: pal.hi });
    stamp(20, 17, [
      "MMMMMMMMMMM", "MRRYGGGGGGM", "MDDDDDDDDDM", "MDGDDWWWWDM",
      "MDDGDDDDDDM", "MDGDDDDDDDM", "MDDDDDDDDDM", "MMMMMMMMMMM",
    ], { M: "#64748b", R: "#ef4444", Y: "#facc15", D: "#09090b", G: "#22c55e", W: f % 2 === 0 ? "#4ade80" : "#09090b" });
    const flame = f % 2 === 0
      ? ["..R..", ".RYR.", "RYYYR", ".RYR.", "..O.."]
      : ["..Y..", ".RYR.", ".RYY.", "RYYYR", ".OOO."];
    stamp(23, 6 - (f % 2), flame, { R: "#f97316", Y: "#fde047", O: "#ef4444" });
  } else if (action === "posting") {
    stamp(cx, cy + 18, ["OO", "OB", "OO"], { O: INK, B: pal.body });
    stamp(cx + 15, cy + 14 - (f % 2), ["OOO", "OBO", "OSO", "OOO"], { O: INK, B: pal.hi, S: pal.body });
    stamp(19, 8, [".MMMMMMMM.", "MWWWWWWWWM", "MWBWBWBWWM", "MWWWWWWWWM", ".MM.MMMMM.", "..M......."], {
      M: "#475569", W: WHT, B: pal.body,
    });
    if (f >= 1) px(29, 5, "#22c55e", 1, 3);
    if (f >= 2) {
      px(30, 4, "#38bdf8", 1, 1);
      px(31, 5, "#38bdf8", 1, 3);
      px(30, 8, "#38bdf8", 1, 1);
    }
    if (f === 3) {
      px(31, 2, "#facc15", 1, 2);
      px(31, 9, "#facc15", 1, 2);
    }
  } else if (action === "waiting") {
    stamp(cx, cy + 18, ["OO", "OB", "OS", "OO"], { O: INK, B: pal.body, S: pal.shade });
    stamp(cx + 14, cy + 19, ["OOO", "OBO", "OOO"], { O: INK, B: pal.hi });
    stamp(21, 20 + bodyBounce, [".MMMMMM.", "MCWWWWCM", "MCCCCCCMM", "MCCWWCCMM", "MCCCCCCMM", "MCCCCCC.", ".MMMMMM."], {
      M: "#475569", C: "#f8fafc", W: "#92400e",
    });
    const sy = 14 + bodyBounce - (f % 2);
    px(22 + (f % 2), sy + 2, "#cbd5e1", 1, 2);
    px(25 - (f % 2), sy, "#94a3b8", 1, 2);
  } else if (action === "error") {
    stamp(cx - 1, cy + 14, ["OOO", "OBO", "OSO", ".OO"], { O: INK, B: pal.hi, S: pal.body });
    stamp(cx + 16, cy + 14, ["OOO", "OBO", "OSO", "OO."], { O: INK, B: pal.hi, S: pal.body });
    stamp(21, 2, [
      "....OO....", "...ORRO...", "..ORWWRO..", "..ORWWRO..",
      ".ORRWWRRO.", ".ORRRRRRO.", ".ORRWWRRO.", "OOOOOOOOOO",
    ], { O: INK, R: f % 2 === 0 ? "#ef4444" : "#dc2626", W: "#fef08a" });
    px(cx + 1, cy + 8 + (f % 2), "#38bdf8", 2, 2);
  } else if (action === "killed") {
    stamp(cx, cy + 19, ["OO", "OS", "OO"], { O: INK, S: pal.shade });
    stamp(cx + 15, cy + 19, ["OO", "OS", "OO"], { O: INK, S: pal.shade });
    stamp(22, 4, ["ZZZZ", "..Z.", ".Z..", "ZZZZ"], { Z: "#94a3b8" });
    stamp(27, 9, ["ZZZ", "..Z", "Z..", "ZZZ"], { Z: "#64748b" });
  }
}

export function renderCrewPixelAvatarHtml(name, role, state, currentTool = "", lastError = "") {
  const st = String(state || "waiting").toLowerCase();
  const action = classifyCrewAvatarMotion(st, currentTool, lastError);
  return `<canvas class="crew-pixel-canvas" width="40" height="40" style="width:36px;height:36px;image-rendering:pixelated;flex-shrink:0" data-crew-avatar="${escapeHtml(name || "worker")}" data-crew-role="${escapeHtml(role || "")}" data-crew-state="${escapeHtml(st)}" data-crew-tool="${escapeHtml(currentTool || "")}" data-crew-error="${escapeHtml(lastError || "")}" data-crew-action="${escapeHtml(action)}"></canvas>`;
}

export function paintAllCrewPixelAvatarsNow() {
  document.querySelectorAll("canvas.crew-pixel-canvas[data-crew-avatar]").forEach((c) => {
    if (c.offsetParent === null) return;
    drawCrewPixelAvatarCanvas(c, crewPixelFrameTick);
  });
}

export function startCrewPixelAvatarLoop() {
  if (window.__alluseCrewPixelTimer) return;
  window.__alluseCrewPixelTimer = window.setInterval(() => {
    const canvases = document.querySelectorAll("canvas.crew-pixel-canvas[data-crew-avatar]");
    if (!canvases.length) return;
    crewPixelFrameTick = (crewPixelFrameTick + 1) % 64;
    canvases.forEach((c) => {
      if (c.offsetParent === null) return;
      const st = (c.getAttribute("data-crew-state") || "waiting").toLowerCase();
      const action = classifyCrewAvatarMotion(
        st,
        c.getAttribute("data-crew-tool") || "",
        c.getAttribute("data-crew-error") || "",
      );
      if (action === "killed" || (st === "stopped" && action !== "error")) {
        const key = `${st}:${action}:${c.getAttribute("data-crew-avatar")}`;
        if (c.dataset.drawnStatic === key) return;
        c.dataset.drawnStatic = key;
        drawCrewPixelAvatarCanvas(c, crewPixelFrameTick);
        return;
      }
      drawCrewPixelAvatarCanvas(c, action === "waiting" ? Math.floor(crewPixelFrameTick / 2) : crewPixelFrameTick);
    });
  }, 220);
}
