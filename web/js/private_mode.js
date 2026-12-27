/**
 * ComfyUI-Lock — Private Mode Controller
 *
 * 4-tier privacy masking (works cleanly on both Classic LiteGraph and Nodes 2.0):
 * 1. CSS overlay masking on media, prompts, model names, titles, tabs, and popovers.
 * 2. Classic LiteGraph canvas non-mutating try/finally mask for previews, widgets, and titles.
 * 3. WeakMap native `title` tooltip scrubber + document.title masking while active.
 * 4. Zero-reload exit with clean restoration and soft cache-busting for masked image URLs.
 *
 * Strictly zero innerHTML / XSS sinks.
 */

const PRIVATE_STYLE_ID = "comfy-lock-private-styles";
const PRIVATE_DOC_TITLE = "ComfyUI \u2014 Private Mode";

const EXEMPT_ROOT_IDS = [
  "comfy-lock-topbar-group",
  "cvl-settings-modal",
  "cvl-private-exit-modal",
  "comfy-lock-veil",
];

const MASKED_IMG_PATH_RE = /(?:^|\/)(?:view|api\/view|api\/assets\/|saturnnodes\/)/i;

const DEFAULT_PRIVATE_SETTINGS = {
  hide_media: true,
  hide_text: true,
  hide_node_titles: true,
  mask_style: "opaque",
  require_password_to_exit: true,
  mask_backend_media: true,
  persist_across_restart: false,
};

function normalizePrivateSettings(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  return {
    hide_media: typeof src.hide_media === "boolean" ? src.hide_media : DEFAULT_PRIVATE_SETTINGS.hide_media,
    hide_text: typeof src.hide_text === "boolean" ? src.hide_text : DEFAULT_PRIVATE_SETTINGS.hide_text,
    hide_node_titles:
      typeof src.hide_node_titles === "boolean" ? src.hide_node_titles : DEFAULT_PRIVATE_SETTINGS.hide_node_titles,
    mask_style: src.mask_style === "blur" ? "blur" : "opaque",
    require_password_to_exit:
      typeof src.require_password_to_exit === "boolean"
        ? src.require_password_to_exit
        : DEFAULT_PRIVATE_SETTINGS.require_password_to_exit,
    mask_backend_media:
      typeof src.mask_backend_media === "boolean"
        ? src.mask_backend_media
        : DEFAULT_PRIVATE_SETTINGS.mask_backend_media,
    persist_across_restart:
      typeof src.persist_across_restart === "boolean"
        ? src.persist_across_restart
        : DEFAULT_PRIVATE_SETTINGS.persist_across_restart,
  };
}

function isExemptElement(node) {
  let cur = node;
  while (cur) {
    if (cur.id && EXEMPT_ROOT_IDS.includes(cur.id)) {
      return true;
    }
    cur = cur.parentNode;
  }
  return false;
}

function hasMatchingCacheBust(urlStr, token) {
  if (!urlStr || !token) return false;
  const withoutHash = urlStr.split("#", 1)[0];
  const qIdx = withoutHash.indexOf("?");
  if (qIdx < 0) return false;
  const encoded = encodeURIComponent(token);
  const query = withoutHash.slice(qIdx + 1);
  return query.split("&").some((p) => p === `_cvl_r=${encoded}`);
}

function addCacheBustParam(urlStr, token) {
  if (!urlStr || typeof urlStr !== "string") return null;
  if (!MASKED_IMG_PATH_RE.test(urlStr)) return null;
  if (hasMatchingCacheBust(urlStr, token)) return null;

  const hashIdx = urlStr.indexOf("#");
  const hash = hashIdx >= 0 ? urlStr.slice(hashIdx) : "";
  const withoutHash = hashIdx >= 0 ? urlStr.slice(0, hashIdx) : urlStr;

  const qIdx = withoutHash.indexOf("?");
  if (qIdx < 0) {
    return `${withoutHash}?_cvl_r=${encodeURIComponent(token)}${hash}`;
  }

  const base = withoutHash.slice(0, qIdx);
  const query = withoutHash.slice(qIdx + 1);
  const parts = query
    .split("&")
    .filter((p) => p && !p.startsWith("_cvl_r="));
  parts.push(`_cvl_r=${encodeURIComponent(token)}`);
  return `${base}?${parts.join("&")}${hash}`;
}

function buildPrivateStylesheet() {
  const exemptScope = EXEMPT_ROOT_IDS.map((id) => `#${id}`).join(", ");
  const exemptDesc = EXEMPT_ROOT_IDS.map((id) => `#${id} *`).join(", ");

  return `
    /* ===== ComfyUI-Lock Private Mode: Media Masking ===== */
    html.cvl-private-active.cvl-private-media.cvl-private-opaque img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque video,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque #saturn-latent-floating-dock img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque #saturn-latent-floating-dock canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .saturnnodes-live-preview-img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .litegraph-minimap canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .graph-minimap canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque [data-testid*="minimap"] canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque [class*="minimap"] canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .comfy-img-preview img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .asset-card img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .asset-preview img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .queue-item img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .p-image img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .character-preset-card img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .saturn-preset-card img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .lora-card img,
    html.cvl-private-active.cvl-private-media.cvl-private-opaque .saturn-lora-card img {
      filter: brightness(0) saturate(0) !important;
      opacity: 0.96 !important;
      background: repeating-linear-gradient(
        -45deg,
        #14161d,
        #14161d 8px,
        #1d202b 8px,
        #1d202b 16px
      ) !important;
    }

    html.cvl-private-active.cvl-private-media.cvl-private-blur img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur video,
    html.cvl-private-active.cvl-private-media.cvl-private-blur #saturn-latent-floating-dock img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur #saturn-latent-floating-dock canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .saturnnodes-live-preview-img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .litegraph-minimap canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .graph-minimap canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-blur [data-testid*="minimap"] canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-blur [class*="minimap"] canvas,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .comfy-img-preview img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .asset-card img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .asset-preview img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .queue-item img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .p-image img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .character-preset-card img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .saturn-preset-card img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .lora-card img,
    html.cvl-private-active.cvl-private-media.cvl-private-blur .saturn-lora-card img {
      filter: blur(28px) saturate(0.2) brightness(0.45) !important;
      transform: scale(1.06);
    }

    html.cvl-private-active.cvl-private-media #saturn-latent-floating-dock,
    html.cvl-private-active.cvl-private-media .p-image-preview,
    html.cvl-private-active.cvl-private-media .p-image-mask {
      overflow: hidden !important;
    }

    /* ===== ComfyUI-Lock Private Mode: Text / Prompts / Models / Tabs ===== */
    html.cvl-private-active.cvl-private-text textarea,
    html.cvl-private-active.cvl-private-text input[type="text"],
    html.cvl-private-active.cvl-private-text input[type="search"],
    html.cvl-private-active.cvl-private-text input:not([type]),
    html.cvl-private-active.cvl-private-text [contenteditable="true"],
    html.cvl-private-active.cvl-private-text [contenteditable=""],
    html.cvl-private-active.cvl-private-text select,
    html.cvl-private-active.cvl-private-text .p-select-label,
    html.cvl-private-active.cvl-private-text .p-select-option,
    html.cvl-private-active.cvl-private-text .p-select-overlay,
    html.cvl-private-active.cvl-private-text .p-autocomplete-overlay,
    html.cvl-private-active.cvl-private-text .p-listbox-option,
    html.cvl-private-active.cvl-private-text .p-chip-label,
    html.cvl-private-active.cvl-private-text .lg-node-widget,
    html.cvl-private-active.cvl-private-text .node-widget,
    html.cvl-private-active.cvl-private-text .workflow-label,
    html.cvl-private-active.cvl-private-text .workflow-tab-title,
    html.cvl-private-active.cvl-private-text [data-testid*="workflow-tab"],
    html.cvl-private-active.cvl-private-text .asset-name,
    html.cvl-private-active.cvl-private-text .asset-filename,
    html.cvl-private-active.cvl-private-text .queue-item-name,
    html.cvl-private-active.cvl-private-text .p-toast-message-text,
    html.cvl-private-active.cvl-private-text .p-toast-detail,
    html.cvl-private-active.cvl-private-text .p-toast-summary,
    html.cvl-private-active.cvl-private-text .character-preset-name,
    html.cvl-private-active.cvl-private-text .saturn-preset-name,
    html.cvl-private-active.cvl-private-text .lora-card-title,
    html.cvl-private-active.cvl-private-text .saturn-lora-title {
      color: transparent !important;
      text-shadow: 0 0 10px rgba(148, 163, 184, 0.72) !important;
      caret-color: transparent !important;
    }

    html.cvl-private-active.cvl-private-text.cvl-private-opaque textarea,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque input[type="text"],
    html.cvl-private-active.cvl-private-text.cvl-private-opaque input[type="search"],
    html.cvl-private-active.cvl-private-text.cvl-private-opaque input:not([type]),
    html.cvl-private-active.cvl-private-text.cvl-private-opaque [contenteditable="true"],
    html.cvl-private-active.cvl-private-text.cvl-private-opaque [contenteditable=""],
    html.cvl-private-active.cvl-private-text.cvl-private-opaque select,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .p-select-label,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .p-select-option,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .p-autocomplete-overlay li,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .p-listbox-option,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .p-chip-label,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .workflow-label,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .workflow-tab-title,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque [data-testid*="workflow-tab"],
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .asset-name,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .asset-filename,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .queue-item-name,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .p-toast-detail,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .p-toast-summary,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .character-preset-name,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .saturn-preset-name,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .lora-card-title,
    html.cvl-private-active.cvl-private-text.cvl-private-opaque .saturn-lora-title {
      color: transparent !important;
      text-shadow: none !important;
      background-color: #1a1d26 !important;
      user-select: none !important;
    }

    html.cvl-private-active.cvl-private-text input::placeholder,
    html.cvl-private-active.cvl-private-text textarea::placeholder {
      color: transparent !important;
    }

    /* ===== ComfyUI-Lock Private Mode: Nodes 2.0 Node Titles ===== */
    html.cvl-private-active.cvl-private-titles .lg-node-header,
    html.cvl-private-active.cvl-private-titles .node-header-title,
    html.cvl-private-active.cvl-private-titles [data-testid="node-title"],
    html.cvl-private-active.cvl-private-titles .graph-node-title {
      color: transparent !important;
      text-shadow: 0 0 9px rgba(148, 163, 184, 0.7) !important;
      user-select: none !important;
    }

    html.cvl-private-active.cvl-private-titles.cvl-private-opaque .lg-node-header,
    html.cvl-private-active.cvl-private-titles.cvl-private-opaque .node-header-title,
    html.cvl-private-active.cvl-private-titles.cvl-private-opaque [data-testid="node-title"],
    html.cvl-private-active.cvl-private-titles.cvl-private-opaque .graph-node-title {
      text-shadow: none !important;
      background-color: #1a1d26 !important;
    }

    /* ===== Strict Exemptions for ComfyUI-Lock UI ===== */
    ${exemptScope},
    ${exemptDesc} {
      filter: none !important;
      text-shadow: none !important;
      transform: none !important;
      caret-color: auto !important;
      user-select: auto !important;
    }
    html.cvl-private-active #cvl-settings-modal,
    html.cvl-private-active #cvl-private-exit-modal,
    html.cvl-private-active #comfy-lock-veil,
    html.cvl-private-active #cvl-settings-modal input,
    html.cvl-private-active #cvl-private-exit-modal input,
    html.cvl-private-active #comfy-lock-veil input,
    html.cvl-private-active #cvl-settings-modal select,
    html.cvl-private-active #cvl-settings-modal label,
    html.cvl-private-active #cvl-settings-modal button,
    html.cvl-private-active #cvl-private-exit-modal button,
    html.cvl-private-active #comfy-lock-veil button {
      color: var(--cvl-fg, #f3f4f6) !important;
      background-color: revert !important;
    }
    html.cvl-private-active #comfy-lock-topbar-group button {
      color: var(--cvl-fg, #f3f4f6) !important;
    }
    html.cvl-private-active #cvl-private-exit-modal input.cvl-veil-input,
    html.cvl-private-active #comfy-lock-veil input.cvl-veil-input {
      color: #ffffff !important;
      background-color: rgba(0, 0, 0, 0.42) !important;
    }
    html.cvl-private-active #cvl-private-exit-modal input.cvl-veil-input::placeholder,
    html.cvl-private-active #comfy-lock-veil input.cvl-veil-input::placeholder {
      color: #9ca3af !important;
    }
    html.cvl-private-active #cvl-settings-modal input.cvl-input,
    html.cvl-private-active #cvl-settings-modal select.cvl-select {
      color: var(--cvl-fg, #f3f4f6) !important;
      background-color: var(--cvl-secondary, #232734) !important;
    }
    html.cvl-private-active #cvl-settings-modal .cvl-btn-primary,
    html.cvl-private-active #cvl-private-exit-modal .cvl-veil-submit,
    html.cvl-private-active #comfy-lock-veil .cvl-veil-submit {
      color: #ffffff !important;
    }
  `;
}

function drawHatchedPlaceholder(ctx, node) {
  if (!ctx || !node || !Array.isArray(node.size)) return;
  const w = Number(node.size[0] || 0);
  const h = Number(node.size[1] || 0);
  if (w < 40 || h < 48) return;

  const topOffset = Array.isArray(node.widgets) && node.widgets.length > 0
    ? Math.min(h - 32, 34 + node.widgets.length * 24)
    : 12;
  const boxX = 8;
  const boxY = Math.max(8, topOffset);
  const boxW = w - 16;
  const boxH = h - boxY - 8;
  if (boxW < 24 || boxH < 24) return;

  try {
    ctx.save();
    ctx.beginPath();
    ctx.rect(boxX, boxY, boxW, boxH);
    ctx.clip();

    ctx.fillStyle = "#161820";
    ctx.fillRect(boxX, boxY, boxW, boxH);

    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
    ctx.lineWidth = 2;
    const step = 14;
    for (let x = boxX - boxH; x < boxX + boxW + boxH; x += step) {
      ctx.beginPath();
      ctx.moveTo(x, boxY);
      ctx.lineTo(x + boxH, boxY + boxH);
      ctx.stroke();
    }

    if (boxW >= 72 && boxH >= 32) {
      ctx.fillStyle = "rgba(148, 163, 184, 0.65)";
      ctx.font = "11px sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("Private", boxX + boxW / 2, boxY + boxH / 2);
    }
    ctx.restore();
  } catch (_) {}
}

export function createPrivateModeController({ app } = {}) {
  let active = false;
  let settings = normalizePrivateSettings(DEFAULT_PRIVATE_SETTINGS);
  let originalDocTitle = null;
  let titleObserver = null;
  let postExitObserver = null;
  let exitEpoch = 0;
  let exitBustToken = "";
  const bootNonce = Math.random().toString(36).slice(2, 7);
  const savedTitles = new WeakMap();
  const scrubbedElements = new Set();

  function ensureStyles() {
    if (document.getElementById(PRIVATE_STYLE_ID)) return;
    const style = document.createElement("style");
    style.id = PRIVATE_STYLE_ID;
    style.textContent = buildPrivateStylesheet();
    document.head?.appendChild(style);
  }

  function scrubElementTitle(el) {
    if (!el || typeof el.hasAttribute !== "function" || !el.hasAttribute("title")) return;
    if (isExemptElement(el)) return;
    if (!savedTitles.has(el)) {
      savedTitles.set(el, el.getAttribute("title") || "");
    }
    el.removeAttribute("title");
    scrubbedElements.add(el);
  }

  function scrubAllTitles(root) {
    const scope = root || document.body;
    if (!scope) return;
    scrubElementTitle(scope);
    if (typeof scope.querySelectorAll === "function") {
      const titled = scope.querySelectorAll("[title]");
      for (const el of titled) {
        scrubElementTitle(el);
      }
    }
  }

  function restoreAllTitles() {
    if (titleObserver) {
      titleObserver.disconnect();
      titleObserver = null;
    }
    for (const el of scrubbedElements) {
      if (savedTitles.has(el)) {
        try {
          el.setAttribute("title", savedTitles.get(el));
        } catch (_) {}
        savedTitles.delete(el);
      }
    }
    scrubbedElements.clear();
  }

  function startTitleObserver() {
    if (titleObserver || typeof MutationObserver === "undefined" || !document.body) return;
    titleObserver = new MutationObserver((mutations) => {
      if (!active) return;
      for (const m of mutations) {
        if (m.type === "attributes" && m.attributeName === "title") {
          scrubElementTitle(m.target);
        } else if (m.type === "childList" && m.addedNodes) {
          for (const added of m.addedNodes) {
            if (added && added.nodeType !== 3) {
              scrubAllTitles(added);
            }
          }
        }
      }
    });
    titleObserver.observe(document.body, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["title"],
    });
  }

  function installCanvasHooks() {
    const globalRef = typeof window !== "undefined" ? window : globalThis;
    const LGraphCanvas = globalRef?.LGraphCanvas;
    if (!LGraphCanvas || !LGraphCanvas.prototype) return;

    const proto = LGraphCanvas.prototype;

    if (typeof proto.drawNode === "function" && !proto.drawNode.__cvlPrivateWrapped) {
      const origDrawNode = proto.drawNode;
      const wrappedDrawNode = function (node, ctx) {
        if (!active || !node) {
          return origDrawNode.call(this, node, ctx);
        }

        const maskTitles = Boolean(settings.hide_node_titles);
        const maskMedia = Boolean(settings.hide_media);
        const hadImgs = maskMedia && Array.isArray(node.imgs) && node.imgs.length > 0;
        const origTitle = node.title;
        const origImgs = node.imgs;
        const origImgIdx = node.imageIndex;

        try {
          if (maskTitles && typeof origTitle === "string") {
            node.title = "Private Node";
          }
          if (hadImgs) {
            node.imgs = null;
          }
          const result = origDrawNode.call(this, node, ctx);
          if (hadImgs) {
            drawHatchedPlaceholder(ctx, node);
          }
          return result;
        } finally {
          if (maskTitles && node.title !== origTitle) {
            node.title = origTitle;
          }
          if (hadImgs) {
            node.imgs = origImgs;
            node.imageIndex = origImgIdx;
          }
        }
      };
      wrappedDrawNode.__cvlPrivateWrapped = true;
      proto.drawNode = wrappedDrawNode;
    }

    if (typeof proto.drawNodeWidgets === "function" && !proto.drawNodeWidgets.__cvlPrivateWrapped) {
      const origDrawWidgets = proto.drawNodeWidgets;
      const wrappedDrawWidgets = function (node, posY, ctx, activeWidget) {
        if (!active || !settings.hide_text || !node || !Array.isArray(node.widgets)) {
          return origDrawWidgets.call(this, node, posY, ctx, activeWidget);
        }

        const backups = [];
        try {
          for (const w of node.widgets) {
            if (!w || typeof w !== "object") continue;
            const wt = String(w.type || "").toLowerCase();
            if (wt === "button" || wt === "toggle" || wt === "number" || wt === "slider") continue;

            const valDesc = Object.getOwnPropertyDescriptor(w, "value");
            if (valDesc && typeof valDesc.set === "function") continue;

            if (typeof w.value === "string" && w.value.length > 0) {
              backups.push({
                widget: w,
                hadOwn: Boolean(valDesc),
                value: w.value,
              });
              w.value = "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
            }
          }
          return origDrawWidgets.call(this, node, posY, ctx, activeWidget);
        } finally {
          for (const b of backups) {
            try {
              if (b.hadOwn) {
                b.widget.value = b.value;
              } else {
                delete b.widget.value;
              }
            } catch (_) {}
          }
        }
      };
      wrappedDrawWidgets.__cvlPrivateWrapped = true;
      proto.drawNodeWidgets = wrappedDrawWidgets;
    }
  }

  function applyRootClasses() {
    const root = document.documentElement;
    if (!root || !root.classList) return;

    root.classList.toggle("cvl-private-active", active);
    root.classList.toggle("cvl-private-media", active && Boolean(settings.hide_media));
    root.classList.toggle("cvl-private-text", active && Boolean(settings.hide_text));
    root.classList.toggle("cvl-private-titles", active && Boolean(settings.hide_node_titles));
    root.classList.toggle("cvl-private-opaque", active && settings.mask_style !== "blur");
    root.classList.toggle("cvl-private-blur", active && settings.mask_style === "blur");
  }

  function refreshCanvas() {
    try {
      const targetApp = app || (typeof window !== "undefined" ? window.app : null);
      targetApp?.graph?.setDirtyCanvas?.(true, true);
      targetApp?.canvas?.setDirty?.(true, true);
    } catch (_) {}
  }

  function cacheBustSingleImage(img, token) {
    if (!img || !token || img.tagName !== "IMG") return;
    if (isExemptElement(img)) return;
    const current = (typeof img.getAttribute === "function" ? img.getAttribute("src") : "") || img.src || "";
    const next = addCacheBustParam(current, token);
    if (next) {
      try {
        if (typeof img.setAttribute === "function") {
          img.setAttribute("src", next);
        }
        img.src = next;
      } catch (_) {}
    }
  }

  function cacheBustMaskedImages(explicitToken) {
    const token = explicitToken || exitBustToken || `${++exitEpoch}_${bootNonce}`;
    if (typeof document.querySelectorAll !== "function") return;
    const imgs = document.querySelectorAll("img");
    for (const img of imgs) {
      cacheBustSingleImage(img, token);
    }
  }

  function cacheBustSubtree(node, token) {
    if (!node || !token || node.nodeType === 3) return;
    if (node.tagName === "IMG") {
      cacheBustSingleImage(node, token);
    }
    if (typeof node.querySelectorAll === "function") {
      const imgs = node.querySelectorAll("img");
      for (const img of imgs) {
        cacheBustSingleImage(img, token);
      }
    }
  }

  function stopPostExitObserver() {
    if (postExitObserver) {
      postExitObserver.disconnect();
      postExitObserver = null;
    }
  }

  function startPostExitObserver() {
    stopPostExitObserver();
    if (active || !exitBustToken || typeof MutationObserver === "undefined" || !document.body) return;
    postExitObserver = new MutationObserver((mutations) => {
      if (active || !exitBustToken) return;
      for (const m of mutations) {
        if (m.type === "attributes" && m.attributeName === "src") {
          cacheBustSingleImage(m.target, exitBustToken);
        } else if (m.type === "childList" && m.addedNodes) {
          for (const added of m.addedNodes) {
            cacheBustSubtree(added, exitBustToken);
          }
        }
      }
    });
    postExitObserver.observe(document.body, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["src"],
    });
  }

  function applyState(nextActive, nextSettings) {
    ensureStyles();
    installCanvasHooks();

    const wasActive = active;
    active = Boolean(nextActive);
    if (nextSettings && typeof nextSettings === "object") {
      settings = normalizePrivateSettings(nextSettings);
    }

    applyRootClasses();

    if (active) {
      stopPostExitObserver();
      if (!wasActive) {
        if (originalDocTitle === null && typeof document.title === "string") {
          originalDocTitle = document.title;
        }
        document.title = PRIVATE_DOC_TITLE;
        scrubAllTitles(document.body);
        startTitleObserver();
      } else {
        scrubAllTitles(document.body);
      }
      refreshCanvas();
    } else if (wasActive) {
      restoreAllTitles();
      if (originalDocTitle !== null) {
        document.title = originalDocTitle;
        originalDocTitle = null;
      }
      exitEpoch += 1;
      exitBustToken = `${exitEpoch}_${bootNonce}`;
      refreshCanvas();
      cacheBustMaskedImages(exitBustToken);
      startPostExitObserver();
    }
  }

  function isActive() {
    return active;
  }

  function getSettings() {
    return { ...settings };
  }

  function destroy() {
    stopPostExitObserver();
    if (active) {
      applyState(false, settings);
      stopPostExitObserver();
    } else {
      restoreAllTitles();
    }
  }

  return {
    applyState,
    isActive,
    getSettings,
    cacheBustMaskedImages,
    destroy,
  };
}
