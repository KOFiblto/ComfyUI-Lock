/**
 * ComfyUI-Lock — Frontend Extension
 *
 * Features:
 * - Zero-reload Instant In-Place Lock Veil (default) with anti-tamper guard
 * - Optional Hard Page Unload mode (/comfy-lock) with cancel rollback
 * - Clean ComfyUI 1.61+ topbar, settings, and semantic Dark/Light theming
 * - Two-tab modal: Screen Lock settings & LAN / Remote Access Policy UI
 * - Multi-tab BroadcastChannel sync, inactivity auto-lock, rate-limit countdown
 * - Zero innerHTML / Zero XSS (strict createElement + textContent DOM building)
 */

import { app } from "../../../scripts/app.js";
import { createPrivateModeController } from "./private_mode.js";

(function () {
  "use strict";

  if (window.__COMFY_LOCK_INITIALIZED__) return;
  window.__COMFY_LOCK_INITIALIZED__ = true;

  const comfyApp = window?.comfyAPI?.app?.app || app;
  const privateController = createPrivateModeController({ app: comfyApp });
  const CSRF_HEADER = "X-ComfyLock-CSRF-Token";
  const VEIL_ID = "comfy-lock-veil";
  const MODAL_ID = "cvl-settings-modal";
  const PRIVATE_EXIT_MODAL_ID = "cvl-private-exit-modal";
  const TOPBAR_ID = "comfy-lock-topbar-group";
  const STYLE_ID = "comfy-lock-styles";
  const NON_RENDER_TAGS = new Set(["SCRIPT", "STYLE", "LINK", "META", "TEMPLATE", "NOSCRIPT"]);
  const VALID_LOCK_MODES = new Set(["in_place", "hard_unload"]);
  const VALID_RESTART_MODES = new Set(["persist", "always_locked", "always_unlocked"]);
  const VALID_POLICY_MODES = new Set(["allow_all", "block_non_local", "whitelist", "blacklist"]);
  const VALID_PRIVATE_MASK_STYLES = new Set(["opaque", "blur"]);
  const PRESET_AUTO_LOCK_MINUTES = new Set([0, 5, 15, 30, 60]);

  const DEFAULT_PRIVATE_SETTINGS = {
    hide_media: true,
    hide_text: true,
    hide_node_titles: true,
    mask_style: "opaque",
    require_password_to_exit: true,
    mask_backend_media: true,
    persist_across_restart: false,
  };

  const STATUS_POLL_IDLE_MS = 3500;
  const STATUS_POLL_LOCKED_MS = 3000;
  const AUTO_LOCK_CHECK_MS = 15000;

  // ---------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------
  let statusState = {
    locked: false,
    is_private: false,
    private_mode: false,
    private_settings: { ...DEFAULT_PRIVATE_SETTINGS },
    configured: false,
    authenticated: false,
    restart_mode: "persist",
    lock_mode: "in_place",
    auto_lock_minutes: 0,
    queue_running: 0,
    queue_pending: 0,
    client_is_local: true,
    csrf_token: "",
    network_policy: {
      mode: "allow_all",
      whitelist: [],
      blacklist: [],
      allow_remote_password_bypass: false,
    },
    network_exposure: {
      listen_address: "127.0.0.1",
      port: 8188,
      is_exposed: false,
      local_ips: [],
      summary: "",
    },
  };

  let settingsRegistered = false;
  let isVeilActive = false;
  let isUnlockingVeil = false;
  let isNavigatingToLock = false;
  let stoppedGraphForVeil = false;
  let previousActiveElement = null;
  let veilElement = null;
  let veilFadeTimer = null;
  let antiTamperObserver = null;
  let frozenSiblings = new Map();
  let statusPollTimer = null;
  let statusPollInFlight = false;
  let pendingLockAbortTimer = null;
  let retryCountdownTimer = null;
  let retryUntilMs = 0;
  let privateExitCountdownTimer = null;
  let privateExitRetryUntilMs = 0;
  let privateExitKeyHandler = null;
  let lastActivityMs = Date.now();
  let autoLockTimer = null;
  let topbarGroupEl = null;
  let lockBtnEl = null;
  let privateBtnEl = null;
  let settingsBtnEl = null;
  let settingsDotEl = null;
  let modalKeyHandler = null;
  let activeModalTab = "lock";

  // ---------------------------------------------------------------------------
  // Safe DOM Helpers (Zero innerHTML)
  // ---------------------------------------------------------------------------
  function el(tag, attrs = null, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === undefined || value === null || value === false) continue;
        if (key === "className") {
          node.className = String(value);
        } else if (key === "text") {
          node.textContent = String(value);
        } else if (key === "dataset" && typeof value === "object") {
          for (const [dk, dv] of Object.entries(value)) {
            if (dv !== undefined && dv !== null) {
              node.dataset[dk] = String(dv);
            }
          }
        } else if (key.startsWith("on") && typeof value === "function") {
          node.addEventListener(key.slice(2).toLowerCase(), value);
        } else if (key === "checked" || key === "disabled" || key === "required" || key === "selected") {
          node[key] = Boolean(value);
        } else if (key === "value") {
          node.value = String(value);
        } else {
          node.setAttribute(key, value === true ? "" : String(value));
        }
      }
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        for (const nested of child) {
          if (nested === null || nested === undefined || nested === false) continue;
          node.appendChild(typeof nested === "string" ? document.createTextNode(nested) : nested);
        }
      } else {
        node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
      }
    }
    return node;
  }

  function svgEl(tag, attrs = {}, ...children) {
    const ns = "http://www.w3.org/2000/svg";
    const node = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== undefined && v !== null) {
        node.setAttribute(k, String(v));
      }
    }
    for (const child of children) {
      if (child) node.appendChild(child);
    }
    return node;
  }

  function createLockIcon(size = 28) {
    return svgEl(
      "svg",
      {
        width: size,
        height: size,
        viewBox: "0 0 24 24",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": "1.9",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
        "aria-hidden": "true",
      },
      svgEl("rect", { x: "3", y: "11", width: "18", height: "11", rx: "2.5", ry: "2.5" }),
      svgEl("path", { d: "M7 11V7a5 5 0 0 1 10 0v4" })
    );
  }

  function createShieldIcon(size = 16) {
    return svgEl(
      "svg",
      {
        width: size,
        height: size,
        viewBox: "0 0 24 24",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": "2",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
        "aria-hidden": "true",
      },
      svgEl("path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" })
    );
  }

  function createEyeIcon(visible = false) {
    if (visible) {
      return svgEl(
        "svg",
        {
          width: 16,
          height: 16,
          viewBox: "0 0 24 24",
          fill: "none",
          stroke: "currentColor",
          "stroke-width": "2",
          "stroke-linecap": "round",
          "stroke-linejoin": "round",
          "aria-hidden": "true",
        },
        svgEl("path", { d: "M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" }),
        svgEl("path", { d: "M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" }),
        svgEl("path", { d: "M14.12 14.12a3 3 0 1 1-4.24-4.24" }),
        svgEl("line", { x1: "1", y1: "1", x2: "23", y2: "23" })
      );
    }
    return svgEl(
      "svg",
      {
        width: 16,
        height: 16,
        viewBox: "0 0 24 24",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": "2",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
        "aria-hidden": "true",
      },
      svgEl("path", { d: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" }),
      svgEl("circle", { cx: "12", cy: "12", r: "3" })
    );
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function createPasswordField(options) {
    const {
      id,
      placeholder = "",
      autocomplete = "current-password",
      required = false,
      darkVeil = false,
      onEnter = null,
    } = options;

    const input = el("input", {
      type: "password",
      id,
      className: darkVeil ? "cvl-veil-input" : "cvl-input",
      placeholder,
      autocomplete,
      required,
    });
    if (typeof onEnter === "function") {
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          onEnter();
        }
      });
    }

    let revealed = false;
    const toggleBtn = el(
      "button",
      {
        type: "button",
        className: darkVeil ? "cvl-pw-toggle cvl-pw-toggle-veil" : "cvl-pw-toggle",
        "aria-label": "Show password",
        title: "Show password",
        onClick: () => {
          revealed = !revealed;
          input.type = revealed ? "text" : "password";
          toggleBtn.setAttribute("aria-label", revealed ? "Hide password" : "Show password");
          toggleBtn.title = revealed ? "Hide password" : "Show password";
          clearChildren(toggleBtn);
          toggleBtn.appendChild(createEyeIcon(revealed));
          input.focus();
        },
      },
      createEyeIcon(false)
    );

    const wrap = el("div", { className: "cvl-pw-wrap" }, input, toggleBtn);
    return { wrap, input, toggleBtn };
  }

  // ---------------------------------------------------------------------------
  // Status Normalization & API Helpers
  // ---------------------------------------------------------------------------
  function buildHeaders(includeJson = false) {
    const headers = {};
    if (includeJson) {
      headers["Content-Type"] = "application/json";
    }
    if (statusState.csrf_token) {
      headers[CSRF_HEADER] = statusState.csrf_token;
    }
    return headers;
  }

  function normalizeStatus(raw) {
    if (!raw || typeof raw !== "object") return statusState;
    const settings = raw.settings && typeof raw.settings === "object" ? raw.settings : {};
    const policy = raw.network_policy && typeof raw.network_policy === "object" ? raw.network_policy : {};
    const exposure = raw.network_exposure && typeof raw.network_exposure === "object" ? raw.network_exposure : {};

    const locked = typeof raw.locked === "boolean" ? raw.locked : Boolean(raw.is_locked);
    const isPrivate =
      typeof raw.is_private === "boolean"
        ? raw.is_private
        : typeof raw.private_mode === "boolean"
        ? raw.private_mode
        : Boolean(statusState.is_private);
    const psRaw = raw.private_settings && typeof raw.private_settings === "object" ? raw.private_settings : {};
    const prevPs = statusState.private_settings || DEFAULT_PRIVATE_SETTINGS;
    const privateSettings = {
      hide_media: typeof psRaw.hide_media === "boolean" ? psRaw.hide_media : Boolean(prevPs.hide_media),
      hide_text: typeof psRaw.hide_text === "boolean" ? psRaw.hide_text : Boolean(prevPs.hide_text),
      hide_node_titles:
        typeof psRaw.hide_node_titles === "boolean" ? psRaw.hide_node_titles : Boolean(prevPs.hide_node_titles),
      mask_style: VALID_PRIVATE_MASK_STYLES.has(psRaw.mask_style)
        ? psRaw.mask_style
        : VALID_PRIVATE_MASK_STYLES.has(prevPs.mask_style)
        ? prevPs.mask_style
        : "opaque",
      require_password_to_exit:
        typeof psRaw.require_password_to_exit === "boolean"
          ? psRaw.require_password_to_exit
          : Boolean(prevPs.require_password_to_exit),
      mask_backend_media:
        typeof psRaw.mask_backend_media === "boolean"
          ? psRaw.mask_backend_media
          : Boolean(prevPs.mask_backend_media),
      persist_across_restart:
        typeof psRaw.persist_across_restart === "boolean"
          ? psRaw.persist_across_restart
          : Boolean(prevPs.persist_across_restart),
    };
    const configured = typeof raw.configured === "boolean" ? raw.configured : Boolean(raw.has_password);
    const restartModeRaw = raw.restart_mode ?? settings.restart_mode ?? statusState.restart_mode;
    const lockModeRaw = raw.lock_mode ?? settings.lock_mode ?? statusState.lock_mode;
    const autoLockRaw = raw.auto_lock_minutes ?? settings.auto_lock_minutes ?? statusState.auto_lock_minutes;
    const queueRunning = Number.isFinite(Number(raw.queue_running))
      ? Math.max(0, Math.floor(Number(raw.queue_running)))
      : raw.is_generating
      ? 1
      : 0;
    const queuePending = Number.isFinite(Number(raw.queue_pending))
      ? Math.max(0, Math.floor(Number(raw.queue_pending)))
      : Number.isFinite(Number(raw.queue_remaining))
      ? Math.max(0, Math.floor(Number(raw.queue_remaining)))
      : 0;

    return {
      locked,
      is_private: isPrivate,
      private_mode: isPrivate,
      private_settings: privateSettings,
      configured,
      authenticated: Boolean(raw.authenticated),
      restart_mode: VALID_RESTART_MODES.has(restartModeRaw) ? restartModeRaw : "persist",
      lock_mode: VALID_LOCK_MODES.has(lockModeRaw) ? lockModeRaw : "in_place",
      auto_lock_minutes: Number.isFinite(Number(autoLockRaw))
        ? Math.max(0, Math.min(1440, Math.floor(Number(autoLockRaw))))
        : 0,
      queue_running: queueRunning,
      queue_pending: queuePending,
      client_is_local: typeof raw.client_is_local === "boolean" ? raw.client_is_local : true,
      csrf_token: typeof raw.csrf_token === "string" ? raw.csrf_token : statusState.csrf_token || "",
      network_policy: {
        mode: VALID_POLICY_MODES.has(policy.mode) ? policy.mode : "allow_all",
        whitelist: Array.isArray(policy.whitelist) ? policy.whitelist.map(String) : [],
        blacklist: Array.isArray(policy.blacklist) ? policy.blacklist.map(String) : [],
        allow_remote_password_bypass: Boolean(policy.allow_remote_password_bypass),
      },
      network_exposure: {
        listen_address: typeof exposure.listen_address === "string" ? exposure.listen_address : "127.0.0.1",
        port: Number.isFinite(Number(exposure.port)) ? Number(exposure.port) : 8188,
        is_exposed: Boolean(exposure.is_exposed),
        local_ips: Array.isArray(exposure.local_ips) ? exposure.local_ips.map(String) : [],
        summary: typeof exposure.summary === "string" ? exposure.summary : "",
      },
    };
  }

  function formatQueueStatus() {
    const running = statusState.queue_running || 0;
    const pending = statusState.queue_pending || 0;
    if (running === 0 && pending === 0) {
      return { active: false, text: "Idle" };
    }
    return {
      active: true,
      text: `Generating: ${running} \u2022 Queued: ${pending}`,
    };
  }

  function formatTimestamp(ts) {
    if (ts === null || ts === undefined || ts === "") return "";
    const num = Number(ts);
    let date = null;
    if (Number.isFinite(num)) {
      date = new Date(num > 1e12 ? num : num * 1000);
    } else {
      const parsed = Date.parse(String(ts));
      if (!Number.isNaN(parsed)) date = new Date(parsed);
    }
    if (!date || Number.isNaN(date.getTime())) return String(ts);
    try {
      return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch (_) {
      return date.toISOString().slice(11, 19);
    }
  }

  async function readJsonSafe(res) {
    try {
      return await res.json();
    } catch (_) {
      return {};
    }
  }

  // ---------------------------------------------------------------------------
  // Multi-Tab Synchronization
  // ---------------------------------------------------------------------------
  const bc = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("comfy_lock_channel") : null;
  if (bc) {
    bc.onmessage = (ev) => {
      const data = ev?.data;
      if (!data || typeof data !== "object") return;
      if (data.type === "LOCKED") {
        statusState.locked = true;
        statusState.authenticated = false;
        const mode = VALID_LOCK_MODES.has(data.lock_mode) ? data.lock_mode : statusState.lock_mode;
        if (mode === "hard_unload") {
          hardUnloadRedirect();
        } else {
          showLockVeil();
        }
        scheduleStatusPoll();
      } else if (data.type === "UNLOCKED") {
        statusState.locked = false;
        statusState.authenticated = true;
        hideLockVeil({ fade: true });
        syncPrivateModeUI();
        updateTopbarUI();
        scheduleStatusPoll();
        fetchStatus();
      } else if (data.type === "PRIVATE_CHANGED") {
        statusState.is_private = Boolean(data.is_private);
        statusState.private_mode = statusState.is_private;
        if (data.private_settings && typeof data.private_settings === "object") {
          statusState.private_settings = {
            ...statusState.private_settings,
            ...data.private_settings,
          };
        }
        if (!statusState.is_private) {
          closePrivateExitModal();
        }
        syncPrivateModeUI();
        updateTopbarUI();
      }
    };
  }

  // ---------------------------------------------------------------------------
  // Workflow Autosave & Hard Unload Fallback
  // ---------------------------------------------------------------------------
  function saveCurrentWorkflow() {
    try {
      const activeApp = comfyApp || window.app || app;
      const graph = activeApp?.graph;
      if (graph) {
        if (typeof graph.serialize === "function") {
          const serialized = graph.serialize();
          if (serialized) {
            localStorage.setItem("workflow", JSON.stringify(serialized));
          }
        }
        if (typeof graph.change === "function") {
          graph.change();
        }
      }
    } catch (e) {
      console.warn("[ComfyUI-Lock] Pre-lock workflow autosave:", e);
    }
  }

  function hardUnloadRedirect() {
    if (isNavigatingToLock) return;
    isNavigatingToLock = true;
    disconnectAntiTamperGuard();
    saveCurrentWorkflow();
    window.location.href = "/comfy-lock";
  }

  // ---------------------------------------------------------------------------
  // Anti-Tamper Guard (active ONLY while in-place veil is locked)
  // ---------------------------------------------------------------------------
  function disconnectAntiTamperGuard() {
    if (antiTamperObserver) {
      antiTamperObserver.disconnect();
      antiTamperObserver = null;
    }
  }

  function isVeilTampered(targetVeil) {
    if (!targetVeil || !targetVeil.isConnected || targetVeil.parentNode !== document.body) {
      return true;
    }
    if (targetVeil.hidden || targetVeil.hasAttribute("hidden") || targetVeil.inert) {
      return true;
    }
    if (typeof window.getComputedStyle === "function") {
      const style = window.getComputedStyle(targetVeil);
      if (style) {
        if (style.display === "none" || style.visibility === "hidden" || style.pointerEvents === "none") {
          return true;
        }
        const opacity = parseFloat(style.opacity || "1");
        if (Number.isFinite(opacity) && opacity < 0.9) {
          return true;
        }
        if (style.zIndex && style.zIndex !== "auto") {
          const z = parseInt(style.zIndex, 10);
          if (Number.isFinite(z) && z < 1000000) {
            return true;
          }
        }
      }
    }
    if (
      typeof targetVeil.getBoundingClientRect === "function" &&
      window.innerWidth > 0 &&
      window.innerHeight > 0
    ) {
      const rect = targetVeil.getBoundingClientRect();
      if (
        rect &&
        (rect.width < window.innerWidth - 2 ||
          rect.height < window.innerHeight - 2 ||
          rect.left > 2 ||
          rect.top > 2)
      ) {
        return true;
      }
    }
    if (targetVeil.style) {
      if (targetVeil.style.display === "none" || targetVeil.style.visibility === "hidden") {
        return true;
      }
      if (targetVeil.style.opacity !== "" && parseFloat(targetVeil.style.opacity) < 0.9) {
        return true;
      }
    }
    return false;
  }

  function attachAntiTamperGuard(targetVeil) {
    disconnectAntiTamperGuard();
    if (typeof MutationObserver === "undefined") return;

    antiTamperObserver = new MutationObserver((mutations) => {
      if (!isVeilActive || isUnlockingVeil || isNavigatingToLock) return;

      for (const mutation of mutations) {
        if (mutation.type === "childList" && mutation.target === document.body) {
          if (!targetVeil.isConnected || targetVeil.parentNode !== document.body) {
            hardUnloadRedirect();
            return;
          }
          for (const removed of mutation.removedNodes) {
            if (removed === targetVeil) {
              hardUnloadRedirect();
              return;
            }
          }
        } else if (mutation.type === "attributes" && mutation.target === targetVeil) {
          if (isVeilTampered(targetVeil)) {
            hardUnloadRedirect();
            return;
          }
        } else if (mutation.type === "attributes" && frozenSiblings.has(mutation.target)) {
          const sibling = mutation.target;
          if (!sibling.inert && !sibling.hasAttribute("inert")) {
            hardUnloadRedirect();
            return;
          }
          if (sibling.style?.display !== "none" || sibling.style?.visibility !== "hidden") {
            hardUnloadRedirect();
            return;
          }
        }
      }
    });

    antiTamperObserver.observe(document.body, { childList: true });
    antiTamperObserver.observe(targetVeil, {
      attributes: true,
      attributeFilter: ["style", "class", "hidden", "inert"],
    });
    for (const sibling of frozenSiblings.keys()) {
      antiTamperObserver.observe(sibling, {
        attributes: true,
        attributeFilter: ["inert", "style", "aria-hidden"],
      });
    }
  }

  // ---------------------------------------------------------------------------
  // Top-Level Sibling Freezing (preserves exact DOM/Vue/LiteGraph state)
  // ---------------------------------------------------------------------------
  function freezeBodySiblings(activeVeil) {
    for (const child of Array.from(document.body.children || [])) {
      if (child === activeVeil || frozenSiblings.has(child)) continue;
      if (NON_RENDER_TAGS.has(child.tagName)) continue;

      frozenSiblings.set(child, {
        hadInertAttr: child.hasAttribute("inert"),
        inertProp: Boolean(child.inert),
        displayValue: child.style ? child.style.getPropertyValue("display") : "",
        displayPriority: child.style ? child.style.getPropertyPriority("display") : "",
        visibilityValue: child.style ? child.style.getPropertyValue("visibility") : "",
        visibilityPriority: child.style ? child.style.getPropertyPriority("visibility") : "",
        hadAriaHidden: child.hasAttribute("aria-hidden"),
        ariaHiddenValue: child.getAttribute("aria-hidden"),
      });

      child.inert = true;
      child.setAttribute("inert", "");
      child.setAttribute("aria-hidden", "true");
      if (child.style && typeof child.style.setProperty === "function") {
        child.style.setProperty("display", "none", "important");
        child.style.setProperty("visibility", "hidden", "important");
      }
    }
  }

  function restoreBodySiblings() {
    for (const [child, snap] of frozenSiblings.entries()) {
      try {
        child.inert = snap.inertProp;
        if (!snap.hadInertAttr && typeof child.removeAttribute === "function") {
          child.removeAttribute("inert");
        }
        if (snap.hadAriaHidden) {
          child.setAttribute("aria-hidden", snap.ariaHiddenValue ?? "");
        } else {
          child.removeAttribute("aria-hidden");
        }
        if (child.style) {
          if (snap.displayValue) {
            child.style.setProperty("display", snap.displayValue, snap.displayPriority || "");
          } else {
            child.style.removeProperty("display");
          }
          if (snap.visibilityValue) {
            child.style.setProperty("visibility", snap.visibilityValue, snap.visibilityPriority || "");
          } else {
            child.style.removeProperty("visibility");
          }
        }
      } catch (_) {}
    }
    frozenSiblings.clear();
  }

  // ---------------------------------------------------------------------------
  // Global Key Trap while Veil is Active
  // ---------------------------------------------------------------------------
  function veilKeyGuard(e) {
    if (!isVeilActive || isUnlockingVeil) return;
    if (veilElement && veilElement.contains(e.target)) {
      // Allow normal typing/Enter/Tab inside the veil card, stop propagation to ComfyUI
      e.stopPropagation();
      return;
    }
    e.preventDefault();
    e.stopPropagation();
  }

  // ---------------------------------------------------------------------------
  // Styles Injection (ComfyUI 1.61+ semantic Dark/Light variables)
  // ---------------------------------------------------------------------------
  function ensureStyles() {
    if (document.getElementById(STYLE_ID)) return;
    const style = document.createElement("style");
    style.id = STYLE_ID;
    style.textContent = `
      :root {
        --cvl-card: var(--card, var(--comfy-menu-bg, #181b22));
        --cvl-bg: var(--background, var(--bg-color, #111319));
        --cvl-secondary: var(--secondary, var(--comfy-input-bg, #232734));
        --cvl-fg: var(--foreground, var(--input-text, #f3f4f6));
        --cvl-muted: var(--muted-foreground, var(--descrip-text, #9ca3af));
        --cvl-border: var(--border, var(--border-color, rgba(148, 163, 184, 0.24)));
        --cvl-ring: var(--ring, var(--p-primary-color, #6366f1));
        --cvl-destructive: var(--destructive, var(--error-text, #ef4444));
        --cvl-success: var(--success, #10b981);
        --cvl-warning: #f59e0b;
      }

      /* Topbar controls */
      .cvl-topbar-group {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        margin: 0 4px;
        vertical-align: middle;
        flex-shrink: 0;
      }
      .cvl-btn {
        background: var(--cvl-secondary);
        border: 1px solid var(--cvl-border);
        color: var(--cvl-fg);
        padding: 0 10px;
        border-radius: 6px;
        font-size: 12.5px;
        font-weight: 500;
        line-height: 1;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 6px;
        height: 28px;
        box-sizing: border-box;
        position: relative;
        white-space: nowrap;
        transition: filter 0.15s ease, border-color 0.15s ease, transform 0.08s ease;
      }
      .cvl-btn svg {
        display: block;
        flex-shrink: 0;
      }
      .cvl-btn-glyph {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        line-height: 1;
        font-size: 13px;
        flex-shrink: 0;
        transform: translateY(-0.5px);
      }
      .cvl-btn-label {
        display: inline-flex;
        align-items: center;
        line-height: 1;
        transform: translateY(-0.5px);
      }
      .cvl-btn:hover {
        border-color: var(--cvl-ring);
        filter: brightness(1.08);
      }
      .cvl-btn:focus-visible {
        outline: 2px solid var(--cvl-ring);
        outline-offset: 1px;
      }
      .cvl-btn:active {
        transform: translateY(1px);
      }
      .cvl-btn-icon {
        padding: 0;
        width: 28px;
        height: 28px;
      }
      .cvl-btn-private-active {
        border-color: var(--cvl-warning) !important;
        background: color-mix(in srgb, var(--cvl-warning) 20%, var(--cvl-secondary)) !important;
        color: var(--cvl-fg) !important;
      }
      .cvl-private-dot {
        width: 7px;
        height: 7px;
        border-radius: 999px;
        background: var(--cvl-warning);
        display: inline-block;
      }
      .cvl-status-dot {
        position: absolute;
        top: 3px;
        right: 3px;
        width: 7px;
        height: 7px;
        border-radius: 999px;
        border: 1px solid var(--cvl-card);
        display: none;
        pointer-events: none;
      }
      .cvl-status-dot.is-warning {
        display: block;
        background: var(--cvl-warning);
      }
      .cvl-status-dot.is-active {
        display: block;
        background: var(--cvl-success);
      }
      .cvl-floating-pill {
        position: fixed;
        top: 10px;
        right: 14px;
        z-index: 9999;
        background: var(--cvl-card);
        padding: 4px 6px;
        border-radius: 10px;
        border: 1px solid var(--cvl-border);
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
      }

      /* Fullscreen Zero-Reload In-Place Lock Veil */
      #${VEIL_ID} {
        position: fixed;
        inset: 0;
        z-index: 2147483647;
        background:
          radial-gradient(circle at 18% 20%, rgba(99, 102, 241, 0.14) 0%, transparent 45%),
          radial-gradient(circle at 82% 80%, rgba(16, 185, 129, 0.08) 0%, transparent 45%),
          rgba(9, 11, 16, 0.99);
        backdrop-filter: blur(22px);
        -webkit-backdrop-filter: blur(22px);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 20px;
        opacity: 1;
        transition: opacity 0.15s ease;
        user-select: none;
        color: #f3f4f6;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      }
      #${VEIL_ID}.cvl-veil-grid::before {
        content: "";
        position: fixed;
        inset: 0;
        pointer-events: none;
        background-image:
          linear-gradient(rgba(255, 255, 255, 0.025) 1px, transparent 1px),
          linear-gradient(90deg, rgba(255, 255, 255, 0.025) 1px, transparent 1px);
        background-size: 36px 36px;
      }
      #${VEIL_ID}.cvl-veil-fading {
        opacity: 0;
        pointer-events: none;
      }
      .cvl-veil-card {
        position: relative;
        z-index: 1;
        width: 100%;
        max-width: 420px;
        background: rgba(18, 22, 32, 0.92);
        border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 20px;
        padding: 36px 30px 28px;
        text-align: center;
        box-shadow: 0 25px 55px rgba(0, 0, 0, 0.72), inset 0 1px 0 rgba(255, 255, 255, 0.08);
      }
      @keyframes cvlShake {
        0%, 100% { transform: translateX(0); }
        20% { transform: translateX(-8px); }
        40% { transform: translateX(8px); }
        60% { transform: translateX(-5px); }
        80% { transform: translateX(5px); }
      }
      .cvl-shake {
        animation: cvlShake 0.35s ease;
      }
      .cvl-icon-ring {
        width: 62px;
        height: 62px;
        margin: 0 auto 18px;
        border-radius: 18px;
        background: linear-gradient(135deg, rgba(99, 102, 241, 0.22), rgba(79, 70, 229, 0.08));
        border: 1px solid rgba(99, 102, 241, 0.45);
        box-shadow: 0 0 22px rgba(99, 102, 241, 0.28);
        display: flex;
        align-items: center;
        justify-content: center;
        color: #a5b4fc;
      }
      .cvl-veil-card h2 {
        font-size: 21px;
        font-weight: 600;
        margin: 0 0 6px;
        color: #f9fafb;
      }
      .cvl-veil-subtitle {
        font-size: 13px;
        color: #9ca3af;
        margin: 0 0 16px;
        line-height: 1.45;
      }
      .cvl-queue-badge {
        display: inline-flex;
        align-items: center;
        gap: 7px;
        padding: 5px 12px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 500;
        margin-bottom: 20px;
        background: rgba(148, 163, 184, 0.12);
        border: 1px solid rgba(148, 163, 184, 0.22);
        color: #cbd5e1;
      }
      .cvl-queue-badge.is-active {
        background: rgba(16, 185, 129, 0.14);
        border-color: rgba(16, 185, 129, 0.35);
        color: #6ee7b7;
      }
      .cvl-queue-dot {
        width: 7px;
        height: 7px;
        border-radius: 999px;
        background: #94a3b8;
      }
      .cvl-queue-badge.is-active .cvl-queue-dot {
        background: #10b981;
        box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.6);
        animation: cvlPulse 1.8s infinite;
      }
      @keyframes cvlPulse {
        0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.55); }
        70% { box-shadow: 0 0 0 6px rgba(16, 185, 129, 0); }
        100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
      }
      .cvl-pw-wrap {
        position: relative;
        width: 100%;
      }
      .cvl-veil-input {
        width: 100%;
        box-sizing: border-box;
        padding: 11px 40px 11px 14px;
        background: rgba(0, 0, 0, 0.42);
        border: 1px solid rgba(255, 255, 255, 0.16);
        border-radius: 9px;
        color: #ffffff;
        font-size: 14px;
        outline: none;
        transition: border-color 0.15s ease, box-shadow 0.15s ease;
      }
      .cvl-veil-input:focus {
        border-color: #818cf8;
        box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.25);
      }
      .cvl-pw-toggle {
        position: absolute;
        top: 50%;
        right: 6px;
        transform: translateY(-50%);
        background: transparent;
        border: none;
        color: var(--cvl-muted);
        width: 28px;
        height: 28px;
        border-radius: 6px;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        cursor: pointer;
        padding: 0;
      }
      .cvl-pw-toggle:hover {
        color: var(--cvl-fg);
      }
      .cvl-pw-toggle-veil {
        color: #9ca3af;
      }
      .cvl-pw-toggle-veil:hover {
        color: #f3f4f6;
      }
      .cvl-veil-submit {
        width: 100%;
        margin-top: 12px;
        padding: 11px 14px;
        background: linear-gradient(135deg, #6366f1, #4f46e5);
        border: none;
        border-radius: 9px;
        color: #ffffff;
        font-size: 14px;
        font-weight: 600;
        cursor: pointer;
        box-shadow: 0 4px 14px rgba(99, 102, 241, 0.35);
        transition: opacity 0.15s ease, box-shadow 0.15s ease;
      }
      .cvl-veil-submit:hover:not(:disabled) {
        box-shadow: 0 6px 20px rgba(99, 102, 241, 0.5);
      }
      .cvl-veil-submit:disabled {
        opacity: 0.55;
        cursor: not-allowed;
      }
      .cvl-veil-error {
        font-size: 12.5px;
        color: #f87171;
        margin-top: 10px;
        min-height: 18px;
        line-height: 1.4;
      }
      .cvl-veil-footer {
        margin-top: 18px;
        padding-top: 14px;
        border-top: 1px solid rgba(255, 255, 255, 0.08);
        font-size: 11px;
        color: #94a3b8;
        line-height: 1.45;
      }
      .cvl-veil-footer code {
        background: rgba(255, 255, 255, 0.08);
        padding: 1px 4px;
        border-radius: 4px;
        color: #e2e8f0;
      }

      /* Two-Tab Settings & LAN Modal (native ComfyUI Dark/Light theme) */
      .cvl-modal-backdrop {
        position: fixed;
        inset: 0;
        z-index: 100000;
        background: rgba(0, 0, 0, 0.55);
        backdrop-filter: blur(6px);
        -webkit-backdrop-filter: blur(6px);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 16px;
        box-sizing: border-box;
      }
      .cvl-modal-box {
        width: 100%;
        max-width: 560px;
        max-height: calc(100vh - 36px);
        display: flex;
        flex-direction: column;
        background: var(--cvl-card);
        color: var(--cvl-fg);
        border: 1px solid var(--cvl-border);
        border-radius: 14px;
        box-shadow: 0 22px 50px rgba(0, 0, 0, 0.45);
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
        overflow: hidden;
      }
      .cvl-modal-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 16px 20px 12px;
        border-bottom: 1px solid var(--cvl-border);
        flex-shrink: 0;
      }
      .cvl-modal-title {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        font-size: 16px;
        font-weight: 600;
        margin: 0;
        color: var(--cvl-fg);
      }
      .cvl-modal-close {
        background: transparent;
        border: 1px solid transparent;
        color: var(--cvl-muted);
        font-size: 20px;
        line-height: 1;
        width: 30px;
        height: 30px;
        border-radius: 6px;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        justify-content: center;
      }
      .cvl-modal-close:hover {
        color: var(--cvl-fg);
        background: var(--cvl-secondary);
      }
      .cvl-tabs {
        display: flex;
        gap: 4px;
        padding: 8px 20px 0;
        border-bottom: 1px solid var(--cvl-border);
        background: var(--cvl-bg);
        flex-shrink: 0;
      }
      .cvl-tab-btn {
        background: transparent;
        border: none;
        border-bottom: 2px solid transparent;
        color: var(--cvl-muted);
        font-size: 13px;
        font-weight: 500;
        padding: 9px 14px;
        cursor: pointer;
        transition: color 0.15s ease, border-color 0.15s ease;
        display: inline-flex;
        align-items: center;
        gap: 6px;
      }
      .cvl-tab-btn:hover {
        color: var(--cvl-fg);
      }
      .cvl-tab-btn.is-active {
        color: var(--cvl-fg);
        border-bottom-color: var(--cvl-ring);
        font-weight: 600;
      }
      .cvl-modal-body {
        padding: 18px 20px 20px;
        overflow-y: auto;
        flex: 1;
        min-height: 0;
      }
      .cvl-section-title {
        font-size: 12px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        color: var(--cvl-muted);
        margin: 14px 0 8px;
      }
      .cvl-section-title:first-child {
        margin-top: 0;
      }
      .cvl-form-row {
        margin-bottom: 12px;
      }
      .cvl-form-row label {
        display: block;
        font-size: 12.5px;
        font-weight: 500;
        color: var(--cvl-fg);
        margin-bottom: 5px;
      }
      .cvl-helper {
        font-size: 11.5px;
        color: var(--cvl-muted);
        line-height: 1.45;
        margin-top: 4px;
      }
      .cvl-input,
      .cvl-select,
      .cvl-textarea {
        width: 100%;
        box-sizing: border-box;
        padding: 8px 11px;
        background: var(--cvl-secondary);
        border: 1px solid var(--cvl-border);
        border-radius: 7px;
        color: var(--cvl-fg);
        font-size: 13px;
        outline: none;
        font-family: inherit;
        transition: border-color 0.15s ease, box-shadow 0.15s ease;
      }
      .cvl-pw-wrap .cvl-input {
        padding-right: 38px;
      }
      .cvl-input:focus,
      .cvl-select:focus,
      .cvl-textarea:focus {
        border-color: var(--cvl-ring);
        box-shadow: 0 0 0 2px color-mix(in srgb, var(--cvl-ring) 25%, transparent);
      }
      .cvl-select option {
        background: var(--cvl-card);
        color: var(--cvl-fg);
      }
      .cvl-textarea {
        min-height: 76px;
        resize: vertical;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 12.5px;
      }
      .cvl-custom-minutes-row {
        margin-top: 8px;
        display: flex;
        align-items: center;
        gap: 8px;
      }
      .cvl-custom-minutes-row input {
        max-width: 120px;
      }
      .cvl-checkbox-row {
        display: flex;
        align-items: flex-start;
        gap: 9px;
        padding: 10px 12px;
        border: 1px solid var(--cvl-border);
        border-radius: 8px;
        background: var(--cvl-bg);
        margin-bottom: 12px;
        cursor: pointer;
      }
      .cvl-checkbox-row input[type="checkbox"] {
        margin-top: 2px;
        accent-color: var(--cvl-ring);
        cursor: pointer;
      }
      .cvl-checkbox-text strong {
        display: block;
        font-size: 12.5px;
        color: var(--cvl-fg);
      }
      .cvl-checkbox-text span {
        display: block;
        font-size: 11.5px;
        color: var(--cvl-muted);
        margin-top: 2px;
        line-height: 1.4;
      }
      .cvl-banner {
        border-radius: 8px;
        padding: 10px 12px;
        font-size: 12.5px;
        line-height: 1.45;
        margin-bottom: 14px;
        border: 1px solid var(--cvl-border);
        background: var(--cvl-bg);
        color: var(--cvl-fg);
      }
      .cvl-banner-warning {
        border-color: color-mix(in srgb, var(--cvl-warning) 55%, transparent);
        background: color-mix(in srgb, var(--cvl-warning) 12%, var(--cvl-bg));
      }
      .cvl-banner-success {
        border-color: color-mix(in srgb, var(--cvl-success) 55%, transparent);
        background: color-mix(in srgb, var(--cvl-success) 12%, var(--cvl-bg));
      }
      .cvl-banner-info {
        border-color: color-mix(in srgb, var(--cvl-ring) 45%, transparent);
        background: color-mix(in srgb, var(--cvl-ring) 10%, var(--cvl-bg));
      }
      .cvl-banner-title {
        font-weight: 600;
        margin-bottom: 2px;
      }
      .cvl-ip-pills {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin-top: 6px;
      }
      .cvl-ip-pill {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 11.5px;
        padding: 2px 7px;
        border-radius: 5px;
        background: var(--cvl-secondary);
        border: 1px solid var(--cvl-border);
        color: var(--cvl-fg);
      }
      .cvl-chip-list {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin-bottom: 8px;
      }
      .cvl-chip {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 3px 8px;
        border-radius: 6px;
        background: var(--cvl-secondary);
        border: 1px solid var(--cvl-border);
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 12px;
        color: var(--cvl-fg);
      }
      .cvl-chip-remove {
        background: transparent;
        border: none;
        color: var(--cvl-muted);
        cursor: pointer;
        font-size: 14px;
        line-height: 1;
        padding: 0 2px;
      }
      .cvl-chip-remove:hover {
        color: var(--cvl-destructive);
      }
      .cvl-ip-add-row {
        display: flex;
        gap: 6px;
      }
      .cvl-btn-primary {
        width: 100%;
        margin-top: 10px;
        padding: 9px 14px;
        border: none;
        border-radius: 8px;
        background: var(--cvl-ring);
        color: #ffffff;
        font-size: 13.5px;
        font-weight: 600;
        cursor: pointer;
        transition: filter 0.15s ease, opacity 0.15s ease;
      }
      .cvl-btn-primary:hover:not(:disabled) {
        filter: brightness(1.08);
      }
      .cvl-btn-primary:disabled {
        opacity: 0.55;
        cursor: not-allowed;
      }
      .cvl-btn-sm {
        padding: 5px 10px;
        font-size: 12px;
        height: auto;
      }
      .cvl-msg {
        font-size: 12.5px;
        margin-top: 8px;
        min-height: 18px;
        line-height: 1.4;
      }
      .cvl-msg.is-error {
        color: var(--cvl-destructive);
      }
      .cvl-msg.is-success {
        color: var(--cvl-success);
      }
      .cvl-log-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin: 14px 0 6px;
      }
      .cvl-log-list {
        border: 1px solid var(--cvl-border);
        border-radius: 8px;
        background: var(--cvl-bg);
        max-height: 180px;
        overflow-y: auto;
      }
      .cvl-log-empty {
        padding: 12px;
        font-size: 12px;
        color: var(--cvl-muted);
        text-align: center;
      }
      .cvl-log-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        padding: 8px 10px;
        border-bottom: 1px solid var(--cvl-border);
        font-size: 12px;
      }
      .cvl-log-row:last-child {
        border-bottom: none;
      }
      .cvl-log-meta {
        min-width: 0;
        flex: 1;
      }
      .cvl-log-top {
        display: flex;
        align-items: center;
        gap: 6px;
        flex-wrap: wrap;
      }
      .cvl-log-ip {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-weight: 600;
        color: var(--cvl-fg);
      }
      .cvl-log-sub {
        font-size: 11px;
        color: var(--cvl-muted);
        margin-top: 2px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .cvl-footer-note {
        margin-top: 16px;
        padding-top: 12px;
        border-top: 1px solid var(--cvl-border);
        font-size: 11.5px;
        color: var(--cvl-muted);
        line-height: 1.45;
      }
      .cvl-footer-note code {
        background: var(--cvl-secondary);
        padding: 1px 4px;
        border-radius: 4px;
        color: var(--cvl-fg);
      }
      .cvl-divider {
        border: 0;
        border-top: 1px solid var(--cvl-border);
        margin: 14px 0;
      }
    `;
    document.head.appendChild(style);
  }

  // ---------------------------------------------------------------------------
  // Status Polling
  // ---------------------------------------------------------------------------
  function scheduleStatusPoll() {
    if (statusPollTimer) {
      clearTimeout(statusPollTimer);
      statusPollTimer = null;
    }
    const delay = isVeilActive || statusState.locked ? STATUS_POLL_LOCKED_MS : STATUS_POLL_IDLE_MS;
    statusPollTimer = setTimeout(() => {
      statusPollTimer = null;
      fetchStatus();
    }, delay);
  }

  async function fetchStatus() {
    if (statusPollInFlight) return;
    statusPollInFlight = true;
    try {
      const res = await fetch("/comfy-lock/status", { cache: "no-store" });
      if (!res.ok) return;
      const raw = await readJsonSafe(res);
      statusState = normalizeStatus(raw);
      syncPrivateModeUI();
      updateTopbarUI();

      if (statusState.locked && !statusState.authenticated) {
        closePrivateExitModal();
        if (statusState.lock_mode === "hard_unload") {
          hardUnloadRedirect();
        } else {
          showLockVeil();
        }
      } else if (!statusState.locked && isVeilActive) {
        hideLockVeil({ fade: true });
        syncPrivateModeUI();
      } else if (isVeilActive) {
        updateVeilQueueBadge();
      }
    } catch (_) {
      // Never drop the lock veil on transient network errors
    } finally {
      statusPollInFlight = false;
      scheduleStatusPoll();
    }
  }

  // ---------------------------------------------------------------------------
  // Lock / Cancel Rollback
  // ---------------------------------------------------------------------------
  async function cancelAbortedLock() {
    try {
      const res = await fetch("/comfy-lock/cancel-lock", {
        method: "POST",
        headers: buildHeaders(false),
        cache: "no-store",
      });
      if (!res.ok) return;
      const data = await readJsonSafe(res);
      if (!data.cancelled) return;
      statusState.locked = false;
      isNavigatingToLock = false;
      updateTopbarUI();
      if (bc) bc.postMessage({ type: "UNLOCKED" });
      await fetchStatus();
    } catch (_) {}
  }

  async function triggerLock() {
    if (isVeilActive) return;

    if (!statusState.configured) {
      openSettingsModal({
        tab: "lock",
        notice: "Please set a password first to enable screen locking.",
      });
      return;
    }

    const useHardUnload = statusState.lock_mode === "hard_unload";

    // Close settings modal if open before locking
    closeSettingsModal();

    if (useHardUnload) {
      saveCurrentWorkflow();
    }

    try {
      const res = await fetch("/comfy-lock/lock", {
        method: "POST",
        headers: buildHeaders(true),
        body: JSON.stringify({}),
        cache: "no-store",
      });
      if (!res.ok) return;

      const data = await readJsonSafe(res);
      const lockMode = VALID_LOCK_MODES.has(data.lock_mode) ? data.lock_mode : statusState.lock_mode;
      statusState.locked = true;
      statusState.authenticated = false;
      statusState.lock_mode = lockMode;

      if (bc) bc.postMessage({ type: "LOCKED", lock_mode: lockMode });

      if (lockMode === "hard_unload") {
        hardUnloadRedirect();
        if (pendingLockAbortTimer) clearTimeout(pendingLockAbortTimer);
        pendingLockAbortTimer = setTimeout(() => {
          pendingLockAbortTimer = null;
          if (!isNavigatingToLock) return;
          cancelAbortedLock();
        }, 3000);
      } else {
        showLockVeil();
        scheduleStatusPoll();
      }
    } catch (_) {
      if (useHardUnload) {
        hardUnloadRedirect();
      } else {
        showLockVeil();
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Private Mode Controls & Exit Modal
  // ---------------------------------------------------------------------------
  function syncPrivateModeUI() {
    privateController.applyState(statusState.is_private, statusState.private_settings);
    if (!statusState.is_private) {
      closePrivateExitModal();
    }
  }

  function clearPrivateExitCountdown() {
    if (privateExitCountdownTimer) {
      clearInterval(privateExitCountdownTimer);
      privateExitCountdownTimer = null;
    }
    privateExitRetryUntilMs = 0;
  }

  function startPrivateExitCountdown(seconds, btn, errEl, baseMsg) {
    clearPrivateExitCountdown();
    const waitSec = Math.max(1, Math.ceil(Number(seconds) || 0));
    privateExitRetryUntilMs = Date.now() + waitSec * 1000;

    const renderTick = () => {
      const remaining = Math.ceil((privateExitRetryUntilMs - Date.now()) / 1000);
      if (remaining <= 0) {
        clearPrivateExitCountdown();
        if (btn) {
          btn.disabled = false;
          btn.textContent = "Exit Private Mode";
        }
        if (errEl) errEl.textContent = "";
        return;
      }
      if (btn) {
        btn.disabled = true;
        btn.textContent = `Retry in ${remaining}s`;
      }
      if (errEl) {
        errEl.textContent = baseMsg ? `${baseMsg} (${remaining}s)` : `Too many attempts. Try again in ${remaining}s.`;
      }
    };

    renderTick();
    privateExitCountdownTimer = setInterval(renderTick, 500);
  }

  function closePrivateExitModal() {
    clearPrivateExitCountdown();
    if (privateExitKeyHandler) {
      window.removeEventListener("keydown", privateExitKeyHandler, true);
      privateExitKeyHandler = null;
    }
    const existing = document.getElementById(PRIVATE_EXIT_MODAL_ID);
    if (existing) existing.remove();
  }

  async function requestPrivateModeChange(enabled, password = "") {
    const payload = enabled ? { enabled: true } : { enabled: false, password };
    const res = await fetch("/comfy-lock/private-mode", {
      method: "POST",
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
      cache: "no-store",
    });
    const data = await readJsonSafe(res);
    return { res, data };
  }

  function openPrivateExitModal() {
    ensureStyles();
    closePrivateExitModal();
    closeSettingsModal();

    const backdrop = el("div", {
      id: PRIVATE_EXIT_MODAL_ID,
      className: "cvl-modal-backdrop",
      style: "z-index: 2147483000;",
      onClick: (e) => {
        if (e.target === backdrop) closePrivateExitModal();
      },
    });

    const errText = el("div", { id: "cvlPrivateExitErr", className: "cvl-veil-error", role: "alert" });
    const submitBtn = el("button", {
      type: "submit",
      id: "cvlPrivateExitBtn",
      className: "cvl-veil-submit",
      text: "Exit Private Mode",
    });

    let pwField = null;
    const handleExit = async () => {
      if (privateExitRetryUntilMs > Date.now()) return;
      const password = pwField.input.value;
      if (!password) {
        errText.textContent = "Please enter your password.";
        pwField.input.focus();
        return;
      }

      submitBtn.disabled = true;
      submitBtn.textContent = "Verifying...";
      errText.textContent = "";

      try {
        const { res, data } = await requestPrivateModeChange(false, password);
        if (res.ok && data.ok) {
          statusState.is_private = false;
          statusState.private_mode = false;
          if (data.private_settings && typeof data.private_settings === "object") {
            statusState.private_settings = {
              ...statusState.private_settings,
              ...data.private_settings,
            };
          }
          closePrivateExitModal();
          syncPrivateModeUI();
          updateTopbarUI();
          if (bc) {
            bc.postMessage({
              type: "PRIVATE_CHANGED",
              is_private: false,
              private_settings: statusState.private_settings,
            });
          }
          return;
        }

        pwField.input.value = "";
        card.classList.remove("cvl-shake");
        void card.offsetWidth;
        card.classList.add("cvl-shake");

        const retryAfter = Number(data.retry_after ?? data.lockout_remaining ?? 0);
        if (res.status === 429 || retryAfter > 0) {
          startPrivateExitCountdown(
            retryAfter > 0 ? retryAfter : 5,
            submitBtn,
            errText,
            data.error || "Too many failed attempts."
          );
        } else {
          errText.textContent = data.error || "Incorrect password.";
          submitBtn.disabled = false;
          submitBtn.textContent = "Exit Private Mode";
          pwField.input.focus();
        }
      } catch (_) {
        errText.textContent = "Connection error. Please try again.";
        submitBtn.disabled = false;
        submitBtn.textContent = "Exit Private Mode";
      }
    };

    pwField = createPasswordField({
      id: "cvlPrivateExitPw",
      placeholder: "Enter shared ComfyUI-Lock password...",
      autocomplete: "current-password",
      required: true,
      darkVeil: true,
      onEnter: handleExit,
    });

    const cancelBtn = el("button", {
      type: "button",
      className: "cvl-btn",
      style: "width: 100%; margin-top: 8px; height: 34px;",
      text: "Stay in Private Mode",
      onClick: closePrivateExitModal,
    });

    const form = el(
      "form",
      {
        id: "cvlPrivateExitForm",
        autocomplete: "off",
        onSubmit: (e) => {
          e.preventDefault();
          handleExit();
        },
      },
      pwField.wrap,
      submitBtn,
      cancelBtn,
      errText
    );

    const card = el(
      "div",
      { className: "cvl-veil-card", role: "dialog", "aria-modal": "true", "aria-label": "Exit Private Mode" },
      el("div", { className: "cvl-icon-ring" }, createEyeIcon(true)),
      el("h2", { text: "Exit Private Mode" }),
      el("p", {
        className: "cvl-veil-subtitle",
        text: "Enter your shared ComfyUI-Lock password to unmask images, prompts, and model names.",
      }),
      form
    );

    backdrop.appendChild(card);
    document.body.appendChild(backdrop);

    privateExitKeyHandler = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closePrivateExitModal();
      }
    };
    window.addEventListener("keydown", privateExitKeyHandler, true);

    setTimeout(() => {
      pwField?.input?.focus?.();
    }, 20);
  }

  async function togglePrivateMode() {
    if (isVeilActive) return;

    if (!statusState.is_private) {
      try {
        const { res, data } = await requestPrivateModeChange(true);
        if (!res.ok) return;
        statusState.is_private = true;
        statusState.private_mode = true;
        if (data.private_settings && typeof data.private_settings === "object") {
          statusState.private_settings = {
            ...statusState.private_settings,
            ...data.private_settings,
          };
        }
        closeSettingsModal();
        syncPrivateModeUI();
        updateTopbarUI();
        if (bc) {
          bc.postMessage({
            type: "PRIVATE_CHANGED",
            is_private: true,
            private_settings: statusState.private_settings,
          });
        }
      } catch (_) {}
      return;
    }

    const requirePw = Boolean(statusState.private_settings?.require_password_to_exit);
    if (requirePw && statusState.configured) {
      openPrivateExitModal();
      return;
    }

    try {
      const { res, data } = await requestPrivateModeChange(false, "");
      if (!res.ok) {
        if (res.status === 401 || res.status === 429) {
          openPrivateExitModal();
        }
        return;
      }
      statusState.is_private = false;
      statusState.private_mode = false;
      if (data.private_settings && typeof data.private_settings === "object") {
        statusState.private_settings = {
          ...statusState.private_settings,
          ...data.private_settings,
        };
      }
      syncPrivateModeUI();
      updateTopbarUI();
      if (bc) {
        bc.postMessage({
          type: "PRIVATE_CHANGED",
          is_private: false,
          private_settings: statusState.private_settings,
        });
      }
    } catch (_) {}
  }

  // ---------------------------------------------------------------------------
  // Zero-Reload Instant In-Place Lock Veil
  // ---------------------------------------------------------------------------
  function clearRetryCountdown() {
    if (retryCountdownTimer) {
      clearInterval(retryCountdownTimer);
      retryCountdownTimer = null;
    }
    retryUntilMs = 0;
  }

  function startRetryCountdown(seconds, btn, errEl, baseMsg) {
    clearRetryCountdown();
    const waitSec = Math.max(1, Math.ceil(Number(seconds) || 0));
    retryUntilMs = Date.now() + waitSec * 1000;

    const renderTick = () => {
      const remaining = Math.ceil((retryUntilMs - Date.now()) / 1000);
      if (remaining <= 0) {
        clearRetryCountdown();
        if (btn) {
          btn.disabled = false;
          btn.textContent = "Unlock Screen";
        }
        if (errEl) {
          errEl.textContent = "";
        }
        return;
      }
      if (btn) {
        btn.disabled = true;
        btn.textContent = `Retry in ${remaining}s`;
      }
      if (errEl) {
        errEl.textContent = baseMsg ? `${baseMsg} (${remaining}s)` : `Too many attempts. Try again in ${remaining}s.`;
      }
    };

    renderTick();
    retryCountdownTimer = setInterval(renderTick, 500);
  }

  function updateVeilQueueBadge() {
    if (!veilElement) return;
    const badge = veilElement.querySelector("#cvlVeilQueueBadge");
    const label = veilElement.querySelector("#cvlVeilQueueText");
    if (!badge || !label) return;
    const info = formatQueueStatus();
    badge.classList.toggle("is-active", info.active);
    label.textContent = info.text;
  }

  function showLockVeil() {
    ensureStyles();
    closeSettingsModal();
    closePrivateExitModal();

    if (veilFadeTimer) {
      clearTimeout(veilFadeTimer);
      veilFadeTimer = null;
    }

    if (isVeilActive && veilElement && veilElement.isConnected) {
      veilElement.classList.remove("cvl-veil-fading");
      updateVeilQueueBadge();
      const existingPw = veilElement.querySelector("#cvlVeilPw");
      existingPw?.focus?.();
      return;
    }

    isVeilActive = true;
    isUnlockingVeil = false;
    previousActiveElement = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    try {
      previousActiveElement?.blur?.();
    } catch (_) {}

    // Pause LiteGraph animation loop while hidden (keeps workflow 100% intact in memory)
    stoppedGraphForVeil = false;
    try {
      const activeApp = comfyApp || window.app || app;
      if (activeApp?.graph && typeof activeApp.graph.stop === "function") {
        activeApp.graph.stop();
        stoppedGraphForVeil = true;
      }
    } catch (_) {}

    const qInfo = formatQueueStatus();
    const queueBadge = el(
      "div",
      {
        id: "cvlVeilQueueBadge",
        className: qInfo.active ? "cvl-queue-badge is-active" : "cvl-queue-badge",
      },
      el("span", { className: "cvl-queue-dot", "aria-hidden": "true" }),
      el("span", { id: "cvlVeilQueueText", text: qInfo.text })
    );

    const errText = el("div", { id: "cvlVeilErr", className: "cvl-veil-error", role: "alert" });
    const submitBtn = el("button", {
      type: "submit",
      id: "cvlVeilBtn",
      className: "cvl-veil-submit",
      text: "Unlock Screen",
    });

    const card = el("div", { className: "cvl-veil-card" });

    let pwField = null;
    const handleUnlock = async () => {
      if (retryUntilMs > Date.now()) return;
      const password = pwField.input.value;
      if (!password) {
        errText.textContent = "Please enter your password.";
        pwField.input.focus();
        return;
      }

      submitBtn.disabled = true;
      submitBtn.textContent = "Verifying...";
      errText.textContent = "";

      try {
        const res = await fetch("/comfy-lock/unlock", {
          method: "POST",
          headers: buildHeaders(true),
          body: JSON.stringify({ password }),
          cache: "no-store",
        });
        const data = await readJsonSafe(res);
        const unlocked =
          res.ok && (data.status === "unlocked" || data.locked === false || data.unlocked === true);

        if (unlocked) {
          clearRetryCountdown();
          statusState.locked = false;
          statusState.authenticated = true;
          lastActivityMs = Date.now();
          if (bc) bc.postMessage({ type: "UNLOCKED" });
          hideLockVeil({ fade: true });
          syncPrivateModeUI();
          updateTopbarUI();
          scheduleStatusPoll();
          return;
        }

        pwField.input.value = "";
        card.classList.remove("cvl-shake");
        void card.offsetWidth;
        card.classList.add("cvl-shake");

        const retryAfter = Number(data.retry_after ?? data.lockout_remaining ?? 0);
        if (res.status === 429 || retryAfter > 0) {
          startRetryCountdown(
            retryAfter > 0 ? retryAfter : 5,
            submitBtn,
            errText,
            data.error || "Too many failed attempts."
          );
        } else {
          errText.textContent = data.error || "Incorrect password.";
          submitBtn.disabled = false;
          submitBtn.textContent = "Unlock Screen";
          pwField.input.focus();
        }
      } catch (_) {
        errText.textContent = "Connection error. Please try again.";
        submitBtn.disabled = false;
        submitBtn.textContent = "Unlock Screen";
      }
    };

    pwField = createPasswordField({
      id: "cvlVeilPw",
      placeholder: "Enter password...",
      autocomplete: "current-password",
      required: true,
      darkVeil: true,
      onEnter: handleUnlock,
    });

    const form = el(
      "form",
      {
        id: "cvlVeilForm",
        autocomplete: "off",
        onSubmit: (e) => {
          e.preventDefault();
          handleUnlock();
        },
      },
      pwField.wrap,
      submitBtn,
      errText
    );

    const footer = el(
      "div",
      { className: "cvl-veil-footer" },
      "Lost password? Create ",
      el("code", { text: "UNLOCK_NOW" }),
      " in ",
      el("code", { text: "user/default/ComfyUI-Lock/" }),
      " or run ",
      el("code", { text: "EMERGENCY_UNLOCK.bat" }),
      "."
    );

    card.appendChild(el("div", { className: "cvl-icon-ring" }, createLockIcon(28)));
    card.appendChild(el("h2", { text: "ComfyUI Screen Locked" }));
    card.appendChild(
      el("p", {
        className: "cvl-veil-subtitle",
        text: "Your workflow stays live and intact in memory. Enter your password to resume.",
      })
    );
    card.appendChild(queueBadge);
    card.appendChild(form);
    card.appendChild(footer);

    const veil = el("div", {
      id: VEIL_ID,
      className: "cvl-veil-grid",
      role: "dialog",
      "aria-modal": "true",
      "aria-label": "ComfyUI Screen Locked",
    });
    veil.appendChild(card);

    // Mount veil FIRST, then freeze all other top-level body children
    document.body.appendChild(veil);
    veilElement = veil;
    freezeBodySiblings(veil);

    // Trap keyboard events so shortcuts never reach ComfyUI behind the veil
    window.addEventListener("keydown", veilKeyGuard, true);
    window.addEventListener("keyup", veilKeyGuard, true);
    window.addEventListener("keypress", veilKeyGuard, true);

    attachAntiTamperGuard(veil);

    setTimeout(() => {
      if (isVeilActive && pwField?.input) {
        pwField.input.focus();
      }
    }, 30);
  }

  function hideLockVeil({ fade = false } = {}) {
    clearRetryCountdown();
    disconnectAntiTamperGuard();

    window.removeEventListener("keydown", veilKeyGuard, true);
    window.removeEventListener("keyup", veilKeyGuard, true);
    window.removeEventListener("keypress", veilKeyGuard, true);

    const targetVeil = veilElement || document.getElementById(VEIL_ID);
    isUnlockingVeil = true;

    // Immediately restore siblings & resume LiteGraph so workflow is live under the fade-out
    restoreBodySiblings();
    if (stoppedGraphForVeil) {
      stoppedGraphForVeil = false;
      try {
        const activeApp = comfyApp || window.app || app;
        activeApp?.graph?.start?.();
        activeApp?.graph?.setDirtyCanvas?.(true, true);
      } catch (_) {}
    }

    const finalize = () => {
      if (targetVeil && targetVeil.parentNode) {
        targetVeil.remove();
      }
      veilElement = null;
      isVeilActive = false;
      isUnlockingVeil = false;
      if (veilFadeTimer) {
        clearTimeout(veilFadeTimer);
        veilFadeTimer = null;
      }
      if (previousActiveElement && previousActiveElement.isConnected) {
        try {
          previousActiveElement.focus();
        } catch (_) {}
      }
      previousActiveElement = null;
    };

    if (!targetVeil) {
      finalize();
      return;
    }

    if (fade) {
      targetVeil.classList.add("cvl-veil-fading");
      veilFadeTimer = setTimeout(finalize, 160);
    } else {
      finalize();
    }
  }

  // ---------------------------------------------------------------------------
  // Two-Tab Settings & LAN / Remote Access Modal
  // ---------------------------------------------------------------------------
  function closeSettingsModal() {
    if (modalKeyHandler) {
      window.removeEventListener("keydown", modalKeyHandler, true);
      modalKeyHandler = null;
    }
    const existing = document.getElementById(MODAL_ID);
    if (existing) existing.remove();
  }

  function showInlineMessage(node, text, type = "") {
    if (!node) return;
    node.textContent = text;
    node.className = "cvl-msg" + (type === "error" ? " is-error" : type === "success" ? " is-success" : "");
  }

  function buildLockTab(bodyEl, { notice = "" } = {}) {
    clearChildren(bodyEl);

    if (notice) {
      bodyEl.appendChild(
        el("div", { className: "cvl-banner cvl-banner-warning" }, el("div", { text: notice }))
      );
    }

    const hasPw = statusState.configured;
    const msgEl = el("div", { className: "cvl-msg", role: "status" });

    // Password section
    bodyEl.appendChild(
      el("div", { className: "cvl-section-title", text: hasPw ? "Change Password" : "Setup Password" })
    );

    let currPwField = null;
    if (hasPw) {
      currPwField = createPasswordField({
        id: "cvlCurrPw",
        placeholder: "Current password",
        autocomplete: "current-password",
      });
      bodyEl.appendChild(
        el("div", { className: "cvl-form-row" }, el("label", { for: "cvlCurrPw", text: "Current Password" }), currPwField.wrap)
      );
    }

    const newPwField = createPasswordField({
      id: "cvlNewPw",
      placeholder: hasPw ? "Leave blank to keep current password" : "Enter password (min 4 characters)",
      autocomplete: "new-password",
      required: !hasPw,
    });
    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-form-row" },
        el("label", { for: "cvlNewPw", text: hasPw ? "New Password (optional)" : "New Password" }),
        newPwField.wrap
      )
    );

    const confirmPwField = createPasswordField({
      id: "cvlConfirmPw",
      placeholder: hasPw ? "Repeat new password" : "Confirm password",
      autocomplete: "new-password",
      required: !hasPw,
    });
    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-form-row" },
        el("label", { for: "cvlConfirmPw", text: hasPw ? "Confirm New Password" : "Confirm Password" }),
        confirmPwField.wrap
      )
    );

    bodyEl.appendChild(el("hr", { className: "cvl-divider" }));
    bodyEl.appendChild(el("div", { className: "cvl-section-title", text: "Behavior & Persistence" }));

    // Lock Behavior
    const lockModeSelect = el(
      "select",
      { id: "cvlLockMode", className: "cvl-select" },
      el("option", {
        value: "in_place",
        text: "Instant In-Place Veil (No Reload — Recommended)",
        selected: statusState.lock_mode === "in_place",
      }),
      el("option", {
        value: "hard_unload",
        text: "Hard Page Unload (Reloads ComfyUI)",
        selected: statusState.lock_mode === "hard_unload",
      })
    );
    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-form-row" },
        el("label", { for: "cvlLockMode", text: "Lock Behavior" }),
        lockModeSelect,
        el("div", {
          className: "cvl-helper",
          text: "In-Place Veil hides & freezes ComfyUI instantly without losing undo history or reloading the page.",
        })
      )
    );

    // Restart Persistence
    const restartSelect = el(
      "select",
      { id: "cvlRestartMode", className: "cvl-select" },
      el("option", {
        value: "persist",
        text: "Persist Last State",
        selected: statusState.restart_mode === "persist",
      }),
      el("option", {
        value: "always_unlocked",
        text: "Always Unlocked",
        selected: statusState.restart_mode === "always_unlocked",
      }),
      el("option", {
        value: "always_locked",
        text: "Always Locked",
        selected: statusState.restart_mode === "always_locked",
      })
    );
    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-form-row" },
        el("label", { for: "cvlRestartMode", text: "Restart Persistence" }),
        restartSelect
      )
    );

    // Inactivity Auto-Lock
    const isPreset = PRESET_AUTO_LOCK_MINUTES.has(statusState.auto_lock_minutes);
    const autoLockSelect = el(
      "select",
      { id: "cvlAutoLock", className: "cvl-select" },
      el("option", { value: "0", text: "Disabled", selected: statusState.auto_lock_minutes === 0 }),
      el("option", { value: "5", text: "5 minutes", selected: statusState.auto_lock_minutes === 5 }),
      el("option", { value: "15", text: "15 minutes", selected: statusState.auto_lock_minutes === 15 }),
      el("option", { value: "30", text: "30 minutes", selected: statusState.auto_lock_minutes === 30 }),
      el("option", { value: "60", text: "60 minutes", selected: statusState.auto_lock_minutes === 60 }),
      el("option", { value: "custom", text: "Custom minutes...", selected: !isPreset })
    );

    const customMinutesInput = el("input", {
      type: "number",
      id: "cvlAutoLockCustom",
      className: "cvl-input",
      min: "1",
      max: "1440",
      step: "1",
      value: !isPreset ? String(statusState.auto_lock_minutes) : "10",
    });
    const customRow = el(
      "div",
      { className: "cvl-custom-minutes-row" },
      customMinutesInput,
      el("span", { className: "cvl-helper", text: "minutes (1–1440)" })
    );
    customRow.style.display = isPreset ? "none" : "flex";

    autoLockSelect.addEventListener("change", () => {
      customRow.style.display = autoLockSelect.value === "custom" ? "flex" : "none";
    });

    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-form-row" },
        el("label", { for: "cvlAutoLock", text: "Inactivity Auto-Lock" }),
        autoLockSelect,
        customRow
      )
    );

    const saveBtn = el("button", {
      type: "submit",
      id: "cvlSaveLockBtn",
      className: "cvl-btn-primary",
      text: hasPw ? "Save Settings" : "Set Password & Save",
    });

    const form = el(
      "form",
      {
        id: "cvlLockSettingsForm",
        onSubmit: async (e) => {
          e.preventDefault();
          showInlineMessage(msgEl, "");
          saveBtn.disabled = true;

          const newPw = newPwField.input.value;
          const confirmPw = confirmPwField.input.value;
          const currPw = currPwField ? currPwField.input.value : "";
          const lockMode = VALID_LOCK_MODES.has(lockModeSelect.value) ? lockModeSelect.value : "in_place";
          const restartMode = VALID_RESTART_MODES.has(restartSelect.value) ? restartSelect.value : "persist";

          let autoLockMinutes = 0;
          if (autoLockSelect.value === "custom") {
            const parsed = parseInt(customMinutesInput.value, 10);
            if (!Number.isFinite(parsed) || parsed < 1 || parsed > 1440) {
              showInlineMessage(msgEl, "Custom auto-lock minutes must be between 1 and 1440.", "error");
              saveBtn.disabled = false;
              return;
            }
            autoLockMinutes = parsed;
          } else {
            autoLockMinutes = parseInt(autoLockSelect.value, 10) || 0;
          }

          if (!hasPw || newPw) {
            if (newPw.length < 4) {
              showInlineMessage(msgEl, "Password must be at least 4 characters.", "error");
              saveBtn.disabled = false;
              return;
            }
            if (newPw !== confirmPw) {
              showInlineMessage(msgEl, "Passwords do not match.", "error");
              saveBtn.disabled = false;
              return;
            }
          }

          try {
            if (!hasPw) {
              const res = await fetch("/comfy-lock/setup", {
                method: "POST",
                headers: buildHeaders(true),
                body: JSON.stringify({ password: newPw }),
              });
              const data = await readJsonSafe(res);
              if (!res.ok) throw new Error(data.error || "Failed to set password.");
            } else if (newPw) {
              const res = await fetch("/comfy-lock/password", {
                method: "POST",
                headers: buildHeaders(true),
                body: JSON.stringify({ current_password: currPw, new_password: newPw }),
              });
              const data = await readJsonSafe(res);
              if (!res.ok) throw new Error(data.error || "Failed to change password.");
            }

            const setRes = await fetch("/comfy-lock/settings", {
              method: "POST",
              headers: buildHeaders(true),
              body: JSON.stringify({
                restart_mode: restartMode,
                lock_mode: lockMode,
                auto_lock_minutes: autoLockMinutes,
              }),
            });
            const setData = await readJsonSafe(setRes);
            if (!setRes.ok) throw new Error(setData.error || "Failed to save settings.");

            statusState.restart_mode = restartMode;
            statusState.lock_mode = lockMode;
            statusState.auto_lock_minutes = autoLockMinutes;
            if (!hasPw) statusState.configured = true;

            await fetchStatus();
            showInlineMessage(msgEl, "Settings saved.", "success");
            if (currPwField) currPwField.input.value = "";
            newPwField.input.value = "";
            confirmPwField.input.value = "";
            saveBtn.disabled = false;
          } catch (err) {
            showInlineMessage(msgEl, err?.message || "Failed to save settings.", "error");
            saveBtn.disabled = false;
          }
        },
      },
      saveBtn,
      msgEl
    );

    // Move form inputs inside form properly by re-appending body children?
    // Simpler: wrap saveBtn & trigger form submit using button type="button" OR attach listener cleanly.
    // Let's keep the inputs inside the form cleanly by moving nodes already appended above.
    const nodesToMove = Array.from(bodyEl.childNodes);
    for (const node of nodesToMove) {
      form.insertBefore(node, saveBtn);
    }
    bodyEl.appendChild(form);

    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-footer-note" },
        el("strong", { text: "Lost password? " }),
        "Run ",
        el("code", { text: "EMERGENCY_UNLOCK.bat" }),
        " in ",
        el("code", { text: "custom_nodes/ComfyUI-Lock/" }),
        " or create an empty ",
        el("code", { text: "UNLOCK_NOW" }),
        " file in ",
        el("code", { text: "user/default/ComfyUI-Lock/" }),
        "."
      )
    );
  }

  function parseIpEntries(rawText) {
    return rawText
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function deduplicateList(list) {
    const seen = new Set();
    const out = [];
    for (const item of list) {
      const clean = String(item || "").trim();
      if (!clean || seen.has(clean)) continue;
      seen.add(clean);
      out.push(clean);
    }
    return out;
  }

  async function buildLanTab(bodyEl) {
    clearChildren(bodyEl);

    if (!statusState.client_is_local) {
      bodyEl.appendChild(
        el(
          "div",
          { className: "cvl-banner cvl-banner-info" },
          el("div", { className: "cvl-banner-title", text: "Localhost Access Required" }),
          el("div", {
            text: "LAN / Remote Access policy can only be viewed and modified directly from localhost (127.0.0.1 / ::1) for your security.",
          })
        )
      );
      return;
    }

    const loadingEl = el("div", { className: "cvl-helper", text: "Loading network access policy..." });
    bodyEl.appendChild(loadingEl);

    let policyData = null;
    try {
      const res = await fetch("/comfy-lock/network-policy", { cache: "no-store" });
      if (res.status === 403) {
        clearChildren(bodyEl);
        bodyEl.appendChild(
          el(
            "div",
            { className: "cvl-banner cvl-banner-info" },
            el("div", { className: "cvl-banner-title", text: "Localhost Access Required" }),
            el("div", {
              text: "LAN / Remote Access policy can only be viewed and modified directly from localhost (127.0.0.1 / ::1).",
            })
          )
        );
        return;
      }
      if (!res.ok) {
        const err = await readJsonSafe(res);
        throw new Error(err.error || "Unable to load network policy.");
      }
      policyData = await readJsonSafe(res);
    } catch (err) {
      clearChildren(bodyEl);
      bodyEl.appendChild(
        el(
          "div",
          { className: "cvl-banner cvl-banner-warning" },
          el("div", { className: "cvl-banner-title", text: "Failed to Load Network Policy" }),
          el("div", { text: err?.message || "Connection error." })
        )
      );
      return;
    }

    clearChildren(bodyEl);

    // Local mutable draft state for this tab render
    const draft = {
      mode: VALID_POLICY_MODES.has(policyData.mode) ? policyData.mode : "allow_all",
      whitelist: deduplicateList(Array.isArray(policyData.whitelist) ? policyData.whitelist : []),
      blacklist: deduplicateList(Array.isArray(policyData.blacklist) ? policyData.blacklist : []),
      allow_remote_password_bypass: Boolean(policyData.allow_remote_password_bypass),
    };
    const exposure = policyData.network_exposure || statusState.network_exposure || {};
    const recentBlocked = Array.isArray(policyData.recent_blocked) ? policyData.recent_blocked : [];

    // 1. Exposure Status Banner
    const isExposed = Boolean(exposure.is_exposed);
    const listenAddr = exposure.listen_address || (isExposed ? "0.0.0.0" : "127.0.0.1");
    const listenPort = exposure.port || 8188;
    const bannerTitle = isExposed
      ? `ComfyUI is reachable on your network (--listen ${listenAddr}:${listenPort})`
      : `Localhost only (${listenAddr}:${listenPort}) \u2014 not exposed to your LAN`;

    const bannerChildren = [
      el("div", { className: "cvl-banner-title", text: (isExposed ? "\u26A0\uFE0F " : "\u2705 ") + bannerTitle }),
    ];
    if (exposure.summary) {
      bannerChildren.push(el("div", { text: String(exposure.summary) }));
    }
    if (isExposed && Array.isArray(exposure.local_ips) && exposure.local_ips.length > 0) {
      const pills = el("div", { className: "cvl-ip-pills" });
      for (const ip of exposure.local_ips) {
        pills.appendChild(el("span", { className: "cvl-ip-pill", text: `${ip}:${listenPort}` }));
      }
      bannerChildren.push(pills);
    }
    bodyEl.appendChild(
      el(
        "div",
        {
          id: "cvlExposureBanner",
          className: isExposed ? "cvl-banner cvl-banner-warning" : "cvl-banner cvl-banner-success",
        },
        bannerChildren
      )
    );

    // 2. Access Policy Mode
    const modeSelect = el(
      "select",
      { id: "cvlPolicyMode", className: "cvl-select" },
      el("option", { value: "allow_all", text: "Do Nothing / Allow All (Default)", selected: draft.mode === "allow_all" }),
      el("option", { value: "block_non_local", text: "Block All Non-Local IPs", selected: draft.mode === "block_non_local" }),
      el("option", { value: "whitelist", text: "Whitelist Only (Allow Listed + Localhost)", selected: draft.mode === "whitelist" }),
      el("option", { value: "blacklist", text: "Blacklist (Block Listed IPs)", selected: draft.mode === "blacklist" })
    );

    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-form-row" },
        el("label", { for: "cvlPolicyMode", text: "Access Policy Mode" }),
        modeSelect,
        el("div", {
          className: "cvl-helper",
          text: "Localhost (127.0.0.1 / ::1) can never be blocked.",
        })
      )
    );

    // 3. Remote password bypass checkbox (shown for block_non_local & whitelist)
    const bypassCheckbox = el("input", {
      type: "checkbox",
      id: "cvlRemoteBypass",
      checked: draft.allow_remote_password_bypass,
    });
    const bypassRow = el(
      "label",
      { className: "cvl-checkbox-row", for: "cvlRemoteBypass" },
      bypassCheckbox,
      el(
        "div",
        { className: "cvl-checkbox-text" },
        el("strong", { text: "Allow password login for blocked remote devices" }),
        el("span", {
          text: "When enabled and a password is set, you can still sign in from your phone or laptop using your ComfyUI-Lock password.",
        })
      )
    );
    bodyEl.appendChild(bypassRow);

    // 4. IP / CIDR List Editor (shown for whitelist & blacklist)
    const listLabel = el("label", { for: "cvlIpAddInput", text: "Allowed IPs / CIDRs" });
    const chipList = el("div", { className: "cvl-chip-list", id: "cvlIpChipList" });
    const addInput = el("input", {
      type: "text",
      id: "cvlIpAddInput",
      className: "cvl-input",
      placeholder: "e.g. 192.168.1.50 or 192.168.1.0/24",
    });
    const addBtn = el("button", {
      type: "button",
      className: "cvl-btn cvl-btn-sm",
      text: "Add",
    });
    const listSection = el(
      "div",
      { className: "cvl-form-row", id: "cvlIpListSection" },
      listLabel,
      chipList,
      el("div", { className: "cvl-ip-add-row" }, addInput, addBtn),
      el("div", {
        className: "cvl-helper",
        text: "Supports single IPv4/IPv6 addresses and CIDR ranges. Paste multiple entries separated by commas or spaces.",
      })
    );
    bodyEl.appendChild(listSection);

    const getActiveListKey = () => (draft.mode === "blacklist" ? "blacklist" : "whitelist");

    const renderChips = () => {
      clearChildren(chipList);
      const key = getActiveListKey();
      const entries = draft[key];
      if (entries.length === 0) {
        chipList.appendChild(
          el("span", {
            className: "cvl-helper",
            text: key === "whitelist" ? "No extra IPs whitelisted yet (localhost is always allowed)." : "No IPs blacklisted yet.",
          })
        );
        return;
      }
      for (const entry of entries) {
        const removeBtn = el("button", {
          type: "button",
          className: "cvl-chip-remove",
          "aria-label": `Remove ${entry}`,
          title: `Remove ${entry}`,
          text: "\u00D7",
          onClick: () => {
            draft[key] = draft[key].filter((x) => x !== entry);
            renderChips();
          },
        });
        chipList.appendChild(el("span", { className: "cvl-chip" }, el("span", { text: entry }), removeBtn));
      }
    };

    const addFromInput = () => {
      const entries = parseIpEntries(addInput.value);
      if (entries.length === 0) return;
      const key = getActiveListKey();
      draft[key] = deduplicateList([...draft[key], ...entries]);
      addInput.value = "";
      renderChips();
    };

    addBtn.addEventListener("click", addFromInput);
    addInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addFromInput();
      }
    });

    const syncModeVisibility = () => {
      draft.mode = modeSelect.value;
      const showBypass = draft.mode === "block_non_local" || draft.mode === "whitelist";
      const showList = draft.mode === "whitelist" || draft.mode === "blacklist";
      bypassRow.style.display = showBypass ? "flex" : "none";
      listSection.style.display = showList ? "block" : "none";
      if (showList) {
        listLabel.textContent = draft.mode === "blacklist" ? "Blocked IPs / CIDRs" : "Allowed IPs / CIDRs";
        renderChips();
      }
    };

    modeSelect.addEventListener("change", syncModeVisibility);
    syncModeVisibility();

    // 5. Save Button & Inline Feedback
    const msgEl = el("div", { className: "cvl-msg", role: "status" });
    const savePolicyBtn = el("button", {
      type: "button",
      id: "cvlSavePolicyBtn",
      className: "cvl-btn-primary",
      text: "Save Policy",
    });

    const savePolicy = async (customMessage = "Network policy saved.") => {
      // Capture any un-submitted text typed in the IP add box before saving
      if (addInput.value.trim()) {
        addFromInput();
      }
      showInlineMessage(msgEl, "");
      savePolicyBtn.disabled = true;

      const payload = {
        mode: draft.mode,
        whitelist: draft.whitelist,
        blacklist: draft.blacklist,
        allow_remote_password_bypass: Boolean(bypassCheckbox.checked),
      };

      try {
        const res = await fetch("/comfy-lock/network-policy", {
          method: "POST",
          headers: buildHeaders(true),
          body: JSON.stringify(payload),
        });
        const data = await readJsonSafe(res);
        if (!res.ok) {
          showInlineMessage(msgEl, data.error || "Invalid network policy settings.", "error");
          savePolicyBtn.disabled = false;
          return false;
        }
        statusState.network_policy = {
          mode: VALID_POLICY_MODES.has(data.mode) ? data.mode : payload.mode,
          whitelist: Array.isArray(data.whitelist) ? data.whitelist.map(String) : payload.whitelist,
          blacklist: Array.isArray(data.blacklist) ? data.blacklist.map(String) : payload.blacklist,
          allow_remote_password_bypass: Boolean(
            data.allow_remote_password_bypass ?? payload.allow_remote_password_bypass
          ),
        };
        updateTopbarUI();
        showInlineMessage(msgEl, customMessage, "success");
        savePolicyBtn.disabled = false;
        return true;
      } catch (_) {
        showInlineMessage(msgEl, "Connection error saving policy.", "error");
        savePolicyBtn.disabled = false;
        return false;
      }
    };

    savePolicyBtn.addEventListener("click", () => savePolicy());
    bodyEl.appendChild(savePolicyBtn);
    bodyEl.appendChild(msgEl);

    // 6. Recent Blocked Connections Log
    const logList = el("div", { className: "cvl-log-list", id: "cvlBlockedLogList" });
    const renderBlockedLog = (entries) => {
      clearChildren(logList);
      if (!entries || entries.length === 0) {
        logList.appendChild(el("div", { className: "cvl-log-empty", text: "No blocked connections recorded." }));
        return;
      }
      for (const item of entries) {
        const ip = String(item?.ip || "unknown");
        const method = String(item?.method || "");
        const path = String(item?.path || "");
        const reason = String(item?.reason || "blocked");
        const timeStr = formatTimestamp(item?.timestamp);

        const wlBtn = el("button", {
          type: "button",
          className: "cvl-btn cvl-btn-sm",
          text: "+ Whitelist",
          onClick: async () => {
            draft.whitelist = deduplicateList([...draft.whitelist, ip]);
            if (draft.mode === "whitelist") {
              renderChips();
            }
            await savePolicy(`Added ${ip} to whitelist.`);
          },
        });

        const metaTextParts = [];
        if (method || path) metaTextParts.push(`${method} ${path}`.trim());
        if (reason) metaTextParts.push(reason);
        if (timeStr) metaTextParts.push(timeStr);

        logList.appendChild(
          el(
            "div",
            { className: "cvl-log-row" },
            el(
              "div",
              { className: "cvl-log-meta" },
              el("div", { className: "cvl-log-top" }, el("span", { className: "cvl-log-ip", text: ip })),
              el("div", { className: "cvl-log-sub", text: metaTextParts.join(" \u2022 ") })
            ),
            wlBtn
          )
        );
      }
    };

    const logTitle = el("span", {
      className: "cvl-section-title",
      style: "margin:0;",
      text: `Recent Blocked Connections (${recentBlocked.length})`,
    });

    const clearBtn = el("button", {
      type: "button",
      className: "cvl-btn cvl-btn-sm",
      id: "cvlClearLogBtn",
      text: "Clear",
      onClick: async () => {
        clearBtn.disabled = true;
        try {
          const res = await fetch("/comfy-lock/network-policy/clear-log", {
            method: "POST",
            headers: buildHeaders(true),
            body: JSON.stringify({}),
          });
          if (res.ok) {
            renderBlockedLog([]);
            logTitle.textContent = "Recent Blocked Connections (0)";
            showInlineMessage(msgEl, "Blocked connection log cleared.", "success");
          } else {
            const data = await readJsonSafe(res);
            showInlineMessage(msgEl, data.error || "Failed to clear log.", "error");
          }
        } catch (_) {
          showInlineMessage(msgEl, "Connection error clearing log.", "error");
        } finally {
          clearBtn.disabled = false;
        }
      },
    });

    bodyEl.appendChild(el("div", { className: "cvl-log-header" }, logTitle, clearBtn));
    renderBlockedLog(recentBlocked);
    bodyEl.appendChild(logList);
  }

  function buildPrivateTab(bodyEl) {
    clearChildren(bodyEl);

    const ps = statusState.private_settings || DEFAULT_PRIVATE_SETTINGS;
    const isLockedByActive = Boolean(statusState.is_private);

    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-banner cvl-banner-info" },
        el("div", { className: "cvl-banner-title", text: "Shared Password Protection" }),
        el("div", { text: "Uses the same shared password as Screen Lock & Remote Access." })
      )
    );

    if (isLockedByActive) {
      bodyEl.appendChild(
        el(
          "div",
          { className: "cvl-banner cvl-banner-warning", id: "cvlPrivateActiveNotice" },
          el("div", { className: "cvl-banner-title", text: "Private Mode Is Currently Active" }),
          el("div", { text: "Exit Private Mode first before changing Private Mode settings." })
        )
      );
    }

    const makeToggle = (id, title, desc, checked) => {
      const input = el("input", {
        type: "checkbox",
        id,
        checked: Boolean(checked),
        disabled: isLockedByActive,
      });
      const row = el(
        "label",
        { className: "cvl-checkbox-row", for: id },
        input,
        el(
          "div",
          { className: "cvl-checkbox-text" },
          el("strong", { text: title }),
          el("span", { text: desc })
        )
      );
      return { input, row };
    };

    const hideMedia = makeToggle(
      "cvlPrivateHideMedia",
      "Hide Media & Previews",
      "Masks node preview images, live latent docks, Assets/Queue thumbnails, preset cards, videos, and minimap canvases.",
      ps.hide_media
    );
    const hideText = makeToggle(
      "cvlPrivateHideText",
      "Hide Prompts, Model Names & Labels",
      "Masks prompt textareas, dropdown labels/overlays, workflow tab names, filenames, and toasts without mutating your workflow.",
      ps.hide_text
    );
    const hideTitles = makeToggle(
      "cvlPrivateHideTitles",
      "Hide Node Titles",
      "Masks node titles on both Classic LiteGraph canvas and Nodes 2.0 headers.",
      ps.hide_node_titles
    );

    const maskStyleSelect = el(
      "select",
      { id: "cvlPrivateMaskStyle", className: "cvl-select", disabled: isLockedByActive },
      el("option", { value: "opaque", text: "Opaque (Dark Solid / Hatched Mask)", selected: ps.mask_style !== "blur" }),
      el("option", { value: "blur", text: "Blur (Heavy Gaussian Blur)", selected: ps.mask_style === "blur" })
    );

    const requirePw = makeToggle(
      "cvlPrivateRequirePw",
      "Require Password to Exit Private Mode",
      "When a shared password is set, exiting Private Mode (or changing these settings while active) requires your password.",
      ps.require_password_to_exit
    );
    const maskBackend = makeToggle(
      "cvlPrivateMaskBackend",
      "Mask Backend Media & WebSocket Previews",
      "Serves a 1x1 dark placeholder PNG for image/asset routes, redacts metadata endpoints, and drops binary live preview frames.",
      ps.mask_backend_media
    );
    const persistRestart = makeToggle(
      "cvlPrivatePersist",
      "Persist Private Mode Across Restarts",
      "Keep Private Mode enabled automatically if ComfyUI restarts while Private Mode is on.",
      ps.persist_across_restart
    );

    const msgEl = el("div", { className: "cvl-msg", role: "status" });
    const saveBtn = el("button", {
      type: "button",
      id: "cvlSavePrivateBtn",
      className: "cvl-btn-primary",
      text: "Save Private Mode Settings",
      disabled: isLockedByActive,
      onClick: async () => {
        showInlineMessage(msgEl, "");
        saveBtn.disabled = true;
        const nextSettings = {
          hide_media: Boolean(hideMedia.input.checked),
          hide_text: Boolean(hideText.input.checked),
          hide_node_titles: Boolean(hideTitles.input.checked),
          mask_style: maskStyleSelect.value === "blur" ? "blur" : "opaque",
          require_password_to_exit: Boolean(requirePw.input.checked),
          mask_backend_media: Boolean(maskBackend.input.checked),
          persist_across_restart: Boolean(persistRestart.input.checked),
        };
        try {
          const res = await fetch("/comfy-lock/settings", {
            method: "POST",
            headers: buildHeaders(true),
            body: JSON.stringify({ private_settings: nextSettings }),
          });
          const data = await readJsonSafe(res);
          if (!res.ok) {
            showInlineMessage(msgEl, data.error || "Failed to save Private Mode settings.", "error");
            saveBtn.disabled = isLockedByActive;
            return;
          }
          statusState.private_settings = data.private_settings
            ? { ...nextSettings, ...data.private_settings }
            : nextSettings;
          syncPrivateModeUI();
          showInlineMessage(msgEl, "Private Mode settings saved.", "success");
          saveBtn.disabled = false;
        } catch (_) {
          showInlineMessage(msgEl, "Connection error saving settings.", "error");
          saveBtn.disabled = false;
        }
      },
    });

    bodyEl.appendChild(el("div", { className: "cvl-section-title", text: "Visual Masking" }));
    bodyEl.appendChild(hideMedia.row);
    bodyEl.appendChild(hideText.row);
    bodyEl.appendChild(hideTitles.row);
    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-form-row" },
        el("label", { for: "cvlPrivateMaskStyle", text: "Mask Style" }),
        maskStyleSelect
      )
    );
    bodyEl.appendChild(el("hr", { className: "cvl-divider" }));
    bodyEl.appendChild(el("div", { className: "cvl-section-title", text: "Security & Persistence" }));
    bodyEl.appendChild(requirePw.row);
    bodyEl.appendChild(maskBackend.row);
    bodyEl.appendChild(persistRestart.row);
    bodyEl.appendChild(saveBtn);
    bodyEl.appendChild(msgEl);
    bodyEl.appendChild(
      el(
        "div",
        { className: "cvl-footer-note" },
        "Shortcut: press ",
        el("code", { text: "Ctrl+Shift+P" }),
        " to toggle Private Mode. Emergency exit: create ",
        el("code", { text: "PRIVATE_OFF_NOW" }),
        " in ",
        el("code", { text: "user/default/ComfyUI-Lock/" }),
        " or run ",
        el("code", { text: "python unlock_cli.py --private-off" }),
        "."
      )
    );
  }

  function openSettingsModal(options = {}) {
    ensureStyles();
    closeSettingsModal();

    const opts = typeof options === "string" ? { notice: options } : options || {};
    const initialTab = opts.tab === "lan" ? "lan" : opts.tab === "private" ? "private" : "lock";
    activeModalTab = initialTab;

    const backdrop = el("div", {
      id: MODAL_ID,
      className: "cvl-modal-backdrop",
      onClick: (e) => {
        if (e.target === backdrop) closeSettingsModal();
      },
    });

    const bodyEl = el("div", { className: "cvl-modal-body", id: "cvlModalBody" });

    const lockTabBtn = el("button", {
      type: "button",
      className: "cvl-tab-btn",
      id: "cvlTabLock",
      role: "tab",
      text: "\uD83D\uDD12 Screen Lock",
    });
    const lanTabBtn = el("button", {
      type: "button",
      className: "cvl-tab-btn",
      id: "cvlTabLan",
      role: "tab",
      text: "\uD83D\uDEE1\uFE0F LAN / Remote Access",
    });
    const privateTabBtn = el("button", {
      type: "button",
      className: "cvl-tab-btn",
      id: "cvlTabPrivate",
      role: "tab",
      text: "Private Mode",
    });

    const switchTab = (tab) => {
      activeModalTab = tab;
      lockTabBtn.classList.toggle("is-active", tab === "lock");
      lockTabBtn.setAttribute("aria-selected", tab === "lock" ? "true" : "false");
      lanTabBtn.classList.toggle("is-active", tab === "lan");
      lanTabBtn.setAttribute("aria-selected", tab === "lan" ? "true" : "false");
      privateTabBtn.classList.toggle("is-active", tab === "private");
      privateTabBtn.setAttribute("aria-selected", tab === "private" ? "true" : "false");
      if (tab === "lan") {
        buildLanTab(bodyEl);
      } else if (tab === "private") {
        buildPrivateTab(bodyEl);
      } else {
        buildLockTab(bodyEl, { notice: opts.notice || "" });
      }
    };

    lockTabBtn.addEventListener("click", () => switchTab("lock"));
    lanTabBtn.addEventListener("click", () => switchTab("lan"));
    privateTabBtn.addEventListener("click", () => switchTab("private"));

    const closeBtn = el("button", {
      type: "button",
      className: "cvl-modal-close",
      id: "cvlCloseBtn",
      "aria-label": "Close",
      text: "\u00D7",
      onClick: closeSettingsModal,
    });

    const header = el(
      "div",
      { className: "cvl-modal-header" },
      el("h3", { className: "cvl-modal-title" }, createShieldIcon(18), el("span", { text: "ComfyUI-Lock" })),
      closeBtn
    );

    const tabs = el("div", { className: "cvl-tabs", role: "tablist" }, lockTabBtn, lanTabBtn, privateTabBtn);
    const modalBox = el("div", { className: "cvl-modal-box", role: "dialog", "aria-modal": "true" }, header, tabs, bodyEl);
    backdrop.appendChild(modalBox);
    document.body.appendChild(backdrop);

    modalKeyHandler = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeSettingsModal();
      }
    };
    window.addEventListener("keydown", modalKeyHandler, true);

    switchTab(activeModalTab);
  }

  // ---------------------------------------------------------------------------
  // Topbar Integration (ComfyUI 1.61+ clean, single mount, status dot)
  // ---------------------------------------------------------------------------
  function updateTopbarUI() {
    if (lockBtnEl) {
      clearChildren(lockBtnEl);
      lockBtnEl.appendChild(el("span", { className: "cvl-btn-glyph", "aria-hidden": "true", text: "\uD83D\uDD12" }));
      if (statusState.configured) {
        lockBtnEl.appendChild(el("span", { className: "cvl-btn-label", text: "Lock" }));
        lockBtnEl.title = "Lock ComfyUI Screen (Ctrl+Shift+L)";
      } else {
        lockBtnEl.appendChild(el("span", { className: "cvl-btn-label", text: "Setup Lock" }));
        lockBtnEl.title = "Set up ComfyUI-Lock password";
      }
    }
    if (privateBtnEl) {
      const isPriv = Boolean(statusState.is_private);
      privateBtnEl.classList.toggle("cvl-btn-private-active", isPriv);
      privateBtnEl.setAttribute("aria-pressed", isPriv ? "true" : "false");
      clearChildren(privateBtnEl);
      privateBtnEl.appendChild(createEyeIcon(isPriv));
      if (isPriv) {
        privateBtnEl.appendChild(el("span", { className: "cvl-private-dot", "aria-hidden": "true" }));
        privateBtnEl.appendChild(el("span", { className: "cvl-btn-label", text: "Private ON" }));
        privateBtnEl.title = "Private Mode active \u2014 click to exit (Ctrl+Shift+P)";
      } else {
        privateBtnEl.appendChild(el("span", { className: "cvl-btn-label", text: "Private" }));
        privateBtnEl.title = "Toggle Private Mode (Ctrl+Shift+P)";
      }
    }
    if (settingsDotEl && settingsBtnEl) {
      const isExposed = Boolean(statusState.network_exposure?.is_exposed);
      const policyMode = statusState.network_policy?.mode || "allow_all";
      settingsDotEl.className = "cvl-status-dot";
      if (policyMode !== "allow_all") {
        settingsDotEl.classList.add("is-active");
        settingsBtnEl.title = `ComfyUI-Lock Settings & LAN Firewall (Active: ${policyMode})`;
      } else if (isExposed) {
        settingsDotEl.classList.add("is-warning");
        settingsBtnEl.title = "ComfyUI-Lock Settings (Warning: ComfyUI is reachable on your LAN)";
      } else {
        settingsBtnEl.title = "ComfyUI-Lock Settings & LAN Access";
      }
    }
  }

  function cleanupDuplicateTopbarGroups() {
    const shadowRoot = comfyApp?.menu?.element?.getRootNode?.();
    const shadowMatches =
      shadowRoot && shadowRoot !== document && typeof shadowRoot.querySelectorAll === "function"
        ? Array.from(shadowRoot.querySelectorAll(`#${TOPBAR_ID}, .cvl-topbar-group`))
        : [];
    const docMatches = Array.from(document.querySelectorAll(`#${TOPBAR_ID}, .cvl-topbar-group`));

    const unique = [];
    for (const node of [...docMatches, ...shadowMatches]) {
      if (!unique.includes(node)) unique.push(node);
    }
    for (let i = 1; i < unique.length; i++) {
      unique[i].remove();
    }
    return unique[0] || null;
  }

  function injectTopbarButtons(allowFloatingFallback = false) {
    ensureStyles();

    const existing = cleanupDuplicateTopbarGroups();
    if (existing && !existing.classList.contains("cvl-floating-pill")) {
      topbarGroupEl = existing;
      lockBtnEl = existing.querySelector("#cvlTopbarLockBtn") || existing.querySelector(".cvl-btn");
      privateBtnEl = existing.querySelector("#cvlTopbarPrivateBtn");
      settingsBtnEl = existing.querySelector("#cvlTopbarSettingsBtn");
      settingsDotEl = existing.querySelector(".cvl-status-dot");
      updateTopbarUI();
      return true;
    }

    if (topbarGroupEl && topbarGroupEl.isConnected && !topbarGroupEl.classList.contains("cvl-floating-pill")) {
      updateTopbarUI();
      return true;
    }

    if (!topbarGroupEl) {
      lockBtnEl = el(
        "button",
        {
          type: "button",
          id: "cvlTopbarLockBtn",
          className: "cvl-btn",
          onClick: () => triggerLock(),
        },
        el("span", { className: "cvl-btn-glyph", "aria-hidden": "true", text: "\uD83D\uDD12" }),
        el("span", { className: "cvl-btn-label", text: "Lock" })
      );

      privateBtnEl = el(
        "button",
        {
          type: "button",
          id: "cvlTopbarPrivateBtn",
          className: "cvl-btn",
          "aria-label": "Toggle Private Mode",
          "aria-pressed": "false",
          title: "Toggle Private Mode (Ctrl+Shift+P)",
          onClick: () => togglePrivateMode(),
        },
        createEyeIcon(false),
        el("span", { className: "cvl-btn-label", text: "Private" })
      );

      settingsDotEl = el("span", { className: "cvl-status-dot", "aria-hidden": "true" });
      settingsBtnEl = el(
        "button",
        {
          type: "button",
          id: "cvlTopbarSettingsBtn",
          className: "cvl-btn cvl-btn-icon",
          "aria-label": "ComfyUI-Lock Settings & LAN Access",
          title: "ComfyUI-Lock Settings & LAN Access",
          onClick: () => openSettingsModal({ tab: "lock" }),
        },
        createShieldIcon(15),
        settingsDotEl
      );

      topbarGroupEl = el("div", { id: TOPBAR_ID, className: "cvl-topbar-group" }, lockBtnEl, privateBtnEl, settingsBtnEl);
    }

    updateTopbarUI();

    const clearFloating = () => {
      topbarGroupEl.classList.remove("cvl-floating-pill");
      topbarGroupEl.style.marginTop = "";
    };

    const menuSettingsEl = comfyApp?.menu?.settingsGroup?.element;
    if (menuSettingsEl && menuSettingsEl.parentNode) {
      clearFloating();
      menuSettingsEl.before(topbarGroupEl);
      return true;
    }

    const menuActionsEl = comfyApp?.menu?.actionsGroup?.element;
    if (menuActionsEl && menuActionsEl.parentNode) {
      clearFloating();
      menuActionsEl.after(topbarGroupEl);
      return true;
    }

    const v2Container =
      document.querySelector(".actionbar-container") ||
      document.querySelector(".comfyui-menu-right") ||
      document.querySelector(".p-menubar-end") ||
      document.querySelector(".action-bar") ||
      document.querySelector(".comfyui-menu");
    if (v2Container) {
      clearFloating();
      v2Container.prepend(topbarGroupEl);
      return true;
    }

    const classicMenu = document.querySelector(".comfy-menu");
    if (classicMenu) {
      clearFloating();
      topbarGroupEl.style.marginTop = "6px";
      classicMenu.appendChild(topbarGroupEl);
      return true;
    }

    if (allowFloatingFallback && !topbarGroupEl.isConnected) {
      topbarGroupEl.classList.add("cvl-floating-pill");
      document.body.appendChild(topbarGroupEl);
      return false;
    }

    return false;
  }

  // ---------------------------------------------------------------------------
  // ComfyUI Settings Panel (registered ONCE, zero boot-time POSTs!)
  // ---------------------------------------------------------------------------
  function registerComfySettings() {
    if (settingsRegistered) return;
    const activeApp = comfyApp || window.app || app;
    const settingsApi = activeApp?.ui?.settings;
    if (!settingsApi || typeof settingsApi.addSetting !== "function") return;

    const settingId = "ComfyUI.Lock.Settings";
    if (settingsApi.settingsLookup && settingsApi.settingsLookup[settingId]) {
      settingsRegistered = true;
      return;
    }

    settingsRegistered = true;
    try {
      settingsApi.addSetting({
        id: settingId,
        name: "\uD83D\uDEE1\uFE0F ComfyUI-Lock: Screen Lock & LAN Access",
        type: () => {
          return el("button", {
            type: "button",
            className: "cvl-btn",
            text: "Open Lock & LAN Settings...",
            onClick: () => openSettingsModal({ tab: "lock" }),
          });
        },
      });
    } catch (_) {
      // Ignore if already registered by an external reload
    }
  }

  // ---------------------------------------------------------------------------
  // Inactivity Auto-Lock Tracker
  // ---------------------------------------------------------------------------
  function recordUserActivity() {
    if (isVeilActive) return;
    lastActivityMs = Date.now();
  }

  function startAutoLockMonitor() {
    if (autoLockTimer) return;
    const events = ["pointerdown", "mousemove", "keydown", "wheel", "touchstart"];
    for (const ev of events) {
      window.addEventListener(ev, recordUserActivity, { passive: true });
    }
    autoLockTimer = setInterval(() => {
      if (isVeilActive || !statusState.configured) return;
      const mins = Number(statusState.auto_lock_minutes || 0);
      if (mins <= 0) return;
      if (Date.now() - lastActivityMs >= mins * 60 * 1000) {
        triggerLock();
      }
    }, AUTO_LOCK_CHECK_MS);
  }

  // ---------------------------------------------------------------------------
  // Hotkeys (Ctrl+Shift+L, Ctrl+Shift+P) & Extension Registration
  // ---------------------------------------------------------------------------
  window.addEventListener("keydown", (e) => {
    if (isVeilActive) return;
    if (e.ctrlKey && e.shiftKey && (e.key === "L" || e.key === "l")) {
      e.preventDefault();
      triggerLock();
    } else if (e.ctrlKey && e.shiftKey && (e.key === "P" || e.key === "p")) {
      e.preventDefault();
      togglePrivateMode();
    }
  });

  const activeApp = comfyApp || window.app || app;
  activeApp.registerExtension({
    name: "ComfyUI.Lock",
    commands: [
      {
        id: "Comfy.Lock.LockNow",
        label: "\uD83D\uDD12 Lock ComfyUI Screen",
        icon: "pi pi-lock",
        function: () => triggerLock(),
      },
      {
        id: "Comfy.Lock.TogglePrivateMode",
        label: "Toggle ComfyUI Private Mode",
        icon: "pi pi-eye-slash",
        function: () => togglePrivateMode(),
      },
      {
        id: "Comfy.Lock.OpenSettings",
        label: "\uD83D\uDEE1\uFE0F ComfyUI-Lock Settings",
        icon: "pi pi-shield",
        function: () => openSettingsModal({ tab: "lock" }),
      },
      {
        id: "Comfy.Lock.OpenLanPolicy",
        label: "\uD83D\uDEE1\uFE0F ComfyUI-Lock LAN / Remote Access",
        icon: "pi pi-globe",
        function: () => openSettingsModal({ tab: "lan" }),
      },
      {
        id: "Comfy.Lock.OpenPrivateSettings",
        label: "ComfyUI-Lock Private Mode Settings",
        icon: "pi pi-eye-slash",
        function: () => openSettingsModal({ tab: "private" }),
      },
    ],
    menuCommands: [
      {
        path: ["Extensions", "ComfyUI-Lock"],
        commands: [
          "Comfy.Lock.LockNow",
          "Comfy.Lock.TogglePrivateMode",
          "Comfy.Lock.OpenSettings",
          "Comfy.Lock.OpenLanPolicy",
          "Comfy.Lock.OpenPrivateSettings",
        ],
      },
    ],
    init() {
      registerComfySettings();
    },
    async setup() {
      registerComfySettings();
      await fetchStatus();
      startAutoLockMonitor();

      const mounted = injectTopbarButtons(false);
      if (!mounted) {
        let attempts = 0;
        const pollInterval = setInterval(() => {
          attempts++;
          const done = injectTopbarButtons(attempts >= 3);
          if (done || attempts >= 10) {
            clearInterval(pollInterval);
          }
        }, 500);
      }
    },
  });
})();
