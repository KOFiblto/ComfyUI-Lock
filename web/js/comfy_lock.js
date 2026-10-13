/**
 * ComfyUI VaultLock — Frontend Extension (V1 Classic & V2 Vue UI Compatible)
 *
 * Features:
 * - Instant Lock button in ComfyUI topbar & classic menu + customizable hotkey (Ctrl+Shift+L)
 * - AES-256-GCM Browser Storage Vaulting (moves localStorage/sessionStorage to server vault on lock)
 * - Vault Lock (Hard Lock: full document/V8 heap replacement) & Curtain Lock (Soft Lock: Shadow DOM curtain)
 * - Pre-lock Batch Queue helper (queue N runs before locking so ComfyUI generates continuously while locked)
 * - Multi-tab lock/unlock synchronization via BroadcastChannel
 * - Client-side & server-side inactivity auto-lock timer
 * - Two-step ephemeral ticket handshake + custom CSRF header on all administrative requests
 */

import { app as appImported } from "../../../scripts/app.js";

(function () {
  "use strict";

  const app = window?.comfyAPI?.app?.app || appImported;

  if (window.__COMFY_VAULTLOCK_INITIALIZED__) {
    return;
  }
  window.__COMFY_VAULTLOCK_INITIALIZED__ = true;

  const CSRF_HEADER = "X-ComfyLock-CSRF-Token";
  let serverStatus = {
    is_locked: false,
    has_password: false,
    csrf_token: "",
    lock_epoch: 1,
    queue_remaining: 0,
    settings: {
      restart_mode: "persist",
      lock_type: "vault",
      auto_lock_minutes: 0,
      session_timeout_minutes: 0,
      show_queue_on_lock: true,
      shortcut_key: "Ctrl+Shift+L",
    },
  };

  let lastActivityTimestamp = Date.now();
  let modalOverlayEl = null;
  let curtainHostEl = null;
  let detachedNodes = [];

  const bc =
    typeof BroadcastChannel !== "undefined"
      ? new BroadcastChannel("comfy_lock_channel")
      : null;

  if (bc) {
    bc.onmessage = (ev) => {
      if (!ev || !ev.data) return;
      if (ev.data.type === "LOCKED") {
        if (ev.data.lock_type === "curtain") {
          engageCurtainOverlay();
        } else {
          try {
            localStorage.clear();
            sessionStorage.clear();
            console.clear();
          } catch (_) {}
          window.location.replace("/comfy-lock");
        }
      } else if (ev.data.type === "UNLOCKED") {
        if (curtainHostEl) {
          removeCurtainOverlay();
        }
      }
    };
  }

  // ---------------------------------------------------------------------------
  // Server Communication & 2-Step Ticket Handshake
  // ---------------------------------------------------------------------------

  function restoreBrowserStorage(vaultData) {
    if (!vaultData || typeof vaultData !== "object") return;
    try {
      if (vaultData.local && typeof vaultData.local === "object") {
        for (const [k, v] of Object.entries(vaultData.local)) {
          if (typeof v === "string") localStorage.setItem(k, v);
        }
      }
      if (vaultData.session && typeof vaultData.session === "object") {
        for (const [k, v] of Object.entries(vaultData.session)) {
          if (typeof v === "string") sessionStorage.setItem(k, v);
        }
      }
    } catch (_) {}
  }

  async function fetchStatus() {
    try {
      const res = await fetch("/comfy-lock/status", {
        method: "GET",
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      if (!res.ok) return null;
      const data = await res.json();
      if (data && typeof data === "object") {
        if (data.restored_storage) {
          restoreBrowserStorage(data.restored_storage);
        }
        serverStatus = {
          ...serverStatus,
          ...data,
          settings: {
            ...serverStatus.settings,
            ...(data.settings || {}),
          },
        };
        if (serverStatus.is_locked) {
          if (serverStatus.settings.lock_type === "curtain" && curtainHostEl) {
            // Already showing curtain
          } else {
            try {
              localStorage.clear();
              sessionStorage.clear();
              console.clear();
            } catch (_) {}
            window.location.replace("/comfy-lock");
          }
        }
        updateTopbarButtonState();
      }
      return serverStatus;
    } catch (_) {
      return null;
    }
  }

  async function requestAdminTicket(action) {
    if (!serverStatus.csrf_token) {
      await fetchStatus();
    }
    const res = await fetch("/comfy-lock/ticket", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        [CSRF_HEADER]: serverStatus.csrf_token || "",
      },
      body: JSON.stringify({ action }),
      cache: "no-store",
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok || !payload.ticket) {
      throw new Error(payload.error || "Failed to obtain authorization ticket.");
    }
    return payload.ticket;
  }

  function snapshotBrowserStorage() {
    const local = {};
    const session = {};
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i);
        if (key) {
          const val = localStorage.getItem(key);
          if (typeof val === "string") local[key] = val;
        }
      }
    } catch (_) {}
    try {
      for (let i = 0; i < sessionStorage.length; i++) {
        const key = sessionStorage.key(i);
        if (key) {
          const val = sessionStorage.getItem(key);
          if (typeof val === "string") session[key] = val;
        }
      }
    } catch (_) {}
    return { local, session };
  }

  async function triggerLockNow(extraQueueCount = 0) {
    await fetchStatus();
    if (!serverStatus.has_password) {
      openControlCenterModal("password", "Please set a VaultLock password first before locking.");
      return;
    }

    // Optionally queue extra runs before locking so ComfyUI continues generating in the background
    const count = parseInt(extraQueueCount, 10) || 0;
    if (count > 0 && app && typeof app.queuePrompt === "function") {
      try {
        for (let i = 0; i < count; i++) {
          await app.queuePrompt(0, 1);
        }
      } catch (err) {
        console.warn("[VaultLock] Error queuing pre-lock batch:", err);
      }
    }

    const lockType = (serverStatus.settings && serverStatus.settings.lock_type) || "vault";
    const storageSnapshot = lockType === "vault" ? snapshotBrowserStorage() : null;

    const res = await fetch("/comfy-lock/lock", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        [CSRF_HEADER]: serverStatus.csrf_token || "",
      },
      body: JSON.stringify({
        browser_storage: storageSnapshot,
      }),
      cache: "no-store",
    });

    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      alert(errData.error || "Failed to engage VaultLock.");
      return;
    }

    if (lockType === "curtain") {
      if (bc) bc.postMessage({ type: "LOCKED", lock_type: "curtain" });
      engageCurtainOverlay();
    } else {
      try {
        localStorage.clear();
        sessionStorage.clear();
        console.clear();
      } catch (_) {}
      if (bc) bc.postMessage({ type: "LOCKED", lock_type: "vault" });
      window.location.replace("/comfy-lock");
    }
  }

  // ---------------------------------------------------------------------------
  // Curtain Lock (Soft Lock — Shadow DOM In-Place Overlay)
  // ---------------------------------------------------------------------------

  function engageCurtainOverlay() {
    if (curtainHostEl) return;
    if (modalOverlayEl) closeControlCenterModal();

    curtainHostEl = document.createElement("div");
    curtainHostEl.id = "comfy-vaultlock-curtain-host";
    curtainHostEl.style.cssText =
      "position:fixed;inset:0;z-index:2147483647;background:#090b10;display:block;";

    // Detach all other body elements so they cannot be seen in the live DOM tree
    detachedNodes = [];
    const children = Array.from(document.body.childNodes);
    for (const child of children) {
      if (child !== curtainHostEl) {
        detachedNodes.push(child);
        document.body.removeChild(child);
      }
    }
    document.body.appendChild(curtainHostEl);

    const shadow = curtainHostEl.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        :host { all: initial; }
        .wrap {
          position: fixed; inset: 0;
          background: radial-gradient(circle at 30% 20%, rgba(99,102,241,0.14), #090b10 70%);
          color: #f3f4f6;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          display: flex; align-items: center; justify-content: center;
          user-select: none;
        }
        .card {
          width: 100%; max-width: 400px;
          background: rgba(18, 22, 32, 0.9);
          border: 1px solid rgba(255,255,255,0.1);
          border-radius: 18px;
          padding: 32px 28px;
          text-align: center;
          box-shadow: 0 25px 50px rgba(0,0,0,0.75);
        }
        h2 { margin: 0 0 8px; font-size: 1.3rem; }
        p { margin: 0 0 18px; font-size: 0.86rem; color: #9ca3af; }
        input {
          width: 100%; box-sizing: border-box;
          padding: 12px 14px; border-radius: 10px;
          border: 1px solid rgba(255,255,255,0.14);
          background: #090b10; color: #fff; font-size: 0.95rem;
          outline: none; margin-bottom: 12px;
        }
        input:focus { border-color: #6366f1; }
        button {
          width: 100%; padding: 12px; border-radius: 10px;
          border: none; background: #6366f1; color: #fff;
          font-weight: 600; font-size: 0.95rem; cursor: pointer;
        }
        button:hover { background: #4f46e5; }
        .err { color: #fca5a5; font-size: 0.82rem; margin-bottom: 10px; min-height: 1.2em; }
      </style>
      <div class="wrap">
        <form class="card" id="curtainForm">
          <h2>🔒 ComfyUI Curtain Lock</h2>
          <p>Session paused in Curtain Mode. Enter your VaultLock password to resume.</p>
          <input type="password" id="curtainPw" placeholder="Enter password..." required autofocus />
          <div class="err" id="curtainErr"></div>
          <button type="submit" id="curtainBtn">Unlock Workspace</button>
        </form>
      </div>
    `;

    const form = shadow.getElementById("curtainForm");
    const pwEl = shadow.getElementById("curtainPw");
    const errEl = shadow.getElementById("curtainErr");
    const btnEl = shadow.getElementById("curtainBtn");

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const password = pwEl.value;
      if (!password) return;
      btnEl.disabled = true;
      errEl.textContent = "";
      try {
        const res = await fetch("/comfy-lock/unlock", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            [CSRF_HEADER]: serverStatus.csrf_token || "",
          },
          body: JSON.stringify({ password }),
          cache: "no-store",
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.unlocked) {
          removeCurtainOverlay();
          if (bc) bc.postMessage({ type: "UNLOCKED" });
          await fetchStatus();
        } else {
          pwEl.value = "";
          errEl.textContent = data.error || "Invalid password.";
          btnEl.disabled = false;
          pwEl.focus();
        }
      } catch (_) {
        errEl.textContent = "Server communication error.";
        btnEl.disabled = false;
      }
    });
  }

  function removeCurtainOverlay() {
    if (!curtainHostEl) return;
    try {
      curtainHostEl.remove();
    } catch (_) {}
    curtainHostEl = null;
    for (const node of detachedNodes) {
      try {
        document.body.appendChild(node);
      } catch (_) {}
    }
    detachedNodes = [];
  }

  // ---------------------------------------------------------------------------
  // Keyboard Shortcut & Inactivity Auto-Lock Watcher
  // ---------------------------------------------------------------------------

  function parseShortcutString(shortcutStr) {
    const parts = (shortcutStr || "Ctrl+Shift+L")
      .split("+")
      .map((s) => s.trim().toLowerCase());
    return {
      ctrl: parts.includes("ctrl") || parts.includes("control"),
      shift: parts.includes("shift"),
      alt: parts.includes("alt"),
      meta: parts.includes("meta") || parts.includes("cmd"),
      key: parts[parts.length - 1] || "l",
    };
  }

  window.addEventListener(
    "keydown",
    (e) => {
      lastActivityTimestamp = Date.now();
      const targetCfg = parseShortcutString(
        serverStatus.settings && serverStatus.settings.shortcut_key
      );
      const pressedKey = (e.key || "").toLowerCase();
      if (
        Boolean(e.ctrlKey) === targetCfg.ctrl &&
        Boolean(e.shiftKey) === targetCfg.shift &&
        Boolean(e.altKey) === targetCfg.alt &&
        pressedKey === targetCfg.key
      ) {
        e.preventDefault();
        e.stopPropagation();
        triggerLockNow(0);
      }
    },
    true
  );

  for (const evtName of ["mousemove", "mousedown", "wheel", "touchstart"]) {
    window.addEventListener(
      evtName,
      () => {
        lastActivityTimestamp = Date.now();
      },
      { passive: true }
    );
  }

  setInterval(() => {
    const autoMins =
      (serverStatus.settings && parseInt(serverStatus.settings.auto_lock_minutes, 10)) || 0;
    if (autoMins > 0 && serverStatus.has_password && !serverStatus.is_locked) {
      const idleMs = Date.now() - lastActivityTimestamp;
      const thresholdMs = Math.max(5000, autoMins * 60 * 1000 - 3000);
      if (idleMs >= thresholdMs) {
        lastActivityTimestamp = Date.now();
        triggerLockNow(0);
      }
    }
  }, 3000);

  // Periodic background status sync (also detects server-side auto-lock or CLI lock)
  setInterval(() => {
    fetchStatus();
  }, 12000);

  // ---------------------------------------------------------------------------
  // VaultLock Control Center Modal UI
  // ---------------------------------------------------------------------------

  function ensureStylesInjected() {
    if (document.getElementById("comfy-vaultlock-styles")) return;
    const style = document.createElement("style");
    style.id = "comfy-vaultlock-styles";
    style.textContent = `
      .cvl-topbar-group {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        margin: 0 6px;
      }
      .cvl-btn {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 5px 11px;
        border-radius: 8px;
        font-size: 12.5px;
        font-weight: 600;
        border: 1px solid rgba(99, 102, 241, 0.4);
        background: rgba(99, 102, 241, 0.14);
        color: #e0e7ff;
        cursor: pointer;
        transition: all 0.15s ease;
        line-height: 1.2;
      }
      .cvl-btn:hover {
        background: rgba(99, 102, 241, 0.28);
        border-color: rgba(99, 102, 241, 0.7);
        color: #ffffff;
      }
      .cvl-btn-icon {
        padding: 5px 8px;
        background: rgba(255, 255, 255, 0.06);
        border-color: rgba(255, 255, 255, 0.12);
        color: #d1d5db;
      }
      .cvl-btn-icon:hover {
        background: rgba(255, 255, 255, 0.14);
        border-color: rgba(255, 255, 255, 0.25);
      }
      .cvl-modal-backdrop {
        position: fixed;
        inset: 0;
        z-index: 100050;
        background: rgba(5, 7, 12, 0.76);
        backdrop-filter: blur(10px);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 16px;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      }
      .cvl-modal {
        width: 100%;
        max-width: 560px;
        background: #121620;
        border: 1px solid rgba(255, 255, 255, 0.11);
        border-radius: 18px;
        color: #f3f4f6;
        box-shadow: 0 25px 60px rgba(0, 0, 0, 0.75);
        overflow: hidden;
      }
      .cvl-modal-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 18px 22px;
        border-bottom: 1px solid rgba(255, 255, 255, 0.08);
        background: rgba(255, 255, 255, 0.02);
      }
      .cvl-modal-title {
        display: flex;
        align-items: center;
        gap: 10px;
        font-size: 1.08rem;
        font-weight: 700;
      }
      .cvl-close-btn {
        background: none;
        border: none;
        color: #9ca3af;
        font-size: 1.25rem;
        cursor: pointer;
        padding: 4px 8px;
        border-radius: 6px;
      }
      .cvl-close-btn:hover {
        color: #fff;
        background: rgba(255, 255, 255, 0.08);
      }
      .cvl-tabs {
        display: flex;
        border-bottom: 1px solid rgba(255, 255, 255, 0.08);
        background: rgba(0, 0, 0, 0.2);
        padding: 0 16px;
      }
      .cvl-tab {
        padding: 12px 16px;
        font-size: 0.86rem;
        font-weight: 600;
        color: #9ca3af;
        background: none;
        border: none;
        border-bottom: 2px solid transparent;
        cursor: pointer;
      }
      .cvl-tab.active {
        color: #818cf8;
        border-bottom-color: #6366f1;
      }
      .cvl-body {
        padding: 22px;
        max-height: 75vh;
        overflow-y: auto;
      }
      .cvl-field {
        margin-bottom: 16px;
      }
      .cvl-label {
        display: block;
        font-size: 0.84rem;
        font-weight: 600;
        color: #e5e7eb;
        margin-bottom: 5px;
      }
      .cvl-hint {
        font-size: 0.76rem;
        color: #9ca3af;
        margin-top: 4px;
        line-height: 1.4;
      }
      .cvl-input, .cvl-select {
        width: 100%;
        box-sizing: border-box;
        padding: 10px 12px;
        border-radius: 9px;
        border: 1px solid rgba(255, 255, 255, 0.13);
        background: #090b10;
        color: #f3f4f6;
        font-size: 0.88rem;
        outline: none;
      }
      .cvl-input:focus, .cvl-select:focus {
        border-color: #6366f1;
      }
      .cvl-primary-btn {
        width: 100%;
        padding: 12px 16px;
        border-radius: 10px;
        border: none;
        background: linear-gradient(135deg, #6366f1, #4f46e5);
        color: #ffffff;
        font-weight: 600;
        font-size: 0.92rem;
        cursor: pointer;
        transition: opacity 0.15s ease;
      }
      .cvl-primary-btn:hover {
        opacity: 0.94;
      }
      .cvl-banner {
        padding: 10px 13px;
        border-radius: 9px;
        font-size: 0.82rem;
        margin-bottom: 15px;
        line-height: 1.4;
      }
      .cvl-banner.info {
        background: rgba(99, 102, 241, 0.12);
        border: 1px solid rgba(99, 102, 241, 0.3);
        color: #c7d2fe;
      }
      .cvl-banner.success {
        background: rgba(16, 185, 129, 0.12);
        border: 1px solid rgba(16, 185, 129, 0.3);
        color: #6ee7b7;
      }
      .cvl-banner.error {
        background: rgba(239, 68, 68, 0.12);
        border: 1px solid rgba(239, 68, 68, 0.35);
        color: #fca5a5;
      }
      .cvl-status-pill {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        font-size: 0.75rem;
        padding: 3px 10px;
        border-radius: 999px;
        font-weight: 600;
      }
      .cvl-status-pill.ready {
        background: rgba(16, 185, 129, 0.15);
        color: #34d399;
      }
      .cvl-status-pill.unset {
        background: rgba(245, 158, 11, 0.15);
        color: #fbbf24;
      }
    `;
    document.head.appendChild(style);
  }

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function closeControlCenterModal() {
    if (modalOverlayEl) {
      modalOverlayEl.remove();
      modalOverlayEl = null;
    }
  }

  async function openControlCenterModal(initialTab = "quick", bannerMessage = "") {
    ensureStylesInjected();
    await fetchStatus();
    closeControlCenterModal();

    let activeTab = initialTab;
    if (!serverStatus.has_password && initialTab === "quick") {
      activeTab = "password";
    }

    modalOverlayEl = document.createElement("div");
    modalOverlayEl.className = "cvl-modal-backdrop";
    modalOverlayEl.addEventListener("click", (e) => {
      if (e.target === modalOverlayEl) closeControlCenterModal();
    });

    const modal = document.createElement("div");
    modal.className = "cvl-modal";
    modalOverlayEl.appendChild(modal);
    document.body.appendChild(modalOverlayEl);

    function renderModalContent(msg = bannerMessage, msgType = "info") {
      const hasPw = serverStatus.has_password;
      const st = serverStatus.settings || {};
      const safeShortcut = escapeHtml(st.shortcut_key || "Ctrl+Shift+L");
      const safeRestart = escapeHtml(st.restart_mode || "persist");

      modal.innerHTML = `
        <div class="cvl-modal-header">
          <div class="cvl-modal-title">
            <span>🛡️ ComfyUI VaultLock</span>
            <span class="cvl-status-pill ${hasPw ? "ready" : "unset"}">
              ${hasPw ? "AES-256-GCM Ready" : "No Password Set"}
            </span>
          </div>
          <button type="button" class="cvl-close-btn" id="cvlCloseBtn" title="Close">&times;</button>
        </div>

        <div class="cvl-tabs">
          <button type="button" class="cvl-tab ${activeTab === "quick" ? "active" : ""}" data-tab="quick">
            🔒 Quick Lock
          </button>
          <button type="button" class="cvl-tab ${activeTab === "settings" ? "active" : ""}" data-tab="settings">
            ⚙️ Lock Behavior
          </button>
          <button type="button" class="cvl-tab ${activeTab === "password" ? "active" : ""}" data-tab="password">
            🔑 Password & Recovery
          </button>
        </div>

        <div class="cvl-body" id="cvlTabBody"></div>
      `;

      modal.querySelector("#cvlCloseBtn").addEventListener("click", closeControlCenterModal);
      modal.querySelectorAll(".cvl-tab").forEach((btn) => {
        btn.addEventListener("click", () => {
          activeTab = btn.getAttribute("data-tab");
          renderModalContent("", "info");
        });
      });

      const bodyEl = modal.querySelector("#cvlTabBody");
      const safeMsg = escapeHtml(msg);
      const safeMsgType = ["info", "success", "error"].includes(msgType) ? msgType : "info";
      const bannerHtml = safeMsg
        ? `<div class="cvl-banner ${safeMsgType}" id="cvlBanner">${safeMsg}</div>`
        : `<div id="cvlBanner"></div>`;

      if (activeTab === "quick") {
        bodyEl.innerHTML = `
          ${bannerHtml}
          <div class="cvl-field">
            <label class="cvl-label">Active Protection Mode</label>
            <div class="cvl-hint">
              <strong>${st.lock_type === "curtain" ? "Curtain Lock (Soft Overlay)" : "Vault Lock (Hard Lock — DevTools-Proof)"}</strong>
              • Restart Mode: <strong>${safeRestart}</strong>
              • Shortcut: <strong>${safeShortcut}</strong>
            </div>
          </div>

          <div class="cvl-field">
            <label class="cvl-label" for="cvlPreQueueSelect">Continuous Generation: Queue Extra Runs Before Locking</label>
            <select class="cvl-select" id="cvlPreQueueSelect">
              <option value="0">0 — Keep current server queue as-is</option>
              <option value="1">+1 — Queue 1 run of current workflow before locking</option>
              <option value="5">+5 — Queue 5 runs before locking</option>
              <option value="10">+10 — Queue 10 runs before locking</option>
              <option value="25">+25 — Queue 25 runs before locking</option>
              <option value="50">+50 — Queue 50 runs before locking</option>
            </select>
            <div class="cvl-hint">
              All jobs in ComfyUI's server queue continue generating on your GPU at 100% speed while VaultLock is engaged.
            </div>
          </div>

          <button type="button" class="cvl-primary-btn" id="cvlLockNowActionBtn">
            🔒 Lock ComfyUI Workspace Now (${safeShortcut})
          </button>
        `;

        bodyEl.querySelector("#cvlLockNowActionBtn").addEventListener("click", () => {
          const extraRuns = parseInt(bodyEl.querySelector("#cvlPreQueueSelect").value, 10) || 0;
          closeControlCenterModal();
          triggerLockNow(extraRuns);
        });
      } else if (activeTab === "settings") {
        bodyEl.innerHTML = `
          ${bannerHtml}
          <form id="cvlSettingsForm">
            <div class="cvl-field">
              <label class="cvl-label" for="cvlRestartMode">Startup / Restart Persistence Behavior</label>
              <select class="cvl-select" id="cvlRestartMode">
                <option value="persist" ${st.restart_mode === "persist" ? "selected" : ""}>
                  Persist Last State (Locked stays locked, Unlocked stays unlocked)
                </option>
                <option value="always_locked" ${st.restart_mode === "always_locked" ? "selected" : ""}>
                  Always Locked on Startup (Require password on every ComfyUI boot)
                </option>
                <option value="always_unlocked" ${st.restart_mode === "always_unlocked" ? "selected" : ""}>
                  Always Unlocked on Startup (Start unlocked after every ComfyUI boot)
                </option>
              </select>
            </div>

            <div class="cvl-field">
              <label class="cvl-label" for="cvlLockType">Lock Security Architecture</label>
              <select class="cvl-select" id="cvlLockType">
                <option value="vault" ${st.lock_type !== "curtain" ? "selected" : ""}>
                  Vault Lock (Hard Lock — Encrypts browser storage & unloads DOM/V8 heap)
                </option>
                <option value="curtain" ${st.lock_type === "curtain" ? "selected" : ""}>
                  Curtain Lock (Soft Lock — Keeps tab DOM in memory behind Shadow DOM curtain)
                </option>
              </select>
              <div class="cvl-hint">
                <strong>Vault Lock</strong> is strongly recommended: it completely destroys the browser DOM, JS heap, and localStorage so even hours with Chrome DevTools cannot recover your workflow, while server-side queued prompts continue generating.
              </div>
            </div>

            <div class="cvl-field">
              <label class="cvl-label" for="cvlAutoLock">Inactivity Auto-Lock Timer (Minutes)</label>
              <select class="cvl-select" id="cvlAutoLock">
                <option value="0" ${!st.auto_lock_minutes ? "selected" : ""}>Disabled (Manual Lock Only)</option>
                <option value="5" ${st.auto_lock_minutes === 5 ? "selected" : ""}>After 5 minutes of inactivity</option>
                <option value="15" ${st.auto_lock_minutes === 15 ? "selected" : ""}>After 15 minutes of inactivity</option>
                <option value="30" ${st.auto_lock_minutes === 30 ? "selected" : ""}>After 30 minutes of inactivity</option>
                <option value="60" ${st.auto_lock_minutes === 60 ? "selected" : ""}>After 60 minutes of inactivity</option>
                <option value="120" ${st.auto_lock_minutes === 120 ? "selected" : ""}>After 2 hours of inactivity</option>
              </select>
            </div>

            <div class="cvl-field">
              <label class="cvl-label" for="cvlSessionTimeout">Max Unlocked Session Duration</label>
              <select class="cvl-select" id="cvlSessionTimeout">
                <option value="0" ${!st.session_timeout_minutes ? "selected" : ""}>Unlimited (Until Locked)</option>
                <option value="30" ${st.session_timeout_minutes === 30 ? "selected" : ""}>30 Minutes</option>
                <option value="60" ${st.session_timeout_minutes === 60 ? "selected" : ""}>1 Hour</option>
                <option value="240" ${st.session_timeout_minutes === 240 ? "selected" : ""}>4 Hours</option>
                <option value="720" ${st.session_timeout_minutes === 720 ? "selected" : ""}>12 Hours</option>
                <option value="1440" ${st.session_timeout_minutes === 1440 ? "selected" : ""}>24 Hours</option>
              </select>
            </div>

            <div class="cvl-field">
              <label class="cvl-label">
                <input type="checkbox" id="cvlShowQueue" ${st.show_queue_on_lock !== false ? "checked" : ""} />
                Show anonymous generation queue count on Lock Screen
              </label>
              <div class="cvl-hint">
                Displays only "Generating (N in queue)" without revealing prompts, node names, or preview images.
              </div>
            </div>

            <div class="cvl-field">
              <label class="cvl-label" for="cvlShortcut">Quick-Lock Keyboard Shortcut</label>
              <input type="text" class="cvl-input" id="cvlShortcut" value="${safeShortcut}" />
            </div>

            <button type="submit" class="cvl-primary-btn">Save Lock Settings</button>
          </form>
        `;

        bodyEl.querySelector("#cvlSettingsForm").addEventListener("submit", async (e) => {
          e.preventDefault();
          const newSettings = {
            restart_mode: bodyEl.querySelector("#cvlRestartMode").value,
            lock_type: bodyEl.querySelector("#cvlLockType").value,
            auto_lock_minutes: parseInt(bodyEl.querySelector("#cvlAutoLock").value, 10) || 0,
            session_timeout_minutes: parseInt(bodyEl.querySelector("#cvlSessionTimeout").value, 10) || 0,
            show_queue_on_lock: Boolean(bodyEl.querySelector("#cvlShowQueue").checked),
            shortcut_key: bodyEl.querySelector("#cvlShortcut").value.trim() || "Ctrl+Shift+L",
          };
          try {
            const ticket = await requestAdminTicket("update_settings");
            const res = await fetch("/comfy-lock/settings", {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Accept: "application/json",
                [CSRF_HEADER]: serverStatus.csrf_token || "",
              },
              body: JSON.stringify({ ticket, settings: newSettings }),
              cache: "no-store",
            });
            const data = await res.json().catch(() => ({}));
            if (res.ok && data.ok) {
              await fetchStatus();
              renderModalContent("Settings saved and persisted to disk.", "success");
            } else {
              renderModalContent(data.error || "Failed to save settings.", "error");
            }
          } catch (err) {
            renderModalContent(err.message || "Error saving settings.", "error");
          }
        });
      } else if (activeTab === "password") {
        bodyEl.innerHTML = `
          ${bannerHtml}
          <form id="cvlPasswordForm" autocomplete="off">
            ${
              hasPw
                ? `
              <div class="cvl-field">
                <label class="cvl-label" for="cvlCurrPw">Current Password</label>
                <input type="password" class="cvl-input" id="cvlCurrPw" placeholder="Enter current password..." required />
              </div>
            `
                : ""
            }
            <div class="cvl-field">
              <label class="cvl-label" for="cvlNewPw">${hasPw ? "New Password" : "Set VaultLock Password (min 4 chars)"}</label>
              <input type="password" class="cvl-input" id="cvlNewPw" placeholder="Enter strong password..." required minlength="4" />
            </div>
            <div class="cvl-field">
              <label class="cvl-label" for="cvlConfirmPw">Confirm Password</label>
              <input type="password" class="cvl-input" id="cvlConfirmPw" placeholder="Repeat password..." required minlength="4" />
            </div>
            <button type="submit" class="cvl-primary-btn">
              ${hasPw ? "Update AES-256-GCM Password Vault" : "Initialize AES-256-GCM Password Vault"}
            </button>
          </form>

          <div class="cvl-banner info" style="margin-top: 18px; margin-bottom: 0;">
            <strong>🛟 Local Filesystem Emergency Unlock (If Password Lost):</strong><br/>
            If you ever lose your password, you can unlock ComfyUI immediately from your computer files <em>without restarting ComfyUI</em>:<br/>
            • Run <code>EMERGENCY_UNLOCK.bat</code> or <code>EMERGENCY_RESET_PASSWORD.bat</code> in <code>custom_nodes/ComfyUI-Lock/</code>, OR<br/>
            • Delete <code>lock_state.json</code> or <code>lock_vault.json</code> inside <code>ComfyUI/user/default/ComfyUI-Lock/</code>.
          </div>
        `;

        bodyEl.querySelector("#cvlPasswordForm").addEventListener("submit", async (e) => {
          e.preventDefault();
          const newPw = bodyEl.querySelector("#cvlNewPw").value;
          const confirmPw = bodyEl.querySelector("#cvlConfirmPw").value;
          if (newPw !== confirmPw) {
            renderModalContent("Passwords do not match.", "error");
            return;
          }
          if (newPw.length < 4) {
            renderModalContent("Password must be at least 4 characters.", "error");
            return;
          }

          try {
            if (!hasPw) {
              const ticket = await requestAdminTicket("set_password");
              const res = await fetch("/comfy-lock/setup", {
                method: "POST",
                headers: {
                  "Content-Type": "application/json",
                  Accept: "application/json",
                  [CSRF_HEADER]: serverStatus.csrf_token || "",
                },
                body: JSON.stringify({ ticket, new_password: newPw }),
                cache: "no-store",
              });
              const data = await res.json().catch(() => ({}));
              if (res.ok && data.ok) {
                await fetchStatus();
                activeTab = "quick";
                renderModalContent("AES-256-GCM Password Vault created! You can now lock ComfyUI anytime.", "success");
              } else {
                renderModalContent(data.error || "Failed to set password.", "error");
              }
            } else {
              const currPw = bodyEl.querySelector("#cvlCurrPw").value;
              const ticket = await requestAdminTicket("change_password");
              const res = await fetch("/comfy-lock/password", {
                method: "POST",
                headers: {
                  "Content-Type": "application/json",
                  Accept: "application/json",
                  [CSRF_HEADER]: serverStatus.csrf_token || "",
                },
                body: JSON.stringify({
                  ticket,
                  current_password: currPw,
                  new_password: newPw,
                }),
                cache: "no-store",
              });
              const data = await res.json().catch(() => ({}));
              if (res.ok && data.ok) {
                await fetchStatus();
                renderModalContent("Password updated and re-encrypted with AES-256-GCM.", "success");
              } else {
                renderModalContent(data.error || "Failed to change password.", "error");
              }
            }
          } catch (err) {
            renderModalContent(err.message || "Error updating password.", "error");
          }
        });
      }
    }

    renderModalContent(bannerMessage, "info");
  }

  // ---------------------------------------------------------------------------
  // Topbar / Menu Injection & ComfyUI Settings Registration
  // ---------------------------------------------------------------------------

  let lockActionBtnEl = null;

  function updateTopbarButtonState() {
    if (!lockActionBtnEl) return;
    const sk = (serverStatus.settings && serverStatus.settings.shortcut_key) || "Ctrl+Shift+L";
    if (serverStatus.has_password) {
      lockActionBtnEl.textContent = "🔒 Lock";
      lockActionBtnEl.title = `Lock ComfyUI Workspace (${sk})`;
    } else {
      lockActionBtnEl.textContent = "🔒 Setup Lock";
      lockActionBtnEl.title = "Configure ComfyUI VaultLock Password";
    }
  }

  function injectTopbarButtons(allowFloatingFallback = false) {
    ensureStylesInjected();
    const existing = document.getElementById("comfy-vaultlock-topbar-group");

    // Check if the modern ComfyUI V2 Vue menu is available
    const menuSettingsEl = app?.menu?.settingsGroup?.element;
    const menuActionsEl = app?.menu?.actionsGroup?.element;
    const v2Container =
      document.querySelector(".comfyui-menu-right") ||
      document.querySelector(".p-menubar-end") ||
      document.querySelector(".action-bar") ||
      document.querySelector(".comfyui-menu");
    const classicMenu = document.querySelector(".comfy-menu");

    // If already mounted in a proper menu container, just update state
    if (existing && !existing.classList.contains("cvl-floating-pill")) {
      updateTopbarButtonState();
      return;
    }

    // Create group if needed
    let group = existing;
    if (!group) {
      group = document.createElement("div");
      group.id = "comfy-vaultlock-topbar-group";
      group.className = "cvl-topbar-group";

      lockActionBtnEl = document.createElement("button");
      lockActionBtnEl.type = "button";
      lockActionBtnEl.className = "cvl-btn";
      lockActionBtnEl.textContent = "🔒 Lock";
      lockActionBtnEl.addEventListener("click", () => {
        if (serverStatus.has_password) {
          triggerLockNow(0);
        } else {
          openControlCenterModal("password", "Set your VaultLock password to enable 1-click locking.");
        }
      });

      const settingsBtn = document.createElement("button");
      settingsBtn.type = "button";
      settingsBtn.className = "cvl-btn cvl-btn-icon";
      settingsBtn.textContent = "⚙️";
      settingsBtn.title = "VaultLock Security & Persistence Settings";
      settingsBtn.addEventListener("click", () => {
        openControlCenterModal("quick");
      });

      group.appendChild(lockActionBtnEl);
      group.appendChild(settingsBtn);
    }
    updateTopbarButtonState();

    // 1. Try mounting before ComfyUI V2 settings button group
    if (menuSettingsEl && menuSettingsEl.parentNode) {
      if (group.classList.contains("cvl-floating-pill")) {
        group.classList.remove("cvl-floating-pill");
        group.style.cssText = "";
      }
      menuSettingsEl.before(group);
      return;
    }

    // 2. Try mounting after ComfyUI V2 action group
    if (menuActionsEl && menuActionsEl.parentNode) {
      if (group.classList.contains("cvl-floating-pill")) {
        group.classList.remove("cvl-floating-pill");
        group.style.cssText = "";
      }
      menuActionsEl.after(group);
      return;
    }

    // 3. Try mounting into modern menu DOM container
    if (v2Container) {
      if (group.classList.contains("cvl-floating-pill")) {
        group.classList.remove("cvl-floating-pill");
        group.style.cssText = "";
      }
      v2Container.prepend(group);
      return;
    }

    // 4. Try mounting into classic floating menu
    if (classicMenu) {
      if (group.classList.contains("cvl-floating-pill")) {
        group.classList.remove("cvl-floating-pill");
        group.style.cssText = "";
      }
      group.style.marginTop = "6px";
      classicMenu.appendChild(group);
      return;
    }

    // 5. Fallback floating pill in top-right if neither menu exists yet
    if (allowFloatingFallback && !document.getElementById("comfy-vaultlock-topbar-group")) {
      group.classList.add("cvl-floating-pill");
      group.style.cssText =
        "position:fixed;top:10px;right:14px;z-index:9999;background:rgba(18,22,32,0.92);padding:4px 8px;border-radius:10px;border:1px solid rgba(255,255,255,0.15);box-shadow:0 8px 24px rgba(0,0,0,0.6);";
      document.body.appendChild(group);
    }
  }

  function registerComfySettings() {
    if (!app || !app.ui || !app.ui.settings || typeof app.ui.settings.addSetting !== "function") {
      return;
    }
    try {
      app.ui.settings.addSetting({
        id: "VaultLock.ControlCenter",
        name: "🛡️ VaultLock: Open Security, Password & Persistence Control Center",
        type: () => {
          const btn = document.createElement("button");
          btn.className = "cvl-btn";
          btn.textContent = "Open VaultLock Control Center...";
          btn.type = "button";
          btn.onclick = () => openControlCenterModal("quick");
          return btn;
        },
      });
    } catch (_) {}

    try {
      app.ui.settings.addSetting({
        id: "VaultLock.LockMode",
        name: "🛡️ VaultLock: Default Lock Mode",
        type: "combo",
        defaultValue: "vault",
        options: [
          { value: "vault", text: "Vault Lock (Hard Lock — Default, devtools-proof)" },
          { value: "curtain", text: "Curtain Lock (Soft Lock — Shadow DOM curtain)" },
        ],
        onChange: (newVal) => {
          if (newVal) {
            updateSettingField("lock_type", newVal);
          }
        },
      });
    } catch (_) {}
  }

  app.registerExtension({
    name: "ComfyUI.VaultLock",
    commands: [
      {
        id: "Comfy.VaultLock.LockNow",
        label: "🔒 Lock ComfyUI Screen (VaultLock)",
        icon: "pi pi-lock",
        function: () => {
          if (serverStatus.has_password) {
            triggerLockNow(0);
          } else {
            openControlCenterModal("password", "Set your VaultLock password to enable 1-click locking.");
          }
        },
      },
      {
        id: "Comfy.VaultLock.OpenControlCenter",
        label: "🛡️ Open VaultLock Control Center",
        icon: "pi pi-shield",
        function: () => {
          openControlCenterModal("quick");
        },
      },
    ],
    init() {
      registerComfySettings();
    },
    async setup() {
      await fetchStatus();
      registerComfySettings();
      injectTopbarButtons(false);

      // Periodically check for menu mounting during initial page load
      let attempts = 0;
      const pollInterval = setInterval(() => {
        attempts++;
        injectTopbarButtons(attempts >= 3);
        if (attempts >= 15) {
          clearInterval(pollInterval);
        }
      }, 500);
    },
  });
})();
