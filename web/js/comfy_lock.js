/**
 * ComfyUI-Lock — Frontend Extension
 *
 * Lightweight, non-destructive screen lock and settings extension for ComfyUI.
 * Features:
 * - Full-screen veil overlay (blocks canvas interaction & keyboard hotkeys without touching storage)
 * - Zero localStorage / sessionStorage tampering (workflows are always safe)
 * - Topbar Lock button & hotkey (Ctrl+Shift+L)
 * - Clean settings modal for password and restart persistence
 * - Multi-tab lock sync via BroadcastChannel
 */

import { app } from "../../../scripts/app.js";

(function () {
  "use strict";

  if (window.__COMFY_LOCK_INITIALIZED__) return;
  window.__COMFY_LOCK_INITIALIZED__ = true;

  const comfyApp = window?.comfyAPI?.app?.app || app;
  const CSRF_HEADER = "X-ComfyLock-CSRF-Token";

  let statusState = {
    is_locked: false,
    has_password: false,
    csrf_token: "",
    settings: { restart_mode: "persist", auto_lock_minutes: 0 },
  };

  const bc = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("comfy_lock_channel") : null;
  if (bc) {
    bc.onmessage = (ev) => {
      if (ev?.data?.type === "LOCKED") showLockVeil();
      if (ev?.data?.type === "UNLOCKED") hideLockVeil();
    };
  }

  // ---------------------------------------------------------------------------
  // Styles Injection
  // ---------------------------------------------------------------------------
  function ensureStyles() {
    if (document.getElementById("comfy-lock-styles")) return;
    const style = document.createElement("style");
    style.id = "comfy-lock-styles";
    style.textContent = `
      .cvl-topbar-group {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        margin: 0 4px;
        vertical-align: middle;
      }
      .cvl-btn {
        background: rgba(255, 255, 255, 0.08);
        border: 1px solid rgba(255, 255, 255, 0.15);
        color: #e5e7eb;
        padding: 4px 10px;
        border-radius: 6px;
        font-size: 13px;
        font-weight: 500;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        gap: 6px;
        transition: background 0.15s, border-color 0.15s;
        height: 28px;
        box-sizing: border-box;
      }
      .cvl-btn:hover {
        background: rgba(255, 255, 255, 0.16);
        border-color: rgba(255, 255, 255, 0.3);
      }
      .cvl-btn-icon {
        padding: 4px 8px;
      }

      /* Non-destructive Lock Veil */
      #comfy-lock-veil {
        position: fixed;
        inset: 0;
        z-index: 999999;
        background: rgba(13, 15, 23, 0.96);
        backdrop-filter: blur(14px);
        -webkit-backdrop-filter: blur(14px);
        display: flex;
        align-items: center;
        justify-content: center;
        user-select: none;
      }
      .cvl-veil-card {
        width: 100%;
        max-width: 380px;
        background: #181b26;
        border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 14px;
        padding: 32px 28px;
        text-align: center;
        box-shadow: 0 24px 48px rgba(0, 0, 0, 0.6);
        color: #f3f4f6;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      }
      .cvl-veil-card h2 {
        font-size: 20px;
        margin: 12px 0 6px;
        font-weight: 600;
      }
      .cvl-veil-card p {
        font-size: 13px;
        color: #9ca3af;
        margin-bottom: 20px;
      }
      .cvl-input {
        width: 100%;
        box-sizing: border-box;
        padding: 10px 14px;
        background: rgba(0, 0, 0, 0.4);
        border: 1px solid rgba(255, 255, 255, 0.15);
        border-radius: 8px;
        color: #fff;
        font-size: 14px;
        outline: none;
        margin-bottom: 14px;
      }
      .cvl-input:focus {
        border-color: #6366f1;
      }
      .cvl-submit-btn {
        width: 100%;
        padding: 10px 14px;
        background: #4f46e5;
        border: none;
        border-radius: 8px;
        color: #fff;
        font-size: 14px;
        font-weight: 600;
        cursor: pointer;
        transition: background 0.15s;
      }
      .cvl-submit-btn:hover:not(:disabled) {
        background: #4338ca;
      }
      .cvl-submit-btn:disabled {
        opacity: 0.6;
        cursor: not-allowed;
      }
      .cvl-error-text {
        font-size: 12px;
        color: #ef4444;
        margin-top: 10px;
        min-height: 18px;
      }

      /* Modal Dialog */
      .cvl-modal-backdrop {
        position: fixed;
        inset: 0;
        z-index: 99999;
        background: rgba(0, 0, 0, 0.65);
        backdrop-filter: blur(4px);
        display: flex;
        align-items: center;
        justify-content: center;
      }
      .cvl-modal-box {
        width: 100%;
        max-width: 440px;
        background: #181b26;
        border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 12px;
        padding: 24px 22px;
        color: #f3f4f6;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        box-shadow: 0 20px 40px rgba(0,0,0,0.5);
      }
      .cvl-modal-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 16px;
      }
      .cvl-modal-header h3 {
        font-size: 17px;
        font-weight: 600;
        margin: 0;
      }
      .cvl-modal-close {
        background: none;
        border: none;
        color: #9ca3af;
        font-size: 20px;
        cursor: pointer;
      }
      .cvl-modal-close:hover {
        color: #fff;
      }
      .cvl-form-row {
        margin-bottom: 14px;
        text-align: left;
      }
      .cvl-form-row label {
        display: block;
        font-size: 12px;
        color: #9ca3af;
        margin-bottom: 5px;
      }
    `;
    document.head.appendChild(style);
  }

  // ---------------------------------------------------------------------------
  // API Calls
  // ---------------------------------------------------------------------------
  async function fetchStatus() {
    try {
      const res = await fetch("/comfy-lock/status", { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      statusState = data;
      updateButtonLabel();
      if (data.is_locked && !data.authenticated) {
        showLockVeil();
      } else if (!data.is_locked) {
        hideLockVeil();
      }
    } catch (_) {}
  }

  async function triggerLock() {
    if (!statusState.has_password) {
      openSettingsModal("Please set a password first to enable locking.");
      return;
    }
    try {
      const res = await fetch("/comfy-lock/lock", {
        method: "POST",
        headers: { [CSRF_HEADER]: statusState.csrf_token || "" },
        cache: "no-store",
      });
      if (res.ok) {
        statusState.is_locked = true;
        showLockVeil();
        if (bc) bc.postMessage({ type: "LOCKED" });
      }
    } catch (_) {}
  }

  // ---------------------------------------------------------------------------
  // Non-destructive Lock Veil Overlay
  // ---------------------------------------------------------------------------
  function showLockVeil() {
    ensureStyles();
    if (document.getElementById("comfy-lock-veil")) return;

    const veil = document.createElement("div");
    veil.id = "comfy-lock-veil";

    // Trap keyboard and mouse events
    const blockEvent = (e) => {
      // Allow typing into password input
      if (e.target && e.target.id === "cvlVeilPw") return;
      e.stopPropagation();
    };
    veil.addEventListener("keydown", blockEvent, true);
    veil.addEventListener("keyup", blockEvent, true);
    veil.addEventListener("keypress", blockEvent, true);

    veil.innerHTML = `
      <div class="cvl-veil-card">
        <div style="font-size: 38px;">🔒</div>
        <h2>ComfyUI Screen Locked</h2>
        <p>Your workflow is running safely in the background.<br/>Enter password to resume editing.</p>
        <form id="cvlVeilForm" autocomplete="off">
          <input type="password" class="cvl-input" id="cvlVeilPw" placeholder="Enter password..." autofocus required />
          <button type="submit" class="cvl-submit-btn" id="cvlVeilBtn">Unlock Screen</button>
          <div class="cvl-error-text" id="cvlVeilErr"></div>
        </form>
        <div style="margin-top: 18px; font-size: 11px; color: #6b7280; line-height: 1.4;">
          Lost password? Run <code>EMERGENCY_UNLOCK.bat</code> in <code>custom_nodes/ComfyUI-Lock/</code>
        </div>
      </div>
    `;

    document.body.appendChild(veil);

    const input = veil.querySelector("#cvlVeilPw");
    const errText = veil.querySelector("#cvlVeilErr");
    const btn = veil.querySelector("#cvlVeilBtn");

    setTimeout(() => input?.focus(), 50);

    veil.querySelector("#cvlVeilForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = input.value;
      if (!pw) return;

      btn.disabled = true;
      btn.textContent = "Verifying...";
      errText.textContent = "";

      try {
        const res = await fetch("/comfy-lock/unlock", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: pw }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.unlocked) {
          statusState.is_locked = false;
          hideLockVeil();
          updateButtonLabel();
          if (bc) bc.postMessage({ type: "UNLOCKED" });
        } else {
          input.value = "";
          errText.textContent = data.error || "Incorrect password.";
          btn.disabled = false;
          btn.textContent = "Unlock Screen";
          input.focus();
        }
      } catch (_) {
        errText.textContent = "Connection error.";
        btn.disabled = false;
        btn.textContent = "Unlock Screen";
      }
    });
  }

  function hideLockVeil() {
    const veil = document.getElementById("comfy-lock-veil");
    if (veil) veil.remove();
  }

  // ---------------------------------------------------------------------------
  // Settings Modal Dialog
  // ---------------------------------------------------------------------------
  function openSettingsModal(noticeMsg = "") {
    ensureStyles();
    const existing = document.getElementById("cvl-settings-modal");
    if (existing) existing.remove();

    const backdrop = document.createElement("div");
    backdrop.id = "cvl-settings-modal";
    backdrop.className = "cvl-modal-backdrop";

    const hasPw = statusState.has_password;

    backdrop.innerHTML = `
      <div class="cvl-modal-box">
        <div class="cvl-modal-header">
          <h3>🛡️ ComfyUI-Lock Settings</h3>
          <button type="button" class="cvl-modal-close" id="cvlCloseBtn">&times;</button>
        </div>
        ${noticeMsg ? `<div style="font-size: 13px; color: #f59e0b; margin-bottom: 14px;">${noticeMsg}</div>` : ""}

        <form id="cvlSettingsForm">
          ${hasPw ? `
            <div class="cvl-form-row">
              <label for="cvlCurrPw">Current Password</label>
              <input type="password" class="cvl-input" id="cvlCurrPw" placeholder="Current password..." />
            </div>
          ` : ""}
          <div class="cvl-form-row">
            <label for="cvlNewPw">${hasPw ? "New Password (optional)" : "Set Password"}</label>
            <input type="password" class="cvl-input" id="cvlNewPw" placeholder="${hasPw ? 'Leave blank to keep current' : 'Enter password...'}" ${hasPw ? '' : 'required'} />
          </div>

          <div class="cvl-form-row">
            <label for="cvlRestartMode">Startup Persistence Mode</label>
            <select class="cvl-input" id="cvlRestartMode" style="color: #fff; background: #11141e;">
              <option value="persist" ${statusState.settings?.restart_mode === 'persist' ? 'selected' : ''}>Persist (remember if locked or unlocked)</option>
              <option value="always_locked" ${statusState.settings?.restart_mode === 'always_locked' ? 'selected' : ''}>Always Locked after server restart</option>
              <option value="always_unlocked" ${statusState.settings?.restart_mode === 'always_unlocked' ? 'selected' : ''}>Always Unlocked after server restart</option>
            </select>
          </div>

          <div class="cvl-form-row">
            <label for="cvlAutoLock">Inactivity Auto-Lock</label>
            <select class="cvl-input" id="cvlAutoLock" style="color: #fff; background: #11141e;">
              <option value="0" ${statusState.settings?.auto_lock_minutes === 0 ? 'selected' : ''}>Disabled</option>
              <option value="5" ${statusState.settings?.auto_lock_minutes === 5 ? 'selected' : ''}>5 minutes idle</option>
              <option value="15" ${statusState.settings?.auto_lock_minutes === 15 ? 'selected' : ''}>15 minutes idle</option>
              <option value="30" ${statusState.settings?.auto_lock_minutes === 30 ? 'selected' : ''}>30 minutes idle</option>
              <option value="60" ${statusState.settings?.auto_lock_minutes === 60 ? 'selected' : ''}>1 hour idle</option>
            </select>
          </div>

          <button type="submit" class="cvl-submit-btn" id="cvlSaveBtn">Save Settings</button>
          <div class="cvl-error-text" id="cvlModalMsg"></div>
        </form>
      </div>
    `;

    document.body.appendChild(backdrop);
    backdrop.querySelector("#cvlCloseBtn").onclick = () => backdrop.remove();
    backdrop.onclick = (e) => { if (e.target === backdrop) backdrop.remove(); };

    backdrop.querySelector("#cvlSettingsForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const msgEl = backdrop.querySelector("#cvlModalMsg");
      const saveBtn = backdrop.querySelector("#cvlSaveBtn");
      msgEl.textContent = "";
      saveBtn.disabled = true;

      const newPw = backdrop.querySelector("#cvlNewPw")?.value || "";
      const currPw = backdrop.querySelector("#cvlCurrPw")?.value || "";
      const restartMode = backdrop.querySelector("#cvlRestartMode")?.value || "persist";
      const autoLock = parseInt(backdrop.querySelector("#cvlAutoLock")?.value || "0", 10);

      try {
        // Handle password setting or updating
        if (!hasPw && newPw) {
          const res = await fetch("/comfy-lock/setup", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              [CSRF_HEADER]: statusState.csrf_token || "",
            },
            body: JSON.stringify({
              new_password: newPw,
              settings: { restart_mode: restartMode, auto_lock_minutes: autoLock },
            }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || "Failed to set password.");
        } else if (hasPw && newPw) {
          const res = await fetch("/comfy-lock/password", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              [CSRF_HEADER]: statusState.csrf_token || "",
            },
            body: JSON.stringify({ current_password: currPw, new_password: newPw }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || "Failed to change password.");
        }

        // Update settings
        const setRes = await fetch("/comfy-lock/settings", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            [CSRF_HEADER]: statusState.csrf_token || "",
          },
          body: JSON.stringify({
            settings: { restart_mode: restartMode, auto_lock_minutes: autoLock },
          }),
        });
        const setData = await setRes.json().catch(() => ({}));
        if (!setRes.ok) throw new Error(setData.error || "Failed to update settings.");

        await fetchStatus();
        msgEl.style.color = "#10b981";
        msgEl.textContent = "Settings saved successfully!";
        setTimeout(() => backdrop.remove(), 700);
      } catch (err) {
        msgEl.style.color = "#ef4444";
        msgEl.textContent = err.message || "Error saving settings.";
        saveBtn.disabled = false;
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Topbar Button & UI Integration
  // ---------------------------------------------------------------------------
  let lockBtnEl = null;

  function updateButtonLabel() {
    if (!lockBtnEl) return;
    if (statusState.has_password) {
      lockBtnEl.textContent = "🔒 Lock";
      lockBtnEl.title = "Lock ComfyUI Screen (Ctrl+Shift+L)";
    } else {
      lockBtnEl.textContent = "🔒 Setup Lock";
      lockBtnEl.title = "Setup Lock Password";
    }
  }

  function injectTopbarButtons() {
    ensureStyles();
    if (document.getElementById("comfy-lock-topbar-group")) return;

    const group = document.createElement("div");
    group.id = "comfy-lock-topbar-group";
    group.className = "cvl-topbar-group";

    lockBtnEl = document.createElement("button");
    lockBtnEl.type = "button";
    lockBtnEl.className = "cvl-btn";
    lockBtnEl.textContent = "🔒 Lock";
    lockBtnEl.onclick = () => {
      if (statusState.has_password) {
        triggerLock();
      } else {
        openSettingsModal();
      }
    };

    const settingsBtn = document.createElement("button");
    settingsBtn.type = "button";
    settingsBtn.className = "cvl-btn cvl-btn-icon";
    settingsBtn.textContent = "⚙️";
    settingsBtn.title = "Lock Settings";
    settingsBtn.onclick = () => openSettingsModal();

    group.appendChild(lockBtnEl);
    group.appendChild(settingsBtn);
    updateButtonLabel();

    // Mount to ComfyUI V2 Vue Topbar or classic menu
    const target =
      comfyApp?.menu?.settingsGroup?.element ||
      document.querySelector(".comfyui-menu-right") ||
      document.querySelector(".p-menubar-end") ||
      document.querySelector(".comfy-menu");

    if (target) {
      if (target.parentNode && comfyApp?.menu?.settingsGroup?.element === target) {
        target.before(group);
      } else {
        target.prepend(group);
      }
    } else {
      // Sleek fallback pill in top right
      group.style.cssText = "position:fixed;top:10px;right:14px;z-index:9999;";
      document.body.appendChild(group);
    }
  }

  // ---------------------------------------------------------------------------
  // Hotkey & Extension Setup
  // ---------------------------------------------------------------------------
  window.addEventListener("keydown", (e) => {
    if (e.ctrlKey && e.shiftKey && (e.key === "L" || e.key === "l")) {
      e.preventDefault();
      triggerLock();
    }
  });

  comfyApp.registerExtension({
    name: "ComfyUI.Lock",
    async setup() {
      await fetchStatus();
      injectTopbarButtons();
      setTimeout(injectTopbarButtons, 1000);
      setTimeout(injectTopbarButtons, 2500);
    },
  });
})();
