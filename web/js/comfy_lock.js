/**
 * ComfyUI-Lock — Frontend Extension
 *
 * True document-level lockout, anti-tamper DevTools protection,
 * zero workflow data loss autosave, and premium glassmorphic styling.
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
    authenticated: false,
    csrf_token: "",
    settings: { restart_mode: "persist", auto_lock_minutes: 0 },
  };

  let antiTamperObserver = null;
  let isNavigatingToLock = false;

  // ---------------------------------------------------------------------------
  // Multi-Tab Synchronization via BroadcastChannel
  // ---------------------------------------------------------------------------
  const bc = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("comfy_lock_channel") : null;
  if (bc) {
    bc.onmessage = (ev) => {
      if (ev?.data?.type === "LOCKED") {
        performDocumentLockout();
      } else if (ev?.data?.type === "UNLOCKED") {
        fetchStatus();
      }
    };
  }

  // ---------------------------------------------------------------------------
  // Zero Data Loss: Safe Workflow Autosave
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

  // ---------------------------------------------------------------------------
  // Canvas / LiteGraph DOM Neutralization
  // ---------------------------------------------------------------------------
  function hideCanvasElements() {
    try {
      const activeApp = comfyApp || window.app || app;
      activeApp?.graph?.stop?.();
    } catch (_) {}

    const canvas = document.getElementById("graph-canvas");
    if (canvas) {
      canvas.style.setProperty("display", "none", "important");
    }
    const litegraphs = document.querySelectorAll(".litegraph, #litegraph, canvas");
    litegraphs.forEach((el) => {
      el.style.setProperty("display", "none", "important");
    });
  }

  // ---------------------------------------------------------------------------
  // Document-Level Lockout (True DOM & Memory Neutralization)
  // ---------------------------------------------------------------------------
  function performDocumentLockout() {
    if (isNavigatingToLock) return;
    isNavigatingToLock = true;

    // 1. Preserve unsaved graph in localStorage (NEVER clear it)
    saveCurrentWorkflow();

    // 2. Hide canvas immediately to prevent brief display
    hideCanvasElements();

    // 3. Navigate away to destroy canvas, DOM nodes, and V8 heap
    window.location.replace("/comfy-lock");
  }

  // ---------------------------------------------------------------------------
  // Anti-Tamper DevTools Guard for Fallback Veil
  // ---------------------------------------------------------------------------
  function attachAntiTamperGuard(veilEl) {
    if (antiTamperObserver) {
      antiTamperObserver.disconnect();
    }

    antiTamperObserver = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        // If veil was removed from DOM
        for (const removed of mutation.removedNodes) {
          if (removed === veilEl || (removed.nodeType === 1 && removed.contains?.(veilEl))) {
            performDocumentLockout();
            return;
          }
        }
        // If veil style/class was altered (e.g. display: none, opacity: 0 in DevTools)
        if (mutation.type === "attributes" && mutation.target === veilEl) {
          const style = window.getComputedStyle(veilEl);
          if (
            style.display === "none" ||
            style.visibility === "hidden" ||
            parseFloat(style.opacity || "1") < 0.1
          ) {
            performDocumentLockout();
            return;
          }
        }
      }
    });

    antiTamperObserver.observe(document.body, { childList: true, subtree: true });
    antiTamperObserver.observe(veilEl, { attributes: true, attributeFilter: ["style", "class", "hidden"] });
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
        transition: background 0.15s, border-color 0.15s, transform 0.1s;
        height: 28px;
        box-sizing: border-box;
      }
      .cvl-btn:hover {
        background: rgba(255, 255, 255, 0.16);
        border-color: rgba(255, 255, 255, 0.3);
      }
      .cvl-btn:active {
        transform: translateY(1px);
      }
      .cvl-btn-icon {
        padding: 4px 8px;
      }

      /* Fallback in-place veil */
      #comfy-lock-veil {
        position: fixed;
        inset: 0;
        z-index: 999999;
        background: rgba(9, 11, 16, 0.96);
        backdrop-filter: blur(18px);
        -webkit-backdrop-filter: blur(18px);
        display: flex;
        align-items: center;
        justify-content: center;
        user-select: none;
      }
      .cvl-veil-card {
        width: 100%;
        max-width: 400px;
        background: rgba(18, 22, 32, 0.9);
        border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 16px;
        padding: 36px 30px;
        text-align: center;
        box-shadow: 0 24px 50px rgba(0, 0, 0, 0.7);
        color: #f3f4f6;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      }
      .cvl-veil-card h2 {
        font-size: 21px;
        margin: 14px 0 6px;
        font-weight: 600;
      }
      .cvl-veil-card p {
        font-size: 13px;
        color: #9ca3af;
        margin-bottom: 22px;
        line-height: 1.45;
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
        transition: border-color 0.15s;
      }
      .cvl-input:focus {
        border-color: #6366f1;
      }
      .cvl-submit-btn {
        width: 100%;
        padding: 11px 14px;
        background: linear-gradient(135deg, #6366f1, #4f46e5);
        border: none;
        border-radius: 8px;
        color: #fff;
        font-size: 14px;
        font-weight: 600;
        cursor: pointer;
        transition: opacity 0.15s, box-shadow 0.15s;
        box-shadow: 0 4px 12px rgba(99, 102, 241, 0.35);
      }
      .cvl-submit-btn:hover:not(:disabled) {
        box-shadow: 0 6px 18px rgba(99, 102, 241, 0.5);
      }
      .cvl-submit-btn:disabled {
        opacity: 0.6;
        cursor: not-allowed;
      }
      .cvl-error-text {
        font-size: 12.5px;
        color: #ef4444;
        margin-top: 10px;
        min-height: 18px;
      }

      /* Modal Dialog */
      .cvl-modal-backdrop {
        position: fixed;
        inset: 0;
        z-index: 99999;
        background: rgba(0, 0, 0, 0.7);
        backdrop-filter: blur(8px);
        -webkit-backdrop-filter: blur(8px);
        display: flex;
        align-items: center;
        justify-content: center;
      }
      .cvl-modal-box {
        width: 100%;
        max-width: 450px;
        background: rgba(18, 22, 32, 0.95);
        border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 16px;
        padding: 28px 24px;
        color: #f3f4f6;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        box-shadow: 0 24px 48px rgba(0, 0, 0, 0.65);
      }
      .cvl-modal-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 18px;
      }
      .cvl-modal-header h3 {
        font-size: 18px;
        font-weight: 600;
        margin: 0;
      }
      .cvl-modal-close {
        background: none;
        border: none;
        color: #9ca3af;
        font-size: 22px;
        cursor: pointer;
        line-height: 1;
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
        font-weight: 500;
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

      // If locked and not authenticated, immediately navigate to /comfy-lock!
      if (data.is_locked && !data.authenticated) {
        performDocumentLockout();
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

    // 1. Autosave unsaved graph
    saveCurrentWorkflow();

    try {
      const res = await fetch("/comfy-lock/lock", {
        method: "POST",
        headers: { [CSRF_HEADER]: statusState.csrf_token || "" },
        cache: "no-store",
      });
      if (res.ok) {
        statusState.is_locked = true;
        if (bc) bc.postMessage({ type: "LOCKED" });
        performDocumentLockout();
      }
    } catch (_) {
      performDocumentLockout();
    }
  }

  // ---------------------------------------------------------------------------
  // Fallback In-Place Veil Overlay
  // ---------------------------------------------------------------------------
  function showLockVeil() {
    ensureStyles();
    hideCanvasElements();

    if (document.getElementById("comfy-lock-veil")) return;

    const veil = document.createElement("div");
    veil.id = "comfy-lock-veil";

    const blockEvent = (e) => {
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
    attachAntiTamperGuard(veil);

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
          headers: {
            "Content-Type": "application/json",
            [CSRF_HEADER]: statusState.csrf_token || "",
          },
          body: JSON.stringify({ password: pw }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.unlocked) {
          statusState.is_locked = false;
          hideLockVeil();
          updateButtonLabel();
          if (bc) bc.postMessage({ type: "UNLOCKED" });
          window.location.replace("/");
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
    if (antiTamperObserver) {
      antiTamperObserver.disconnect();
      antiTamperObserver = null;
    }
    const veil = document.getElementById("comfy-lock-veil");
    if (veil) veil.remove();

    // Restore canvas display
    const canvas = document.getElementById("graph-canvas");
    if (canvas) canvas.style.removeProperty("display");
    const litegraphs = document.querySelectorAll(".litegraph, #litegraph, canvas");
    litegraphs.forEach((el) => el.style.removeProperty("display"));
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
              <option value="persist" ${statusState.settings?.restart_mode === 'persist' ? 'selected' : ''}>Persist (remember if locked or unlocked across restarts)</option>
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

        <div style="margin-top: 18px; padding-top: 14px; border-top: 1px solid rgba(255,255,255,0.08); font-size: 11.5px; color: #6b7280; line-height: 1.45;">
          <strong>Lost password?</strong> Run <code>EMERGENCY_UNLOCK.bat</code> in <code>custom_nodes/ComfyUI-Lock/</code> or create an empty file named <code>UNLOCK_NOW</code> in <code>user/default/ComfyUI-Lock/</code>.
        </div>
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
  let topbarGroupEl = null;

  function updateButtonLabel() {
    if (!lockBtnEl) {
      lockBtnEl = topbarGroupEl?.querySelector?.(".cvl-btn");
    }
    if (!lockBtnEl) return;
    if (statusState.has_password) {
      lockBtnEl.textContent = "🔒 Lock";
      lockBtnEl.title = "Lock ComfyUI Screen (Ctrl+Shift+L)";
    } else {
      lockBtnEl.textContent = "🔒 Setup Lock";
      lockBtnEl.title = "Setup Lock Password";
    }
  }

  function cleanupDuplicateGroups() {
    const shadowRoot = comfyApp?.menu?.element?.getRootNode?.();
    const shadowMatches = shadowRoot?.querySelectorAll?.("#comfy-lock-topbar-group, .cvl-topbar-group") || [];
    const docMatches = document.querySelectorAll("#comfy-lock-topbar-group, .cvl-topbar-group") || [];

    const list = [...Array.from(docMatches), ...Array.from(shadowMatches)];
    const unique = [];
    for (const el of list) {
      if (!unique.includes(el)) {
        unique.push(el);
      }
    }
    // Remove any extra duplicates
    if (unique.length > 1) {
      for (let i = 1; i < unique.length; i++) {
        unique[i].remove();
      }
    }
    return unique[0] || null;
  }

  function injectTopbarButtons(allowFloatingFallback = false) {
    ensureStyles();

    // Deduplicate any existing groups in regular DOM or shadow DOM
    const existing = cleanupDuplicateGroups();
    if (existing && !existing.classList.contains("cvl-floating-pill")) {
      topbarGroupEl = existing;
      lockBtnEl = existing.querySelector(".cvl-btn");
      updateButtonLabel();
      return true;
    }

    if (topbarGroupEl && topbarGroupEl.isConnected && !topbarGroupEl.classList.contains("cvl-floating-pill")) {
      updateButtonLabel();
      return true;
    }

    const menuSettingsEl = comfyApp?.menu?.settingsGroup?.element;
    const menuActionsEl = comfyApp?.menu?.actionsGroup?.element;
    const v2Container =
      document.querySelector(".comfyui-menu-right") ||
      document.querySelector(".p-menubar-end") ||
      document.querySelector(".action-bar") ||
      document.querySelector(".comfyui-menu");
    const classicMenu = document.querySelector(".comfy-menu");

    let group = existing || topbarGroupEl;
    if (!group) {
      group = document.createElement("div");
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
          openSettingsModal("Please set a password first to enable screen locking.");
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
    }
    topbarGroupEl = group;
    updateButtonLabel();

    // 1. Try mounting before ComfyUI V2 settings button group
    if (menuSettingsEl && menuSettingsEl.parentNode) {
      if (group.classList.contains("cvl-floating-pill")) {
        group.classList.remove("cvl-floating-pill");
        group.style.cssText = "";
      }
      menuSettingsEl.before(group);
      return true;
    }

    // 2. Try mounting after ComfyUI V2 action group
    if (menuActionsEl && menuActionsEl.parentNode) {
      if (group.classList.contains("cvl-floating-pill")) {
        group.classList.remove("cvl-floating-pill");
        group.style.cssText = "";
      }
      menuActionsEl.after(group);
      return true;
    }

    // 3. Try mounting into modern menu DOM container
    if (v2Container) {
      if (group.classList.contains("cvl-floating-pill")) {
        group.classList.remove("cvl-floating-pill");
        group.style.cssText = "";
      }
      v2Container.prepend(group);
      return true;
    }

    // 4. Try mounting into classic floating menu
    if (classicMenu) {
      if (group.classList.contains("cvl-floating-pill")) {
        group.classList.remove("cvl-floating-pill");
        group.style.cssText = "";
      }
      group.style.marginTop = "6px";
      classicMenu.appendChild(group);
      return true;
    }

    // 5. Fallback floating pill in top-right if neither menu exists yet
    if (allowFloatingFallback && !topbarGroupEl?.isConnected) {
      group.classList.add("cvl-floating-pill");
      group.style.cssText =
        "position:fixed;top:10px;right:14px;z-index:9999;background:rgba(18,22,32,0.92);padding:4px 8px;border-radius:10px;border:1px solid rgba(255,255,255,0.15);box-shadow:0 8px 24px rgba(0,0,0,0.6);";
      document.body.appendChild(group);
      return false;
    }

    return false;
  }

  function registerComfySettings() {
    const activeApp = comfyApp || window.app || app;
    if (!activeApp?.ui?.settings || typeof activeApp.ui.settings.addSetting !== "function") {
      return;
    }
    try {
      activeApp.ui.settings.addSetting({
        id: "ComfyUI.Lock.Settings",
        name: "🛡️ ComfyUI-Lock: Screen Lock Settings",
        type: () => {
          const btn = document.createElement("button");
          btn.className = "cvl-btn";
          btn.textContent = "Open Lock Settings...";
          btn.type = "button";
          btn.onclick = () => openSettingsModal();
          return btn;
        },
      });
    } catch (_) {}

    try {
      activeApp.ui.settings.addSetting({
        id: "ComfyUI.Lock.RestartMode",
        name: "🛡️ ComfyUI-Lock: Startup Persistence Mode",
        type: "combo",
        defaultValue: statusState.settings?.restart_mode || "persist",
        options: [
          { value: "persist", text: "Persist (remember if locked or unlocked across restarts)" },
          { value: "always_locked", text: "Always Locked after server restart" },
          { value: "always_unlocked", text: "Always Unlocked after server restart" },
        ],
        onChange: async (newVal) => {
          if (newVal) {
            try {
              await fetch("/comfy-lock/settings", {
                method: "POST",
                headers: {
                  "Content-Type": "application/json",
                  [CSRF_HEADER]: statusState.csrf_token || "",
                },
                body: JSON.stringify({
                  settings: { restart_mode: newVal },
                }),
              });
            } catch (_) {}
          }
        },
      });
    } catch (_) {}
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

  const activeApp = comfyApp || window.app || app;
  activeApp.registerExtension({
    name: "ComfyUI.Lock",
    commands: [
      {
        id: "Comfy.Lock.LockNow",
        label: "🔒 Lock ComfyUI Screen",
        icon: "pi pi-lock",
        function: () => {
          if (statusState.has_password) {
            triggerLock();
          } else {
            openSettingsModal("Please set a password first to enable screen locking.");
          }
        },
      },
      {
        id: "Comfy.Lock.OpenSettings",
        label: "🛡️ ComfyUI-Lock Settings",
        icon: "pi pi-cog",
        function: () => {
          openSettingsModal();
        },
      },
    ],
    menuCommands: [
      {
        path: ["Extensions", "ComfyUI-Lock"],
        commands: ["Comfy.Lock.LockNow", "Comfy.Lock.OpenSettings"],
      },
    ],
    init() {
      registerComfySettings();
    },
    async setup() {
      await fetchStatus();
      registerComfySettings();
      const mounted = injectTopbarButtons(false);

      // Periodically check for menu mounting during initial page load, stop once mounted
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

      // Poll status every 3.5 seconds
      setInterval(fetchStatus, 3500);
    },
  });
})();
