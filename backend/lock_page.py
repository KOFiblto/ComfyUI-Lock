"""
Self-contained, zero-external-dependency HTML/CSS/JS Lock Screen for ComfyUI VaultLock.
Served with strict Content-Security-Policy and Cache-Control: no-store headers.
"""


def render_lock_page_html(csrf_token: str) -> str:
    """Render the standalone Lock Screen HTML with an embedded per-session CSRF token."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>ComfyUI VaultLock — Locked</title>
  <style>
    :root {{
      --bg-deep: #090b10;
      --bg-card: rgba(18, 22, 32, 0.82);
      --border-subtle: rgba(255, 255, 255, 0.09);
      --border-focus: rgba(99, 102, 241, 0.65);
      --accent-primary: #6366f1;
      --accent-hover: #4f46e5;
      --accent-glow: rgba(99, 102, 241, 0.28);
      --text-main: #f3f4f6;
      --text-muted: #9ca3af;
      --text-dim: #6b7280;
      --danger: #ef4444;
      --danger-bg: rgba(239, 68, 68, 0.12);
      --success: #10b981;
      --success-bg: rgba(16, 185, 129, 0.12);
      --warning: #f59e0b;
      --warning-bg: rgba(245, 158, 11, 0.12);
    }}

    * {{
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }}

    html, body {{
      width: 100%;
      height: 100%;
      background-color: var(--bg-deep);
      color: var(--text-main);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
      overflow: hidden;
      user-select: none;
      -webkit-font-smoothing: antialiased;
    }}

    .ambient-bg {{
      position: fixed;
      inset: 0;
      z-index: 0;
      background:
        radial-gradient(circle at 20% 20%, rgba(99, 102, 241, 0.13) 0%, transparent 45%),
        radial-gradient(circle at 80% 80%, rgba(16, 185, 129, 0.08) 0%, transparent 45%),
        radial-gradient(circle at 50% 50%, rgba(15, 23, 42, 0.95) 0%, #090b10 100%);
    }}

    .grid-overlay {{
      position: fixed;
      inset: 0;
      z-index: 0;
      background-image:
        linear-gradient(rgba(255, 255, 255, 0.02) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255, 255, 255, 0.02) 1px, transparent 1px);
      background-size: 36px 36px;
      mask-image: radial-gradient(circle at center, black 35%, transparent 85%);
      pointer-events: none;
    }}

    .viewport {{
      position: relative;
      z-index: 1;
      width: 100%;
      height: 100%;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }}

    .lock-card {{
      width: 100%;
      max-width: 430px;
      background: var(--bg-card);
      backdrop-filter: blur(24px);
      -webkit-backdrop-filter: blur(24px);
      border: 1px solid var(--border-subtle);
      border-radius: 20px;
      padding: 36px 32px 28px;
      box-shadow:
        0 25px 50px -12px rgba(0, 0, 0, 0.7),
        0 0 0 1px rgba(255, 255, 255, 0.04) inset;
      transition: transform 0.2s ease, border-color 0.2s ease;
    }}

    .lock-card.shake {{
      animation: cardShake 0.42s cubic-bezier(0.36, 0.07, 0.19, 0.97) both;
      border-color: rgba(239, 68, 68, 0.45);
    }}

    @keyframes cardShake {{
      10%, 90% {{ transform: translate3d(-2px, 0, 0); }}
      20%, 80% {{ transform: translate3d(4px, 0, 0); }}
      30%, 50%, 70% {{ transform: translate3d(-6px, 0, 0); }}
      40%, 60% {{ transform: translate3d(6px, 0, 0); }}
    }}

    .shield-header {{
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      margin-bottom: 24px;
    }}

    .icon-ring {{
      width: 64px;
      height: 64px;
      border-radius: 18px;
      background: linear-gradient(135deg, rgba(99, 102, 241, 0.2), rgba(79, 70, 229, 0.06));
      border: 1px solid rgba(99, 102, 241, 0.35);
      display: flex;
      align-items: center;
      justify-content: center;
      margin-bottom: 16px;
      box-shadow: 0 8px 24px var(--accent-glow);
      color: #818cf8;
    }}

    .title {{
      font-size: 1.38rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      color: var(--text-main);
      margin-bottom: 6px;
    }}

    .subtitle {{
      font-size: 0.875rem;
      color: var(--text-muted);
      line-height: 1.45;
    }}

    .badges-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      justify-content: center;
      margin-top: 14px;
    }}

    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 0.74rem;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.05);
      border: 1px solid rgba(255, 255, 255, 0.08);
      color: var(--text-muted);
    }}

    .badge.generating {{
      background: var(--success-bg);
      border-color: rgba(16, 185, 129, 0.3);
      color: #34d399;
    }}

    .pulse-dot {{
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: currentColor;
      animation: pulseAnim 1.6s infinite ease-in-out;
    }}

    @keyframes pulseAnim {{
      0%, 100% {{ opacity: 0.35; transform: scale(0.9); }}
      50% {{ opacity: 1; transform: scale(1.15); }}
    }}

    .form-group {{
      margin-top: 8px;
    }}

    .input-wrapper {{
      position: relative;
      display: flex;
      align-items: center;
    }}

    .pw-input {{
      width: 100%;
      padding: 13px 44px 13px 15px;
      font-size: 0.96rem;
      color: var(--text-main);
      background: rgba(9, 11, 16, 0.75);
      border: 1px solid var(--border-subtle);
      border-radius: 12px;
      outline: none;
      transition: border-color 0.18s ease, box-shadow 0.18s ease;
    }}

    .pw-input:focus {{
      border-color: var(--border-focus);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.18);
    }}

    .pw-input:disabled {{
      opacity: 0.5;
      cursor: not-allowed;
    }}

    .toggle-pw-btn {{
      position: absolute;
      right: 10px;
      background: none;
      border: none;
      color: var(--text-dim);
      cursor: pointer;
      padding: 6px;
      border-radius: 8px;
      display: flex;
      align-items: center;
      justify-content: center;
      transition: color 0.15s ease, background 0.15s ease;
    }}

    .toggle-pw-btn:hover {{
      color: var(--text-main);
      background: rgba(255, 255, 255, 0.06);
    }}

    .caps-warning {{
      display: none;
      align-items: center;
      gap: 6px;
      margin-top: 8px;
      font-size: 0.78rem;
      color: var(--warning);
    }}

    .caps-warning.visible {{
      display: flex;
    }}

    .status-box {{
      display: none;
      margin-top: 12px;
      padding: 10px 13px;
      border-radius: 10px;
      font-size: 0.83rem;
      line-height: 1.4;
      word-break: break-word;
    }}

    .status-box.error {{
      display: block;
      background: var(--danger-bg);
      border: 1px solid rgba(239, 68, 68, 0.35);
      color: #fca5a5;
    }}

    .status-box.lockout {{
      display: block;
      background: var(--warning-bg);
      border: 1px solid rgba(245, 158, 11, 0.35);
      color: #fcd34d;
    }}

    .status-box.success {{
      display: block;
      background: var(--success-bg);
      border: 1px solid rgba(16, 185, 129, 0.35);
      color: #6ee7b7;
    }}

    .unlock-btn {{
      width: 100%;
      margin-top: 16px;
      padding: 13px 18px;
      font-size: 0.95rem;
      font-weight: 600;
      color: #ffffff;
      background: linear-gradient(135deg, var(--accent-primary), var(--accent-hover));
      border: none;
      border-radius: 12px;
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      box-shadow: 0 6px 20px rgba(79, 70, 229, 0.32);
      transition: transform 0.12s ease, opacity 0.15s ease, box-shadow 0.15s ease;
    }}

    .unlock-btn:hover:not(:disabled) {{
      box-shadow: 0 8px 25px rgba(79, 70, 229, 0.45);
      transform: translateY(-1px);
    }}

    .unlock-btn:active:not(:disabled) {{
      transform: translateY(0);
    }}

    .unlock-btn:disabled {{
      opacity: 0.55;
      cursor: not-allowed;
      box-shadow: none;
    }}

    .footer-links {{
      margin-top: 22px;
      padding-top: 16px;
      border-top: 1px solid rgba(255, 255, 255, 0.06);
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 0.78rem;
      color: var(--text-dim);
    }}

    .help-link {{
      background: none;
      border: none;
      color: var(--text-muted);
      font-size: 0.78rem;
      cursor: pointer;
      text-decoration: underline;
      text-underline-offset: 3px;
    }}

    .help-link:hover {{
      color: var(--text-main);
    }}

    .help-drawer {{
      display: none;
      margin-top: 14px;
      padding: 13px;
      border-radius: 11px;
      background: rgba(0, 0, 0, 0.42);
      border: 1px solid rgba(255, 255, 255, 0.07);
      font-size: 0.78rem;
      color: var(--text-muted);
      line-height: 1.5;
      user-select: text;
    }}

    .help-drawer.open {{
      display: block;
    }}

    .help-drawer code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.74rem;
      color: #c7d2fe;
      background: rgba(99, 102, 241, 0.14);
      padding: 1px 5px;
      border-radius: 4px;
    }}
  </style>
</head>
<body>
  <div class="ambient-bg"></div>
  <div class="grid-overlay"></div>

  <main class="viewport">
    <section class="lock-card" id="lockCard" aria-labelledby="lockTitle">
      <div class="shield-header">
        <div class="icon-ring" aria-hidden="true">
          <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
            <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
          </svg>
        </div>
        <h1 class="title" id="lockTitle">ComfyUI VaultLock</h1>
        <p class="subtitle">This ComfyUI workspace is password-protected.<br/>Enter your password to unlock and restore your session.</p>

        <div class="badges-row">
          <span class="badge" title="AES-256-GCM Authenticated Encryption + Scrypt KDF">
            🛡️ AES-256-GCM Vault
          </span>
          <span class="badge" id="queueBadge" style="display: none;">
            <span class="pulse-dot"></span>
            <span id="queueBadgeText">Generating...</span>
          </span>
        </div>
      </div>

      <form id="unlockForm" class="form-group" autocomplete="off">
        <div class="input-wrapper">
          <input
            type="password"
            id="passwordInput"
            class="pw-input"
            placeholder="Enter VaultLock password..."
            autocomplete="current-password"
            autofocus
            required
          />
          <button type="button" class="toggle-pw-btn" id="togglePwBtn" title="Show / Hide Password" aria-label="Toggle password visibility">
            <svg id="eyeIcon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path>
              <circle cx="12" cy="12" r="3"></circle>
            </svg>
          </button>
        </div>

        <div class="caps-warning" id="capsWarning">
          <span>⚠️ Caps Lock is ON</span>
        </div>

        <div class="status-box" id="statusBox" role="alert"></div>

        <button type="submit" class="unlock-btn" id="unlockBtn">
          <span id="unlockBtnText">Unlock Workspace</span>
        </button>
      </form>

      <div class="footer-links">
        <span>Session Guard Active</span>
        <button type="button" class="help-link" id="helpToggleBtn">Emergency File Unlock?</button>
      </div>

      <div class="help-drawer" id="helpDrawer">
        <strong>Local Filesystem Recovery (No Restart Required):</strong><br/>
        If you have access to the host computer's files, you can unlock immediately:
        <ul style="margin: 6px 0 0 16px;">
          <li>Double-click <code>EMERGENCY_UNLOCK.bat</code> in <code>custom_nodes/ComfyUI-Lock/</code>, or</li>
          <li>Run <code>python unlock_cli.py --unlock</code>, or</li>
          <li>Delete <code>lock_state.json</code> (or create <code>UNLOCK_NOW</code>) inside <code>ComfyUI/user/default/ComfyUI-Lock/</code>.</li>
        </ul>
      </div>
    </section>
  </main>

  <script>
    (function() {{
      "use strict";
      try {{ console.clear(); }} catch (_) {{}}

      const CSRF_TOKEN = {csrf_token!r};
      const form = document.getElementById("unlockForm");
      const pwInput = document.getElementById("passwordInput");
      const togglePwBtn = document.getElementById("togglePwBtn");
      const unlockBtn = document.getElementById("unlockBtn");
      const unlockBtnText = document.getElementById("unlockBtnText");
      const statusBox = document.getElementById("statusBox");
      const lockCard = document.getElementById("lockCard");
      const capsWarning = document.getElementById("capsWarning");
      const queueBadge = document.getElementById("queueBadge");
      const queueBadgeText = document.getElementById("queueBadgeText");
      const helpToggleBtn = document.getElementById("helpToggleBtn");
      const helpDrawer = document.getElementById("helpDrawer");

      let lockoutEndTime = 0;
      let lockoutTimerId = null;
      let isSubmitting = false;

      const bc = (typeof BroadcastChannel !== "undefined")
        ? new BroadcastChannel("comfy_lock_channel")
        : null;

      if (bc) {{
        bc.onmessage = (ev) => {{
          if (ev && ev.data && ev.data.type === "UNLOCKED") {{
            if (ev.data.restored_storage) {{
              restoreBrowserStorage(ev.data.restored_storage);
            }}
            window.location.replace("/");
          }}
        }};
      }}

      helpToggleBtn.addEventListener("click", () => {{
        helpDrawer.classList.toggle("open");
      }});

      togglePwBtn.addEventListener("click", () => {{
        const isPw = pwInput.type === "password";
        pwInput.type = isPw ? "text" : "password";
        pwInput.focus();
      }});

      function checkCaps(e) {{
        if (e.getModifierState && e.getModifierState("CapsLock")) {{
          capsWarning.classList.add("visible");
        }} else {{
          capsWarning.classList.remove("visible");
        }}
      }}
      pwInput.addEventListener("keydown", checkCaps);
      pwInput.addEventListener("keyup", checkCaps);

      function showStatus(msg, kind) {{
        statusBox.className = "status-box " + kind;
        statusBox.textContent = msg;
      }}

      function clearStatus() {{
        statusBox.className = "status-box";
        statusBox.textContent = "";
      }}

      function triggerShake() {{
        lockCard.classList.remove("shake");
        void lockCard.offsetWidth;
        lockCard.classList.add("shake");
      }}

      function startLockoutCountdown(seconds) {{
        if (seconds <= 0) return;
        lockoutEndTime = Date.now() + seconds * 1000;
        if (lockoutTimerId) clearInterval(lockoutTimerId);

        function tick() {{
          const rem = Math.ceil((lockoutEndTime - Date.now()) / 1000);
          if (rem <= 0) {{
            clearInterval(lockoutTimerId);
            lockoutTimerId = null;
            pwInput.disabled = false;
            unlockBtn.disabled = false;
            unlockBtnText.textContent = "Unlock Workspace";
            clearStatus();
            pwInput.focus();
          }} else {{
            pwInput.disabled = true;
            unlockBtn.disabled = true;
            unlockBtnText.textContent = "Locked Out (" + rem + "s)";
            showStatus("Rate limit active due to failed attempts. Please wait " + rem + "s.", "lockout");
          }}
        }}
        tick();
        lockoutTimerId = setInterval(tick, 350);
      }}

      function restoreBrowserStorage(vaultData) {{
        if (!vaultData || typeof vaultData !== "object") return;
        try {{
          if (vaultData.local && typeof vaultData.local === "object") {{
            for (const [k, v] of Object.entries(vaultData.local)) {{
              if (typeof v === "string") localStorage.setItem(k, v);
            }}
          }}
          if (vaultData.session && typeof vaultData.session === "object") {{
            for (const [k, v] of Object.entries(vaultData.session)) {{
              if (typeof v === "string") sessionStorage.setItem(k, v);
            }}
          }}
        }} catch (_) {{}}
      }}

      async function pollStatus() {{
        try {{
          const res = await fetch("/comfy-lock/status", {{
            method: "GET",
            headers: {{ "Accept": "application/json" }},
            cache: "no-store"
          }});
          if (!res.ok) return;
          const data = await res.json();

          if (data.is_locked === false) {{
            if (data.restored_storage) {{
              restoreBrowserStorage(data.restored_storage);
            }}
            if (bc) bc.postMessage({{ type: "UNLOCKED", restored_storage: data.restored_storage || null }});
            window.location.replace("/");
            return;
          }}

          if (data.lockout_remaining && data.lockout_remaining > 0 && !lockoutTimerId) {{
            startLockoutCountdown(data.lockout_remaining);
          }}

          if (typeof data.queue_remaining === "number") {{
            if (data.queue_remaining > 0) {{
              queueBadge.style.display = "inline-flex";
              queueBadge.className = "badge generating";
              queueBadgeText.textContent = "Generating (" + data.queue_remaining + " in queue)";
            }} else {{
              queueBadge.style.display = "inline-flex";
              queueBadge.className = "badge";
              queueBadgeText.textContent = "Server Ready • Queue Idle";
            }}
          }} else {{
            queueBadge.style.display = "none";
          }}
        }} catch (_) {{}}
      }}

      form.addEventListener("submit", async (e) => {{
        e.preventDefault();
        if (isSubmitting || (lockoutEndTime > Date.now())) return;
        const password = pwInput.value;
        if (!password) return;

        isSubmitting = true;
        unlockBtn.disabled = true;
        unlockBtnText.textContent = "Verifying AES-256 Vault...";
        clearStatus();

        try {{
          const res = await fetch("/comfy-lock/unlock", {{
            method: "POST",
            headers: {{
              "Content-Type": "application/json",
              "Accept": "application/json",
              "X-ComfyLock-CSRF-Token": CSRF_TOKEN
            }},
            body: JSON.stringify({{ password }}),
            cache: "no-store"
          }});
          const payload = await res.json().catch(() => ({{}}));

          if (res.ok && payload.unlocked) {{
            if (payload.restored_storage) {{
              restoreBrowserStorage(payload.restored_storage);
            }}
            showStatus("Vault unlocked! Restoring ComfyUI workspace...", "success");
            if (bc) {{
              bc.postMessage({{
                type: "UNLOCKED",
                epoch: payload.lock_epoch,
                restored_storage: payload.restored_storage || null
              }});
            }}
            setTimeout(() => {{
              window.location.replace("/");
            }}, 120);
            return;
          }}

          pwInput.value = "";
          triggerShake();
          if (payload.lockout_remaining && payload.lockout_remaining > 0) {{
            startLockoutCountdown(payload.lockout_remaining);
          }} else {{
            showStatus(payload.error || "Invalid password. Access denied.", "error");
            unlockBtn.disabled = false;
            unlockBtnText.textContent = "Unlock Workspace";
            pwInput.focus();
          }}
        }} catch (err) {{
          showStatus("Network error communicating with ComfyUI server.", "error");
          unlockBtn.disabled = false;
          unlockBtnText.textContent = "Unlock Workspace";
        }} finally {{
          isSubmitting = false;
        }}
      }});

      pollStatus();
      setInterval(pollStatus, 2500);
    }})();
  </script>
</body>
</html>
"""
