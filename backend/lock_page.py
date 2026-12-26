"""
Dark glassmorphic HTML pages for ComfyUI-Lock:
1. Lock / Remote Authentication page (served on /comfy-lock and locked navigations)
2. Remote Access Blocked (403) page (served to blocked non-local HTML navigations)
"""

import html
import json


def _js_safe_json(value: str) -> str:
    """Serialize a string safely for embedding inside an inline HTML <script> block."""
    return (
        json.dumps(str(value or ""))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def render_lock_page_html(
    csrf_token: str,
    queue_remaining: int = 0,
    is_generating: bool = False,
    *,
    remote_auth_mode: bool = False,
    show_recovery_hint: bool = True,
) -> str:
    """Render the standalone glassmorphic Lock / Remote Auth screen HTML with XSS escaping."""
    safe_queue = max(0, int(queue_remaining))
    badge_display = "inline-flex" if is_generating or safe_queue > 0 else "none"
    badge_text = html.escape(
        f"Generating ({safe_queue} in queue)" if safe_queue > 0 else "Rendering active"
    )

    if remote_auth_mode:
        page_title = "ComfyUI Remote Access Restricted"
        heading_text = "Remote Access Restricted"
        subtitle_text = "Enter the ComfyUI-Lock password to authorize this device"
        button_text = "Verify & Continue"
    else:
        page_title = "ComfyUI Screen Locked"
        heading_text = "ComfyUI Screen Locked"
        subtitle_text = "Workflow running in background &bull; Enter password to resume"
        button_text = "Unlock Workspace"

    safe_title = html.escape(page_title)
    safe_heading = html.escape(heading_text)
    safe_button = html.escape(button_text)
    csrf_js = _js_safe_json(csrf_token)
    remote_mode_js = "true" if remote_auth_mode else "false"
    button_js = _js_safe_json(button_text)

    recovery_html = ""
    if show_recovery_hint:
        recovery_html = (
            '<div class="recovery-footer">'
            "<strong>Lost password?</strong><br/>"
            "Run <code>EMERGENCY_UNLOCK.bat</code> in <code>custom_nodes/ComfyUI-Lock/</code> "
            "or create an empty file named <code>UNLOCK_NOW</code> in <code>user/default/ComfyUI-Lock/</code>."
            "</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>{safe_title}</title>
  <style>
    :root {{
      --bg-deep: #090b10;
      --bg-card: rgba(18, 22, 32, 0.88);
      --border-subtle: rgba(255, 255, 255, 0.08);
      --border-focus: rgba(99, 102, 241, 0.65);
      --accent-primary: #6366f1;
      --accent-hover: #4f46e5;
      --accent-glow: rgba(99, 102, 241, 0.28);
      --text-main: #f3f4f6;
      --text-muted: #9ca3af;
      --danger: #ef4444;
      --success: #10b981;
    }}

    * {{ box-sizing: border-box; margin: 0; padding: 0; }}

    html, body {{
      width: 100%;
      min-height: 100%;
      background-color: var(--bg-deep);
      color: var(--text-main);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      user-select: none;
      -webkit-font-smoothing: antialiased;
    }}

    .ambient-bg {{
      position: fixed;
      inset: 0;
      z-index: 0;
      background:
        radial-gradient(circle at 15% 20%, rgba(99, 102, 241, 0.12) 0%, transparent 45%),
        radial-gradient(circle at 85% 80%, rgba(16, 185, 129, 0.07) 0%, transparent 45%),
        #090b10;
    }}

    .grid-overlay {{
      position: fixed;
      inset: 0;
      z-index: 0;
      background-image:
        linear-gradient(rgba(255, 255, 255, 0.02) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255, 255, 255, 0.02) 1px, transparent 1px);
      background-size: 36px 36px;
      pointer-events: none;
    }}

    .lock-card {{
      position: relative;
      z-index: 1;
      width: 100%;
      max-width: 420px;
      padding: 40px 34px;
      background: var(--bg-card);
      border: 1px solid var(--border-subtle);
      border-radius: 20px;
      box-shadow:
        0 25px 50px -12px rgba(0, 0, 0, 0.75),
        inset 0 1px 0 rgba(255, 255, 255, 0.1);
      backdrop-filter: blur(24px);
      -webkit-backdrop-filter: blur(24px);
      text-align: center;
    }}

    @keyframes cardShake {{
      0%, 100% {{ transform: translateX(0); }}
      20% {{ transform: translateX(-9px); }}
      40% {{ transform: translateX(9px); }}
      60% {{ transform: translateX(-6px); }}
      80% {{ transform: translateX(6px); }}
    }}
    .shake {{ animation: cardShake 0.4s ease; }}

    .icon-ring {{
      width: 64px;
      height: 64px;
      margin: 0 auto 20px;
      border-radius: 18px;
      background: linear-gradient(135deg, rgba(99, 102, 241, 0.18), rgba(79, 70, 229, 0.06));
      border: 1px solid rgba(99, 102, 241, 0.4);
      box-shadow: 0 0 20px var(--accent-glow);
      display: flex;
      align-items: center;
      justify-content: center;
      color: #818cf8;
    }}

    h1 {{
      font-size: 21px;
      font-weight: 600;
      color: var(--text-main);
      margin-bottom: 6px;
      letter-spacing: -0.01em;
    }}

    p.subtitle {{
      font-size: 13px;
      color: var(--text-muted);
      line-height: 1.45;
      margin-bottom: 24px;
    }}

    .status-badge {{
      display: {badge_display};
      align-items: center;
      gap: 6px;
      padding: 4px 12px;
      border-radius: 9999px;
      font-size: 12px;
      font-weight: 500;
      background: rgba(99, 102, 241, 0.15);
      border: 1px solid rgba(99, 102, 241, 0.3);
      color: #c7d2fe;
      margin-bottom: 20px;
    }}
    .pulse-dot {{
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #818cf8;
      box-shadow: 0 0 8px #818cf8;
      animation: pulse 1.8s infinite;
    }}
    @keyframes pulse {{
      0%, 100% {{ opacity: 1; transform: scale(1); }}
      50% {{ opacity: 0.4; transform: scale(0.85); }}
    }}

    .form-group {{ margin-bottom: 18px; text-align: left; }}

    input[type="password"], input[type="text"] {{
      width: 100%;
      padding: 12px 16px;
      background: rgba(255, 255, 255, 0.04);
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-radius: 10px;
      color: var(--text-main);
      font-size: 14px;
      outline: none;
      transition: border-color 0.2s, box-shadow 0.2s;
    }}

    input[type="password"]:focus, input[type="text"]:focus {{
      border-color: var(--border-focus);
      box-shadow: 0 0 0 3px var(--accent-glow);
    }}

    .btn-submit {{
      width: 100%;
      padding: 12px 18px;
      background: linear-gradient(135deg, var(--accent-primary), var(--accent-hover));
      color: white;
      border: none;
      border-radius: 10px;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      box-shadow: 0 4px 14px rgba(99, 102, 241, 0.35);
      transition: transform 0.15s, box-shadow 0.15s, opacity 0.15s;
    }}

    .btn-submit:hover:not(:disabled) {{
      box-shadow: 0 6px 20px rgba(99, 102, 241, 0.5);
      transform: translateY(-1px);
    }}

    .btn-submit:active:not(:disabled) {{ transform: translateY(0); }}
    .btn-submit:disabled {{ opacity: 0.6; cursor: not-allowed; }}

    .feedback-msg {{
      margin-top: 14px;
      font-size: 12.5px;
      min-height: 18px;
      color: var(--danger);
    }}
    .feedback-msg.success {{ color: var(--success); }}
    .feedback-msg.lockout {{ color: #fbbf24; }}

    .recovery-footer {{
      margin-top: 24px;
      padding-top: 18px;
      border-top: 1px solid rgba(255, 255, 255, 0.06);
      font-size: 11.5px;
      color: #6b7280;
      line-height: 1.5;
    }}
    .recovery-footer code {{
      background: rgba(255, 255, 255, 0.06);
      padding: 2px 5px;
      border-radius: 4px;
      color: #9ca3af;
      font-family: monospace;
    }}

    @media (max-width: 480px) {{
      .lock-card {{ padding: 30px 22px; }}
    }}
  </style>
</head>
<body>
  <div class="ambient-bg"></div>
  <div class="grid-overlay"></div>

  <div class="lock-card" id="lockCard">
    <div class="icon-ring" aria-hidden="true">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
        <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
      </svg>
    </div>
    <h1>{safe_heading}</h1>
    <p class="subtitle">{subtitle_text}</p>

    <div class="status-badge" id="queueBadge">
      <div class="pulse-dot"></div>
      <span id="queueBadgeText">{badge_text}</span>
    </div>

    <form id="unlockForm" autocomplete="on">
      <div class="form-group">
        <input type="password" id="password" name="password" autocomplete="current-password" autofocus required placeholder="Enter password..." aria-label="Password" />
      </div>
      <button type="submit" id="unlockBtn" class="btn-submit">{safe_button}</button>
      <div class="feedback-msg" id="feedbackMsg" role="alert"></div>
    </form>

    {recovery_html}
  </div>

  <script>
    (function () {{
      const CSRF_TOKEN = {csrf_js};
      const REMOTE_AUTH_MODE = {remote_mode_js};
      const DEFAULT_BTN_TEXT = {button_js};
      const card = document.getElementById("lockCard");
      const form = document.getElementById("unlockForm");
      const pwInput = document.getElementById("password");
      const unlockBtn = document.getElementById("unlockBtn");
      const feedback = document.getElementById("feedbackMsg");
      const queueBadge = document.getElementById("queueBadge");
      const queueBadgeText = document.getElementById("queueBadgeText");

      let lockoutTimer = null;

      function triggerShake() {{
        card.classList.remove("shake");
        void card.offsetWidth;
        card.classList.add("shake");
      }}

      function setFeedback(msg, type) {{
        feedback.textContent = msg;
        feedback.className = "feedback-msg " + (type || "");
      }}

      function startLockout(seconds) {{
        if (seconds <= 0) return;
        const endTime = Date.now() + seconds * 1000;
        if (lockoutTimer) clearInterval(lockoutTimer);

        function update() {{
          const rem = Math.ceil((endTime - Date.now()) / 1000);
          if (rem <= 0) {{
            clearInterval(lockoutTimer);
            lockoutTimer = null;
            pwInput.disabled = false;
            unlockBtn.disabled = false;
            unlockBtn.textContent = DEFAULT_BTN_TEXT;
            setFeedback("", "");
            pwInput.focus();
          }} else {{
            pwInput.disabled = true;
            unlockBtn.disabled = true;
            unlockBtn.textContent = "Locked Out (" + rem + "s)";
            setFeedback("Rate limited due to failed attempts. Wait " + rem + "s.", "lockout");
          }}
        }}
        update();
        lockoutTimer = setInterval(update, 500);
      }}

      function updateQueueBadge(data) {{
        const running = Number(data.queue_running || 0);
        const pending = Number(data.queue_pending || 0);
        const total = Number(data.queue_remaining != null ? data.queue_remaining : (running + pending));
        if (total > 0) {{
          queueBadge.style.display = "inline-flex";
          if (running > 0 && pending > 0) {{
            queueBadgeText.textContent = "Generating (" + running + " running, " + pending + " queued)";
          }} else {{
            queueBadgeText.textContent = "Generating (" + total + " in queue)";
          }}
        }} else {{
          queueBadge.style.display = "none";
        }}
      }}

      async function pollStatus() {{
        try {{
          const res = await fetch("/comfy-lock/status", {{ cache: "no-store" }});
          if (!res.ok) return;
          const data = await res.json();

          const isLocked = data.locked === true || data.is_locked === true;
          const needsRemote = REMOTE_AUTH_MODE || data.remote_auth_required === true;
          if (data.authenticated === true || (!isLocked && !needsRemote)) {{
            window.location.replace("/");
            return;
          }}

          if (data.lockout_remaining && data.lockout_remaining > 0 && !lockoutTimer) {{
            startLockout(data.lockout_remaining);
          }}

          updateQueueBadge(data);
        }} catch (_) {{}}
      }}

      form.addEventListener("submit", async (e) => {{
        e.preventDefault();
        const password = pwInput.value;
        if (!password) return;

        unlockBtn.disabled = true;
        unlockBtn.textContent = "Verifying...";
        setFeedback("", "");

        try {{
          const res = await fetch("/comfy-lock/unlock", {{
            method: "POST",
            headers: {{
              "Content-Type": "application/json",
              "Accept": "application/json",
              "X-ComfyLock-CSRF-Token": CSRF_TOKEN
            }},
            body: JSON.stringify({{ password }})
          }});

          const data = await res.json().catch(() => ({{}}));
          if (res.ok && (data.authenticated || data.unlocked || data.status === "unlocked")) {{
            setFeedback("Authorized! Resuming workspace...", "success");
            setTimeout(() => {{
              window.location.replace("/");
            }}, 150);
            return;
          }}

          pwInput.value = "";
          triggerShake();
          if (data.lockout_remaining && data.lockout_remaining > 0) {{
            startLockout(data.lockout_remaining);
          }} else {{
            setFeedback(data.error || "Incorrect password.", "error");
            unlockBtn.disabled = false;
            unlockBtn.textContent = DEFAULT_BTN_TEXT;
            pwInput.focus();
          }}
        }} catch (_) {{
          setFeedback("Connection error.", "error");
          unlockBtn.disabled = false;
          unlockBtn.textContent = DEFAULT_BTN_TEXT;
        }}
      }});

      setInterval(pollStatus, 2500);
    }})();
  </script>
</body>
</html>
"""


def render_remote_blocked_html(client_ip: str = "", reason: str = "blocked") -> str:
    """Render a clean 403 Forbidden HTML page for blocked remote devices."""
    safe_ip = html.escape(str(client_ip or "unknown"))
    reason_labels = {
        "block_non_local": "Only local connections (localhost) are currently allowed.",
        "not_whitelisted": "Your IP address is not in the ComfyUI-Lock whitelist.",
        "blacklisted": "Your IP address has been blocked by the ComfyUI-Lock blacklist.",
        "invalid_client_ip": "Your client IP address could not be verified.",
    }
    safe_detail = html.escape(reason_labels.get(reason, "Remote access to this ComfyUI instance is restricted."))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>403 &mdash; Access Restricted</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    html, body {{
      width: 100%;
      min-height: 100%;
      background: #090b10;
      color: #f3f4f6;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }}
    .card {{
      width: 100%;
      max-width: 440px;
      padding: 40px 32px;
      background: rgba(18, 22, 32, 0.9);
      border: 1px solid rgba(239, 68, 68, 0.25);
      border-radius: 20px;
      box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.75);
      text-align: center;
    }}
    .badge {{
      display: inline-block;
      padding: 4px 12px;
      border-radius: 9999px;
      background: rgba(239, 68, 68, 0.14);
      border: 1px solid rgba(239, 68, 68, 0.35);
      color: #fca5a5;
      font-size: 12px;
      font-weight: 600;
      margin-bottom: 18px;
    }}
    h1 {{ font-size: 22px; font-weight: 600; margin-bottom: 10px; }}
    p {{ font-size: 14px; color: #9ca3af; line-height: 1.5; margin-bottom: 16px; }}
    code {{
      background: rgba(255, 255, 255, 0.07);
      padding: 2px 7px;
      border-radius: 5px;
      color: #e5e7eb;
      font-family: monospace;
      font-size: 12.5px;
    }}
    .hint {{
      margin-top: 20px;
      padding-top: 16px;
      border-top: 1px solid rgba(255, 255, 255, 0.06);
      font-size: 12px;
      color: #6b7280;
    }}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">403 Forbidden</div>
    <h1>Remote Access Blocked</h1>
    <p>{safe_detail}</p>
    <p>Client IP: <code>{safe_ip}</code></p>
    <div class="hint">
      To manage remote/LAN access rules, open ComfyUI from <code>localhost</code>
      or run <code>python unlock_cli.py --reset-network-policy</code> on the host.
    </div>
  </div>
</body>
</html>
"""
