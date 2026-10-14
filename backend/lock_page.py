"""
Luxury Dark Glassmorphic Lock Screen for ComfyUI-Lock.
Served on /comfy-lock when locked, and for top-level document requests when unauthenticated.
"""


def render_lock_page_html(csrf_token: str, queue_remaining: int = 0, is_generating: bool = False) -> str:
    """Render the standalone glassmorphic Lock Screen HTML."""
    badge_display = "inline-flex" if is_generating or queue_remaining > 0 else "none"
    badge_text = f"Generating ({queue_remaining} in queue)" if queue_remaining > 0 else "Rendering active"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>ComfyUI Screen Locked</title>
  <style>
    :root {{
      --bg-deep: #090b10;
      --bg-card: rgba(18, 22, 32, 0.85);
      --border-subtle: rgba(255, 255, 255, 0.08);
      --border-focus: rgba(99, 102, 241, 0.65);
      --accent-primary: #6366f1;
      --accent-hover: #4f46e5;
      --accent-glow: rgba(99, 102, 241, 0.28);
      --text-main: #f3f4f6;
      --text-muted: #9ca3af;
      --danger: #ef4444;
      --danger-bg: rgba(239, 68, 68, 0.12);
      --success: #10b981;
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
      display: flex;
      align-items: center;
      justify-content: center;
      user-select: none;
      -webkit-font-smoothing: antialiased;
    }}

    /* Ambient background with grid pattern */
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

    /* Frosted Card */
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
      transition: transform 0.2s ease;
    }}

    /* Shake Animation on Wrong Password */
    @keyframes cardShake {{
      0%, 100% {{ transform: translateX(0); }}
      20% {{ transform: translateX(-9px); }}
      40% {{ transform: translateX(9px); }}
      60% {{ transform: translateX(-6px); }}
      80% {{ transform: translateX(6px); }}
    }}
    .shake {{
      animation: cardShake 0.4s ease;
    }}

    /* Icon Ring */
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
      font-size: 28px;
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

    /* Badge */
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

    /* Form & Input */
    .form-group {{
      margin-bottom: 18px;
      text-align: left;
    }}

    .input-wrapper {{
      position: relative;
      display: flex;
      align-items: center;
    }}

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

    .btn-submit:active:not(:disabled) {{
      transform: translateY(0);
    }}

    .btn-submit:disabled {{
      opacity: 0.6;
      cursor: not-allowed;
    }}

    /* Feedback message */
    .feedback-msg {{
      margin-top: 14px;
      font-size: 12.5px;
      min-height: 18px;
      color: var(--danger);
    }}

    .feedback-msg.success {{
      color: var(--success);
    }}

    .feedback-msg.lockout {{
      color: #fbbf24;
    }}

    /* Recovery Hint */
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
  </style>
</head>
<body>
  <div class="ambient-bg"></div>
  <div class="grid-overlay"></div>

  <div class="lock-card" id="lockCard">
    <div class="icon-ring">🔒</div>
    <h1>ComfyUI Screen Locked</h1>
    <p class="subtitle">Workflow running in background • Enter password to resume</p>

    <div class="status-badge" id="queueBadge">
      <div class="pulse-dot"></div>
      <span id="queueBadgeText">{badge_text}</span>
    </div>

    <form id="unlockForm" autocomplete="off">
      <div class="form-group">
        <div class="input-wrapper">
          <input type="password" id="password" autofocus required placeholder="Enter password..." />
        </div>
      </div>
      <button type="submit" id="unlockBtn" class="btn-submit">Unlock Workspace</button>
      <div class="feedback-msg" id="feedbackMsg"></div>
    </form>

    <div class="recovery-footer">
      <strong>Lost password?</strong><br/>
      Run <code>EMERGENCY_UNLOCK.bat</code> in <code>custom_nodes/ComfyUI-Lock/</code> or create an empty file named <code>UNLOCK_NOW</code> in <code>user/default/ComfyUI-Lock/</code>.
    </div>
  </div>

  <script>
    (function () {{
      const CSRF_TOKEN = "{csrf_token}";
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
            unlockBtn.textContent = "Unlock Workspace";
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

      async function pollStatus() {{
        try {{
          const res = await fetch("/comfy-lock/status", {{ cache: "no-store" }});
          if (!res.ok) return;
          const data = await res.json();

          // If unlocked or already authenticated, navigate back to main ComfyUI canvas!
          if (data.is_locked === false || data.authenticated === true) {{
            window.location.replace("/");
            return;
          }}

          if (data.lockout_remaining && data.lockout_remaining > 0 && !lockoutTimer) {{
            startLockout(data.lockout_remaining);
          }}

          if (data.queue_remaining && data.queue_remaining > 0) {{
            queueBadge.style.display = "inline-flex";
            queueBadgeText.textContent = "Generating (" + data.queue_remaining + " in queue)";
          }} else {{
            queueBadge.style.display = "none";
          }}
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
          if (res.ok && data.unlocked) {{
            setFeedback("Unlocked! Resuming workspace...", "success");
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
            unlockBtn.textContent = "Unlock Workspace";
            pwInput.focus();
          }}
        }} catch (err) {{
          setFeedback("Connection error.", "error");
          unlockBtn.disabled = false;
          unlockBtn.textContent = "Unlock Workspace";
        }}
      }});

      setInterval(pollStatus, 2500);
    }})();
  </script>
</body>
</html>
"""
