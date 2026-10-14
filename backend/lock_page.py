"""
Self-contained HTML/CSS/JS Lock Screen for ComfyUI-Lock.
Served when unauthenticated users navigate to ComfyUI while locked.
"""


def render_lock_page_html(csrf_token: str) -> str:
    """Render the standalone Lock Screen HTML."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>ComfyUI — Screen Locked</title>
  <style>
    :root {{
      --bg: #0d0f17;
      --card-bg: rgba(22, 27, 38, 0.88);
      --border: rgba(255, 255, 255, 0.1);
      --primary: #4f46e5;
      --primary-hover: #4338ca;
      --text: #f3f4f6;
      --muted: #9ca3af;
      --danger: #ef4444;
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
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
      overflow: hidden;
      display: flex;
      align-items: center;
      justify-content: center;
    }}

    .ambient {{
      position: fixed;
      inset: 0;
      background:
        radial-gradient(circle at 20% 30%, rgba(79, 70, 229, 0.12) 0%, transparent 50%),
        radial-gradient(circle at 80% 70%, rgba(16, 185, 129, 0.08) 0%, transparent 50%),
        #0d0f17;
      z-index: 0;
    }}

    .card {{
      position: relative;
      z-index: 1;
      width: 100%;
      max-width: 420px;
      padding: 36px 32px;
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 16px;
      box-shadow: 0 20px 40px rgba(0, 0, 0, 0.5);
      backdrop-filter: blur(12px);
      text-align: center;
    }}

    .icon {{
      font-size: 44px;
      margin-bottom: 16px;
      display: inline-block;
    }}

    h1 {{
      font-size: 22px;
      font-weight: 600;
      margin-bottom: 8px;
      color: var(--text);
    }}

    p.subtitle {{
      font-size: 14px;
      color: var(--muted);
      margin-bottom: 24px;
    }}

    .form-group {{
      margin-bottom: 18px;
      text-align: left;
    }}

    label {{
      display: block;
      font-size: 13px;
      font-weight: 500;
      color: var(--muted);
      margin-bottom: 6px;
    }}

    input[type="password"] {{
      width: 100%;
      padding: 12px 14px;
      background: rgba(0, 0, 0, 0.35);
      border: 1px solid var(--border);
      border-radius: 8px;
      color: var(--text);
      font-size: 15px;
      outline: none;
      transition: border-color 0.2s;
    }}

    input[type="password"]:focus {{
      border-color: var(--primary);
    }}

    button.btn-submit {{
      width: 100%;
      padding: 12px 16px;
      background: var(--primary);
      color: white;
      border: none;
      border-radius: 8px;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.2s;
    }}

    button.btn-submit:hover:not(:disabled) {{
      background: var(--primary-hover);
    }}

    button.btn-submit:disabled {{
      opacity: 0.6;
      cursor: not-allowed;
    }}

    .status {{
      margin-top: 16px;
      font-size: 13px;
      min-height: 20px;
    }}

    .status.error {{
      color: var(--danger);
    }}

    .status.success {{
      color: var(--success);
    }}

    .status.lockout {{
      color: #f59e0b;
    }}

    .recovery-hint {{
      margin-top: 24px;
      padding-top: 16px;
      border-top: 1px solid rgba(255, 255, 255, 0.06);
      font-size: 12px;
      color: var(--muted);
      line-height: 1.5;
    }}
  </style>
</head>
<body>
  <div class="ambient"></div>
  <div class="card" id="lockCard">
    <div class="icon">🔒</div>
    <h1>ComfyUI Screen Locked</h1>
    <p class="subtitle">Enter your password to unlock the workspace</p>

    <form id="unlockForm" autocomplete="off">
      <div class="form-group">
        <label for="password">Password</label>
        <input type="password" id="password" autofocus required placeholder="Enter password..." />
      </div>
      <button type="submit" id="unlockBtn" class="btn-submit">Unlock Workspace</button>
      <div class="status" id="statusBox"></div>
    </form>

    <div class="recovery-hint">
      <strong>Forgot your password?</strong><br/>
      Run <code>EMERGENCY_UNLOCK.bat</code> in <code>custom_nodes/ComfyUI-Lock/</code> or create an empty file named <code>UNLOCK_NOW</code> in <code>user/default/ComfyUI-Lock/</code>.
    </div>
  </div>

  <script>
    (function () {{
      const CSRF_TOKEN = "{csrf_token}";
      const form = document.getElementById("unlockForm");
      const pwInput = document.getElementById("password");
      const unlockBtn = document.getElementById("unlockBtn");
      const statusBox = document.getElementById("statusBox");

      let lockoutTimer = null;

      function setStatus(msg, type) {{
        statusBox.textContent = msg;
        statusBox.className = "status " + (type || "");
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
            setStatus("", "");
            pwInput.focus();
          }} else {{
            pwInput.disabled = true;
            unlockBtn.disabled = true;
            unlockBtn.textContent = "Locked Out (" + rem + "s)";
            setStatus("Too many attempts. Wait " + rem + "s.", "lockout");
          }}
        }}
        update();
        lockoutTimer = setInterval(update, 500);
      }}

      form.addEventListener("submit", async (e) => {{
        e.preventDefault();
        const password = pwInput.value;
        if (!password) return;

        unlockBtn.disabled = true;
        unlockBtn.textContent = "Verifying...";
        setStatus("", "");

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
            setStatus("Unlocked! Redirecting...", "success");
            setTimeout(() => {{
              window.location.replace("/");
            }}, 200);
            return;
          }}

          pwInput.value = "";
          if (data.lockout_remaining && data.lockout_remaining > 0) {{
            startLockout(data.lockout_remaining);
          }} else {{
            setStatus(data.error || "Invalid password.", "error");
            unlockBtn.disabled = false;
            unlockBtn.textContent = "Unlock Workspace";
            pwInput.focus();
          }}
        }} catch (err) {{
          setStatus("Connection error.", "error");
          unlockBtn.disabled = false;
          unlockBtn.textContent = "Unlock Workspace";
        }}
      }});
    }})();
  </script>
</body>
</html>
"""
