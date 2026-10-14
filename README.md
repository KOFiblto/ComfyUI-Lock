# 🔒 ComfyUI-Lock

**ComfyUI-Lock** is a screen and server API lock extension for ComfyUI. It protects your ComfyUI workspace with a password-protected lock overlay and session-authenticated API gatekeeper so you can safely leave your browser open—or hand your device to someone else—while ComfyUI continues running and generating in the background.

---

## ✨ Features

- **Non-Destructive Screen Lock Veil**:
  Covers the workspace with a full-screen lock veil that blocks canvas interaction, hides graph details, and captures keyboard hotkeys. **Never deletes `localStorage` or `sessionStorage`**—your workflows, unsaved nodes, and settings are always completely safe.
- **Real Session Cookie Authentication**:
  When locked, all ComfyUI API routes (`/api/*`, `/prompt`, `/history`, `/view`, etc.) require a valid, signed `HttpOnly` session cookie (`comfy_lock_session`). Unlocking in one browser authenticates that browser session, while unauthenticated visitors or other devices on LAN remain locked out.
- **Seamless Background Generations & WebSockets**:
  Does not break or terminate WebSockets. Background GPU prompt executions continue running smoothly without broken reconnect loops.
- **LAN & Reverse Proxy Ready**:
  Works cleanly whether accessing ComfyUI on `localhost`, across local WiFi (`192.168.x.x`), or behind a reverse proxy (Nginx, Caddy, Cloudflare Tunnel).
- **Restart Persistence Modes**:
  - `persist` *(Default)*: Remembers whether ComfyUI was locked or unlocked across server restarts.
  - `always_locked`: Boots into locked mode every time the server starts.
  - `always_unlocked`: Boots unlocked every time the server starts.
- **Inactivity Auto-Lock**:
  Automatically locks your screen after an idle period (e.g. 5, 15, 30, or 60 minutes).
- **Instant Filesystem Emergency Recovery (No Restart Needed)**:
  If you forget your password, you can unlock or reset it directly from the host filesystem in seconds without restarting ComfyUI.

---

## 🚀 How to Use

1. **Set a Password**:
   Click **`🔒 Setup Lock`** (or **`⚙️`**) in the top menu bar to set your password.
2. **Lock Your Screen**:
   Click **`🔒 Lock`** in the top bar or press **`Ctrl+Shift+L`**.
3. **Unlock**:
   Type your password in the lock veil and press **Unlock**.

---

## 🛟 Emergency Recovery (If Password is Lost)

If you lose your password and have access to the computer running ComfyUI, you can unlock or reset it **live without restarting ComfyUI**:

### Option 1: Quick Unlock (Keeps Password)
- **Windows**: Double-click `EMERGENCY_UNLOCK.bat` in `custom_nodes/ComfyUI-Lock/`.
- **Linux / macOS**: Run `./emergency_unlock.sh` or `python unlock_cli.py --unlock`.
- **Direct File**: Create an empty file named `UNLOCK_NOW` in `ComfyUI/user/default/ComfyUI-Lock/`.

### Option 2: Reset Password (Wipes Password & Unlocks)
- **Windows**: Double-click `EMERGENCY_RESET_PASSWORD.bat` in `custom_nodes/ComfyUI-Lock/`.
- **Linux / macOS**: Run `./emergency_unlock.sh --reset-password` or `python unlock_cli.py --reset-password`.
- **Direct File**: Delete `lock_vault.json` in `ComfyUI/user/default/ComfyUI-Lock/`, or create an empty file named `RESET_NOW` there.

---

## 🛠️ CLI Tool (`unlock_cli.py`)

```bash
# Check current lock and configuration status
python unlock_cli.py --status

# Unlock ComfyUI immediately
python unlock_cli.py --unlock

# Reset password and unlock
python unlock_cli.py --reset-password

# Set or update password
python unlock_cli.py --set-password "MyNewPassword"

# Lock ComfyUI
python unlock_cli.py --lock

# Change restart mode (persist | always_locked | always_unlocked)
python unlock_cli.py --mode persist
```
