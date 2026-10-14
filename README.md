# 🔒 ComfyUI-Lock

**ComfyUI-Lock** is a screen and server API lock extension for ComfyUI. It protects your ComfyUI workspace with a password-protected lock overlay and session-authenticated API gatekeeper so you can safely leave your browser open—or hand your device to someone else—while ComfyUI continues running and generating in the background.

---

## ✨ Features

- **Document-Level Lockout (DevTools-Proof & Zero Memory Leak)**:
  When locked, ComfyUI autosaves your active graph and unloads the canvas, LiteGraph DOM nodes, and V8 heap by navigating to a dedicated `/comfy-lock` luxury glassmorphic lock screen. Opening Chrome DevTools (F12) and deleting elements reveals nothing—there is no canvas or workflow in memory to steal.
- **Zero Workflow Data Loss**:
  ComfyUI's native graph autosaves directly to `localStorage` before locking. **Never deletes `localStorage` or `sessionStorage`**—your workflows, unsaved nodes, custom node settings, and canvas positions are 100% preserved.
- **Real Session Cookie Authentication**:
  When locked, all ComfyUI API routes (`/api/*`, `/prompt`, `/history`, `/view`, etc.) require a valid, signed `HttpOnly; SameSite=Lax` session cookie (`comfy_lock_session`). Unlocking in one browser authenticates that browser session, while unauthenticated tabs or LAN visitors remain strictly locked out.
- **Anti-Tamper DevTools Guard**:
  If an in-place veil is ever displayed during status transitions, an active `MutationObserver` watches `document.body` and the veil element. Any attempt in DevTools to delete the veil, set `display: none`, or hide it instantly unloads the page to `/comfy-lock`.
- **Seamless Background Generations & WebSockets**:
  Does not break or terminate WebSockets. Background GPU prompt executions continue running smoothly while locked, with live queue status badges displayed on the lock screen.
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
