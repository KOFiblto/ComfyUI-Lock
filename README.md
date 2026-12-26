# ComfyUI-Lock

**ComfyUI-Lock** is a screen lock, API gatekeeper, and Remote / LAN Access Policy extension for ComfyUI. Protect your workspace with an instant in-place lock veil (or optional full page unload), restrict remote LAN devices with IP/CIDR rules, and keep background generations running uninterrupted.

---

## Features

- **Lock Modes (`lock_mode`)**:
  - `in_place` *(Default)*: Instant glassmorphic lock overlay without reloading ComfyUI or interrupting your open canvas.
  - `hard_unload`: Navigates to the standalone `/comfy-lock` page after autosaving the graph, unloading the canvas and V8 heap from memory.
- **Zero Workflow Data Loss**:
  Never clears `localStorage` or `sessionStorage`. Unsaved nodes, workflows, and canvas state remain intact.
- **Session Cookie Authentication**:
  When locked, ComfyUI API routes (`/prompt`, `/history`, `/view`, etc.) require a valid signed `HttpOnly; SameSite=Lax` session cookie (`comfy_lock_session`). Locking increments the server auth epoch and immediately invalidates all prior sessions.
- **Remote / LAN Access Policy (Independent Firewall)**:
  Evaluated before ComfyUI routes and lock checks. Localhost (`127.0.0.1`, `::1`, `::ffff:127.0.0.1`) can **never** be blocked under any rule or mode.
  - `allow_all` *(Default)*: No remote restrictions.
  - `block_non_local`: Block all non-loopback IPs.
  - `whitelist`: Allow only loopback plus configured IPs/CIDRs (e.g. `192.168.1.42`, `192.168.1.0/24`, `100.64.0.0/10`).
  - `blacklist`: Allow all except configured non-loopback IPs/CIDRs (explicit blacklist always blocks).
  - **Optional Password Bypass (`allow_remote_password_bypass`, default `false`)**: Lets non-local devices blocked by `block_non_local` or `whitelist` authenticate via `/comfy-lock` with your lock password (never overrides explicit `blacklist`).
  - **Network Exposure Detection**: Reports whether ComfyUI is listening on LAN (`0.0.0.0`, `::`, etc.) or localhost only (`127.0.0.1`).
  - **Recent Blocked Log**: In-memory ring buffer (last 50 blocked requests) visible from localhost only.
- **Seamless Background Generations & WebSockets**:
  Preserves WebSockets while locked so active GPU generations continue uninterrupted with live queue badges on the lock screen.
- **Restart Persistence Modes**:
  - `persist` *(Default)*: Remembers lock state across server restarts.
  - `always_locked`: Boots locked when a password is set.
  - `always_unlocked`: Boots unlocked on every start.
- **Inactivity Auto-Lock**:
  Automatically locks after a configured idle period (`auto_lock_minutes`, 0–1440).
- **Live Filesystem Emergency Recovery (No Restart Needed)**:
  Unlock, reset your password, or reset the network policy directly from the host filesystem.

---

## Emergency Recovery

### Quick Unlock (Keeps Password)
- **Windows**: Double-click `EMERGENCY_UNLOCK.bat` in `custom_nodes/ComfyUI-Lock/`.
- **Linux / macOS**: Run `./emergency_unlock.sh` or `python unlock_cli.py --unlock`.
- **Sentinel File**: Create `UNLOCK_NOW` in `ComfyUI/user/default/ComfyUI-Lock/`.

### Reset Password (Wipes Password & Unlocks)
- **Windows**: Double-click `EMERGENCY_RESET_PASSWORD.bat` in `custom_nodes/ComfyUI-Lock/`.
- **Linux / macOS**: Run `./emergency_unlock.sh --reset-password` or `python unlock_cli.py --reset-password`.
- **Sentinel File**: Create `RESET_NOW` (or delete `lock_vault.json`) in `ComfyUI/user/default/ComfyUI-Lock/`.

### Reset Remote / LAN Access Policy
- Run `python unlock_cli.py --reset-network-policy` (or create `RESET_NETWORK_POLICY_NOW` in `ComfyUI/user/default/ComfyUI-Lock/`).

---

## CLI Tool (`unlock_cli.py`)

```bash
# Check lock state, settings, network policy, and exposure
python unlock_cli.py --status

# Unlock ComfyUI immediately
python unlock_cli.py --unlock

# Reset password and unlock
python unlock_cli.py --reset-password

# Reset Remote / LAN Access Policy back to allow_all
python unlock_cli.py --reset-network-policy

# Set or update password
python unlock_cli.py --set-password "MyNewPassword"

# Lock ComfyUI
python unlock_cli.py --lock

# Change restart mode (persist | always_locked | always_unlocked)
python unlock_cli.py --mode persist
```
