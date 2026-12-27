# 🔒 ComfyUI-Lock

**ComfyUI-Lock** is a standalone screen lock, server API gatekeeper, and **Remote / LAN Access Policy firewall** for ComfyUI. Lock your workspace instantaneously without reloading your workflows, control which LAN devices can reach ComfyUI, and keep background GPU generations running uninterrupted.

---

## ✨ Features

### 🔒 Screen & API Lock
- **Instant In-Place Lock Veil (`in_place`, Default — Zero Reload)**:
  Mounts a fullscreen glassmorphic lock overlay and freezes/hides ComfyUI's DOM (`display: none`, `visibility: hidden`, `inert`) without reloading the page or losing unsaved nodes, undo history, or WebSockets. Unlocks back to your exact canvas in <50ms. Includes an active anti-tamper guard that immediately falls back to `/comfy-lock` if the veil is deleted, shrunk, hidden, or tampered with.
- **Hard Page Unload Mode (`hard_unload`, Optional)**:
  Navigates to the standalone `/comfy-lock` page so ComfyUI's DOM, `<canvas>`, and JS heap are completely unloaded from browser RAM (DevTools-proof browser lock; reloads ComfyUI on unlock).
- **Server-Side API Gatekeeper**:
  When locked, ComfyUI API routes (`/api/*`, `/prompt`, `/history`, `/view`, `/upload`, etc.) require a valid signed `HttpOnly; SameSite=Lax` session cookie (`comfy_lock_session`) backed by scrypt/PBKDF2 password hashing, progressive brute-force rate limiting, and CSRF checks. Locking increments the server auth epoch and invalidates prior sessions immediately.
- **Uninterrupted Background Generations**:
  Active GPU prompts and WebSockets keep running smoothly while locked, with live queue counts displayed on the lock screen.
- **Restart Persistence & Auto-Lock**:
  Choose `persist`, `always_locked`, or `always_unlocked` across restarts, plus optional inactivity auto-lock (`0–1440` minutes) and multi-tab `BroadcastChannel` sync.

### 🛡️ Remote / LAN Access Policy (Independent Firewall)
Runs ahead of ComfyUI routes and Screen Lock, configurable strictly from **`localhost`** via the **🛡️ LAN / Remote Access** tab:
- **Safe Default (`allow_all`)**: Does nothing and blocks nothing out of the box.
- **Localhost Always Allowed**: `127.0.0.1`, `::1`, and `::ffff:127.0.0.1` can **never** be blocked under any mode or rule.
- **4 Policy Modes**:
  - `Allow All (Default)`: No remote IP filtering.
  - `Block All Non-Local`: Rejects every non-loopback IP.
  - `Whitelist Only`: Allows loopback plus listed IPs/CIDRs (e.g. `192.168.1.42`, `192.168.1.0/24`, `100.64.0.0/10`).
  - `Blacklist`: Blocks listed non-loopback IPs/CIDRs (explicit blacklist always blocks).
- **Optional Remote Password Login**: Allow devices blocked by `Block All Non-Local` or `Whitelist Only` (never `Blacklist`) to sign in via `/comfy-lock` using your password cookie.
- **Network Exposure Banner**: Automatically inspects ComfyUI's `--listen` address and port to show whether your server is reachable on LAN (`0.0.0.0`) or localhost-only (`127.0.0.1`).
- **Recent Blocked Connections Log**: Local-only view of the last 50 blocked remote requests with 1-click `+ Whitelist` and `Clear`.

### 👁️ Private Mode (4-Tier Masking — Shared Password)
Mask sensitive images, live latent previews, prompts, model names, and node titles **without locking out ComfyUI or pausing your workflow**:
- **Instant Toggle (`Ctrl+Shift+P` or Topbar `Private` button)**: Turn Private Mode ON instantly with zero reload.
- **Uses the Same Shared Password**: Exiting Private Mode (or modifying its settings while active) verifies your existing `ComfyUI-Lock` password with the same progressive rate limiter.
- **4-Tier Masking**:
  1. **CSS Overlay Masking**: Hides media, live latent docks (native & SaturnNodes), Assets/Queue thumbnails, preset/LoRA grids, prompt inputs, dropdown overlays, workflow tabs, filenames, toasts, and Nodes 2.0 node titles (supports `Opaque` or `Blur`).
  2. **Classic LiteGraph Canvas Masking**: Non-mutating `try/finally` mask draws hatched placeholders over `node.imgs` and masks string/combo widget text and node titles while preserving wires, sockets, and geometry.
  3. **Tooltip & Title Scrubbing**: Removes native `title` tooltips via `WeakMap` + `MutationObserver` and sets `document.title` to `ComfyUI — Private Mode` while active.
  4. **Backend Media, Metadata & WebSocket Gate**: Serves a 1x1 dark placeholder PNG for `/view`, `/api/view`, `/api/assets/*/content`, and SaturnNodes preview routes; redacts `/view_metadata/*`, `/api/view_metadata/*`, and `/saturnnodes/get_image_prompt`; and silently drops binary `PREVIEW_IMAGE` (1) / `PREVIEW_IMAGE_WITH_METADATA` (4) WebSocket frames while keeping JSON progress events alive.
- **Zero-Reload Exit**: Restores styles, `document.title`, `WeakMap` tooltips, redraws the canvas, and soft-busts visible masked image URLs (`_cvl_r=<ts>`) immediately.
- **Precedence**: Full Screen Lock always takes precedence over Private Mode; unlocking restores your prior Private Mode state.
- **Emergency Exit**: Run `python unlock_cli.py --private-off` or create an empty `PRIVATE_OFF_NOW` file in `ComfyUI/user/default/ComfyUI-Lock/`.

---

## 🚀 Installation

### Option A — ComfyUI Manager / ComfyUI Registry (Recommended)
Search for **`ComfyUI-Lock`** in ComfyUI Manager, or install via CLI:
```bash
comfy node install comfyui-lock
```

### Option B — Manual Git Clone
```bash
cd ComfyUI/custom_nodes
git clone https://github.com/KOFiblto/ComfyUI-Lock.git
```
Restart ComfyUI — no extra packages beyond ComfyUI's built-in `aiohttp` are required.

---

## 🎯 Quick Start
1. Click **`🔒 Setup Lock`** in the ComfyUI top bar (or open the **`🛡️`** button) to set a password.
2. Click **`🔒 Lock`** or press **`Ctrl+Shift+L`** to lock instantly.
3. Open the **`🛡️`** button → **LAN / Remote Access** tab on localhost to check LAN exposure and configure IP/CIDR rules.
4. Click **`Private`** or press **`Ctrl+Shift+P`** to toggle Private Mode instantly; configure it in the **Private Mode** tab.

> **Security Model Note:** `in_place` mode blocks all server APIs and stops casual/glancing access with zero frontend reload; if you need full browser-RAM/DevTools teardown on an unlocked OS desktop, switch **Lock Behavior** to `Hard Page Unload` (and always use OS lock `Win+L` / `Cmd+Ctrl+Q` for physical machine security).

---

## 🛟 Emergency Recovery (Live — No Restart Required)

If you forget your password or lock yourself out from a remote device, recover directly on the host machine:

- **Quick Unlock (keeps password)**: Double-click `EMERGENCY_UNLOCK.bat` (Windows), run `./emergency_unlock.sh` (Linux/macOS), or create an empty file `UNLOCK_NOW` inside `ComfyUI/user/default/ComfyUI-Lock/`.
- **Reset Password & Unlock**: Double-click `EMERGENCY_RESET_PASSWORD.bat`, run `./emergency_unlock.sh --reset-password`, or create `RESET_NOW` in `ComfyUI/user/default/ComfyUI-Lock/`.
- **Reset LAN / Remote Policy**: Run `python unlock_cli.py --reset-network-policy` or create `RESET_NETWORK_POLICY_NOW` in `ComfyUI/user/default/ComfyUI-Lock/`.
- **Disable Private Mode**: Run `python unlock_cli.py --private-off` or create `PRIVATE_OFF_NOW` in `ComfyUI/user/default/ComfyUI-Lock/`.

```bash
python unlock_cli.py --status
python unlock_cli.py --unlock
python unlock_cli.py --private-off
python unlock_cli.py --reset-password
python unlock_cli.py --reset-network-policy
python unlock_cli.py --set-password "MyNewPassword"
python unlock_cli.py --lock
python unlock_cli.py --mode persist
```

---

## 📋 Changelog & License
- See [CHANGELOG.md](./CHANGELOG.md) for release notes.
- Licensed under the [MIT License](./LICENSE).
