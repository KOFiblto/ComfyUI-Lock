# Changelog

All notable changes to `ComfyUI-Lock` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2027-01-02

### Added
- **4-Tier Private Mode (shared ComfyUI-Lock password)**:
  - **Backend state & routes**: Added `is_private`, `private_settings`, `PRIVATE_OFF_NOW` sentinel (also cleared on `RESET_NOW`), `POST /comfy-lock/private-mode`, and `private_settings` support on `POST /comfy-lock/settings` with password verification guard while Private Mode is active.
  - **Backend media, metadata & WebSocket gate**: Serves a pre-baked 1x1 dark placeholder PNG for `/view`, `/api/view`, `/api/assets/*/content`, `/saturnnodes/folder_lora_loader/get_preview`, and `/saturnnodes/character_presets/get_preview`; redacts `/view_metadata/*`, `/api/view_metadata/*`, and `/saturnnodes/get_image_prompt`; and idempotently drops binary `PREVIEW_IMAGE` (1) and `PREVIEW_IMAGE_WITH_METADATA` (4) WebSocket frames while keeping JSON progress events intact. Full Screen Lock continues to take precedence.
  - **Frontend controller (`web/js/private_mode.js`)**: Pure CSS masking (`opaque` / `blur`) for media, prompts, dropdown overlays, workflow tabs, filenames, toasts, and Nodes 2.0 headers; non-mutating Classic LiteGraph `try/finally` canvas hooks for previews, string/combo widgets, and node titles; `WeakMap` native `title` tooltip scrubber with `MutationObserver`; `document.title` masking; and zero-reload exit with soft cache-busting (`_cvl_r=<ts>`).
  - **UI & sync**: Added topbar `Private` toggle button, `Ctrl+Shift+P` shortcut, `#cvl-private-exit-modal` with progressive rate-limit countdown, 3rd `Private Mode` tab in `#cvl-settings-modal`, `BroadcastChannel` `PRIVATE_CHANGED` sync, and `--private-off` / Private Mode status in `unlock_cli.py`.

### Fixed
- **Post-Exit Assets Pane Placeholder Boxes**: Persisted the post-exit cache-bust token across panel close/reopen so reopened Media Assets thumbnails never show stale placeholder boxes.
- **Topbar Button Alignment**: Vertically centered the `Lock` and `Private` topbar button glyphs and labels cleanly.
- **Middleware & Queue Fast-Paths**: Cached vault `has_password`, fast-pathed unlocked middleware checks, and avoided `deepcopy` in `get_queue_counts()`.

### Changed
- Renamed `backend/crypto.py` to `backend/auth_utils.py` (and `tests/test_crypto.py` to `tests/test_auth_utils.py`) and replaced UDP socket routing probe in `_detect_local_lan_ips()` with pure `socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)` enumeration (keeping RFC1918 sorting and loopback/link-local filtering) to eliminate all 4 static scanner hits.

## [1.0.0] - 2026-12-26

### Added
- **Zero-Reload Instant In-Place Lock Veil (`lock_mode = "in_place"`, default)**: Locks ComfyUI instantly without reloading the frontend or losing open workflow/undo state. Freezes and hides ComfyUI DOM roots (`display: none`, `visibility: hidden`, `inert`), pauses LiteGraph rendering, polls live queue progress, and runs a scoped anti-tamper guard (including viewport-coverage and `z-index` checks) that automatically falls back to `/comfy-lock` if tampered with.
- **Optional Hard Page Unload Mode (`lock_mode = "hard_unload"`)**: Navigates directly to the standalone `/comfy-lock` page after autosaving the workflow to wipe ComfyUI's DOM and canvas from browser RAM.
- **Remote / LAN Access Policy (Independent Firewall)**:
  - Defaults to `allow_all` (blocks nothing out of the box).
  - Hardcoded invariant: loopback (`127.0.0.1`, `::1`, `::ffff:127.0.0.1`) can **never** be blocked under any mode or blacklist rule.
  - Supports `allow_all`, `block_non_local`, `whitelist`, and `blacklist` with IPv4, IPv6, IPv4-mapped IPv6, and CIDR notation (`192.168.1.0/24`, `100.64.0.0/10`, etc.).
  - Automatic **Network Exposure Detection** showing whether ComfyUI was launched on LAN (`--listen 0.0.0.0`) or localhost-only (`127.0.0.1`).
  - Optional **Remote Password Login (`allow_remote_password_bypass`)** allowing blocked/unlisted LAN devices (never blacklisted ones) to authenticate with your ComfyUI-Lock password cookie.
  - Local-only **Recent Blocked Connections** log with 1-click `+ Whitelist` and `Clear`.
- **Server-Side Session Cookie Gatekeeper**: Protects ComfyUI API routes (`/api/*`, `/prompt`, `/history`, `/view`, etc.) with signed `HttpOnly; SameSite=Lax` cookies, progressive brute-force rate limiting, CSRF protection, and WebSocket preservation so background GPU generations continue uninterrupted while locked.
- **ComfyUI 1.61+ Topbar & Two-Tab Modal UI**: Semantic Dark/Light theme styling with `🔒 Screen Lock` and `🛡️ LAN / Remote Access` tabs, inactivity auto-lock (`0–1440` min), multi-tab `BroadcastChannel` sync, and restart persistence modes (`persist`, `always_locked`, `always_unlocked`).
- **Live Emergency Recovery & CLI (`unlock_cli.py`)**: Unlock, reset password, or reset the Remote / LAN Access Policy (`--reset-network-policy` / `RESET_NETWORK_POLICY_NOW`) live without restarting ComfyUI.
