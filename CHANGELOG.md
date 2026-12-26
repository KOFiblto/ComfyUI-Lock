# Changelog

All notable changes to `ComfyUI-Lock` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
