#!/usr/bin/env python3
"""
CLI & Emergency Filesystem Recovery Tool for ComfyUI-Lock.
Works on Windows, Linux, and macOS while ComfyUI is running (live unlock) or stopped.

Usage examples:
  python unlock_cli.py --status
  python unlock_cli.py --unlock
  python unlock_cli.py --private-off
  python unlock_cli.py --reset-password
  python unlock_cli.py --reset-network-policy
  python unlock_cli.py --set-password "MyStrongPassword"
  python unlock_cli.py --lock
  python unlock_cli.py --mode persist|always_locked|always_unlocked
"""

import argparse
import os
import sys
from typing import Optional

SCRIPT_DIR = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from backend.auth_utils import hash_password
from backend.state import (
    VALID_RESTART_MODES,
    VaultLockState,
    _atomic_write_json,
    get_network_exposure,
    resolve_user_data_dir,
)


def _write_sentinel(target_dir: str, name: str, content: str) -> None:
    sentinel_path = os.path.join(target_dir, name)
    try:
        with open(sentinel_path, "w", encoding="utf-8") as fh:
            fh.write(content)
    except OSError:
        pass


def perform_cli_unlock(user_dir: Optional[str] = None) -> VaultLockState:
    """Unlock ComfyUI immediately on disk and place UNLOCK_NOW trigger."""
    target_dir = resolve_user_data_dir(user_dir)
    state = VaultLockState(user_dir=target_dir)
    state.is_locked = False
    state.failed_attempts = 0
    state.lockout_until = 0.0
    state.auth_epoch += 1
    state._save_state()
    _write_sentinel(target_dir, "UNLOCK_NOW", "unlock\n")
    return state


def perform_cli_private_off(user_dir: Optional[str] = None) -> VaultLockState:
    """Disable Private Mode immediately on disk and place PRIVATE_OFF_NOW trigger."""
    target_dir = resolve_user_data_dir(user_dir)
    state = VaultLockState(user_dir=target_dir)
    state.is_private = False
    state.failed_attempts = 0
    state.lockout_until = 0.0
    state._save_state()
    _write_sentinel(target_dir, "PRIVATE_OFF_NOW", "private_off\n")
    return state


def perform_cli_reset_password(user_dir: Optional[str] = None) -> VaultLockState:
    """Clear password and unlock ComfyUI immediately."""
    target_dir = resolve_user_data_dir(user_dir)
    state = VaultLockState(user_dir=target_dir)
    if os.path.isfile(state.vault_path):
        try:
            os.remove(state.vault_path)
        except OSError:
            pass
    state.is_locked = False
    state.failed_attempts = 0
    state.lockout_until = 0.0
    state.auth_epoch += 1
    state._save_state()
    _write_sentinel(target_dir, "RESET_NOW", "reset\n")
    return state


def perform_cli_reset_network_policy(user_dir: Optional[str] = None) -> VaultLockState:
    """Reset Remote / LAN Access Policy back to allow_all on disk and trigger live reload."""
    target_dir = resolve_user_data_dir(user_dir)
    state = VaultLockState(user_dir=target_dir)
    state.reset_network_policy()
    _write_sentinel(target_dir, "RESET_NETWORK_POLICY_NOW", "reset\n")
    return state


def perform_cli_set_password(new_password: str, user_dir: Optional[str] = None) -> VaultLockState:
    """Set or update password from CLI."""
    if not isinstance(new_password, str) or len(new_password) < 4:
        raise ValueError("Password must be at least 4 characters.")
    target_dir = resolve_user_data_dir(user_dir)
    state = VaultLockState(user_dir=target_dir)
    salt_hex, hash_hex = hash_password(new_password)
    _atomic_write_json(state.vault_path, {"salt": salt_hex, "hash": hash_hex})
    state.failed_attempts = 0
    state.lockout_until = 0.0
    state.auth_epoch += 1
    state._save_state()
    return state


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="ComfyUI-Lock -- Local Administration & Emergency Recovery CLI"
    )
    parser.add_argument("--user-dir", default=None, help="Custom user data directory.")
    parser.add_argument("--status", action="store_true", help="Show current lock and network policy status.")
    parser.add_argument("--unlock", action="store_true", help="Unlock ComfyUI immediately.")
    parser.add_argument("--private-off", action="store_true", help="Disable Private Mode immediately.")
    parser.add_argument("--reset-password", action="store_true", help="Unlock and clear password.")
    parser.add_argument(
        "--reset-network-policy",
        action="store_true",
        help="Reset Remote / LAN Access Policy back to allow_all.",
    )
    parser.add_argument("--set-password", metavar="PASSWORD", default=None, help="Set new password.")
    parser.add_argument("--lock", action="store_true", help="Lock ComfyUI immediately.")
    parser.add_argument("--mode", choices=VALID_RESTART_MODES, default=None, help="Set restart mode.")

    args = parser.parse_args(argv)

    if not any([
        args.status,
        args.unlock,
        args.private_off,
        args.reset_password,
        args.reset_network_policy,
        args.set_password,
        args.lock,
        args.mode,
    ]):
        args.status = True

    if args.reset_password:
        state = perform_cli_reset_password(args.user_dir)
        print("[ComfyUI-Lock CLI] SUCCESS: Password removed and ComfyUI unlocked.")
        print(f"  Data Directory : {state.user_dir}")
        return 0

    if args.reset_network_policy:
        state = perform_cli_reset_network_policy(args.user_dir)
        print("[ComfyUI-Lock CLI] SUCCESS: Remote / LAN Access Policy reset to 'allow_all'.")
        print(f"  Data Directory : {state.user_dir}")
        if not args.status and not args.unlock and not args.lock and not args.mode and args.set_password is None:
            return 0

    if args.set_password is not None:
        try:
            state = perform_cli_set_password(args.set_password, args.user_dir)
            print("[ComfyUI-Lock CLI] SUCCESS: Password updated successfully.")
            print(f"  Data Directory : {state.user_dir}")
        except ValueError as exc:
            print(f"[ComfyUI-Lock CLI] ERROR: {exc}", file=sys.stderr)
            return 1

    if args.private_off:
        state = perform_cli_private_off(args.user_dir)
        print("[ComfyUI-Lock CLI] SUCCESS: Private Mode is now OFF.")
        print(f"  Data Directory : {state.user_dir}")
        if not args.status and not args.unlock and not args.lock and not args.mode and args.set_password is None:
            return 0

    if args.unlock:
        state = perform_cli_unlock(args.user_dir)
        print("[ComfyUI-Lock CLI] SUCCESS: ComfyUI is now UNLOCKED.")
        print(f"  Data Directory : {state.user_dir}")
        return 0

    state = VaultLockState(user_dir=args.user_dir)

    if args.mode:
        state.settings["restart_mode"] = args.mode
        state._save_state()
        print(f"[ComfyUI-Lock CLI] SUCCESS: Startup persistence mode set to '{args.mode}'.")

    if args.lock:
        if not state.has_password():
            print("[ComfyUI-Lock CLI] ERROR: No password set. Use --set-password first.", file=sys.stderr)
            return 1
        state.lock_now()
        print("[ComfyUI-Lock CLI] SUCCESS: ComfyUI is now LOCKED.")

    if args.status:
        status = state.get_public_status()
        net = state.get_network_policy()
        exposure = get_network_exposure()
        print("==============================================================")
        print("  ComfyUI-Lock -- Current Status")
        print("==============================================================")
        print(f"  Data Directory   : {state.user_dir}")
        print(f"  Lock State       : {'LOCKED' if status['locked'] else 'UNLOCKED'}")
        print(f"  Private Mode     : {'ON' if status['is_private'] else 'OFF'}")
        print(f"  Password Set     : {'Yes' if status['configured'] else 'No'}")
        print(f"  Failed Attempts  : {status['failed_attempts']}")
        print(f"  Lockout Remaining: {status['lockout_remaining']}s")
        print(f"  Lock Mode        : {status['lock_mode']}")
        print(f"  Restart Mode     : {status['restart_mode']}")
        print(f"  Auto-Lock Timer  : {status['auto_lock_minutes']} min")
        print("--------------------------------------------------------------")
        print("  Remote / LAN Access Policy")
        print("--------------------------------------------------------------")
        print(f"  Policy Mode      : {net['mode']}")
        print(f"  Password Bypass  : {'Enabled' if net['allow_remote_password_bypass'] else 'Disabled'}")
        print(f"  Whitelist        : {', '.join(net['whitelist']) if net['whitelist'] else '(empty)'}")
        print(f"  Blacklist        : {', '.join(net['blacklist']) if net['blacklist'] else '(empty)'}")
        print(f"  Network Exposure : {exposure['summary']}")
        if exposure["local_ips"]:
            print(f"  Local LAN IPs    : {', '.join(exposure['local_ips'])}")
        print("==============================================================")

    return 0


if __name__ == "__main__":
    sys.exit(main())
