#!/usr/bin/env python3
"""
Cross-Platform CLI & Emergency Filesystem Recovery Tool for ComfyUI VaultLock.
Works on Windows, Linux, and macOS — both while ComfyUI is running (live unlock
without restarting!) and while ComfyUI is stopped.

Usage examples:
  python unlock_cli.py --status
  python unlock_cli.py --unlock
  python unlock_cli.py --reset-password
  python unlock_cli.py --set-password "MyNewStrongPassword"
  python unlock_cli.py --lock
  python unlock_cli.py --mode persist
"""

import argparse
import os
import sys
from typing import Optional

# Ensure parent package import works when executed directly as a script
SCRIPT_DIR = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from backend.crypto import create_password_vault  # noqa: E402
from backend.state import (  # noqa: E402
    VALID_RESTART_MODES,
    VaultLockState,
    resolve_user_data_dir,
)


def perform_cli_unlock(user_dir: Optional[str] = None) -> VaultLockState:
    """
    Unlock ComfyUI immediately on disk and place an UNLOCK_NOW trigger file
    if a live server is watching. Keeps the existing password vault intact.
    """
    target_dir = resolve_user_data_dir(user_dir)
    # Write trigger file first, then instantiate VaultLockState which processes it
    # or write state directly so both running and stopped servers see is_locked=False.
    state = VaultLockState(user_dir=target_dir)
    state.is_locked = False
    state.failed_attempts = 0
    state.lockout_until = 0.0
    state.lock_epoch += 1
    state._save_state_to_disk()

    # Also drop UNLOCK_NOW sentinel in user_dir so a running ComfyUI process whose
    # in-memory state is locked immediately trips _process_trigger_files() on next request.
    sentinel_path = os.path.join(target_dir, "UNLOCK_NOW")
    try:
        with open(sentinel_path, "w", encoding="utf-8") as f:
            f.write("unlock\n")
    except OSError:
        pass
    return state


def perform_cli_reset_password(user_dir: Optional[str] = None) -> VaultLockState:
    """
    Clear the password vault and unlock ComfyUI immediately on disk.
    Also drops RESET_NOW sentinel so a running ComfyUI process immediately resets in RAM.
    """
    target_dir = resolve_user_data_dir(user_dir)
    state = VaultLockState(user_dir=target_dir)
    state._safe_delete_confined(state.vault_path)
    state.is_locked = False
    state.failed_attempts = 0
    state.lockout_until = 0.0
    state.lock_epoch += 1
    state._had_vault_file = False
    state._save_state_to_disk()

    sentinel_path = os.path.join(target_dir, "RESET_NOW")
    try:
        with open(sentinel_path, "w", encoding="utf-8") as f:
            f.write("reset\n")
    except OSError:
        pass
    return state


def perform_cli_set_password(new_password: str, user_dir: Optional[str] = None) -> VaultLockState:
    """Set or overwrite the AES-256-GCM password vault from the local CLI."""
    target_dir = resolve_user_data_dir(user_dir)
    state = VaultLockState(user_dir=target_dir)
    vault_record, secrets_bundle = create_password_vault(
        new_password,
        existing_storage_key=state._storage_seal_key,
    )
    state.session_manager.set_key(secrets_bundle["cookie_key"])
    state._storage_seal_key = secrets_bundle["storage_key"]
    state._atomic_write_json(state.vault_path, vault_record)
    state.failed_attempts = 0
    state.lockout_until = 0.0
    state.lock_epoch += 1
    state._save_state_to_disk()
    return state


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="ComfyUI VaultLock — Local Filesystem Administration & Emergency Unlock CLI"
    )
    parser.add_argument(
        "--user-dir",
        default=None,
        help="Optional custom user data directory (confined within ComfyUI/user/default/ComfyUI-Lock).",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Show current lock status, password configuration, and persistence settings.",
    )
    parser.add_argument(
        "--unlock",
        action="store_true",
        help="Emergency unlock ComfyUI immediately (live without restart) while keeping password.",
    )
    parser.add_argument(
        "--reset-password",
        action="store_true",
        help="Emergency unlock ComfyUI AND clear the stored password vault immediately.",
    )
    parser.add_argument(
        "--set-password",
        metavar="PASSWORD",
        default=None,
        help="Set or overwrite the VaultLock password from the command line.",
    )
    parser.add_argument(
        "--lock",
        action="store_true",
        help="Lock ComfyUI immediately (requires a configured password).",
    )
    parser.add_argument(
        "--mode",
        choices=VALID_RESTART_MODES,
        default=None,
        help="Set the startup/restart persistence mode (persist, always_locked, always_unlocked).",
    )

    args = parser.parse_args(argv)

    if not any([args.status, args.unlock, args.reset_password, args.set_password, args.lock, args.mode]):
        args.status = True

    if args.reset_password:
        state = perform_cli_reset_password(args.user_dir)
        print("[VaultLock CLI] SUCCESS: Password vault removed and ComfyUI unlocked.")
        print(f"  Data Directory : {state.user_dir}")
        return 0

    if args.set_password is not None:
        try:
            state = perform_cli_set_password(args.set_password, args.user_dir)
            print("[VaultLock CLI] SUCCESS: AES-256-GCM password vault updated.")
            print(f"  Data Directory : {state.user_dir}")
        except ValueError as exc:
            print(f"[VaultLock CLI] ERROR: {exc}", file=sys.stderr)
            return 1

    if args.unlock:
        state = perform_cli_unlock(args.user_dir)
        print("[VaultLock CLI] SUCCESS: ComfyUI is now UNLOCKED (password preserved).")
        print(f"  Data Directory : {state.user_dir}")
        return 0

    state = VaultLockState(user_dir=args.user_dir)

    if args.mode:
        state.settings["restart_mode"] = args.mode
        state._save_state_to_disk()
        print(f"[VaultLock CLI] SUCCESS: Startup persistence mode set to '{args.mode}'.")

    if args.lock:
        if not state.has_password():
            print(
                "[VaultLock CLI] ERROR: Cannot lock because no password is set. Use --set-password first.",
                file=sys.stderr,
            )
            return 1
        state.is_locked = True
        state.lock_epoch += 1
        state._save_state_to_disk()
        print("[VaultLock CLI] SUCCESS: ComfyUI is now LOCKED.")

    if args.status:
        status = state.get_public_status()
        print("==============================================================")
        print("  ComfyUI VaultLock — Current Status")
        print("==============================================================")
        print(f"  Data Directory   : {state.user_dir}")
        print(f"  Lock State       : {'LOCKED' if status['is_locked'] else 'UNLOCKED'}")
        print(f"  Password Set     : {'Yes (AES-256-GCM)' if status['has_password'] else 'No'}")
        print(f"  Lock Epoch       : {status['lock_epoch']}")
        print(f"  Failed Attempts  : {status['failed_attempts']}")
        print(f"  Lockout Remaining: {status['lockout_remaining']}s")
        print(f"  Restart Mode     : {status['settings'].get('restart_mode')}")
        print(f"  Lock Type        : {status['settings'].get('lock_type')}")
        print(f"  Auto-Lock Timer  : {status['settings'].get('auto_lock_minutes')} min")
        print("==============================================================")

    return 0


if __name__ == "__main__":
    sys.exit(main())
