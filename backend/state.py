"""
State management, persistence, rate limiting, and filesystem recovery for ComfyUI-Lock.
All runtime user data is stored strictly in:
  ComfyUI/user/default/ComfyUI-Lock/
"""

import asyncio
import json
import logging
import os
import stat
import time
from typing import Any, Dict, Optional, Tuple

from .crypto import (
    SessionManager,
    generate_csrf_token,
    hash_password,
    verify_password,
)

logger = logging.getLogger("ComfyUI-Lock")

VALID_RESTART_MODES = ("persist", "always_locked", "always_unlocked")

DEFAULT_SETTINGS = {
    "restart_mode": "persist",      # "persist" | "always_locked" | "always_unlocked"
    "auto_lock_minutes": 0,         # 0 = disabled, >0 = minutes of inactivity before auto-lock
}


def resolve_extension_dir() -> str:
    """Return the canonical path to custom_nodes/ComfyUI-Lock."""
    return os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def resolve_user_data_dir(custom_user_dir: Optional[str] = None) -> str:
    """
    Resolve and confine the user data directory strictly inside
    ComfyUI/user/default/ComfyUI-Lock (or a confined subdirectory for tests).
    """
    ext_dir = resolve_extension_dir()
    base_user_lock_dir: Optional[str] = None

    try:
        import folder_paths  # type: ignore
        if hasattr(folder_paths, "get_user_directory"):
            user_root = folder_paths.get_user_directory()
            if user_root:
                base_user_lock_dir = os.path.realpath(os.path.join(user_root, "default", "ComfyUI-Lock"))
    except Exception:
        pass

    if not base_user_lock_dir:
        comfy_root = os.path.realpath(os.path.join(ext_dir, "..", ".."))
        base_user_lock_dir = os.path.realpath(os.path.join(comfy_root, "user", "default", "ComfyUI-Lock"))

    os.makedirs(base_user_lock_dir, exist_ok=True)
    _set_secure_dir_permissions(base_user_lock_dir)

    if custom_user_dir is not None:
        real_custom = os.path.realpath(custom_user_dir)
        allowed_bases = [base_user_lock_dir, ext_dir]
        if not any(os.path.commonpath([b, real_custom]) == b for b in allowed_bases):
            raise PermissionError(f"User data directory '{real_custom}' is outside allowed boundaries.")
        os.makedirs(real_custom, exist_ok=True)
        _set_secure_dir_permissions(real_custom)
        return real_custom

    return base_user_lock_dir


def _set_secure_dir_permissions(path: str) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, stat.S_IRWXU)  # 0o700 on POSIX
        except OSError:
            pass


def _atomic_write_json(file_path: str, data: Dict[str, Any]) -> None:
    """Write JSON data atomically using a temporary file and atomic replace."""
    dir_path = os.path.dirname(file_path)
    os.makedirs(dir_path, exist_ok=True)
    tmp_path = f"{file_path}.{os.getpid()}.{time.time_ns()}.tmp"
    raw = json.dumps(data, indent=2)
    with open(tmp_path, "w", encoding="utf-8") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())

    if os.name != "nt":
        try:
            os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass

    os.replace(tmp_path, file_path)


class VaultLockState:
    """
    Manages lock status, password verification, session cookies, rate-limiting,
    and filesystem emergency recovery for ComfyUI.
    """

    def __init__(self, user_dir: Optional[str] = None):
        self.user_dir = resolve_user_data_dir(user_dir)
        self.vault_path = os.path.join(self.user_dir, "lock_vault.json")
        self.state_path = os.path.join(self.user_dir, "lock_state.json")

        self.session_manager = SessionManager()
        self.csrf_token = generate_csrf_token()
        self.auth_epoch = 1

        self.failed_attempts = 0
        self.lockout_until = 0.0
        self._auth_lock = asyncio.Lock()

        self._last_fs_check = 0.0
        self._last_activity = time.time()

        self.is_locked = False
        self.settings = dict(DEFAULT_SETTINGS)

        self._load_vault_and_state()
        self._write_recovery_helper()

    def has_password(self) -> bool:
        """Check if a password has been set and vault file exists."""
        if not os.path.isfile(self.vault_path):
            return False
        try:
            with open(self.vault_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return bool(data.get("hash") and data.get("salt"))
        except Exception:
            return False

    def is_request_authenticated(self, request: Any) -> bool:
        """
        Verify if the given aiohttp request contains a valid, signed
        session cookie that matches the current auth epoch.
        """
        if not hasattr(request, "cookies"):
            return False
        cookie = request.cookies.get("comfy_lock_session")
        if not cookie:
            return False
        return self.session_manager.validate_session(cookie, self.auth_epoch)

    def record_activity(self) -> None:
        """Record user activity timestamp for auto-lock timeout calculation."""
        self._last_activity = time.time()

    def check_inactivity_timeout(self) -> bool:
        """Auto-lock if auto_lock_minutes > 0 and user has been idle."""
        if self.is_locked or not self.has_password():
            return False
        minutes = self.settings.get("auto_lock_minutes", 0)
        if minutes > 0:
            idle_seconds = time.time() - self._last_activity
            if idle_seconds >= minutes * 60:
                logger.info("[ComfyUI-Lock] Auto-locking due to %d minutes inactivity.", minutes)
                self.lock_now()
                return True
        return False

    def lock_now(self) -> Dict[str, Any]:
        """
        Engage lock mode immediately:
        1. Set is_locked = True.
        2. Increment auth_epoch to immediately invalidate existing session cookies.
        3. Revoke all active sessions.
        4. Persist state to disk.
        """
        self.is_locked = True
        self.auth_epoch += 1
        self.session_manager.revoke_all()
        self._save_state()
        return self.get_public_status()

    async def unlock_with_password(self, password: str) -> str:
        """
        Verify password and issue a signed session token.
        Serialized through asyncio.Lock with progressive rate-limiting.
        """
        async with self._auth_lock:
            # Check lockout
            rem = self.get_remaining_lockout()
            if rem > 0:
                raise TimeoutError(f"Too many failed attempts. Locked out for {int(rem) + 1}s.")

            if not self.has_password():
                # No password set, unlock directly
                self.is_locked = False
                self._save_state()
                return self.session_manager.create_session(self.auth_epoch)

            # Load stored hash & salt
            try:
                with open(self.vault_path, "r", encoding="utf-8") as fh:
                    vault = json.load(fh)
                salt_hex = vault.get("salt", "")
                hash_hex = vault.get("hash", "")
            except Exception as exc:
                raise PermissionError("Failed to read password vault.") from exc

            # Run KDF check in thread pool
            valid = await asyncio.to_thread(verify_password, password, salt_hex, hash_hex)
            if not valid:
                self.failed_attempts += 1
                backoff = self._compute_backoff(self.failed_attempts)
                if backoff > 0:
                    self.lockout_until = time.time() + backoff
                rem = self.get_remaining_lockout()
                msg = f"Invalid password. Locked out for {int(rem) + 1}s." if rem > 0 else "Invalid password."
                raise PermissionError(msg)

            # Successful unlock
            self.failed_attempts = 0
            self.lockout_until = 0.0
            self.record_activity()
            self._save_state()

            # Issue signed session token
            token = self.session_manager.create_session(self.auth_epoch)
            return token

    async def set_initial_password(self, new_password: str) -> None:
        """Set the initial password vault."""
        async with self._auth_lock:
            if self.has_password():
                raise PermissionError("Password already set. Use change_password instead.")
            if not isinstance(new_password, str) or len(new_password) < 4:
                raise ValueError("Password must be at least 4 characters.")

            salt_hex, hash_hex = await asyncio.to_thread(hash_password, new_password)
            _atomic_write_json(self.vault_path, {"salt": salt_hex, "hash": hash_hex})
            self.is_locked = False
            self.record_activity()
            self._save_state()

    async def change_password(self, current_password: str, new_password: str) -> None:
        """Change the password after verifying the current password."""
        async with self._auth_lock:
            rem = self.get_remaining_lockout()
            if rem > 0:
                raise TimeoutError(f"Too many failed attempts. Locked out for {int(rem) + 1}s.")

            if not self.has_password():
                raise PermissionError("No password set. Use set_initial_password.")
            if not isinstance(new_password, str) or len(new_password) < 4:
                raise ValueError("New password must be at least 4 characters.")

            with open(self.vault_path, "r", encoding="utf-8") as fh:
                vault = json.load(fh)
            salt_hex = vault.get("salt", "")
            hash_hex = vault.get("hash", "")

            valid = await asyncio.to_thread(verify_password, current_password, salt_hex, hash_hex)
            if not valid:
                self.failed_attempts += 1
                backoff = self._compute_backoff(self.failed_attempts)
                if backoff > 0:
                    self.lockout_until = time.time() + backoff
                raise PermissionError("Current password incorrect.")

            new_salt_hex, new_hash_hex = await asyncio.to_thread(hash_password, new_password)
            _atomic_write_json(self.vault_path, {"salt": new_salt_hex, "hash": new_hash_hex})
            self.failed_attempts = 0
            self.lockout_until = 0.0
            self.record_activity()
            self._save_state()

    async def update_settings(self, new_settings: Dict[str, Any]) -> Dict[str, Any]:
        """Update configurable settings."""
        if "restart_mode" in new_settings:
            mode = str(new_settings["restart_mode"])
            if mode in VALID_RESTART_MODES:
                self.settings["restart_mode"] = mode
        if "auto_lock_minutes" in new_settings:
            try:
                val = int(new_settings["auto_lock_minutes"])
                if 0 <= val <= 1440:
                    self.settings["auto_lock_minutes"] = val
            except (ValueError, TypeError):
                pass
        self._save_state()
        return dict(self.settings)

    def get_remaining_lockout(self) -> float:
        """Return remaining lockout seconds, or 0.0 if not locked out."""
        if self.lockout_until <= 0:
            return 0.0
        rem = self.lockout_until - time.time()
        return max(0.0, rem)

    def _compute_backoff(self, attempts: int) -> float:
        """Progressive backoff: 1-3 fails = 0s, 4 fails = 2s, 5 fails = 5s, 6+ fails = min(30s, 2**(attempts-3))"""
        if attempts < 4:
            return 0.0
        if attempts == 4:
            return 2.0
        if attempts == 5:
            return 5.0
        return min(30.0, float(2 ** (attempts - 3)))

    def check_filesystem_overrides_debounced(self) -> None:
        """
        Debounced check for emergency filesystem sentinel files.
        Executes at most once every 1.5 seconds to prevent synchronous I/O bottlenecks.
        """
        now = time.time()
        if now - self._last_fs_check < 1.5:
            return
        self._last_fs_check = now
        self._check_filesystem_overrides()

    def _check_filesystem_overrides(self) -> None:
        """Check for UNLOCK_NOW, RESET_NOW, or deleted state files."""
        # Check UNLOCK_NOW sentinel
        unlock_sentinel = os.path.join(self.user_dir, "UNLOCK_NOW")
        if os.path.isfile(unlock_sentinel):
            try:
                os.remove(unlock_sentinel)
            except OSError:
                pass
            if self.is_locked:
                logger.info("[ComfyUI-Lock] Emergency UNLOCK_NOW file detected. Unlocking server.")
                self.is_locked = False
                self._save_state()

        # Check RESET_NOW sentinel
        reset_sentinel = os.path.join(self.user_dir, "RESET_NOW")
        if os.path.isfile(reset_sentinel):
            try:
                os.remove(reset_sentinel)
            except OSError:
                pass
            logger.info("[ComfyUI-Lock] Emergency RESET_NOW file detected. Wiping password vault.")
            if os.path.isfile(self.vault_path):
                try:
                    os.remove(self.vault_path)
                except OSError:
                    pass
            self.is_locked = False
            self.failed_attempts = 0
            self.lockout_until = 0.0
            self._save_state()

        # Check if state file was deleted
        if not os.path.isfile(self.state_path) and self.is_locked:
            logger.info("[ComfyUI-Lock] lock_state.json removed. Unlocking server.")
            self.is_locked = False
            self._save_state()

        # Check if vault file was deleted
        if not os.path.isfile(self.vault_path) and self.is_locked:
            logger.info("[ComfyUI-Lock] lock_vault.json removed. Unlocking server.")
            self.is_locked = False
            self._save_state()

    def get_public_status(self) -> Dict[str, Any]:
        """Return status dictionary for frontend / status API."""
        return {
            "is_locked": self.is_locked,
            "has_password": self.has_password(),
            "settings": dict(self.settings),
            "failed_attempts": self.failed_attempts,
            "lockout_remaining": round(self.get_remaining_lockout(), 1),
            "csrf_token": self.csrf_token,
        }

    def _load_vault_and_state(self) -> None:
        """Load settings and determine initial lock status based on restart_mode."""
        if os.path.isfile(self.state_path):
            try:
                with open(self.state_path, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                if isinstance(saved.get("settings"), dict):
                    self.settings.update(saved["settings"])
                was_locked = bool(saved.get("is_locked", False))
            except Exception:
                was_locked = False
        else:
            was_locked = False

        has_pw = self.has_password()
        mode = self.settings.get("restart_mode", "persist")

        if not has_pw:
            self.is_locked = False
        elif mode == "always_locked":
            self.is_locked = True
        elif mode == "always_unlocked":
            self.is_locked = False
        else:  # persist
            self.is_locked = was_locked

        self._save_state()

    def _save_state(self) -> None:
        """Persist current state to lock_state.json atomically."""
        data = {
            "is_locked": self.is_locked,
            "settings": self.settings,
            "last_updated": int(time.time()),
        }
        try:
            _atomic_write_json(self.state_path, data)
        except Exception as exc:
            logger.warning("[ComfyUI-Lock] Failed to persist state: %s", exc)

    def _write_recovery_helper(self) -> None:
        """Write a simple text guide in user_dir explaining emergency recovery."""
        helper_path = os.path.join(self.user_dir, "HOW_TO_EMERGENCY_UNLOCK.txt")
        if not os.path.isfile(helper_path):
            try:
                with open(helper_path, "w", encoding="utf-8") as fh:
                    fh.write(
                        "===========================================================\n"
                        "ComfyUI-Lock: Emergency Filesystem Recovery Instructions\n"
                        "===========================================================\n"
                        "If you forgot your password or are locked out:\n\n"
                        "Option 1: Quick Unlock (preserves your password)\n"
                        "  - Create an empty file named UNLOCK_NOW in this folder.\n"
                        "  - Or double-click EMERGENCY_UNLOCK.bat in custom_nodes/ComfyUI-Lock/.\n\n"
                        "Option 2: Reset Password (wipes password and unlocks)\n"
                        "  - Create an empty file named RESET_NOW in this folder.\n"
                        "  - Or delete lock_vault.json in this folder.\n"
                        "  - Or double-click EMERGENCY_RESET_PASSWORD.bat in custom_nodes/ComfyUI-Lock/.\n\n"
                        "These take effect immediately without restarting ComfyUI.\n"
                    )
            except Exception:
                pass
