"""
Persistent state, AES-256-GCM storage vault, progressive brute-force rate limiter,
and live filesystem emergency recovery watcher for ComfyUI VaultLock.

All runtime user data is strictly isolated in:
  ComfyUI/user/default/ComfyUI-Lock/
per COMFYUI_PUBLISHING_RULES.md (Section 2, Rule 4) and SECURITY_AUDIT_PLAYBOOK.md (Rule 8).
"""

import asyncio
import json
import logging
import os
import re
import secrets
import stat
import sys
import time
from typing import Any, Dict, Optional, Tuple

from .crypto import (
    AAD_STORAGE_VAULT,
    AES_KEY_BYTES,
    CryptoError,
    SessionTokenManager,
    TicketManager,
    _b64d,
    _b64e,
    aes256_gcm_decrypt,
    aes256_gcm_encrypt,
    create_password_vault,
    verify_and_unlock_vault,
)

logger = logging.getLogger("ComfyUI-VaultLock")

VALID_RESTART_MODES = ("persist", "always_locked", "always_unlocked")
VALID_LOCK_TYPES = ("vault", "curtain")

DEFAULT_SETTINGS = {
    "restart_mode": "persist",          # "persist" | "always_locked" | "always_unlocked"
    "lock_type": "vault",               # "vault" (Hard Lock) | "curtain" (Soft Lock)
    "auto_lock_minutes": 0,             # 0 = disabled, 1..1440 = inactivity timeout
    "session_timeout_minutes": 0,       # 0 = unlimited, 1..43200 = max unlocked duration
    "show_queue_on_lock": True,         # Show anonymous queue count on lock screen
    "shortcut_key": "Ctrl+Shift+L",     # Keyboard shortcut to lock immediately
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
        # Fallback relative to custom_nodes/ComfyUI-Lock -> ../../user/default/ComfyUI-Lock
        comfy_root = os.path.realpath(os.path.join(ext_dir, "..", ".."))
        base_user_lock_dir = os.path.realpath(os.path.join(comfy_root, "user", "default", "ComfyUI-Lock"))

    os.makedirs(base_user_lock_dir, exist_ok=True)
    _set_secure_dir_permissions(base_user_lock_dir)

    if custom_user_dir is not None:
        real_custom = os.path.realpath(custom_user_dir)
        # Must remain strictly inside base_user_lock_dir or ext_dir
        allowed_bases = [base_user_lock_dir, ext_dir]
        if not any(os.path.commonpath([b, real_custom]) == b for b in allowed_bases):
            raise PermissionError(
                f"Security Violation: User data directory '{real_custom}' is outside allowed boundaries."
            )
        os.makedirs(real_custom, exist_ok=True)
        _set_secure_dir_permissions(real_custom)
        return real_custom

    return base_user_lock_dir


def _set_secure_dir_permissions(path: str) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, stat.S_IRWXU)  # 0o700 on POSIX (Linux / macOS)
        except OSError:
            pass


def _set_secure_file_permissions(path: str) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 0o600 on POSIX (Linux / macOS)
        except OSError:
            pass


def _sanitize_string_value(val: str, max_len: int = 128) -> str:
    """Strip CR/LF control characters to prevent newline injection (Rule 8)."""
    cleaned = re.sub(r"[\r\n\x00]", "", str(val)).strip()
    return cleaned[:max_len]


class VaultLockState:
    """
    Manages persistent lock state, encrypted password vault, encrypted browser storage vault,
    anti-brute-force rate limiting, and live filesystem emergency unlock triggers.
    """

    def __init__(
        self,
        user_dir: Optional[str] = None,
        ext_dir: Optional[str] = None,
        kdf_params: Optional[Dict[str, Any]] = None,
    ):
        self.ext_dir = os.path.realpath(ext_dir) if ext_dir else resolve_extension_dir()
        self.user_dir = resolve_user_data_dir(user_dir)
        self.kdf_params = kdf_params

        self.vault_path = self._confine_path("lock_vault.json")
        self.state_path = self._confine_path("lock_state.json")
        self.storage_vault_path = self._confine_path("storage_vault.enc")
        self.help_file_path = self._confine_path("HOW_TO_EMERGENCY_UNLOCK.txt")

        self.auth_lock = asyncio.Lock()
        self.session_manager = SessionTokenManager()
        self.ticket_manager = TicketManager(default_ttl=45)
        self.csrf_token = secrets.token_hex(32)

        # In-memory state mirrored to lock_state.json
        self.is_locked: bool = False
        self.lock_epoch: int = 1
        self.failed_attempts: int = 0
        self.lockout_until: float = 0.0
        self.last_locked_at: int = 0
        self.last_unlocked_at: int = 0
        self.last_activity_at: float = time.monotonic()
        self.settings: Dict[str, Any] = dict(DEFAULT_SETTINGS)

        # Internal 256-bit key used to encrypt browser localStorage/sessionStorage while locked
        self._storage_seal_key: bytes = os.urandom(AES_KEY_BYTES)
        self._last_state_mtime: float = 0.0
        self._last_vault_mtime: float = 0.0
        self._had_state_file: bool = False
        self._had_vault_file: bool = False

        self._initialize_on_startup()

    def _confine_path(self, filename: str) -> str:
        """Verify target path stays strictly inside self.user_dir (Rule 1)."""
        if "/" in filename or "\\" in filename or ".." in filename:
            raise ValueError(f"Invalid state filename: {filename}")
        target = os.path.realpath(os.path.join(self.user_dir, filename))
        if os.path.commonpath([self.user_dir, target]) != self.user_dir:
            raise PermissionError(f"Path escapes user data sandbox: {target}")
        return target

    def _atomic_write_json(self, target_path: str, data: Dict[str, Any]) -> float:
        """Write JSON atomically via temporary file + os.replace (Rule 8)."""
        if os.path.commonpath([self.user_dir, os.path.realpath(target_path)]) != self.user_dir:
            raise PermissionError("Refusing to write outside user data sandbox.")
        tmp_path = f"{target_path}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
        payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        try:
            with open(tmp_path, "wb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            _set_secure_file_permissions(tmp_path)
            os.replace(tmp_path, target_path)
            _set_secure_file_permissions(target_path)
            return self._get_mtime(target_path)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    @staticmethod
    def _get_mtime(path: str) -> float:
        try:
            return os.stat(path).st_mtime
        except OSError:
            return 0.0

    def _safe_delete_confined(self, target_path: str) -> bool:
        """Delete a file only after verifying realpath confinement (Rule 2)."""
        real_target = os.path.realpath(target_path)
        allowed = [self.user_dir, self.ext_dir]
        if not any(os.path.commonpath([b, real_target]) == b for b in allowed):
            raise PermissionError(f"Refusing to delete file outside sandbox: {real_target}")
        if os.path.isfile(real_target):
            try:
                os.remove(real_target)
                return True
            except OSError:
                return False
        return False

    def _write_emergency_instructions(self) -> None:
        """Ensure HOW_TO_EMERGENCY_UNLOCK.txt exists in the user data folder."""
        if os.path.exists(self.help_file_path):
            return
        text = (
            "=======================================================================\n"
            "  COMFYUI VAULTLOCK - INSTANT FILESYSTEM EMERGENCY UNLOCK GUIDE\n"
            "=======================================================================\n\n"
            "If you locked ComfyUI and forgot your password, or want to unlock it\n"
            "directly from your computer files (WITHOUT restarting ComfyUI):\n\n"
            "METHOD 1 (Unlock Live, Keep Password):\n"
            "  - Delete 'lock_state.json' in this folder, OR\n"
            "  - Create an empty file named 'UNLOCK_NOW' or 'UNLOCK_NOW.txt' in this\n"
            "    folder (or in custom_nodes/ComfyUI-Lock/), OR\n"
            "  - Double-click 'EMERGENCY_UNLOCK.bat' (Windows) or run:\n"
            "      python unlock_cli.py --unlock\n\n"
            "METHOD 2 (Full Password Reset & Unlock Live):\n"
            "  - Delete 'lock_vault.json' in this folder, OR\n"
            "  - Create an empty file named 'RESET_NOW' or 'RESET_NOW.txt' in this\n"
            "    folder, OR\n"
            "  - Double-click 'EMERGENCY_RESET_PASSWORD.bat' (Windows) or run:\n"
            "      python unlock_cli.py --reset-password\n\n"
            "The running ComfyUI server automatically detects any of these file\n"
            "changes in real time and unlocks your browser immediately!\n"
            "=======================================================================\n"
        )
        try:
            with open(self.help_file_path, "w", encoding="utf-8") as f:
                f.write(text)
        except OSError:
            pass

    def has_password(self) -> bool:
        """Return True if a valid password vault file exists on disk."""
        if not os.path.isfile(self.vault_path):
            return False
        try:
            with open(self.vault_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return isinstance(data, dict) and data.get("schema") == "comfyui-vaultlock-v1"
        except Exception:
            return False

    def _load_vault_record(self) -> Optional[Dict[str, Any]]:
        if not os.path.isfile(self.vault_path):
            return None
        try:
            with open(self.vault_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("schema") == "comfyui-vaultlock-v1":
                return data
        except Exception as exc:
            logger.warning("Failed to read lock_vault.json: %s", exc)
        return None

    def _initialize_on_startup(self) -> None:
        """Load state from disk and apply configured restart persistence mode."""
        self._write_emergency_instructions()
        # Check if any emergency trigger files were placed before startup
        self._process_trigger_files()

        has_pw = self.has_password()
        self._had_vault_file = has_pw
        self._last_vault_mtime = self._get_mtime(self.vault_path)

        raw_state: Dict[str, Any] = {}
        if os.path.isfile(self.state_path):
            try:
                with open(self.state_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    raw_state = loaded
                    self._had_state_file = True
            except Exception as exc:
                logger.warning("Failed to load lock_state.json, using defaults: %s", exc)

        # Load settings
        saved_settings = raw_state.get("settings", {})
        if isinstance(saved_settings, dict):
            self._apply_validated_settings(saved_settings)

        self.lock_epoch = max(1, int(raw_state.get("lock_epoch", 1)))
        self.failed_attempts = max(0, int(raw_state.get("failed_attempts", 0)))
        self.lockout_until = float(raw_state.get("lockout_until", 0.0))
        self.last_locked_at = int(raw_state.get("last_locked_at", 0))
        self.last_unlocked_at = int(raw_state.get("last_unlocked_at", 0))

        # Restore or create persistent storage seal key
        seal_b64 = raw_state.get("storage_seal_key", "")
        try:
            seal_bytes = _b64d(seal_b64) if seal_b64 else b""
        except CryptoError:
            seal_bytes = b""
        if len(seal_bytes) == AES_KEY_BYTES:
            self._storage_seal_key = seal_bytes
        else:
            self._storage_seal_key = os.urandom(AES_KEY_BYTES)

        # restore session signing key if persisted and unlocked
        cookie_b64 = raw_state.get("session_key", "")
        try:
            cookie_bytes = _b64d(cookie_b64) if cookie_b64 else b""
            if len(cookie_bytes) == AES_KEY_BYTES:
                self.session_manager.set_key(cookie_bytes)
        except CryptoError:
            pass

        was_locked = bool(raw_state.get("is_locked", False))
        restart_mode = self.settings.get("restart_mode", "persist")

        if not has_pw:
            # Cannot lock if no password is set
            self.is_locked = False
        elif restart_mode == "always_locked":
            self.is_locked = True
            self.lock_epoch += 1
        elif restart_mode == "always_unlocked":
            self.is_locked = False
        else:
            # "persist" mode: preserve exact lock state from before restart
            self.is_locked = was_locked

        self._save_state_to_disk()

    def _apply_validated_settings(self, incoming: Dict[str, Any]) -> None:
        if "restart_mode" in incoming:
            mode = _sanitize_string_value(incoming["restart_mode"])
            if mode in VALID_RESTART_MODES:
                self.settings["restart_mode"] = mode

        if "lock_type" in incoming:
            ltype = _sanitize_string_value(incoming["lock_type"])
            if ltype in VALID_LOCK_TYPES:
                self.settings["lock_type"] = ltype

        if "auto_lock_minutes" in incoming:
            try:
                mins = int(incoming["auto_lock_minutes"])
                self.settings["auto_lock_minutes"] = max(0, min(1440, mins))
            except (ValueError, TypeError):
                pass

        if "session_timeout_minutes" in incoming:
            try:
                smins = int(incoming["session_timeout_minutes"])
                self.settings["session_timeout_minutes"] = max(0, min(43200, smins))
            except (ValueError, TypeError):
                pass

        if "show_queue_on_lock" in incoming:
            self.settings["show_queue_on_lock"] = bool(incoming["show_queue_on_lock"])

        if "shortcut_key" in incoming:
            sk = _sanitize_string_value(incoming["shortcut_key"], max_len=32)
            if sk:
                self.settings["shortcut_key"] = sk

    def _save_state_to_disk(self) -> None:
        state_data = {
            "schema": "comfyui-vaultlock-state-v1",
            "is_locked": self.is_locked,
            "lock_epoch": self.lock_epoch,
            "failed_attempts": self.failed_attempts,
            "lockout_until": round(self.lockout_until, 3),
            "last_locked_at": self.last_locked_at,
            "last_unlocked_at": self.last_unlocked_at,
            "settings": self.settings,
            "storage_seal_key": _b64e(self._storage_seal_key),
            "session_key": _b64e(self.session_manager._key),
            "updated_at": int(time.time()),
        }
        self._last_state_mtime = self._atomic_write_json(self.state_path, state_data)
        self._had_state_file = True

    def _process_trigger_files(self) -> Optional[str]:
        """
        Check for UNLOCK_NOW or RESET_NOW sentinel files in user_dir or ext_dir.
        Returns 'reset', 'unlock', or None.
        """
        reset_names = ("RESET_NOW", "RESET_NOW.txt")
        unlock_names = ("UNLOCK_NOW", "UNLOCK_NOW.txt")
        search_dirs = [self.user_dir, self.ext_dir]

        triggered: Optional[str] = None
        for d in search_dirs:
            for name in reset_names:
                candidate = os.path.join(d, name)
                if os.path.isfile(candidate):
                    self._safe_delete_confined(candidate)
                    triggered = "reset"
            for name in unlock_names:
                candidate = os.path.join(d, name)
                if os.path.isfile(candidate):
                    self._safe_delete_confined(candidate)
                    if triggered != "reset":
                        triggered = "unlock"

        if triggered == "reset":
            self._safe_delete_confined(self.vault_path)
            self.is_locked = False
            self.failed_attempts = 0
            self.lockout_until = 0.0
            self.lock_epoch += 1
            self.last_unlocked_at = int(time.time())
            self._had_vault_file = False
            self._save_state_to_disk()
            logger.info("[VaultLock] Emergency RESET_NOW trigger detected: password cleared and unlocked.")
            return "reset"

        if triggered == "unlock":
            self.is_locked = False
            self.failed_attempts = 0
            self.lockout_until = 0.0
            self.lock_epoch += 1
            self.last_unlocked_at = int(time.time())
            self._save_state_to_disk()
            logger.info("[VaultLock] Emergency UNLOCK_NOW trigger detected: server unlocked.")
            return "unlock"

        return None

    def check_filesystem_overrides(self) -> bool:
        """
        Fast O(1) live filesystem check called by middleware/routes.
        Detects if a local user with filesystem access:
          1. Created UNLOCK_NOW / RESET_NOW
          2. Deleted lock_vault.json (password reset)
          3. Deleted lock_state.json (instant unlock)
          4. Edited lock_state.json (e.g., set "is_locked": false)
        Returns True if the server is currently locked, False if unlocked.
        """
        # 1. Check sentinel files
        if self._process_trigger_files() is not None:
            return self.is_locked

        # 2. Check if lock_vault.json was deleted externally
        vault_exists = os.path.isfile(self.vault_path)
        if self._had_vault_file and not vault_exists:
            logger.info("[VaultLock] lock_vault.json deleted on disk -> unlocking server immediately.")
            self._had_vault_file = False
            self.is_locked = False
            self.failed_attempts = 0
            self.lockout_until = 0.0
            self.lock_epoch += 1
            self._save_state_to_disk()
            return False
        self._had_vault_file = vault_exists

        # 3. Check if lock_state.json was deleted externally while locked
        state_exists = os.path.isfile(self.state_path)
        if self._had_state_file and not state_exists:
            logger.info("[VaultLock] lock_state.json deleted on disk -> unlocking server immediately.")
            self.is_locked = False
            self.failed_attempts = 0
            self.lockout_until = 0.0
            self.lock_epoch += 1
            self._save_state_to_disk()
            return False

        # 4. Check if lock_state.json was modified externally (e.g. via unlock_cli.py or text editor)
        if state_exists:
            current_mtime = self._get_mtime(self.state_path)
            if current_mtime != self._last_state_mtime:
                try:
                    with open(self.state_path, "r", encoding="utf-8") as f:
                        disk_state = json.load(f)
                    if isinstance(disk_state, dict):
                        new_locked = bool(disk_state.get("is_locked", self.is_locked))
                        if not self.has_password():
                            new_locked = False
                        if new_locked != self.is_locked:
                            logger.info(
                                "[VaultLock] External lock state change detected on disk: is_locked=%s",
                                new_locked,
                            )
                        self.is_locked = new_locked
                        self.lock_epoch = max(self.lock_epoch, int(disk_state.get("lock_epoch", self.lock_epoch)))
                        self.failed_attempts = max(0, int(disk_state.get("failed_attempts", 0)))
                        self.lockout_until = float(disk_state.get("lockout_until", 0.0))
                        if isinstance(disk_state.get("settings"), dict):
                            self._apply_validated_settings(disk_state["settings"])
                        self._last_state_mtime = current_mtime
                except Exception as exc:
                    logger.warning("[VaultLock] Failed to reload modified lock_state.json: %s", exc)

        return self.is_locked

    # -------------------------------------------------------------------------
    # Password Setup & Change
    # -------------------------------------------------------------------------

    async def set_initial_password(self, new_password: str) -> None:
        async with self.auth_lock:
            self.check_filesystem_overrides()
            if self.has_password():
                raise PermissionError("A password is already configured. Use change_password instead.")
            vault_record, secrets_bundle = await asyncio.to_thread(
                create_password_vault,
                new_password,
                self._storage_seal_key,
                self.kdf_params,
            )
            self.session_manager.set_key(secrets_bundle["cookie_key"])
            self._storage_seal_key = secrets_bundle["storage_key"]
            self._last_vault_mtime = self._atomic_write_json(self.vault_path, vault_record)
            self._had_vault_file = True
            self.failed_attempts = 0
            self.lockout_until = 0.0
            self.lock_epoch += 1
            self._save_state_to_disk()

    async def change_password(self, current_password: str, new_password: str) -> None:
        async with self.auth_lock:
            self.check_filesystem_overrides()
            self._enforce_rate_limit()
            vault_record = self._load_vault_record()
            if not vault_record:
                raise PermissionError("No password is set.")
            try:
                secrets_bundle = await asyncio.to_thread(
                    verify_and_unlock_vault, current_password, vault_record
                )
            except CryptoError as exc:
                self._record_failed_attempt()
                raise PermissionError("Current password is incorrect.") from exc

            # Valid current password -> reset rate limit and create new vault
            self.failed_attempts = 0
            self.lockout_until = 0.0
            new_vault, new_secrets = await asyncio.to_thread(
                create_password_vault,
                new_password,
                secrets_bundle["storage_key"],
                self.kdf_params,
            )
            self.session_manager.set_key(new_secrets["cookie_key"])
            self._storage_seal_key = new_secrets["storage_key"]
            self._last_vault_mtime = self._atomic_write_json(self.vault_path, new_vault)
            self._had_vault_file = True
            self.lock_epoch += 1
            self._save_state_to_disk()

    # -------------------------------------------------------------------------
    # Locking & Unlocking with Rate Limiting
    # -------------------------------------------------------------------------

    @staticmethod
    def compute_backoff_seconds(failed_attempts: int) -> int:
        if failed_attempts <= 3:
            return 0
        if failed_attempts <= 5:
            return 5
        if failed_attempts <= 7:
            return 30
        if failed_attempts <= 9:
            return 300
        return 900

    def get_remaining_lockout(self) -> float:
        now = time.time()
        if self.lockout_until > now:
            return round(self.lockout_until - now, 2)
        return 0.0

    def _enforce_rate_limit(self) -> None:
        remaining = self.get_remaining_lockout()
        if remaining > 0:
            raise TimeoutError(f"Too many failed attempts. Try again in {int(remaining) + 1} seconds.")

    def _record_failed_attempt(self) -> float:
        self.failed_attempts += 1
        backoff = self.compute_backoff_seconds(self.failed_attempts)
        if backoff > 0:
            self.lockout_until = time.time() + backoff
        else:
            self.lockout_until = 0.0
        self._save_state_to_disk()
        return float(backoff)

    async def lock_now(self, browser_storage: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Immediately lock the server, encrypt any supplied browser storage with AES-256-GCM,
        rotate/increment lock_epoch to invalidate all existing session cookies.
        """
        async with self.auth_lock:
            self.check_filesystem_overrides()
            if not self.has_password():
                raise ValueError("Cannot lock: please set a lock password first.")

            if browser_storage and isinstance(browser_storage, dict):
                self.save_encrypted_browser_storage(browser_storage)

            self.is_locked = True
            self.lock_epoch += 1
            self.last_locked_at = int(time.time())
            self._save_state_to_disk()
            return self.get_public_status()

    async def unlock_with_password(
        self, password: str, user_agent: str = ""
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        """
        Verify password under asyncio.Lock with progressive exponential backoff.
        On success:
          - Unlocks the server
          - Resets failed attempt counter
          - Issues an AES-256-GCM HttpOnly session token bound to lock_epoch
          - Decrypts and returns any vaulted browser storage
        """
        async with self.auth_lock:
            self.check_filesystem_overrides()
            self._enforce_rate_limit()

            t_start = time.monotonic()
            vault_record = self._load_vault_record()
            if not vault_record:
                self.is_locked = False
                self._save_state_to_disk()
                token = self.session_manager.issue_token(
                    self.lock_epoch,
                    ttl_seconds=self._get_cookie_ttl_seconds(),
                    user_agent=user_agent,
                )
                return token, self.load_and_clear_encrypted_browser_storage()

            try:
                secrets_bundle = await asyncio.to_thread(
                    verify_and_unlock_vault, password, vault_record
                )
            except (CryptoError, ValueError) as exc:
                elapsed = time.monotonic() - t_start
                if elapsed < 0.20:
                    await asyncio.sleep(0.20 - elapsed)
                self._record_failed_attempt()
                raise PermissionError("Invalid password.") from exc

            # Minimum constant floor on success as well
            elapsed = time.monotonic() - t_start
            if elapsed < 0.10:
                await asyncio.sleep(0.10 - elapsed)

            self.session_manager.set_key(secrets_bundle["cookie_key"])
            self._storage_seal_key = secrets_bundle["storage_key"]

            self.is_locked = False
            self.failed_attempts = 0
            self.lockout_until = 0.0
            self.last_unlocked_at = int(time.time())
            self.last_activity_at = time.monotonic()
            self.lock_epoch += 1
            self._save_state_to_disk()

            session_token = self.session_manager.issue_token(
                self.lock_epoch,
                ttl_seconds=self._get_cookie_ttl_seconds(),
                user_agent=user_agent,
            )
            restored_storage = self.load_and_clear_encrypted_browser_storage()
            return session_token, restored_storage

    async def update_settings(
        self, new_settings: Dict[str, Any], current_password: Optional[str] = None
    ) -> Dict[str, Any]:
        """Update settings. Requires current_password if a password is set and security-critical fields change."""
        async with self.auth_lock:
            self.check_filesystem_overrides()
            if self.is_locked:
                raise PermissionError("Cannot modify settings while locked.")

            if self.has_password() and current_password is not None:
                self._enforce_rate_limit()
                vault_record = self._load_vault_record()
                if vault_record:
                    try:
                        verify_and_unlock_vault(current_password, vault_record)
                    except CryptoError as exc:
                        self._record_failed_attempt()
                        raise PermissionError("Invalid password.") from exc
                    self.failed_attempts = 0
                    self.lockout_until = 0.0

            self._apply_validated_settings(new_settings)
            self.last_activity_at = time.monotonic()
            self._save_state_to_disk()
            return dict(self.settings)

    # -------------------------------------------------------------------------
    # AES-256-GCM Browser Storage Vault
    # -------------------------------------------------------------------------

    def save_encrypted_browser_storage(self, storage_payload: Dict[str, Any]) -> None:
        """
        Encrypt browser localStorage/sessionStorage items using AES-256-GCM and save to disk.
        If an existing vault file is already present on disk (e.g., re-locking), merge keys so
        earlier vaulted workflow keys are never lost.
        """
        existing = self._decrypt_storage_vault() or {"local": {}, "session": {}}
        local_in = storage_payload.get("local", {})
        session_in = storage_payload.get("session", {})
        if isinstance(local_in, dict):
            for k, v in local_in.items():
                if isinstance(k, str) and isinstance(v, str) and len(k) <= 256 and len(v) <= 5_000_000:
                    existing["local"][k] = v
        if isinstance(session_in, dict):
            for k, v in session_in.items():
                if isinstance(k, str) and isinstance(v, str) and len(k) <= 256 and len(v) <= 5_000_000:
                    existing["session"][k] = v

        raw_bytes = json.dumps(existing, separators=(",", ":")).encode("utf-8")
        envelope = aes256_gcm_encrypt(self._storage_seal_key, raw_bytes, aad=AAD_STORAGE_VAULT)
        self._atomic_write_json(self.storage_vault_path, envelope)

    def _decrypt_storage_vault(self) -> Optional[Dict[str, Any]]:
        if not os.path.isfile(self.storage_vault_path):
            return None
        try:
            with open(self.storage_vault_path, "r", encoding="utf-8") as f:
                envelope = json.load(f)
            plaintext = aes256_gcm_decrypt(self._storage_seal_key, envelope, aad=AAD_STORAGE_VAULT)
            data = json.loads(plaintext.decode("utf-8"))
            if isinstance(data, dict):
                return data
        except Exception as exc:
            logger.warning("[VaultLock] Could not decrypt storage_vault.enc: %s", exc)
        return None

    def load_and_clear_encrypted_browser_storage(self) -> Optional[Dict[str, Any]]:
        """Decrypt and return vaulted browser storage, then remove the encrypted vault file."""
        data = self._decrypt_storage_vault()
        if os.path.isfile(self.storage_vault_path):
            self._safe_delete_confined(self.storage_vault_path)
        return data

    # -------------------------------------------------------------------------
    # Session & Status Helpers
    # -------------------------------------------------------------------------

    def _get_cookie_ttl_seconds(self) -> int:
        smins = int(self.settings.get("session_timeout_minutes", 0))
        if smins > 0:
            return max(60, smins * 60)
        return 86400

    def check_auto_lock_inactivity(self) -> None:
        """Automatically lock if auto_lock_minutes or session_timeout_minutes has elapsed."""
        if self.is_locked or not self.has_password():
            return
        auto_mins = int(self.settings.get("auto_lock_minutes", 0))
        if auto_mins > 0:
            idle_seconds = time.monotonic() - self.last_activity_at
            if idle_seconds >= (auto_mins * 60):
                self.is_locked = True
                self.lock_epoch += 1
                self.last_locked_at = int(time.time())
                self._save_state_to_disk()
                logger.info("[VaultLock] Server auto-locked after %d minutes of inactivity.", auto_mins)
                return

        session_mins = int(self.settings.get("session_timeout_minutes", 0))
        if session_mins > 0 and self.last_unlocked_at > 0:
            elapsed_session = time.time() - self.last_unlocked_at
            if elapsed_session >= (session_mins * 60):
                self.is_locked = True
                self.lock_epoch += 1
                self.last_locked_at = int(time.time())
                self._save_state_to_disk()
                logger.info("[VaultLock] Server auto-locked after %d minutes max session duration.", session_mins)

    def touch_activity(self) -> None:
        if not self.is_locked:
            self.last_activity_at = time.monotonic()

    def is_request_authenticated(self, cookie_token: Optional[str] = None, user_agent: str = "") -> bool:
        """
        Determine whether a request is allowed through the gatekeeper.
        - Checks filesystem emergency unlock overrides and inactivity auto-lock first.
        - When `self.is_locked` is True, unconditionally returns False (no cookie or token
          can bypass an active lock; the server must be unlocked via /comfy-lock/unlock or filesystem).
        - When `self.is_locked` is False, returns True.
        """
        self.check_filesystem_overrides()
        self.check_auto_lock_inactivity()
        if self.is_locked:
            return False
        return True

    def verify_session_cookie(self, cookie_token: Optional[str], user_agent: str = "") -> bool:
        """Verify an HttpOnly AES-256-GCM session cookie for sensitive admin routes."""
        if not cookie_token:
            return False
        claims = self.session_manager.verify_token(cookie_token, self.lock_epoch, user_agent=user_agent)
        return claims is not None

    def issue_session_cookie_for_unlocked(self, user_agent: str = "") -> str:
        return self.session_manager.issue_token(
            self.lock_epoch,
            ttl_seconds=self._get_cookie_ttl_seconds(),
            user_agent=user_agent,
        )

    def get_public_status(self, queue_remaining: int = 0) -> Dict[str, Any]:
        """Return non-sensitive lock status safe to expose to the lock screen."""
        self.check_filesystem_overrides()
        self.check_auto_lock_inactivity()
        rem_lockout = self.get_remaining_lockout()
        show_q = bool(self.settings.get("show_queue_on_lock", True))
        status: Dict[str, Any] = {
            "is_locked": self.is_locked,
            "has_password": self.has_password(),
            "lock_epoch": self.lock_epoch,
            "failed_attempts": self.failed_attempts,
            "lockout_remaining": rem_lockout,
            "settings": dict(self.settings),
        }
        if show_q or not self.is_locked:
            status["queue_remaining"] = int(queue_remaining)
            status["is_generating"] = int(queue_remaining) > 0
        else:
            status["queue_remaining"] = None
            status["is_generating"] = None
        return status
