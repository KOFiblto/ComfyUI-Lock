"""
State management, persistence, rate limiting, remote/LAN access policy,
network exposure detection, and filesystem recovery for ComfyUI-Lock.
All runtime user data is stored strictly in:
  ComfyUI/user/default/ComfyUI-Lock/
"""

import asyncio
from collections import deque
import ipaddress
import json
import logging
import os
import socket
import stat
import tempfile
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple, Union

from .auth_utils import (
    SessionManager,
    generate_csrf_token,
    hash_password,
    verify_password,
)

logger = logging.getLogger("ComfyUI-Lock")

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

VALID_RESTART_MODES = ("persist", "always_locked", "always_unlocked")
VALID_LOCK_MODES = ("in_place", "hard_unload")
VALID_NETWORK_MODES = ("allow_all", "block_non_local", "whitelist", "blacklist")
VALID_PRIVATE_MASK_STYLES = ("opaque", "blur")

MAX_POLICY_ENTRIES = 500
MAX_RECENT_BLOCKED = 50

DEFAULT_SETTINGS: Dict[str, Any] = {
    "restart_mode": "persist",      # "persist" | "always_locked" | "always_unlocked"
    "lock_mode": "in_place",        # "in_place" | "hard_unload"
    "auto_lock_minutes": 0,         # 0 = disabled, >0 = minutes of inactivity before auto-lock
}

DEFAULT_PRIVATE_SETTINGS: Dict[str, Any] = {
    "hide_media": True,
    "hide_text": True,
    "hide_node_titles": True,
    "mask_style": "opaque",             # "opaque" | "blur"
    "require_password_to_exit": True,
    "mask_backend_media": True,
    "persist_across_restart": False,
}

_PRIVATE_BOOL_KEYS = (
    "hide_media",
    "hide_text",
    "hide_node_titles",
    "require_password_to_exit",
    "mask_backend_media",
    "persist_across_restart",
)

DEFAULT_NETWORK_POLICY: Dict[str, Any] = {
    "mode": "allow_all",                    # "allow_all" | "block_non_local" | "whitelist" | "blacklist"
    "whitelist": [],                        # List of IP/CIDR strings
    "blacklist": [],                        # List of IP/CIDR strings (loopback stripped)
    "allow_remote_password_bypass": False,  # Allow valid password cookie for block_non_local/whitelist
}

_IPV4_LOOPBACK_NET = ipaddress.IPv4Network("127.0.0.0/8")
_IPV6_LOOPBACK_NET = ipaddress.IPv6Network("::1/128")


# ---------------------------------------------------------------------------
# IP normalization, validation & network policy helpers
# ---------------------------------------------------------------------------

def normalize_ip(raw_ip: Optional[Any]) -> Optional[IPAddress]:
    """
    Parse and normalize an IP address string (or ipaddress object).
    Converts IPv4-mapped IPv6 addresses (e.g. ::ffff:192.168.1.5) to IPv4.
    """
    if raw_ip is None:
        return None
    if isinstance(raw_ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        addr: IPAddress = raw_ip
    elif isinstance(raw_ip, str):
        text = raw_ip.strip()
        if not text:
            return None
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1].strip()
        if "%" in text:
            text = text.split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return None
    else:
        return None

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_loopback_ip(raw_ip: Optional[Any]) -> bool:
    """Return True iff raw_ip resolves to a loopback address (127.0.0.0/8, ::1, ::ffff:127.x.x.x)."""
    addr = normalize_ip(raw_ip)
    if addr is None:
        return False
    return bool(addr.is_loopback)


def get_client_ip_str(request: Any, trust_proxy_headers: bool = False) -> str:
    """
    Extract normalized client IP string from an aiohttp request.
    Never trusts spoofable X-Forwarded-For unless trust_proxy_headers=True AND peer is loopback.
    """
    raw_remote = getattr(request, "remote", None)
    if trust_proxy_headers and raw_remote and is_loopback_ip(raw_remote):
        headers = getattr(request, "headers", None)
        if headers is not None:
            xff = headers.get("X-Forwarded-For", "")
            if xff:
                candidate = xff.split(",", 1)[0].strip()
                norm_xff = normalize_ip(candidate)
                if norm_xff is not None:
                    return str(norm_xff)

    addr = normalize_ip(raw_remote)
    if addr is not None:
        return str(addr)
    return str(raw_remote) if raw_remote else ""


def is_request_local(request: Any, trust_proxy_headers: bool = False) -> bool:
    """Return True iff the request originates from loopback."""
    ip_str = get_client_ip_str(request, trust_proxy_headers=trust_proxy_headers)
    return is_loopback_ip(ip_str)


def parse_ip_or_network(entry: Any) -> Tuple[IPNetwork, str]:
    """
    Validate and normalize an IP address or CIDR entry via ipaddress.ip_network(..., strict=False).
    Converts IPv4-mapped IPv6 networks (prefixlen >= 96) to equivalent IPv4 networks.
    Returns (network_obj, canonical_str). Raises ValueError on invalid input.
    """
    if not isinstance(entry, str):
        raise ValueError(f"Invalid IP/CIDR entry: {entry!r} (must be a string)")
    text = entry.strip()
    if not text:
        raise ValueError("IP/CIDR entry cannot be empty.")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if "%" in text:
        raise ValueError(f"Invalid IP/CIDR entry: '{text}'")

    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IP or CIDR entry: '{text}'") from exc

    # Convert IPv4-mapped IPv6 networks (e.g. ::ffff:192.168.1.5/128) to IPv4
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96:
        mapped = net.network_address.ipv4_mapped
        if mapped is not None:
            net = ipaddress.IPv4Network(f"{mapped}/{net.prefixlen - 96}", strict=False)

    if net.num_addresses == 1:
        canonical = str(net.network_address)
    else:
        canonical = str(net)
    return net, canonical


def _is_pure_loopback_network(net: IPNetwork) -> bool:
    """Return True if the entire network is strictly loopback (e.g. 127.0.0.1, 127.0.0.0/8, ::1)."""
    if isinstance(net, ipaddress.IPv4Network):
        return net.subnet_of(_IPV4_LOOPBACK_NET)
    return net.subnet_of(_IPV6_LOOPBACK_NET)


def validate_ip_list(
    raw_list: Any,
    *,
    field_name: str,
    strip_loopback: bool = False,
) -> Tuple[List[str], List[str]]:
    """
    Validate and normalize a list of IP/CIDR strings.
    Returns (cleaned_entries, ignored_loopback_entries).
    Raises ValueError on invalid entries.
    """
    if not isinstance(raw_list, list):
        raise ValueError(f"'{field_name}' must be a list of IP or CIDR strings.")
    if len(raw_list) > MAX_POLICY_ENTRIES:
        raise ValueError(f"'{field_name}' exceeds maximum of {MAX_POLICY_ENTRIES} entries.")

    cleaned: List[str] = []
    seen: set[str] = set()
    ignored_loopback: List[str] = []

    for item in raw_list:
        if isinstance(item, str) and not item.strip():
            continue
        net, canonical = parse_ip_or_network(item)
        if strip_loopback and _is_pure_loopback_network(net):
            ignored_loopback.append(canonical)
            continue
        if canonical not in seen:
            seen.add(canonical)
            cleaned.append(canonical)

    return cleaned, ignored_loopback


def _compile_networks(entries: List[str]) -> List[IPNetwork]:
    nets: List[IPNetwork] = []
    for entry in entries:
        try:
            net, _ = parse_ip_or_network(entry)
            nets.append(net)
        except ValueError:
            continue
    return nets


def _ip_matches_any(addr: IPAddress, networks: List[IPNetwork]) -> bool:
    for net in networks:
        if addr.version == net.version and addr in net:
            return True
    return False


def evaluate_network_policy(
    client_ip: Optional[Any],
    policy: Dict[str, Any],
    *,
    has_password: bool = False,
    is_authenticated: bool = False,
    compiled_whitelist: Optional[List[IPNetwork]] = None,
    compiled_blacklist: Optional[List[IPNetwork]] = None,
) -> Tuple[str, str]:
    """
    Evaluate Remote / LAN Access Policy for a request's client IP.

    Returns (decision, reason):
      - ("allow", "")               -> permit request
      - ("require_auth", reason)    -> non-local IP may bypass with valid session cookie
      - ("block", reason)           -> hard 403 Forbidden

    Hardcoded invariant: loopback (127.0.0.1, ::1, ::ffff:127.0.0.1) is ALWAYS allowed.
    Explicit blacklist is ALWAYS blocked (password bypass never overrides blacklist).
    """
    mode = str(policy.get("mode", "allow_all"))
    if mode == "allow_all":
        return "allow", ""

    # HARDCODED INVARIANT: loopback can NEVER be blocked under any mode or rule.
    if is_loopback_ip(client_ip):
        return "allow", ""

    addr = normalize_ip(client_ip)
    if addr is None:
        return "block", "invalid_client_ip"

    allow_bypass = bool(policy.get("allow_remote_password_bypass", False))

    if mode == "block_non_local":
        if allow_bypass and has_password:
            if is_authenticated:
                return "allow", ""
            return "require_auth", "block_non_local"
        return "block", "block_non_local"

    if mode == "whitelist":
        wl = compiled_whitelist if compiled_whitelist is not None else _compile_networks(policy.get("whitelist", []))
        if _ip_matches_any(addr, wl):
            return "allow", ""
        if allow_bypass and has_password:
            if is_authenticated:
                return "allow", ""
            return "require_auth", "not_whitelisted"
        return "block", "not_whitelisted"

    if mode == "blacklist":
        bl = compiled_blacklist if compiled_blacklist is not None else _compile_networks(policy.get("blacklist", []))
        if _ip_matches_any(addr, bl):
            # Password bypass intentionally does NOT override an explicit blacklist rule.
            return "block", "blacklisted"
        return "allow", ""

    return "allow", ""


def _detect_local_lan_ips() -> List[str]:
    """Detect non-loopback local LAN IPv4 addresses via hostname enumeration."""
    found: set[str] = set()

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip_str = info[4][0]
            addr = normalize_ip(ip_str)
            if (
                isinstance(addr, ipaddress.IPv4Address)
                and not addr.is_loopback
                and not addr.is_unspecified
                and not addr.is_link_local
            ):
                found.add(str(addr))
    except OSError:
        pass

    def _sort_key(ip_text: str) -> Tuple[int, str]:
        addr = ipaddress.IPv4Address(ip_text)
        if addr.is_private:
            if ip_text.startswith("192.168."):
                return (0, ip_text)
            if ip_text.startswith("10."):
                return (1, ip_text)
            return (2, ip_text)
        return (3, ip_text)

    return sorted(found, key=_sort_key)


def _is_listen_address_exposed(listen_address: str) -> bool:
    """Return True if any configured listen host binds beyond loopback."""
    parts = [p.strip() for p in str(listen_address).split(",") if p.strip()]
    if not parts:
        return True
    for host in parts:
        cleaned = host.strip("[]")
        if cleaned in ("", "0.0.0.0", "::", "*"):
            return True
        if cleaned.lower() == "localhost":
            continue
        addr = normalize_ip(cleaned)
        if addr is None:
            # Non-IP hostname other than localhost may resolve externally
            return True
        if not addr.is_loopback:
            return True
    return False


def get_network_exposure(
    listen_address: Optional[str] = None,
    port: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Inspect ComfyUI's listen address/port and local LAN IPv4 addresses.
    Safe when called outside ComfyUI (falls back to 127.0.0.1:8188).
    """
    if listen_address is None or port is None:
        try:
            from comfy import cli_args  # type: ignore

            args = getattr(cli_args, "args", None)
            if args is not None:
                if listen_address is None:
                    listen_address = getattr(args, "listen", None)
                if port is None:
                    port = getattr(args, "port", None)
        except Exception:
            pass

    resolved_listen = str(listen_address) if listen_address is not None else "127.0.0.1"
    try:
        resolved_port = int(port) if port is not None else 8188
    except (TypeError, ValueError):
        resolved_port = 8188

    is_exposed = _is_listen_address_exposed(resolved_listen)
    local_ips = _detect_local_lan_ips()
    summary = (
        f"Exposed on LAN ({resolved_listen}:{resolved_port})"
        if is_exposed
        else f"Localhost only ({resolved_listen}:{resolved_port})"
    )

    return {
        "listen_address": resolved_listen,
        "port": resolved_port,
        "is_exposed": is_exposed,
        "local_ips": local_ips,
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# Filesystem confinement & atomic I/O
# ---------------------------------------------------------------------------

def resolve_extension_dir() -> str:
    """Return the canonical path to custom_nodes/ComfyUI-Lock."""
    return os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _is_within_dir(target: str, base: str) -> bool:
    try:
        return os.path.commonpath([base, target]) == base
    except ValueError:
        return False


def resolve_user_data_dir(custom_user_dir: Optional[str] = None) -> str:
    """
    Resolve and confine the user data directory strictly inside
    ComfyUI/user/default/ComfyUI-Lock, the extension directory, or system temp dir (for tests).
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

    if custom_user_dir is not None:
        real_custom = os.path.realpath(custom_user_dir)
        temp_dir = os.path.realpath(tempfile.gettempdir())
        allowed_bases = [base_user_lock_dir, ext_dir, temp_dir]
        if not any(_is_within_dir(real_custom, b) for b in allowed_bases):
            raise PermissionError(f"User data directory '{real_custom}' is outside allowed boundaries.")
        os.makedirs(real_custom, exist_ok=True)
        _set_secure_dir_permissions(real_custom)
        return real_custom

    os.makedirs(base_user_lock_dir, exist_ok=True)
    _set_secure_dir_permissions(base_user_lock_dir)
    return base_user_lock_dir


def _set_secure_dir_permissions(path: str) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, stat.S_IRWXU)  # 0o700 on POSIX
        except OSError:
            pass


def _atomic_write_json(file_path: str, data: Dict[str, Any]) -> None:
    """Write JSON data atomically using a temp file and os.replace, with guaranteed temp cleanup on error."""
    dir_path = os.path.dirname(file_path)
    os.makedirs(dir_path, exist_ok=True)
    tmp_path = f"{file_path}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
    raw = json.dumps(data, indent=2)
    try:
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
    except BaseException:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _sanitize_settings(raw: Any) -> Dict[str, Any]:
    """Validate and merge settings from disk safely."""
    result = dict(DEFAULT_SETTINGS)
    if not isinstance(raw, dict):
        return result
    if raw.get("restart_mode") in VALID_RESTART_MODES:
        result["restart_mode"] = raw["restart_mode"]
    if raw.get("lock_mode") in VALID_LOCK_MODES:
        result["lock_mode"] = raw["lock_mode"]
    if "auto_lock_minutes" in raw:
        val = raw["auto_lock_minutes"]
        if isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= 1440:
            result["auto_lock_minutes"] = val
    return result


def _sanitize_private_settings(raw: Any) -> Dict[str, Any]:
    """Validate and merge Private Mode settings from disk safely."""
    result = dict(DEFAULT_PRIVATE_SETTINGS)
    if not isinstance(raw, dict):
        return result
    for key in _PRIVATE_BOOL_KEYS:
        if isinstance(raw.get(key), bool):
            result[key] = raw[key]
    mask_style = raw.get("mask_style")
    if isinstance(mask_style, str) and mask_style in VALID_PRIVATE_MASK_STYLES:
        result["mask_style"] = mask_style
    return result


def _sanitize_network_policy(raw: Any) -> Dict[str, Any]:
    """Validate and normalize a network policy dict loaded from disk."""
    result = {
        "mode": DEFAULT_NETWORK_POLICY["mode"],
        "whitelist": [],
        "blacklist": [],
        "allow_remote_password_bypass": False,
    }
    if not isinstance(raw, dict):
        return result

    mode = raw.get("mode")
    if isinstance(mode, str) and mode in VALID_NETWORK_MODES:
        result["mode"] = mode

    if isinstance(raw.get("allow_remote_password_bypass"), bool):
        result["allow_remote_password_bypass"] = raw["allow_remote_password_bypass"]

    wl = raw.get("whitelist")
    if isinstance(wl, list):
        clean_wl: List[str] = []
        seen_wl: set[str] = set()
        for entry in wl[:MAX_POLICY_ENTRIES]:
            try:
                _, canonical = parse_ip_or_network(entry)
                if canonical not in seen_wl:
                    seen_wl.add(canonical)
                    clean_wl.append(canonical)
            except ValueError:
                continue
        result["whitelist"] = clean_wl

    bl = raw.get("blacklist")
    if isinstance(bl, list):
        clean_bl: List[str] = []
        seen_bl: set[str] = set()
        for entry in bl[:MAX_POLICY_ENTRIES]:
            try:
                net, canonical = parse_ip_or_network(entry)
                if _is_pure_loopback_network(net):
                    continue
                if canonical not in seen_bl:
                    seen_bl.add(canonical)
                    clean_bl.append(canonical)
            except ValueError:
                continue
        result["blacklist"] = clean_bl

    return result


# ---------------------------------------------------------------------------
# Main state manager
# ---------------------------------------------------------------------------

class VaultLockState:
    """
    Thread-safe manager for lock status, password verification, session cookies,
    rate-limiting, Remote/LAN access policy, and filesystem emergency recovery.
    """

    def __init__(self, user_dir: Optional[str] = None):
        self._lock = threading.RLock()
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
        self._pending_lock_until = 0.0
        self._has_password_cached: bool = False
        self._vault_stat_key: Optional[Tuple[int, int]] = None

        self.is_locked = False
        self.is_private = False
        self.settings: Dict[str, Any] = dict(DEFAULT_SETTINGS)
        self.private_settings: Dict[str, Any] = dict(DEFAULT_PRIVATE_SETTINGS)
        self.network_policy: Dict[str, Any] = _sanitize_network_policy(DEFAULT_NETWORK_POLICY)
        self._compiled_whitelist: List[IPNetwork] = []
        self._compiled_blacklist: List[IPNetwork] = []
        self._recent_blocked: Deque[Dict[str, Any]] = deque(maxlen=MAX_RECENT_BLOCKED)

        self._load_vault_and_state()
        self._write_recovery_helper()

    def _refresh_has_password_locked(self) -> bool:
        """Check vault file with (mtime_ns, size) caching to avoid repeated disk reads."""
        try:
            st = os.stat(self.vault_path)
        except OSError:
            self._vault_stat_key = None
            self._has_password_cached = False
            return False

        stat_key = (st.st_mtime_ns, st.st_size)
        if stat_key == self._vault_stat_key:
            return self._has_password_cached

        try:
            with open(self.vault_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            has_pw = bool(isinstance(data, dict) and data.get("hash") and data.get("salt"))
        except Exception:
            has_pw = False

        self._vault_stat_key = stat_key
        self._has_password_cached = has_pw
        return has_pw

    def has_password(self) -> bool:
        """Check if a password has been set and vault file exists."""
        with self._lock:
            return self._refresh_has_password_locked()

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
        with self._lock:
            epoch = self.auth_epoch
        return self.session_manager.validate_session(cookie, epoch)

    def record_activity(self) -> None:
        """Record user activity timestamp for auto-lock timeout calculation."""
        with self._lock:
            self._last_activity = time.time()

    def check_inactivity_timeout(self) -> bool:
        """Auto-lock if auto_lock_minutes > 0 and user has been idle."""
        with self._lock:
            if self.is_locked:
                return False
            minutes = int(self.settings.get("auto_lock_minutes", 0))
            if minutes <= 0:
                return False
            idle_seconds = time.time() - self._last_activity
            if idle_seconds < minutes * 60:
                return False
            if not self._refresh_has_password_locked():
                return False
            logger.info("[ComfyUI-Lock] Auto-locking due to %d minutes inactivity.", minutes)
            self.lock_now()
            return True

    def lock_now(self, pending: bool = False) -> Dict[str, Any]:
        """
        Engage lock mode immediately:
        1. Set is_locked = True.
        2. Increment auth_epoch to immediately invalidate existing session cookies.
        3. Revoke all active sessions.
        4. Persist state to disk.

        When pending=True the browser requested a lock before navigating to
        /comfy-lock; if the navigation is aborted, cancel_pending_lock rolls it back.
        """
        with self._lock:
            self.is_locked = True
            self.auth_epoch += 1
            self.session_manager.revoke_all()
            self._pending_lock_until = time.time() + 15.0 if pending else 0.0
            self._save_state()
            return self.get_public_status()

    def confirm_pending_lock(self) -> None:
        """Finalize a pending lock once the lock screen navigation succeeds."""
        with self._lock:
            self._pending_lock_until = 0.0

    def cancel_pending_lock(self) -> bool:
        """
        Undo a lock initiated by the browser whose navigation was cancelled
        before the lock screen loaded. Returns True only for unexpired pending locks.
        """
        with self._lock:
            if not self.is_locked or self._pending_lock_until <= 0:
                return False
            if time.time() > self._pending_lock_until:
                self._pending_lock_until = 0.0
                return False

            self._pending_lock_until = 0.0
            self.is_locked = False
            self.auth_epoch += 1
            self.session_manager.revoke_all()
            self._save_state()
            logger.info("[ComfyUI-Lock] Cancelled pending lock (navigation aborted).")
            return True

    async def unlock_with_password(self, password: str) -> str:
        """
        Verify password and issue a signed session token.
        Serialized through asyncio.Lock with progressive rate-limiting.

        When a password is configured, unlocking issues a per-browser session cookie
        while keeping server-wide lock enforcement active for unauthenticated browsers.
        """
        async with self._auth_lock:
            with self._lock:
                rem = self.get_remaining_lockout()
                if rem > 0:
                    raise TimeoutError(f"Too many failed attempts. Locked out for {int(rem) + 1}s.")

                has_pw = self.has_password()
                if not has_pw:
                    self.is_locked = False
                    self._save_state()
                    return self.session_manager.create_session(self.auth_epoch)

                try:
                    with open(self.vault_path, "r", encoding="utf-8") as fh:
                        vault = json.load(fh)
                    salt_hex = vault.get("salt", "")
                    hash_hex = vault.get("hash", "")
                    algo = vault.get("algo", "scrypt")
                except Exception as exc:
                    raise PermissionError("Failed to read password vault.") from exc

            # Run KDF verification off the event loop
            valid = await asyncio.to_thread(verify_password, password, salt_hex, hash_hex, algo)
            with self._lock:
                if not valid:
                    self.failed_attempts += 1
                    backoff = self._compute_backoff(self.failed_attempts)
                    if backoff > 0:
                        self.lockout_until = time.time() + backoff
                    rem = self.get_remaining_lockout()
                    msg = f"Invalid password. Locked out for {int(rem) + 1}s." if rem > 0 else "Invalid password."
                    raise PermissionError(msg)

                self.failed_attempts = 0
                self.lockout_until = 0.0
                self._last_activity = time.time()
                self._save_state()
                return self.session_manager.create_session(self.auth_epoch)

    async def set_initial_password(self, new_password: str) -> None:
        """Set the initial password vault."""
        async with self._auth_lock:
            with self._lock:
                if self.has_password():
                    raise PermissionError("Password already set. Use change_password instead.")
            if not isinstance(new_password, str) or len(new_password) < 4:
                raise ValueError("Password must be at least 4 characters.")

            salt_hex, hash_hex = await asyncio.to_thread(hash_password, new_password)
            with self._lock:
                if self.has_password():
                    raise PermissionError("Password already set. Use change_password instead.")
                _atomic_write_json(self.vault_path, {"salt": salt_hex, "hash": hash_hex})
                self._refresh_has_password_locked()
                self.is_locked = False
                self._last_activity = time.time()
                self._save_state()

    async def change_password(self, current_password: str, new_password: str) -> None:
        """Change the password after verifying the current password."""
        async with self._auth_lock:
            with self._lock:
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
                algo = vault.get("algo", "scrypt")

            valid = await asyncio.to_thread(verify_password, current_password, salt_hex, hash_hex, algo)
            if not valid:
                with self._lock:
                    self.failed_attempts += 1
                    backoff = self._compute_backoff(self.failed_attempts)
                    if backoff > 0:
                        self.lockout_until = time.time() + backoff
                raise PermissionError("Current password incorrect.")

            new_salt_hex, new_hash_hex = await asyncio.to_thread(hash_password, new_password)
            with self._lock:
                _atomic_write_json(self.vault_path, {"salt": new_salt_hex, "hash": new_hash_hex})
                self._refresh_has_password_locked()
                self.failed_attempts = 0
                self.lockout_until = 0.0
                self.auth_epoch += 1
                self.session_manager.revoke_all()
                self._last_activity = time.time()
                self._save_state()

    async def update_settings(self, new_settings: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and update configurable lock settings atomically."""
        if not isinstance(new_settings, dict):
            raise ValueError("Settings must be a JSON object.")

        with self._lock:
            updated = dict(self.settings)

            if "restart_mode" in new_settings:
                mode = new_settings["restart_mode"]
                if not isinstance(mode, str) or mode not in VALID_RESTART_MODES:
                    raise ValueError(
                        f"Invalid restart_mode '{mode}'. Must be one of: {', '.join(VALID_RESTART_MODES)}."
                    )
                updated["restart_mode"] = mode

            if "lock_mode" in new_settings:
                lock_mode = new_settings["lock_mode"]
                if not isinstance(lock_mode, str) or lock_mode not in VALID_LOCK_MODES:
                    raise ValueError(
                        f"Invalid lock_mode '{lock_mode}'. Must be one of: {', '.join(VALID_LOCK_MODES)}."
                    )
                updated["lock_mode"] = lock_mode

            if "auto_lock_minutes" in new_settings:
                raw_val = new_settings["auto_lock_minutes"]
                if isinstance(raw_val, bool):
                    raise ValueError("auto_lock_minutes must be an integer between 0 and 1440.")
                try:
                    val = int(raw_val)
                except (ValueError, TypeError) as exc:
                    raise ValueError("auto_lock_minutes must be an integer between 0 and 1440.") from exc
                if not (0 <= val <= 1440):
                    raise ValueError("auto_lock_minutes must be between 0 and 1440.")
                updated["auto_lock_minutes"] = val

            self.settings = updated
            self._save_state()
            return dict(self.settings)

    # ------------------------------------------------------------------
    # Private Mode (shares the single ComfyUI-Lock password)
    # ------------------------------------------------------------------

    def get_private_settings(self) -> Dict[str, Any]:
        """Return a copy of the current Private Mode settings."""
        with self._lock:
            return dict(self.private_settings)

    def update_private_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and atomically persist Private Mode settings."""
        if not isinstance(updates, dict):
            raise ValueError("private_settings must be a JSON object.")

        with self._lock:
            updated = dict(self.private_settings)

            for key in _PRIVATE_BOOL_KEYS:
                if key in updates:
                    val = updates[key]
                    if not isinstance(val, bool):
                        raise ValueError(f"'{key}' must be a boolean.")
                    updated[key] = val

            if "mask_style" in updates:
                style = updates["mask_style"]
                if not isinstance(style, str) or style not in VALID_PRIVATE_MASK_STYLES:
                    raise ValueError(
                        f"Invalid mask_style '{style}'. Must be one of: {', '.join(VALID_PRIVATE_MASK_STYLES)}."
                    )
                updated["mask_style"] = style

            self.private_settings = updated
            self._save_state()
            return dict(self.private_settings)

    def set_private_mode(self, enabled: bool) -> Dict[str, Any]:
        """Enable or disable Private Mode immediately and persist state."""
        with self._lock:
            self.is_private = bool(enabled)
            self._save_state()
            return self.get_public_status()

    async def verify_shared_password(self, password: str) -> None:
        """
        Verify the shared ComfyUI-Lock password using the same lock vault,
        asyncio serialization, and progressive rate-limiter as Screen Lock.
        """
        async with self._auth_lock:
            with self._lock:
                rem = self.get_remaining_lockout()
                if rem > 0:
                    raise TimeoutError(f"Too many failed attempts. Locked out for {int(rem) + 1}s.")

                if not self.has_password():
                    return

                try:
                    with open(self.vault_path, "r", encoding="utf-8") as fh:
                        vault = json.load(fh)
                    salt_hex = vault.get("salt", "")
                    hash_hex = vault.get("hash", "")
                    algo = vault.get("algo", "scrypt")
                except Exception as exc:
                    raise PermissionError("Failed to read password vault.") from exc

            valid = await asyncio.to_thread(verify_password, password, salt_hex, hash_hex, algo)
            with self._lock:
                if not valid:
                    self.failed_attempts += 1
                    backoff = self._compute_backoff(self.failed_attempts)
                    if backoff > 0:
                        self.lockout_until = time.time() + backoff
                    rem = self.get_remaining_lockout()
                    msg = f"Invalid password. Locked out for {int(rem) + 1}s." if rem > 0 else "Invalid password."
                    raise PermissionError(msg)

                self.failed_attempts = 0
                self.lockout_until = 0.0
                self._last_activity = time.time()
                self._save_state()

    async def exit_private_mode_with_password(self, password: str) -> Dict[str, Any]:
        """Exit Private Mode, verifying the shared password when required."""
        with self._lock:
            require_pw = bool(self.private_settings.get("require_password_to_exit", True))
            has_pw = self.has_password()

        if require_pw and has_pw:
            await self.verify_shared_password(password)

        return self.set_private_mode(False)

    # ------------------------------------------------------------------
    # Remote / LAN Access Policy
    # ------------------------------------------------------------------

    def get_network_policy(self) -> Dict[str, Any]:
        """Return a copy of the current Remote / LAN Access Policy."""
        with self._lock:
            return {
                "mode": self.network_policy["mode"],
                "whitelist": list(self.network_policy["whitelist"]),
                "blacklist": list(self.network_policy["blacklist"]),
                "allow_remote_password_bypass": bool(self.network_policy["allow_remote_password_bypass"]),
            }

    def update_network_policy(self, updates: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
        """
        Validate and atomically persist Remote / LAN Access Policy updates.
        Strips loopback IPs/CIDRs from blacklist so localhost can never be blocked.
        Returns (updated_policy_dict, ignored_loopback_entries).
        """
        if not isinstance(updates, dict):
            raise ValueError("Network policy payload must be a JSON object.")

        ignored_loopback: List[str] = []
        with self._lock:
            candidate = self.get_network_policy()

            if "mode" in updates:
                mode = updates["mode"]
                if not isinstance(mode, str) or mode not in VALID_NETWORK_MODES:
                    raise ValueError(
                        f"Invalid mode '{mode}'. Must be one of: {', '.join(VALID_NETWORK_MODES)}."
                    )
                candidate["mode"] = mode

            if "whitelist" in updates:
                cleaned_wl, _ = validate_ip_list(
                    updates["whitelist"], field_name="whitelist", strip_loopback=False
                )
                candidate["whitelist"] = cleaned_wl

            if "blacklist" in updates:
                cleaned_bl, ignored_loopback = validate_ip_list(
                    updates["blacklist"], field_name="blacklist", strip_loopback=True
                )
                candidate["blacklist"] = cleaned_bl

            if "allow_remote_password_bypass" in updates:
                bypass = updates["allow_remote_password_bypass"]
                if not isinstance(bypass, bool):
                    raise ValueError("'allow_remote_password_bypass' must be a boolean.")
                candidate["allow_remote_password_bypass"] = bypass

            self.network_policy = candidate
            self._recompile_network_lists_locked()
            self._save_state()
            return self.get_network_policy(), ignored_loopback

    def reset_network_policy(self) -> Dict[str, Any]:
        """Reset Remote / LAN Access Policy to allow_all with empty lists."""
        with self._lock:
            self.network_policy = _sanitize_network_policy(DEFAULT_NETWORK_POLICY)
            self._recompile_network_lists_locked()
            self._save_state()
            return self.get_network_policy()

    def evaluate_remote_access(self, client_ip: Optional[Any], is_authenticated: bool) -> Tuple[str, str]:
        """Evaluate Remote / LAN Access Policy using compiled network lists."""
        with self._lock:
            policy = self.network_policy
            if policy.get("mode", "allow_all") == "allow_all":
                return "allow", "allow_all"
            wl = self._compiled_whitelist
            bl = self._compiled_blacklist
            has_pw = self._has_password_cached
            return evaluate_network_policy(
                client_ip,
                policy,
                has_password=has_pw,
                is_authenticated=is_authenticated,
                compiled_whitelist=wl,
                compiled_blacklist=bl,
            )

    def record_blocked_request(self, ip: str, path: str, method: str, reason: str) -> None:
        """Append a blocked remote request entry to the in-memory ring buffer."""
        with self._lock:
            self._recent_blocked.append(
                {
                    "ip": str(ip or "unknown"),
                    "path": str(path or "/"),
                    "method": str(method or "GET"),
                    "timestamp": int(time.time()),
                    "reason": str(reason or "blocked"),
                }
            )

    def get_recent_blocked(self) -> List[Dict[str, Any]]:
        """Return recent blocked remote requests (newest first)."""
        with self._lock:
            return list(reversed(self._recent_blocked))

    def clear_recent_blocked(self) -> None:
        """Clear the recent blocked remote request log."""
        with self._lock:
            self._recent_blocked.clear()

    def _recompile_network_lists_locked(self) -> None:
        self._compiled_whitelist = _compile_networks(self.network_policy.get("whitelist", []))
        self._compiled_blacklist = _compile_networks(self.network_policy.get("blacklist", []))

    # ------------------------------------------------------------------
    # Rate limiting & filesystem recovery
    # ------------------------------------------------------------------

    def get_remaining_lockout(self) -> float:
        """Return remaining lockout seconds, or 0.0 if not locked out."""
        with self._lock:
            if self.lockout_until <= 0:
                return 0.0
            rem = self.lockout_until - time.time()
            return max(0.0, rem)

    def _compute_backoff(self, attempts: int) -> float:
        """Progressive backoff: 1-3 fails = 0s, 4 fails = 2s, 5 fails = 5s, 6+ fails = min(30s, 2**(attempts-3))."""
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
        Executes at most once every 1.5 seconds to avoid I/O overhead.
        """
        now = time.time()
        with self._lock:
            if now - self._last_fs_check < 1.5:
                return
            self._last_fs_check = now
        self._check_filesystem_overrides()

    def _check_filesystem_overrides(self) -> None:
        """Check for UNLOCK_NOW, RESET_NOW, RESET_NETWORK_POLICY_NOW, or deleted state files."""
        with self._lock:
            unlock_sentinel = os.path.join(self.user_dir, "UNLOCK_NOW")
            if os.path.isfile(unlock_sentinel):
                try:
                    os.remove(unlock_sentinel)
                except OSError:
                    pass
                changed = False
                if self.is_locked:
                    logger.info("[ComfyUI-Lock] Emergency UNLOCK_NOW file detected. Unlocking server.")
                    self.is_locked = False
                    self._pending_lock_until = 0.0
                    changed = True
                if self.failed_attempts or self.lockout_until:
                    self.failed_attempts = 0
                    self.lockout_until = 0.0
                    changed = True
                if changed:
                    self._save_state()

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
                self._vault_stat_key = None
                self._has_password_cached = False
                self.is_locked = False
                self.is_private = False
                self._pending_lock_until = 0.0
                self.failed_attempts = 0
                self.lockout_until = 0.0
                self.auth_epoch += 1
                self.session_manager.revoke_all()
                self._save_state()

            private_off_sentinel = os.path.join(self.user_dir, "PRIVATE_OFF_NOW")
            if os.path.isfile(private_off_sentinel):
                try:
                    os.remove(private_off_sentinel)
                except OSError:
                    pass
                changed = False
                if self.is_private:
                    logger.info("[ComfyUI-Lock] Emergency PRIVATE_OFF_NOW file detected. Disabling Private Mode.")
                    self.is_private = False
                    changed = True
                if self.failed_attempts or self.lockout_until:
                    self.failed_attempts = 0
                    self.lockout_until = 0.0
                    changed = True
                if changed:
                    self._save_state()

            reset_net_sentinel = os.path.join(self.user_dir, "RESET_NETWORK_POLICY_NOW")
            if os.path.isfile(reset_net_sentinel):
                try:
                    os.remove(reset_net_sentinel)
                except OSError:
                    pass
                logger.info("[ComfyUI-Lock] RESET_NETWORK_POLICY_NOW detected. Resetting policy to allow_all.")
                self.reset_network_policy()

            if not os.path.isfile(self.state_path) and self.is_locked:
                logger.info("[ComfyUI-Lock] lock_state.json removed. Unlocking server.")
                self.is_locked = False
                self._pending_lock_until = 0.0
                self._save_state()

            self._refresh_has_password_locked()
            if self._vault_stat_key is None and self.is_locked:
                logger.info("[ComfyUI-Lock] lock_vault.json removed. Unlocking server.")
                self.is_locked = False
                self._pending_lock_until = 0.0
                self._save_state()

    def get_public_status(self) -> Dict[str, Any]:
        """Return status dictionary for frontend / status API."""
        with self._lock:
            configured = self.has_password()
            settings_copy = dict(self.settings)
            return {
                "locked": self.is_locked,
                "is_locked": self.is_locked,
                "is_private": self.is_private,
                "private_mode": self.is_private,
                "private_settings": dict(self.private_settings),
                "configured": configured,
                "has_password": configured,
                "restart_mode": settings_copy["restart_mode"],
                "lock_mode": settings_copy["lock_mode"],
                "auto_lock_minutes": settings_copy["auto_lock_minutes"],
                "settings": settings_copy,
                "failed_attempts": self.failed_attempts,
                "lockout_remaining": round(self.get_remaining_lockout(), 1),
                "csrf_token": self.csrf_token,
            }

    def _load_vault_and_state(self) -> None:
        """Load settings, network policy, Private Mode, and initial lock status based on restart_mode."""
        with self._lock:
            was_locked = False
            was_private = False
            if os.path.isfile(self.state_path):
                try:
                    with open(self.state_path, "r", encoding="utf-8") as fh:
                        saved = json.load(fh)
                    if isinstance(saved, dict):
                        self.settings = _sanitize_settings(saved.get("settings"))
                        self.private_settings = _sanitize_private_settings(saved.get("private_settings"))
                        self.network_policy = _sanitize_network_policy(saved.get("network_policy"))
                        was_locked = bool(saved.get("is_locked", False))
                        was_private = bool(saved.get("is_private", False))
                except Exception as exc:
                    logger.warning("[ComfyUI-Lock] Failed to read lock_state.json, using defaults: %s", exc)
                    was_locked = False
                    was_private = False

            self._recompile_network_lists_locked()

            has_pw = self.has_password()
            mode = self.settings.get("restart_mode", "persist")

            if not has_pw:
                self.is_locked = False
            elif mode == "always_locked":
                self.is_locked = True
            elif mode == "always_unlocked":
                self.is_locked = False
            else:
                self.is_locked = was_locked

            if self.private_settings.get("persist_across_restart", False):
                self.is_private = was_private
            else:
                self.is_private = False

            self._save_state()

    def _save_state(self) -> None:
        """Persist current state, Private Mode, and network policy to lock_state.json atomically."""
        with self._lock:
            data = {
                "is_locked": self.is_locked,
                "is_private": self.is_private,
                "settings": dict(self.settings),
                "private_settings": dict(self.private_settings),
                "network_policy": self.get_network_policy(),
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
                        "Option 3: Reset Remote / LAN Access Policy\n"
                        "  - Run: python unlock_cli.py --reset-network-policy\n"
                        "  - Or create an empty file named RESET_NETWORK_POLICY_NOW in this folder.\n\n"
                        "Option 4: Disable Private Mode\n"
                        "  - Run: python unlock_cli.py --private-off\n"
                        "  - Or create an empty file named PRIVATE_OFF_NOW in this folder.\n\n"
                        "These take effect immediately without restarting ComfyUI.\n"
                    )
            except OSError:
                pass
