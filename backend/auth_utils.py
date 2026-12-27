"""
Authentication, password hashing, and session utilities for ComfyUI-Lock.
Uses Python standard library (hashlib, hmac, secrets).
"""

import hashlib
import hmac
import secrets
import threading
import time
import unicodedata
from typing import Optional, Tuple

SALT_BYTES = 16
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LEN = 32
PBKDF2_ITERATIONS = 310_000
MAX_ACTIVE_SESSIONS = 1024


def normalize_password(password: str) -> bytes:
    """Normalize password to NFKC form and UTF-8 bytes."""
    if not isinstance(password, str):
        raise ValueError("Password must be a string.")
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def _derive_key(norm: bytes, salt: bytes, algo: str = "scrypt") -> Tuple[str, bytes]:
    """Derive a fixed-length key using Scrypt (preferred) or PBKDF2-SHA256 fallback."""
    if algo == "scrypt":
        try:
            derived = hashlib.scrypt(
                norm,
                salt=salt,
                n=SCRYPT_N,
                r=SCRYPT_R,
                p=SCRYPT_P,
                maxmem=64 * 1024 * 1024,
                dklen=KEY_LEN,
            )
            return "scrypt", derived
        except (AttributeError, ValueError):
            pass
    derived = hashlib.pbkdf2_hmac("sha256", norm, salt, PBKDF2_ITERATIONS, dklen=KEY_LEN)
    return "pbkdf2_sha256", derived


def hash_password(password: str, salt: Optional[bytes] = None) -> Tuple[str, str]:
    """
    Hash a password using Scrypt (or PBKDF2 fallback) with a CSPRNG salt.
    Returns (salt_hex, hash_hex).
    """
    norm = normalize_password(password)
    if len(norm) < 1:
        raise ValueError("Password cannot be empty.")
    if salt is None:
        salt = secrets.token_bytes(SALT_BYTES)

    _, derived = _derive_key(norm, salt, algo="scrypt")
    return salt.hex(), derived.hex()


def verify_password(password: str, salt_hex: str, hash_hex: str, algo: str = "scrypt") -> bool:
    """Constant-time verification of a password against stored salt and hash."""
    if (
        not password
        or not isinstance(password, str)
        or not salt_hex
        or not isinstance(salt_hex, str)
        or not hash_hex
        or not isinstance(hash_hex, str)
    ):
        return False
    try:
        norm = normalize_password(password)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        _, derived = _derive_key(norm, salt, algo=algo or "scrypt")
        return secrets.compare_digest(derived, expected)
    except Exception:
        return False


def generate_csrf_token() -> str:
    """Generate a secure 32-byte CSRF token."""
    return secrets.token_hex(32)


def verify_csrf_token(token: Optional[str], expected: str) -> bool:
    """Verify CSRF token using constant-time comparison."""
    if not token or not expected or not isinstance(token, str) or not isinstance(expected, str):
        return False
    return secrets.compare_digest(token, expected)


class SessionManager:
    """
    Manages signed HttpOnly session cookies.
    Token format: session_id:expires_at:epoch:hmac_signature
    When the server is locked (or password changed), the epoch is incremented,
    immediately invalidating all existing session cookies.
    """

    def __init__(self, secret_key: Optional[bytes] = None):
        self.secret_key = secret_key or secrets.token_bytes(32)
        self._lock = threading.RLock()
        self._active_sessions: dict[str, int] = {}

    @property
    def active_sessions(self) -> set[str]:
        """Return snapshot of active session IDs."""
        with self._lock:
            return set(self._active_sessions.keys())

    def _prune_expired_locked(self, now: Optional[float] = None) -> None:
        current = time.time() if now is None else now
        expired = [sid for sid, exp in self._active_sessions.items() if current > exp]
        for sid in expired:
            del self._active_sessions[sid]
        if len(self._active_sessions) > MAX_ACTIVE_SESSIONS:
            oldest = sorted(self._active_sessions.items(), key=lambda kv: kv[1])
            for sid, _ in oldest[: len(self._active_sessions) - MAX_ACTIVE_SESSIONS]:
                del self._active_sessions[sid]

    def create_session(self, epoch: int, max_age: int = 86400 * 7) -> str:
        """Create a signed session token."""
        session_id = secrets.token_urlsafe(24)
        expires_at = int(time.time()) + int(max_age)
        payload = f"{session_id}:{expires_at}:{epoch}"
        sig = hmac.new(self.secret_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        with self._lock:
            self._prune_expired_locked()
            self._active_sessions[session_id] = expires_at
        return f"{payload}:{sig}"

    def validate_session(self, token: Optional[str], current_epoch: int) -> bool:
        """Validate signature, expiration, active status, and epoch match."""
        if not token or not isinstance(token, str):
            return False

        parts = token.split(":")
        if len(parts) != 4:
            return False

        session_id, exp_str, epoch_str, sig = parts
        payload = f"{session_id}:{exp_str}:{epoch_str}"
        expected_sig = hmac.new(self.secret_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

        if not secrets.compare_digest(sig, expected_sig):
            return False

        try:
            expires_at = int(exp_str)
            token_epoch = int(epoch_str)
        except ValueError:
            return False

        now = time.time()
        with self._lock:
            if now > expires_at:
                self._active_sessions.pop(session_id, None)
                return False

            if token_epoch != current_epoch:
                return False

            return session_id in self._active_sessions

    def revoke_all(self) -> None:
        """Revoke all active sessions."""
        with self._lock:
            self._active_sessions.clear()

    def revoke_session(self, token: Optional[str]) -> None:
        """Revoke a single session."""
        if token and isinstance(token, str):
            parts = token.split(":")
            if parts:
                with self._lock:
                    self._active_sessions.pop(parts[0], None)
