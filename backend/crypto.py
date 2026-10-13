"""
High-security cryptographic primitives for ComfyUI VaultLock.

Implements:
- Hardened Key Derivation: Scrypt (N=2^17, r=8, p=1, 256-bit salt) with PBKDF2-HMAC-SHA256 (600,000 iterations) fallback.
- Authenticated Encryption: AES-256-GCM (256-bit key, 96-bit random nonce, 128-bit authentication tag, context-bound AAD, and HMAC-SHA256 key commitment).
- Encrypted Session Token Manager: AES-256-GCM session cookies bound to lock_epoch, expiration, and User-Agent hash.
- Two-Step Ephemeral Ticket Manager: Single-use in-memory authorization tokens with strict TTL per SECURITY_AUDIT_PLAYBOOK.md Rule 6.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import unicodedata
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

AES_KEY_BYTES = 32  # 256 bits
GCM_NONCE_BYTES = 12  # 96 bits
SALT_BYTES = 32  # 256 bits
MAX_PASSWORD_CHARS = 512
MIN_PASSWORD_CHARS = 4

# Default KDF parameters (Scrypt N=2^17=131072, r=8, p=1 -> 128 MB memory-hard)
DEFAULT_SCRYPT_N = 2**17
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
DEFAULT_PBKDF2_ITERATIONS = 600_000

AAD_PASSWORD_VAULT = b"comfyui-vaultlock:password-vault:v1"
AAD_STORAGE_VAULT = b"comfyui-vaultlock:storage-vault:v1"
AAD_SESSION_TOKEN = b"comfyui-vaultlock:session-token:v1"


class CryptoError(Exception):
    """Raised when encryption, decryption, or verification fails."""


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise CryptoError("Invalid base64 input")
    padding = "=" * ((4 - len(text) % 4) % 4)
    try:
        return base64.urlsafe_b64decode((text + padding).encode("ascii"))
    except Exception as exc:
        raise CryptoError("Malformed base64 encoding") from exc


def normalize_password(password: str) -> bytes:
    """Normalize password with NFKC and validate length constraints."""
    if not isinstance(password, str):
        raise ValueError("Password must be a string.")
    normalized = unicodedata.normalize("NFKC", password)
    if len(normalized) < MIN_PASSWORD_CHARS:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_CHARS} characters long.")
    if len(normalized) > MAX_PASSWORD_CHARS:
        raise ValueError(f"Password must not exceed {MAX_PASSWORD_CHARS} characters.")
    return normalized.encode("utf-8")


def derive_master_key(
    password: str,
    salt: bytes,
    kdf_params: Optional[Dict[str, Any]] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """
    Derive a 256-bit (32-byte) cryptographic key from a password and 256-bit salt.
    Uses memory-hard Scrypt by default, with PBKDF2-HMAC-SHA256 fallback.
    """
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise CryptoError("Salt must be at least 16 bytes.")

    pw_bytes = normalize_password(password)
    params = dict(kdf_params) if kdf_params else {
        "algorithm": "scrypt",
        "n": DEFAULT_SCRYPT_N,
        "r": DEFAULT_SCRYPT_R,
        "p": DEFAULT_SCRYPT_P,
    }
    algo = params.get("algorithm", "scrypt")

    if algo == "scrypt":
        n = int(params.get("n", DEFAULT_SCRYPT_N))
        r = int(params.get("r", DEFAULT_SCRYPT_R))
        p = int(params.get("p", DEFAULT_SCRYPT_P))
        if n < 2**14 or n > 2**20 or (n & (n - 1)) != 0:
            raise CryptoError("Invalid Scrypt N parameter.")
        if r < 1 or r > 32 or p < 1 or p > 16:
            raise CryptoError("Invalid Scrypt r/p parameters.")
        try:
            kdf = Scrypt(salt=bytes(salt), length=AES_KEY_BYTES, n=n, r=r, p=p)
            key = kdf.derive(pw_bytes)
            return key, {"algorithm": "scrypt", "n": n, "r": r, "p": p}
        except MemoryError:
            # Graceful fallback on memory-constrained containers
            algo = "pbkdf2_sha256"
            params = {"algorithm": "pbkdf2_sha256", "iterations": DEFAULT_PBKDF2_ITERATIONS}

    if algo == "pbkdf2_sha256":
        iterations = int(params.get("iterations", DEFAULT_PBKDF2_ITERATIONS))
        if iterations < 100_000 or iterations > 10_000_000:
            raise CryptoError("Invalid PBKDF2 iteration count.")
        key = hashlib.pbkdf2_hmac("sha256", pw_bytes, bytes(salt), iterations, dklen=AES_KEY_BYTES)
        return key, {"algorithm": "pbkdf2_sha256", "iterations": iterations}

    raise CryptoError(f"Unsupported KDF algorithm: {algo}")


def compute_key_commitment(key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """Compute a 256-bit HMAC key commitment binding the AES-256 key, nonce, and AAD."""
    msg = b"comfyui-vaultlock:commitment:v1|" + nonce + b"|" + aad
    return hmac.new(key, msg, hashlib.sha256).digest()


def aes256_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> Dict[str, str]:
    """
    Encrypt bytes using AES-256-GCM with a fresh 96-bit cryptographic random nonce,
    128-bit GCM authentication tag, context-bound AAD, and HMAC-SHA256 key commitment.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != AES_KEY_BYTES:
        raise CryptoError("AES-256-GCM requires an exact 32-byte (256-bit) key.")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise CryptoError("Plaintext must be bytes.")

    nonce = os.urandom(GCM_NONCE_BYTES)
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, bytes(plaintext), bytes(aad) if aad else None)
    commitment = compute_key_commitment(bytes(key), nonce, bytes(aad) if aad else b"")

    return {
        "v": "1",
        "alg": "AES-256-GCM",
        "nonce": _b64e(nonce),
        "ct": _b64e(ciphertext),
        "kc": _b64e(commitment),
    }


def aes256_gcm_decrypt(key: bytes, envelope: Dict[str, Any], aad: bytes = b"") -> bytes:
    """
    Verify key commitment and decrypt an AES-256-GCM envelope.
    Raises CryptoError on any tampering, wrong key, or AAD mismatch.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != AES_KEY_BYTES:
        raise CryptoError("AES-256-GCM requires an exact 32-byte (256-bit) key.")
    if not isinstance(envelope, dict):
        raise CryptoError("Invalid ciphertext envelope.")
    if envelope.get("v") != "1" or envelope.get("alg") != "AES-256-GCM":
        raise CryptoError("Unsupported cipher envelope version or algorithm.")

    nonce = _b64d(envelope.get("nonce", ""))
    ciphertext = _b64d(envelope.get("ct", ""))
    stored_kc = _b64d(envelope.get("kc", ""))

    if len(nonce) != GCM_NONCE_BYTES or len(ciphertext) < 16 or len(stored_kc) != 32:
        raise CryptoError("Invalid nonce, tag, or key commitment length.")

    expected_kc = compute_key_commitment(bytes(key), nonce, bytes(aad) if aad else b"")
    if not hmac.compare_digest(stored_kc, expected_kc):
        raise CryptoError("Key commitment verification failed.")

    aesgcm = AESGCM(bytes(key))
    try:
        return aesgcm.decrypt(nonce, ciphertext, bytes(aad) if aad else None)
    except InvalidTag as exc:
        raise CryptoError("AES-256-GCM authentication tag verification failed.") from exc
    except Exception as exc:
        raise CryptoError("AES-256-GCM decryption failed.") from exc


def create_password_vault(
    password: str,
    existing_storage_key: Optional[bytes] = None,
    kdf_params: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    """
    Create a new AES-256-GCM encrypted password vault from the user's password.
    Returns (vault_dict_for_disk, unlocked_secrets_dict).
    Preserves `existing_storage_key` on password change if supplied so any encrypted
    data remains decryptable.
    """
    salt = os.urandom(SALT_BYTES)
    master_key, actual_kdf = derive_master_key(password, salt, kdf_params=kdf_params)

    cookie_key = os.urandom(AES_KEY_BYTES)
    storage_key = (
        bytes(existing_storage_key)
        if (existing_storage_key and len(existing_storage_key) == AES_KEY_BYTES)
        else os.urandom(AES_KEY_BYTES)
    )
    sentinel = secrets.token_hex(32)

    inner_payload = json.dumps(
        {
            "sentinel": sentinel,
            "cookie_key": _b64e(cookie_key),
            "storage_key": _b64e(storage_key),
            "created_at": int(time.time()),
        },
        separators=(",", ":"),
    ).encode("utf-8")

    envelope = aes256_gcm_encrypt(master_key, inner_payload, aad=AAD_PASSWORD_VAULT)
    sentinel_mac = hmac.new(master_key, sentinel.encode("utf-8"), hashlib.sha256).digest()

    vault_record = {
        "schema": "comfyui-vaultlock-v1",
        "salt": _b64e(salt),
        "kdf": actual_kdf,
        "envelope": envelope,
        "sentinel_mac": _b64e(sentinel_mac),
        "updated_at": int(time.time()),
    }
    secrets_bundle = {
        "cookie_key": cookie_key,
        "storage_key": storage_key,
    }
    return vault_record, secrets_bundle


def verify_and_unlock_vault(password: str, vault_record: Dict[str, Any]) -> Dict[str, bytes]:
    """
    Verify a candidate password against a stored vault record in constant time
    and return the decrypted internal 256-bit keys (`cookie_key`, `storage_key`).
    Raises CryptoError if the password is wrong or the vault is tampered with.
    """
    if not isinstance(vault_record, dict) or vault_record.get("schema") != "comfyui-vaultlock-v1":
        raise CryptoError("Malformed or unsupported vault record.")

    try:
        salt = _b64d(vault_record.get("salt", ""))
        kdf_params = vault_record.get("kdf", {})
        envelope = vault_record.get("envelope", {})
        stored_mac = _b64d(vault_record.get("sentinel_mac", ""))
    except Exception as exc:
        raise CryptoError("Corrupted vault metadata.") from exc

    try:
        master_key, _ = derive_master_key(password, salt, kdf_params=kdf_params)
    except ValueError as exc:
        # Password failed basic validation (e.g. too short); still run a dummy hash
        # to mitigate timing side-channels.
        hashlib.pbkdf2_hmac("sha256", b"dummy", salt if len(salt) >= 16 else b"0" * 32, 100_000)
        raise CryptoError("Invalid password.") from exc

    plaintext = aes256_gcm_decrypt(master_key, envelope, aad=AAD_PASSWORD_VAULT)
    try:
        inner = json.loads(plaintext.decode("utf-8"))
        sentinel = inner["sentinel"]
        cookie_key = _b64d(inner["cookie_key"])
        storage_key = _b64d(inner["storage_key"])
    except Exception as exc:
        raise CryptoError("Corrupted inner vault payload.") from exc

    expected_mac = hmac.new(master_key, sentinel.encode("utf-8"), hashlib.sha256).digest()
    if not hmac.compare_digest(stored_mac, expected_mac):
        raise CryptoError("Vault sentinel MAC verification failed.")

    if len(cookie_key) != AES_KEY_BYTES or len(storage_key) != AES_KEY_BYTES:
        raise CryptoError("Invalid internal key lengths in vault.")

    return {
        "cookie_key": cookie_key,
        "storage_key": storage_key,
    }


class SessionTokenManager:
    """
    Issues and verifies AES-256-GCM encrypted HttpOnly session tokens.
    Tokens are bound to:
    - `epoch`: The server's monotonic lock_epoch (incremented on every lock or password change).
    - `exp`: Expiration timestamp.
    - `ua_hash`: Truncated SHA-256 of the client's User-Agent string.
    """

    def __init__(self, key: Optional[bytes] = None):
        self._key: bytes = bytes(key) if (key and len(key) == AES_KEY_BYTES) else os.urandom(AES_KEY_BYTES)

    def set_key(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != AES_KEY_BYTES:
            raise CryptoError("Session key must be 32 bytes.")
        self._key = bytes(key)

    def rotate_key(self) -> None:
        self._key = os.urandom(AES_KEY_BYTES)

    @staticmethod
    def _hash_ua(user_agent: str) -> str:
        ua_norm = (user_agent or "").strip()[:256].encode("utf-8")
        return hashlib.sha256(ua_norm).hexdigest()[:24]

    def issue_token(self, lock_epoch: int, ttl_seconds: int = 86400, user_agent: str = "") -> str:
        now = int(time.time())
        payload = {
            "sid": secrets.token_hex(16),
            "epoch": int(lock_epoch),
            "iat": now,
            "exp": now + max(60, int(ttl_seconds)),
            "ua": self._hash_ua(user_agent),
        }
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        env = aes256_gcm_encrypt(self._key, raw, aad=AAD_SESSION_TOKEN)
        return f"{env['nonce']}.{env['ct']}.{env['kc']}"

    def verify_token(self, token: str, current_epoch: int, user_agent: str = "") -> Optional[Dict[str, Any]]:
        if not token or not isinstance(token, str):
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        envelope = {
            "v": "1",
            "alg": "AES-256-GCM",
            "nonce": parts[0],
            "ct": parts[1],
            "kc": parts[2],
        }
        try:
            raw = aes256_gcm_decrypt(self._key, envelope, aad=AAD_SESSION_TOKEN)
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            return None

        now = int(time.time())
        if not isinstance(payload, dict):
            return None
        if payload.get("epoch") != int(current_epoch):
            return None
        exp = int(payload.get("exp", 0))
        if now > exp:
            return None
        expected_ua = self._hash_ua(user_agent)
        if not hmac.compare_digest(str(payload.get("ua", "")), expected_ua):
            return None
        return payload


class TicketManager:
    """
    Two-step ephemeral single-use ticket manager in volatile RAM (Rule 6 of SECURITY_AUDIT_PLAYBOOK.md).
    Used for sensitive mutations (setting/changing password, updating security settings).
    """

    def __init__(self, default_ttl: int = 45, max_tickets: int = 128):
        self._tickets: Dict[str, Tuple[str, float]] = {}
        self._default_ttl = default_ttl
        self._max_tickets = max_tickets

    def _prune(self, now: float) -> None:
        expired = [k for k, (_, exp) in self._tickets.items() if now > exp]
        for k in expired:
            self._tickets.pop(k, None)
        while len(self._tickets) >= self._max_tickets:
            oldest_key = next(iter(self._tickets))
            self._tickets.pop(oldest_key, None)

    def issue_ticket(self, action: str, ttl: Optional[int] = None) -> str:
        if not action or not isinstance(action, str):
            raise ValueError("Action name is required for ticket issuance.")
        now = time.monotonic()
        self._prune(now)
        ticket = secrets.token_hex(24)
        expiry = now + (ttl if ttl is not None else self._default_ttl)
        self._tickets[ticket] = (action, expiry)
        return ticket

    def consume_ticket(self, ticket: str, expected_action: str) -> bool:
        if not ticket or not isinstance(ticket, str):
            return False
        now = time.monotonic()
        self._prune(now)
        # Constant-time search over active tickets
        matched_key: Optional[str] = None
        for k in list(self._tickets.keys()):
            if secrets.compare_digest(k, ticket):
                matched_key = k
        if matched_key is None:
            return False
        action, expiry = self._tickets.pop(matched_key)
        if now > expiry:
            return False
        return secrets.compare_digest(action, expected_action)
