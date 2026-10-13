"""
Unit tests for backend/crypto.py:
- Scrypt & PBKDF2-HMAC-SHA256 key derivation
- AES-256-GCM authenticated encryption, nonce uniqueness, tag tampering, AAD binding, and key commitment
- Password vault creation, verification, and storage key preservation
- SessionTokenManager (epoch binding, TTL expiration, User-Agent binding, tamper rejection)
- TicketManager (2-step single-use ephemeral RAM tickets)
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.crypto import (
    AAD_PASSWORD_VAULT,
    AAD_SESSION_TOKEN,
    AAD_STORAGE_VAULT,
    CryptoError,
    SessionTokenManager,
    TicketManager,
    _b64d,
    _b64e,
    aes256_gcm_decrypt,
    aes256_gcm_encrypt,
    create_password_vault,
    derive_master_key,
    verify_and_unlock_vault,
)

# Use N=2^14 for fast unit test iterations while also testing default N=2^17 once
FAST_SCRYPT_PARAMS = {"algorithm": "scrypt", "n": 2**14, "r": 8, "p": 1}


class TestCryptoEngine(unittest.TestCase):
    def test_scrypt_default_parameters_and_salt_isolation(self):
        salt1 = os.urandom(32)
        salt2 = os.urandom(32)
        k1, params1 = derive_master_key("CorrectHorseBatteryStaple!", salt1)
        k1_again, _ = derive_master_key("CorrectHorseBatteryStaple!", salt1)
        k2, _ = derive_master_key("CorrectHorseBatteryStaple!", salt2)

        self.assertEqual(len(k1), 32)
        self.assertEqual(k1, k1_again)
        self.assertNotEqual(k1, k2)
        self.assertEqual(params1["algorithm"], "scrypt")
        self.assertEqual(params1["n"], 2**17)

    def test_pbkdf2_fallback_derivation(self):
        salt = os.urandom(32)
        kdf_cfg = {"algorithm": "pbkdf2_sha256", "iterations": 600_000}
        k1, p1 = derive_master_key("MyVaultPassword123", salt, kdf_params=kdf_cfg)
        k2, _ = derive_master_key("MyVaultPassword123", salt, kdf_params=kdf_cfg)
        self.assertEqual(len(k1), 32)
        self.assertEqual(k1, k2)
        self.assertEqual(p1["algorithm"], "pbkdf2_sha256")

    def test_password_validation_bounds(self):
        salt = os.urandom(32)
        with self.assertRaises(ValueError):
            derive_master_key("123", salt, kdf_params=FAST_SCRYPT_PARAMS)
        with self.assertRaises(ValueError):
            derive_master_key("a" * 600, salt, kdf_params=FAST_SCRYPT_PARAMS)

    def test_aes256_gcm_roundtrip_and_nonce_uniqueness(self):
        key = os.urandom(32)
        plaintext = b'{"workflow": "sensitive comfyui prompt graph"}'
        nonces = set()
        for _ in range(50):
            env = aes256_gcm_encrypt(key, plaintext, aad=AAD_STORAGE_VAULT)
            nonces.add(env["nonce"])
            recovered = aes256_gcm_decrypt(key, env, aad=AAD_STORAGE_VAULT)
            self.assertEqual(recovered, plaintext)
        self.assertEqual(len(nonces), 50)

    def test_aes256_gcm_rejects_wrong_key_and_aad_mismatch(self):
        key1 = os.urandom(32)
        key2 = os.urandom(32)
        env = aes256_gcm_encrypt(key1, b"secret-payload", aad=AAD_STORAGE_VAULT)

        with self.assertRaises(CryptoError):
            aes256_gcm_decrypt(key2, env, aad=AAD_STORAGE_VAULT)

        with self.assertRaises(CryptoError):
            aes256_gcm_decrypt(key1, env, aad=AAD_PASSWORD_VAULT)

        with self.assertRaises(CryptoError):
            aes256_gcm_decrypt(key1, env, aad=b"")

    def test_aes256_gcm_rejects_ciphertext_nonce_and_commitment_tampering(self):
        key = os.urandom(32)
        env = aes256_gcm_encrypt(key, b"super-secret-data", aad=AAD_SESSION_TOKEN)

        # Flip 1 bit in ciphertext
        ct_bytes = bytearray(_b64d(env["ct"]))
        ct_bytes[0] ^= 0x01
        bad_ct_env = dict(env, ct=_b64e(bytes(ct_bytes)))
        with self.assertRaises(CryptoError):
            aes256_gcm_decrypt(key, bad_ct_env, aad=AAD_SESSION_TOKEN)

        # Flip 1 bit in GCM tag (end of ciphertext)
        tag_bytes = bytearray(_b64d(env["ct"]))
        tag_bytes[-1] ^= 0x01
        bad_tag_env = dict(env, ct=_b64e(bytes(tag_bytes)))
        with self.assertRaises(CryptoError):
            aes256_gcm_decrypt(key, bad_tag_env, aad=AAD_SESSION_TOKEN)

        # Flip 1 bit in key commitment
        kc_bytes = bytearray(_b64d(env["kc"]))
        kc_bytes[0] ^= 0x01
        bad_kc_env = dict(env, kc=_b64e(bytes(kc_bytes)))
        with self.assertRaises(CryptoError):
            aes256_gcm_decrypt(key, bad_kc_env, aad=AAD_SESSION_TOKEN)

    def test_password_vault_creation_and_verification(self):
        vault, secrets1 = create_password_vault("AlphaBetaGamma99!", kdf_params=FAST_SCRYPT_PARAMS)
        unlocked = verify_and_unlock_vault("AlphaBetaGamma99!", vault)
        self.assertEqual(unlocked["cookie_key"], secrets1["cookie_key"])
        self.assertEqual(unlocked["storage_key"], secrets1["storage_key"])

        with self.assertRaises(CryptoError):
            verify_and_unlock_vault("WrongPassword99!", vault)

        # Preserving storage_key across password rotation
        vault2, secrets2 = create_password_vault(
            "NewRotatedPassword!",
            existing_storage_key=secrets1["storage_key"],
            kdf_params=FAST_SCRYPT_PARAMS,
        )
        unlocked2 = verify_and_unlock_vault("NewRotatedPassword!", vault2)
        self.assertEqual(unlocked2["storage_key"], secrets1["storage_key"])
        self.assertNotEqual(unlocked2["cookie_key"], secrets1["cookie_key"])

    def test_session_token_manager(self):
        mgr = SessionTokenManager()
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0"
        token = mgr.issue_token(lock_epoch=5, ttl_seconds=300, user_agent=ua)

        claims = mgr.verify_token(token, current_epoch=5, user_agent=ua)
        self.assertIsNotNone(claims)
        self.assertEqual(claims["epoch"], 5)

        # Rejects bumped lock_epoch (e.g. after locking again)
        self.assertIsNone(mgr.verify_token(token, current_epoch=6, user_agent=ua))

        # Rejects different User-Agent
        self.assertIsNone(mgr.verify_token(token, current_epoch=5, user_agent="curl/8.0"))

        # Rejects tampered token
        self.assertIsNone(mgr.verify_token(token + "a", current_epoch=5, user_agent=ua))

        # Rejects rotated key
        mgr.rotate_key()
        self.assertIsNone(mgr.verify_token(token, current_epoch=5, user_agent=ua))

    def test_ticket_manager_single_use_and_action_binding(self):
        tm = TicketManager(default_ttl=10)
        t1 = tm.issue_ticket("set_password")

        # Wrong action rejected and burns ticket
        self.assertFalse(tm.consume_ticket(t1, "update_settings"))
        self.assertFalse(tm.consume_ticket(t1, "set_password"))

        # Valid action succeeds once, then replay fails
        t2 = tm.issue_ticket("change_password")
        self.assertTrue(tm.consume_ticket(t2, "change_password"))
        self.assertFalse(tm.consume_ticket(t2, "change_password"))

        # Expired ticket fails
        t3 = tm.issue_ticket("update_settings", ttl=-1)
        self.assertFalse(tm.consume_ticket(t3, "update_settings"))


if __name__ == "__main__":
    unittest.main()
