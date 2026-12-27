"""
Unit tests for backend/auth_utils.py:
- Scrypt password hashing and constant-time verification
- SessionManager signed token creation, validation, expiration, and epoch invalidation
- CSRF token generation and constant-time verification
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.auth_utils import (
    SessionManager,
    generate_csrf_token,
    hash_password,
    normalize_password,
    verify_csrf_token,
    verify_password,
)


class TestAuthUtils(unittest.TestCase):
    def test_normalize_password(self):
        b1 = normalize_password("pass123")
        self.assertIsInstance(b1, bytes)
        self.assertEqual(b1, b"pass123")
        with self.assertRaises(ValueError):
            normalize_password(12345)

    def test_hash_and_verify_password(self):
        salt, h = hash_password("SecretPassword123!")
        self.assertTrue(verify_password("SecretPassword123!", salt, h))
        self.assertFalse(verify_password("WrongPassword!", salt, h))
        self.assertFalse(verify_password("", salt, h))
        self.assertFalse(verify_password("SecretPassword123!", "badhex", h))

    def test_session_manager_lifecycle(self):
        sm = SessionManager()
        token = sm.create_session(epoch=1, max_age=3600)
        self.assertTrue(sm.validate_session(token, current_epoch=1))

        # Fails with wrong epoch (e.g. server was locked)
        self.assertFalse(sm.validate_session(token, current_epoch=2))

        # Fails if tampered
        tampered = token[:-4] + "abcd"
        self.assertFalse(sm.validate_session(tampered, current_epoch=1))

        # Fails if malformed
        self.assertFalse(sm.validate_session("bad:token", current_epoch=1))
        self.assertFalse(sm.validate_session(None, current_epoch=1))

        # Fails if revoked
        sm.revoke_session(token)
        self.assertFalse(sm.validate_session(token, current_epoch=1))

        # Re-create and revoke all
        t2 = sm.create_session(epoch=1)
        self.assertTrue(sm.validate_session(t2, current_epoch=1))
        sm.revoke_all()
        self.assertFalse(sm.validate_session(t2, current_epoch=1))

    def test_session_expiration(self):
        sm = SessionManager()
        token = sm.create_session(epoch=1, max_age=-10)  # already expired
        self.assertFalse(sm.validate_session(token, current_epoch=1))

    def test_csrf_token(self):
        tok = generate_csrf_token()
        self.assertEqual(len(tok), 64)
        self.assertTrue(verify_csrf_token(tok, tok))
        self.assertFalse(verify_csrf_token("invalid", tok))
        self.assertFalse(verify_csrf_token(None, tok))


if __name__ == "__main__":
    unittest.main()
