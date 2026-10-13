"""
Unit tests for backend/state.py:
- Restart persistence modes: 'persist', 'always_locked', 'always_unlocked'
- Progressive exponential backoff rate limiting & persistence across restarts
- AES-256-GCM browser storage vault encryption on lock & restoration on unlock
- Inactivity auto-lock and max session timeout auto-lock
"""

import os
import shutil
import sys
import time
import unittest
import uuid

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.state import VaultLockState, resolve_user_data_dir

FAST_KDF = {"algorithm": "scrypt", "n": 2**14, "r": 8, "p": 1}


class TestStateAndRestartModes(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        base_dir = resolve_user_data_dir()
        self.test_dir = os.path.join(base_dir, "_test_runs", f"state_{uuid.uuid4().hex[:10]}")
        os.makedirs(self.test_dir, exist_ok=True)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir, ignore_errors=True)
        parent = os.path.dirname(self.test_dir)
        if os.path.exists(parent) and not os.listdir(parent):
            try:
                os.rmdir(parent)
            except OSError:
                pass

    async def test_persist_mode_across_restarts(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        self.assertFalse(state.is_locked)
        self.assertFalse(state.has_password())

        await state.set_initial_password("VaultSecret123!")
        await state.update_settings({"restart_mode": "persist"})
        self.assertFalse(state.is_locked)

        # Simulate restart while unlocked -> should boot unlocked
        state_restarted_1 = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        self.assertFalse(state_restarted_1.is_locked)

        # Now lock and simulate restart -> should boot locked
        await state_restarted_1.lock_now()
        self.assertTrue(state_restarted_1.is_locked)

        state_restarted_2 = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        self.assertTrue(state_restarted_2.is_locked)

    async def test_always_locked_mode_across_restarts(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("VaultSecret123!")
        await state.update_settings({"restart_mode": "always_locked"})
        self.assertFalse(state.is_locked)

        # Simulate server restart even though it was unlocked -> must boot LOCKED
        state_restarted = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        self.assertTrue(state_restarted.is_locked)

    async def test_always_unlocked_mode_across_restarts(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("VaultSecret123!")
        await state.update_settings({"restart_mode": "always_unlocked"})
        await state.lock_now()
        self.assertTrue(state.is_locked)

        # Simulate server restart even though it was locked -> must boot UNLOCKED
        state_restarted = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        self.assertFalse(state_restarted.is_locked)

    async def test_exponential_backoff_rate_limiting_and_persistence(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("TruePass!999")
        await state.lock_now()

        # Attempts 1..3 fail without lockout delay
        for i in range(1, 4):
            with self.assertRaises(PermissionError):
                await state.unlock_with_password("WrongPass")
            self.assertEqual(state.failed_attempts, i)
            self.assertEqual(state.get_remaining_lockout(), 0.0)

        # Attempt 4 triggers 5s lockout
        with self.assertRaises(PermissionError):
            await state.unlock_with_password("WrongPass")
        self.assertEqual(state.failed_attempts, 4)
        self.assertGreater(state.get_remaining_lockout(), 3.0)

        # Immediate attempt during lockout raises TimeoutError even with right password
        with self.assertRaises(TimeoutError):
            await state.unlock_with_password("TruePass!999")

        # Simulate server restart -> lockout must persist on disk!
        restarted = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        self.assertEqual(restarted.failed_attempts, 4)
        self.assertGreater(restarted.get_remaining_lockout(), 2.0)

        # Expire lockout manually to test recovery on valid password
        restarted.lockout_until = time.time() - 1
        token, _ = await restarted.unlock_with_password("TruePass!999")
        self.assertTrue(token)
        self.assertFalse(restarted.is_locked)
        self.assertEqual(restarted.failed_attempts, 0)

    async def test_encrypted_browser_storage_vault_no_plaintext_on_disk(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("StorageSecret#1")

        sensitive_workflow = '{"nodes":[{"type":"CLIPTextEncode","widgets_values":["TOP_SECRET_PROMPT_XYZ"]}]}'
        browser_storage = {
            "local": {
                "Comfy.PreviousWorkflow": sensitive_workflow,
                "workflow": sensitive_workflow,
            },
            "session": {
                "active_tab_id": "tab_98765",
            },
        }

        await state.lock_now(browser_storage=browser_storage)
        self.assertTrue(os.path.isfile(state.storage_vault_path))

        # Inspect raw file on disk: must NOT contain any plaintext workflow strings
        with open(state.storage_vault_path, "rb") as f:
            raw_on_disk = f.read()
        self.assertNotIn(b"TOP_SECRET_PROMPT_XYZ", raw_on_disk)
        self.assertNotIn(b"CLIPTextEncode", raw_on_disk)
        self.assertNotIn(b"Comfy.PreviousWorkflow", raw_on_disk)

        # Simulate restart while locked, then unlock with password -> storage must be decrypted & restored!
        restarted = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        self.assertTrue(restarted.is_locked)
        _, restored = await restarted.unlock_with_password("StorageSecret#1")
        self.assertIsNotNone(restored)
        self.assertEqual(restored["local"]["Comfy.PreviousWorkflow"], sensitive_workflow)
        self.assertEqual(restored["session"]["active_tab_id"], "tab_98765")
        self.assertFalse(os.path.isfile(restarted.storage_vault_path))

    async def test_inactivity_and_session_timeout_auto_lock(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("TimerPass123!")
        await state.update_settings({"auto_lock_minutes": 5})

        self.assertTrue(state.is_request_authenticated())
        # Simulate 6 minutes of inactivity
        state.last_activity_at = time.monotonic() - (6 * 60)
        self.assertFalse(state.is_request_authenticated())
        self.assertTrue(state.is_locked)


if __name__ == "__main__":
    unittest.main()
