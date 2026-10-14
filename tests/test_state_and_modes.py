"""
Unit tests for backend/state.py:
- Restart persistence modes: 'persist', 'always_locked', 'always_unlocked'
- Progressive exponential backoff rate limiting
- Inactivity auto-lock
"""

import os
import shutil
import sys
import time
import unittest
import uuid

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.state import VaultLockState, resolve_user_data_dir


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
        state = VaultLockState(user_dir=self.test_dir)
        self.assertFalse(state.is_locked)
        self.assertFalse(state.has_password())

        await state.set_initial_password("VaultSecret123!")
        await state.update_settings({"restart_mode": "persist"})
        self.assertFalse(state.is_locked)

        # Simulate restart while unlocked -> should boot unlocked
        state_restarted_1 = VaultLockState(user_dir=self.test_dir)
        self.assertFalse(state_restarted_1.is_locked)

        # Now lock and simulate restart -> should boot locked
        state_restarted_1.lock_now()
        self.assertTrue(state_restarted_1.is_locked)

        state_restarted_2 = VaultLockState(user_dir=self.test_dir)
        self.assertTrue(state_restarted_2.is_locked)

    async def test_always_locked_mode_across_restarts(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("VaultSecret123!")
        await state.update_settings({"restart_mode": "always_locked"})
        self.assertFalse(state.is_locked)

        # Simulate server restart even though it was unlocked -> must boot LOCKED
        state_restarted = VaultLockState(user_dir=self.test_dir)
        self.assertTrue(state_restarted.is_locked)

    async def test_always_unlocked_mode_across_restarts(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("VaultSecret123!")
        await state.update_settings({"restart_mode": "always_unlocked"})
        state.lock_now()
        self.assertTrue(state.is_locked)

        # Simulate server restart even though it was locked -> must boot UNLOCKED
        state_restarted = VaultLockState(user_dir=self.test_dir)
        self.assertFalse(state_restarted.is_locked)

    async def test_exponential_backoff_rate_limiting(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("RateLimitPass!1")
        state.lock_now()

        # Fails 1-3: no lockout
        for i in range(1, 4):
            with self.assertRaises(PermissionError):
                await state.unlock_with_password(f"Wrong#{i}")
            self.assertEqual(state.failed_attempts, i)
            self.assertEqual(state.get_remaining_lockout(), 0.0)

        # Fail 4: 2s lockout
        with self.assertRaises(PermissionError):
            await state.unlock_with_password("Wrong#4")
        self.assertEqual(state.failed_attempts, 4)
        self.assertGreater(state.get_remaining_lockout(), 0.0)

        # Attempting during lockout raises TimeoutError
        with self.assertRaises(TimeoutError):
            await state.unlock_with_password("Wrong#5")

    async def test_inactivity_auto_lock(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("AutoLockPass!1")
        await state.update_settings({"auto_lock_minutes": 10})
        self.assertFalse(state.is_locked)

        # Recent activity -> no lock
        state.record_activity()
        self.assertFalse(state.check_inactivity_timeout())
        self.assertFalse(state.is_locked)

        # Simulate 11 minutes idle
        state._last_activity = time.time() - 660
        self.assertTrue(state.check_inactivity_timeout())
        self.assertTrue(state.is_locked)


if __name__ == "__main__":
    unittest.main()
