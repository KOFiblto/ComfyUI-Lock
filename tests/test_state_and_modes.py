"""
Unit tests for backend/state.py:
- Restart persistence modes: 'persist', 'always_locked', 'always_unlocked'
- Lock modes: 'in_place' (default) and 'hard_unload' persistence & validation
- Progressive exponential backoff rate limiting
- Pending lock cancellation
- Inactivity auto-lock
- Atomic JSON write temp file cleanup on failure
"""

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.state import VaultLockState, _atomic_write_json


class TestStateAndRestartModes(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="comfy_lock_state_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    async def test_lock_mode_default_and_persistence(self):
        state = VaultLockState(user_dir=self.test_dir)
        self.assertEqual(state.settings["lock_mode"], "in_place")

        await state.update_settings({"lock_mode": "hard_unload"})
        self.assertEqual(state.settings["lock_mode"], "hard_unload")

        restarted = VaultLockState(user_dir=self.test_dir)
        self.assertEqual(restarted.settings["lock_mode"], "hard_unload")

        with self.assertRaises(ValueError):
            await restarted.update_settings({"lock_mode": "invalid_mode"})

    async def test_persist_mode_across_restarts(self):
        state = VaultLockState(user_dir=self.test_dir)
        self.assertFalse(state.is_locked)
        self.assertFalse(state.has_password())

        await state.set_initial_password("VaultSecret123!")
        await state.update_settings({"restart_mode": "persist"})
        self.assertFalse(state.is_locked)

        state_restarted_1 = VaultLockState(user_dir=self.test_dir)
        self.assertFalse(state_restarted_1.is_locked)

        state_restarted_1.lock_now()
        self.assertTrue(state_restarted_1.is_locked)

        state_restarted_2 = VaultLockState(user_dir=self.test_dir)
        self.assertTrue(state_restarted_2.is_locked)

    async def test_always_locked_mode_across_restarts(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("VaultSecret123!")
        await state.update_settings({"restart_mode": "always_locked"})
        self.assertFalse(state.is_locked)

        state_restarted = VaultLockState(user_dir=self.test_dir)
        self.assertTrue(state_restarted.is_locked)

    async def test_always_unlocked_mode_across_restarts(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("VaultSecret123!")
        await state.update_settings({"restart_mode": "always_unlocked"})
        state.lock_now()
        self.assertTrue(state.is_locked)

        state_restarted = VaultLockState(user_dir=self.test_dir)
        self.assertFalse(state_restarted.is_locked)

    async def test_exponential_backoff_rate_limiting(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("RateLimitPass!1")
        state.lock_now()

        for i in range(1, 4):
            with self.assertRaises(PermissionError):
                await state.unlock_with_password(f"Wrong#{i}")
            self.assertEqual(state.failed_attempts, i)
            self.assertEqual(state.get_remaining_lockout(), 0.0)

        with self.assertRaises(PermissionError):
            await state.unlock_with_password("Wrong#4")
        self.assertEqual(state.failed_attempts, 4)
        self.assertGreater(state.get_remaining_lockout(), 0.0)

        with self.assertRaises(TimeoutError):
            await state.unlock_with_password("Wrong#5")

    async def test_pending_lock_can_be_cancelled(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("CancelLockPass!1")

        state.lock_now(pending=True)
        self.assertTrue(state.is_locked)
        self.assertTrue(state.cancel_pending_lock())
        self.assertFalse(state.is_locked)

        self.assertFalse(state.cancel_pending_lock())

        state.lock_now()
        self.assertTrue(state.is_locked)
        self.assertFalse(state.cancel_pending_lock())
        self.assertTrue(state.is_locked)

        state.lock_now(pending=True)
        state._pending_lock_until = time.time() - 1
        self.assertFalse(state.cancel_pending_lock())
        self.assertTrue(state.is_locked)

    async def test_inactivity_auto_lock(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("AutoLockPass!1")
        await state.update_settings({"auto_lock_minutes": 10})
        self.assertFalse(state.is_locked)

        state.record_activity()
        self.assertFalse(state.check_inactivity_timeout())
        self.assertFalse(state.is_locked)

        state._last_activity = time.time() - 660
        self.assertTrue(state.check_inactivity_timeout())
        self.assertTrue(state.is_locked)

    async def test_invalid_disk_settings_sanitized(self):
        state_path = os.path.join(self.test_dir, "lock_state.json")
        with open(state_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "is_locked": False,
                    "settings": {"restart_mode": "invalid", "lock_mode": "invalid", "auto_lock_minutes": 99999},
                    "network_policy": {"mode": "invalid", "whitelist": ["not-an-ip", "192.168.1.5"], "blacklist": ["127.0.0.1"]},
                },
                fh,
            )
        state = VaultLockState(user_dir=self.test_dir)
        self.assertEqual(state.settings["restart_mode"], "persist")
        self.assertEqual(state.settings["lock_mode"], "in_place")
        self.assertEqual(state.settings["auto_lock_minutes"], 0)
        self.assertEqual(state.get_network_policy()["mode"], "allow_all")
        self.assertEqual(state.get_network_policy()["whitelist"], ["192.168.1.5"])
        self.assertEqual(state.get_network_policy()["blacklist"], [])

    def test_atomic_write_cleans_up_tmp_on_error(self):
        target = os.path.join(self.test_dir, "atomic_fail.json")
        with mock.patch("backend.state.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                _atomic_write_json(target, {"a": 1})
        leftovers = [f for f in os.listdir(self.test_dir) if f.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    async def test_hot_path_avoids_repeated_vault_disk_reads(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("CacheHotPath1!")
        # Warm cache
        self.assertTrue(state.has_password())

        with mock.patch("builtins.open", side_effect=AssertionError("unexpected disk read")) as mock_open:
            # Hot-path middleware checks must do zero open() calls when vault hasn't changed
            for _ in range(10):
                self.assertTrue(state.has_password())
                self.assertFalse(state.check_inactivity_timeout())
                self.assertEqual(state.evaluate_remote_access("127.0.0.1", False), ("allow", "allow_all"))
            mock_open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
