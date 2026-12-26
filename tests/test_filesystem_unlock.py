"""
Unit tests for live filesystem emergency unlock & CLI recovery:
- UNLOCK_NOW sentinel file live detection (also clears lockout)
- RESET_NOW sentinel file live password reset & unlock
- RESET_NETWORK_POLICY_NOW sentinel file live reset
- Deleting lock_state.json while locked -> instant live unlock
- Deleting lock_vault.json while locked -> instant live password reset & unlock
- unlock_cli.py commands (--set-password, --lock, --status, --unlock, --mode, --reset-password, --reset-network-policy)
"""

import io
from contextlib import redirect_stdout
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.state import VaultLockState
import unlock_cli


class TestFilesystemEmergencyUnlock(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="comfy_lock_fs_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    async def test_live_unlock_via_unlock_now_sentinel_file(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("MyLockedPass!")
        state.lock_now()
        state.failed_attempts = 5
        state.lockout_until = 9999999999.0
        self.assertTrue(state.is_locked)

        trigger_file = os.path.join(self.test_dir, "UNLOCK_NOW")
        with open(trigger_file, "w", encoding="utf-8") as f:
            f.write("unlock")

        state._check_filesystem_overrides()
        self.assertFalse(state.is_locked)
        self.assertEqual(state.failed_attempts, 0)
        self.assertEqual(state.get_remaining_lockout(), 0.0)
        self.assertTrue(state.has_password())
        self.assertFalse(os.path.exists(trigger_file))

    async def test_live_reset_via_reset_now_sentinel_file(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("ForgottenPass!")
        state.lock_now()
        old_token = state.session_manager.create_session(state.auth_epoch)
        self.assertTrue(state.is_locked)

        trigger_file = os.path.join(self.test_dir, "RESET_NOW")
        with open(trigger_file, "w", encoding="utf-8") as f:
            f.write("reset")

        state._check_filesystem_overrides()
        self.assertFalse(state.is_locked)
        self.assertFalse(state.has_password())
        self.assertFalse(os.path.exists(trigger_file))
        self.assertFalse(state.session_manager.validate_session(old_token, state.auth_epoch))

    async def test_live_reset_network_policy_sentinel(self):
        state = VaultLockState(user_dir=self.test_dir)
        state.update_network_policy({"mode": "block_non_local", "whitelist": ["192.168.1.10"]})
        self.assertEqual(state.get_network_policy()["mode"], "block_non_local")

        trigger_file = os.path.join(self.test_dir, "RESET_NETWORK_POLICY_NOW")
        with open(trigger_file, "w", encoding="utf-8") as f:
            f.write("reset")

        state._check_filesystem_overrides()
        policy = state.get_network_policy()
        self.assertEqual(policy["mode"], "allow_all")
        self.assertEqual(policy["whitelist"], [])
        self.assertFalse(os.path.exists(trigger_file))

    async def test_live_unlock_by_deleting_lock_state_json(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("KeepThisPassword!")
        state.lock_now()
        self.assertTrue(state.is_locked)

        os.remove(state.state_path)
        state._check_filesystem_overrides()
        self.assertFalse(state.is_locked)
        self.assertTrue(state.has_password())

    async def test_live_reset_by_deleting_lock_vault_json(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("DeleteVaultTest!")
        state.lock_now()
        self.assertTrue(state.is_locked)

        os.remove(state.vault_path)
        state._check_filesystem_overrides()
        self.assertFalse(state.is_locked)
        self.assertFalse(state.has_password())

    async def test_unlock_cli_tool_commands(self):
        # 1. Set password via CLI
        rc = unlock_cli.main(["--user-dir", self.test_dir, "--set-password", "CliPass987!"])
        self.assertEqual(rc, 0)

        # 2. Set restart mode via CLI
        rc = unlock_cli.main(["--user-dir", self.test_dir, "--mode", "always_locked"])
        self.assertEqual(rc, 0)

        # 3. Lock via CLI
        rc = unlock_cli.main(["--user-dir", self.test_dir, "--lock"])
        self.assertEqual(rc, 0)

        live_state = VaultLockState(user_dir=self.test_dir)
        self.assertTrue(live_state.is_locked)

        # 4. Unlock via CLI
        rc = unlock_cli.main(["--user-dir", self.test_dir, "--unlock"])
        self.assertEqual(rc, 0)
        live_state._check_filesystem_overrides()
        self.assertFalse(live_state.is_locked)
        self.assertTrue(live_state.has_password())

        # 5. Lock again and reset password via CLI
        live_state.lock_now()
        self.assertTrue(live_state.is_locked)
        rc = unlock_cli.main(["--user-dir", self.test_dir, "--reset-password"])
        self.assertEqual(rc, 0)
        live_state._check_filesystem_overrides()
        self.assertFalse(live_state.is_locked)
        self.assertFalse(live_state.has_password())

        # 6. Restrict network policy, verify --status prints it, then --reset-network-policy
        live_state.update_network_policy({
            "mode": "whitelist",
            "whitelist": ["192.168.1.42"],
            "allow_remote_password_bypass": True,
        })
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = unlock_cli.main(["--user-dir", self.test_dir, "--status"])
        self.assertEqual(rc, 0)
        output = buf.getvalue()
        self.assertIn("whitelist", output)
        self.assertIn("192.168.1.42", output)
        self.assertIn("in_place", output)

        rc = unlock_cli.main(["--user-dir", self.test_dir, "--reset-network-policy"])
        self.assertEqual(rc, 0)
        live_state._check_filesystem_overrides()
        self.assertEqual(live_state.get_network_policy()["mode"], "allow_all")


if __name__ == "__main__":
    unittest.main()
