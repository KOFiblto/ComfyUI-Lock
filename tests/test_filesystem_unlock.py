"""
Unit tests for live filesystem emergency unlock & CLI recovery (without restarting ComfyUI):
- UNLOCK_NOW / UNLOCK_NOW.txt sentinel file live detection
- RESET_NOW / RESET_NOW.txt sentinel file live password reset & unlock
- Deleting lock_state.json while locked -> instant live unlock
- Deleting lock_vault.json while locked -> instant live password reset & unlock
- External edit of lock_state.json ("is_locked": false) -> instant live unlock
- unlock_cli.py commands (--set-password, --lock, --status, --unlock, --mode, --reset-password)
"""

import json
import os
import shutil
import sys
import time
import unittest
import uuid

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.state import VaultLockState, resolve_user_data_dir
import unlock_cli

FAST_KDF = {"algorithm": "scrypt", "n": 2**14, "r": 8, "p": 1}


class TestFilesystemEmergencyUnlock(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        base_dir = resolve_user_data_dir()
        self.test_dir = os.path.join(base_dir, "_test_runs", f"fs_{uuid.uuid4().hex[:10]}")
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

    async def test_live_unlock_via_unlock_now_sentinel_file(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("MyLockedPass!")
        await state.lock_now()
        self.assertTrue(state.is_locked)

        # Drop UNLOCK_NOW.txt in user_dir while state is live in memory
        trigger_file = os.path.join(self.test_dir, "UNLOCK_NOW.txt")
        with open(trigger_file, "w", encoding="utf-8") as f:
            f.write("unlock")

        # Next check immediately unlocks in memory and cleans up trigger file
        self.assertFalse(state.check_filesystem_overrides())
        self.assertFalse(state.is_locked)
        self.assertTrue(state.has_password())  # Password is still intact!
        self.assertFalse(os.path.exists(trigger_file))

    async def test_live_reset_via_reset_now_sentinel_file(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("ForgottenPass!")
        await state.lock_now()
        self.assertTrue(state.is_locked)

        trigger_file = os.path.join(self.test_dir, "RESET_NOW")
        with open(trigger_file, "w", encoding="utf-8") as f:
            f.write("reset")

        self.assertFalse(state.check_filesystem_overrides())
        self.assertFalse(state.is_locked)
        self.assertFalse(state.has_password())  # Password vault removed!
        self.assertFalse(os.path.exists(trigger_file))

    async def test_live_unlock_by_deleting_lock_state_json(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("KeepThisPassword!")
        await state.lock_now()
        self.assertTrue(state.is_locked)

        # User deletes lock_state.json in File Explorer while ComfyUI is running
        os.remove(state.state_path)

        self.assertFalse(state.check_filesystem_overrides())
        self.assertFalse(state.is_locked)
        self.assertTrue(state.has_password())

    async def test_live_reset_by_deleting_lock_vault_json(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("DeleteVaultTest!")
        await state.lock_now()
        self.assertTrue(state.is_locked)

        # User deletes lock_vault.json in File Explorer while ComfyUI is running
        os.remove(state.vault_path)

        self.assertFalse(state.check_filesystem_overrides())
        self.assertFalse(state.is_locked)
        self.assertFalse(state.has_password())

    async def test_live_unlock_by_editing_lock_state_json(self):
        state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        await state.set_initial_password("EditJsonTest!")
        await state.lock_now()
        self.assertTrue(state.is_locked)

        with open(state.state_path, "r", encoding="utf-8") as f:
            disk_data = json.load(f)
        disk_data["is_locked"] = False
        # Bump mtime slightly so OS stat reflects external modification
        time.sleep(0.02)
        with open(state.state_path, "w", encoding="utf-8") as f:
            json.dump(disk_data, f)

        self.assertFalse(state.check_filesystem_overrides())
        self.assertFalse(state.is_locked)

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

        live_state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        self.assertTrue(live_state.is_locked)

        # 4. Unlock via CLI while live_state is in memory -> live_state detects it immediately!
        rc = unlock_cli.main(["--user-dir", self.test_dir, "--unlock"])
        self.assertEqual(rc, 0)
        self.assertFalse(live_state.check_filesystem_overrides())
        self.assertFalse(live_state.is_locked)
        self.assertTrue(live_state.has_password())

        # 5. Lock again and reset password via CLI
        await live_state.lock_now()
        self.assertTrue(live_state.is_locked)
        rc = unlock_cli.main(["--user-dir", self.test_dir, "--reset-password"])
        self.assertEqual(rc, 0)
        self.assertFalse(live_state.check_filesystem_overrides())
        self.assertFalse(live_state.is_locked)
        self.assertFalse(live_state.has_password())


if __name__ == "__main__":
    unittest.main()
