"""
Unit and integration tests for Private Mode (Workstream B):
- Default settings, validation, and restart persistence behavior
- PRIVATE_OFF_NOW and RESET_NOW filesystem sentinels
- Shared password verification and progressive rate limiting on exit
- Security guard preventing settings bypass while Private Mode is active
- Middleware 1x1 PNG placeholder and metadata redaction (and Full Lock precedence)
- WebSocket binary preview suppression (dropping event 1 & 4, keeping JSON events)
- unlock_cli.py --private-off and --status output
"""

from contextlib import redirect_stdout
import io
import os
import shutil
import sys
import tempfile
import unittest

from aiohttp import web
from aiohttp.test_utils import AioHTTPTestCase

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.middleware import _PRIVATE_PLACEHOLDER_PNG, install_private_ws_gate
from backend.routes import CSRF_HEADER_NAME, setup_vaultlock_on_app
from backend.state import DEFAULT_PRIVATE_SETTINGS, VaultLockState
import unlock_cli


class TestPrivateModeState(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="comfy_lock_private_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    async def test_defaults_and_restart_persistence(self):
        state = VaultLockState(user_dir=self.test_dir)
        self.assertFalse(state.is_private)
        self.assertEqual(state.get_private_settings(), DEFAULT_PRIVATE_SETTINGS)

        # Without persist_across_restart, restart resets is_private to False
        state.set_private_mode(True)
        self.assertTrue(state.is_private)
        restarted_default = VaultLockState(user_dir=self.test_dir)
        self.assertFalse(restarted_default.is_private)

        # With persist_across_restart=True, restart restores is_private=True
        restarted_default.update_private_settings({"persist_across_restart": True, "mask_style": "blur"})
        restarted_default.set_private_mode(True)
        restarted_persist = VaultLockState(user_dir=self.test_dir)
        self.assertTrue(restarted_persist.is_private)
        self.assertEqual(restarted_persist.get_private_settings()["mask_style"], "blur")

        with self.assertRaises(ValueError):
            restarted_persist.update_private_settings({"mask_style": "invalid"})
        with self.assertRaises(ValueError):
            restarted_persist.update_private_settings({"hide_media": "yes"})

    async def test_public_status_includes_private_fields(self):
        state = VaultLockState(user_dir=self.test_dir)
        state.set_private_mode(True)
        status = state.get_public_status()
        self.assertTrue(status["is_private"])
        self.assertTrue(status["private_mode"])
        self.assertIn("private_settings", status)
        self.assertTrue(status["private_settings"]["mask_backend_media"])

    async def test_shared_password_and_rate_limiting(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("SharedSecret99!")
        state.set_private_mode(True)

        for i in range(1, 4):
            with self.assertRaises(PermissionError):
                await state.exit_private_mode_with_password(f"Wrong{i}")
            self.assertTrue(state.is_private)
            self.assertEqual(state.failed_attempts, i)
            self.assertEqual(state.get_remaining_lockout(), 0.0)

        with self.assertRaises(PermissionError):
            await state.exit_private_mode_with_password("Wrong4")
        self.assertTrue(state.is_private)
        self.assertGreater(state.get_remaining_lockout(), 0.0)

        with self.assertRaises(TimeoutError):
            await state.exit_private_mode_with_password("SharedSecret99!")
        self.assertTrue(state.is_private)

        # Clear lockout and verify real shared password exits cleanly
        state.lockout_until = 0.0
        status = await state.exit_private_mode_with_password("SharedSecret99!")
        self.assertFalse(status["is_private"])
        self.assertEqual(state.failed_attempts, 0)

    async def test_private_off_now_and_reset_now_sentinels(self):
        state = VaultLockState(user_dir=self.test_dir)
        await state.set_initial_password("MyPass123!")
        state.set_private_mode(True)
        state.failed_attempts = 5
        state.lockout_until = 9999999999.0

        sentinel = os.path.join(self.test_dir, "PRIVATE_OFF_NOW")
        with open(sentinel, "w", encoding="utf-8") as fh:
            fh.write("off\n")

        state._check_filesystem_overrides()
        self.assertFalse(state.is_private)
        self.assertEqual(state.failed_attempts, 0)
        self.assertEqual(state.get_remaining_lockout(), 0.0)
        self.assertFalse(os.path.exists(sentinel))
        self.assertTrue(state.has_password())

        # RESET_NOW also resets is_private
        state.set_private_mode(True)
        reset_sentinel = os.path.join(self.test_dir, "RESET_NOW")
        with open(reset_sentinel, "w", encoding="utf-8") as fh:
            fh.write("reset\n")
        state._check_filesystem_overrides()
        self.assertFalse(state.is_private)
        self.assertFalse(state.has_password())

    async def test_cli_private_off_and_status(self):
        state = VaultLockState(user_dir=self.test_dir)
        state.update_private_settings({"persist_across_restart": True})
        state.set_private_mode(True)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = unlock_cli.main(["--user-dir", self.test_dir, "--status"])
        self.assertEqual(rc, 0)
        self.assertIn("Private Mode     : ON", buf.getvalue())

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = unlock_cli.main(["--user-dir", self.test_dir, "--private-off", "--status"])
        self.assertEqual(rc2, 0)
        self.assertIn("Private Mode is now OFF", buf2.getvalue())
        self.assertIn("Private Mode     : OFF", buf2.getvalue())
        self.assertTrue(os.path.isfile(os.path.join(self.test_dir, "PRIVATE_OFF_NOW")))

        reloaded = VaultLockState(user_dir=self.test_dir)
        self.assertFalse(reloaded.is_private)

    async def test_ws_gate_drops_binary_previews_idempotently(self):
        sent_bytes = []
        sent_img_meta = []
        sent_json = []

        class FakePromptServer:
            async def send_bytes(self, event, data, sid=None):
                sent_bytes.append((event, data, sid))

            async def send_image_with_metadata(self, image_data, metadata=None, sid=None):
                sent_img_meta.append((image_data, metadata, sid))

            async def send_sync(self, event, data, sid=None):
                sent_json.append((event, data, sid))

        state = VaultLockState(user_dir=self.test_dir)
        ps = FakePromptServer()
        install_private_ws_gate(ps, state)
        first_sb = ps.send_bytes
        first_sim = ps.send_image_with_metadata
        install_private_ws_gate(ps, state)
        # Idempotent check
        self.assertIs(ps.send_bytes, first_sb)
        self.assertIs(ps.send_image_with_metadata, first_sim)

        # Private Mode OFF -> frames pass through
        await ps.send_bytes(1, b"img1", "s1")
        await ps.send_bytes(4, b"img4", "s1")
        await ps.send_image_with_metadata(b"raw", {"k": "v"}, "s1")
        await ps.send_sync("progress", {"value": 1}, "s1")
        self.assertEqual(len(sent_bytes), 2)
        self.assertEqual(len(sent_img_meta), 1)
        self.assertEqual(len(sent_json), 1)

        # Private Mode ON -> event 1, event 4, and send_image_with_metadata dropped
        state.set_private_mode(True)
        await ps.send_bytes(1, b"secret1", "s1")
        await ps.send_bytes(4, b"secret4", "s1")
        await ps.send_bytes(2, b"other", "s1")  # non-preview binary event passes through
        await ps.send_image_with_metadata(b"secret_raw", {"prompt": "hidden"}, "s1")
        await ps.send_sync("progress", {"value": 2}, "s1")
        self.assertEqual(len(sent_bytes), 3)
        self.assertEqual(sent_bytes[-1][0], 2)
        self.assertEqual(len(sent_img_meta), 1)
        self.assertEqual(len(sent_json), 2)

        # mask_backend_media=False -> preview frames pass through again
        state.update_private_settings({"mask_backend_media": False})
        await ps.send_bytes(1, b"allowed", "s1")
        self.assertEqual(len(sent_bytes), 4)


class TestPrivateModeHTTP(AioHTTPTestCase):
    async def get_application(self):
        self.test_dir = tempfile.mkdtemp(prefix="comfy_lock_priv_http_")
        self.state = VaultLockState(user_dir=self.test_dir)
        app = web.Application()

        async def media_handler(_req):
            return web.Response(body=b"REAL_IMAGE_BYTES", content_type="image/png")

        async def meta_handler(_req):
            return web.json_response({"prompt": "secret positive prompt"})

        app.router.add_get("/view", media_handler)
        app.router.add_get("/api/view", media_handler)
        app.router.add_get("/api/assets/{asset_id}/content", media_handler)
        app.router.add_get("/saturnnodes/folder_lora_loader/get_preview", media_handler)
        app.router.add_get("/saturnnodes/character_presets/get_preview", media_handler)
        app.router.add_get("/view_metadata/{folder}", meta_handler)
        app.router.add_get("/api/view_metadata/{folder}", meta_handler)
        app.router.add_get("/saturnnodes/get_image_prompt", meta_handler)

        setup_vaultlock_on_app(app, self.state)
        return app

    async def tearDownAsync(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)
        await super().tearDownAsync()

    def _csrf_headers(self):
        return {CSRF_HEADER_NAME: self.state.csrf_token}

    async def test_media_and_metadata_redaction_and_lock_precedence(self):
        await self.state.set_initial_password("HttpSecret!1")

        # OFF -> real responses
        r = await self.client.get("/view?filename=a.png")
        self.assertEqual(r.status, 200)
        self.assertEqual(await r.read(), b"REAL_IMAGE_BYTES")

        # Turn ON via POST /comfy-lock/private-mode
        resp = await self.client.post(
            "/comfy-lock/private-mode",
            json={"enabled": True},
            headers=self._csrf_headers(),
        )
        self.assertEqual(resp.status, 200)
        body = await resp.json()
        self.assertTrue(body["is_private"])
        self.assertTrue(body["private_mode"])

        # All media routes return 1x1 dark PNG with mask header
        for path in (
            "/view?filename=a.png",
            "/api/view?filename=a.png",
            "/api/assets/abc-123/content",
            "/saturnnodes/folder_lora_loader/get_preview?name=x",
            "/saturnnodes/character_presets/get_preview?name=y",
        ):
            mr = await self.client.get(path)
            self.assertEqual(mr.status, 200, path)
            self.assertEqual(mr.headers.get("Content-Type"), "image/png", path)
            self.assertEqual(mr.headers.get("X-ComfyLock-Private-Masked"), "1", path)
            self.assertEqual(mr.headers.get("X-Content-Type-Options"), "nosniff", path)
            self.assertEqual(await mr.read(), _PRIVATE_PLACEHOLDER_PNG, path)

        # All metadata routes return redacted JSON
        for path in (
            "/view_metadata/loras?filename=secret.safetensors",
            "/api/view_metadata/loras?filename=secret.safetensors",
            "/saturnnodes/get_image_prompt?file=a.png",
        ):
            jr = await self.client.get(path)
            self.assertEqual(jr.status, 200, path)
            self.assertEqual(await jr.json(), {"redacted": True, "private_mode": True}, path)

        # Full Lock takes precedence over Private Mode
        self.state.lock_now()
        lr = await self.client.get("/view?filename=a.png")
        self.assertEqual(lr.status, 401)
        data = await lr.json()
        self.assertTrue(data.get("is_locked"))

        # Unlock via real cookie -> Private Mode still masks media
        un = await self.client.post("/comfy-lock/unlock", json={"password": "HttpSecret!1"})
        self.assertEqual(un.status, 200)
        mr2 = await self.client.get("/view?filename=a.png")
        self.assertEqual(mr2.status, 200)
        self.assertEqual(mr2.headers.get("X-ComfyLock-Private-Masked"), "1")

        # Cannot bypass Private Mode by toggling settings off without password
        bypass = await self.client.post(
            "/comfy-lock/settings",
            json={"private_settings": {"mask_backend_media": False}},
            headers=self._csrf_headers(),
        )
        self.assertEqual(bypass.status, 401)
        self.assertTrue(self.state.get_private_settings()["mask_backend_media"])

        # Wrong password rejected when trying to exit
        bad_exit = await self.client.post(
            "/comfy-lock/private-mode",
            json={"enabled": False, "password": "wrong"},
            headers=self._csrf_headers(),
        )
        self.assertEqual(bad_exit.status, 401)
        self.assertTrue(self.state.is_private)

        # Updating private_settings WITH password succeeds
        ok_set = await self.client.post(
            "/comfy-lock/settings",
            json={"private_settings": {"mask_style": "blur"}, "password": "HttpSecret!1"},
            headers=self._csrf_headers(),
        )
        self.assertEqual(ok_set.status, 200)
        self.assertEqual(self.state.get_private_settings()["mask_style"], "blur")

        # Exit Private Mode WITH shared password succeeds
        good_exit = await self.client.post(
            "/comfy-lock/private-mode",
            json={"enabled": False, "password": "HttpSecret!1"},
            headers=self._csrf_headers(),
        )
        self.assertEqual(good_exit.status, 200)
        self.assertFalse(self.state.is_private)

        # Real media returns immediately
        after = await self.client.get("/view?filename=a.png")
        self.assertEqual(after.status, 200)
        self.assertEqual(await after.read(), b"REAL_IMAGE_BYTES")


if __name__ == "__main__":
    unittest.main()
