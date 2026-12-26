"""
Integration and security tests for ComfyUI-Lock:
1. Route protection while locked (401 for API, lock page for document navigation)
2. Real session cookie authentication & isolation
3. Path traversal, prefix confusion, & percent-encoding defense
4. CSRF protection on mutation routes
5. Pending lock rollback on aborted navigation
6. Progressive rate-limiting against brute force
7. WebSocket allowed through when locked
8. Exact shared JSON API contract (status, setup, lock, unlock, settings, password)
9. XSS escaping on lock page HTML
"""

import os
import shutil
import sys
import tempfile
import unittest
import aiohttp
from aiohttp import web
import yarl

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.lock_page import render_lock_page_html, render_remote_blocked_html
from backend.routes import CSRF_HEADER_NAME, setup_vaultlock_on_app
from backend.state import VaultLockState


class _MockQueue:
    def get_current_queue(self):
        return (["job1"], ["job2", "job3"])

    def get_tasks_remaining(self):
        return 3


class _MockPromptServer:
    prompt_queue = _MockQueue()


class TestSecurityAndSessionAuth(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="comfy_lock_sec_")
        self.state = VaultLockState(user_dir=self.test_dir)
        self.app = web.Application()

        setup_vaultlock_on_app(self.app, self.state, prompt_server=_MockPromptServer())

        rt = web.RouteTableDef()

        @rt.get("/")
        async def handle_root(request):
            return web.Response(text="<html><body>COMFYUI_CANVAS</body></html>", content_type="text/html")

        @rt.get("/history")
        async def handle_history(request):
            return web.json_response({"workflows": ["secret_workflow_data"]})

        @rt.get("/comfy-lock-evil")
        async def handle_prefix_confusion(request):
            return web.json_response({"secret": True})

        @rt.get("/ws")
        async def handle_ws(request):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            await ws.send_str("connected")
            await ws.close()
            return ws

        self.app.add_routes(rt)

        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await self.site.start()

        port = self.site._server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{port}"

    async def asyncTearDown(self):
        await self.runner.cleanup()
        shutil.rmtree(self.test_dir, ignore_errors=True)

    async def _setup_password_and_get_csrf(self, session: aiohttp.ClientSession, password: str = "TestPass123!") -> str:
        async with session.get(f"{self.base_url}/comfy-lock/status") as r:
            self.assertEqual(r.status, 200)
            data = await r.json()
            csrf = data["csrf_token"]

        async with session.post(
            f"{self.base_url}/comfy-lock/setup",
            json={"password": password},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)
            setup_data = await r.json()
            self.assertEqual(setup_data["status"], "ok")
            self.assertTrue(setup_data["configured"])

        return csrf

    async def test_status_api_contract(self):
        async with aiohttp.ClientSession() as session:
            async with session.get(f"{self.base_url}/comfy-lock/status") as r:
                self.assertEqual(r.status, 200)
                data = await r.json()

            self.assertFalse(data["locked"])
            self.assertFalse(data["configured"])
            self.assertFalse(data["authenticated"])
            self.assertEqual(data["restart_mode"], "persist")
            self.assertEqual(data["lock_mode"], "in_place")
            self.assertEqual(data["auto_lock_minutes"], 0)
            self.assertEqual(data["queue_running"], 1)
            self.assertEqual(data["queue_pending"], 2)
            self.assertTrue(data["client_is_local"])
            self.assertEqual(data["network_policy"]["mode"], "allow_all")
            self.assertIn("listen_address", data["network_exposure"])
            self.assertIn("summary", data["network_exposure"])

    async def test_settings_flat_and_nested_and_validation(self):
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "SettingsPass!1")

            # Flat payload (shared API contract)
            async with session.post(
                f"{self.base_url}/comfy-lock/settings",
                json={"lock_mode": "hard_unload", "restart_mode": "always_locked", "auto_lock_minutes": 15},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)
                data = await r.json()
                self.assertEqual(data["lock_mode"], "hard_unload")
                self.assertEqual(data["restart_mode"], "always_locked")
                self.assertEqual(data["auto_lock_minutes"], 15)

            # Nested payload compatibility
            async with session.post(
                f"{self.base_url}/comfy-lock/settings",
                json={"settings": {"lock_mode": "in_place"}},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)
                data = await r.json()
                self.assertEqual(data["lock_mode"], "in_place")

            # Invalid lock_mode -> 400
            async with session.post(
                f"{self.base_url}/comfy-lock/settings",
                json={"lock_mode": "bogus_mode"},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 400)

    async def test_session_cookie_authentication_and_isolation(self):
        jar_a = aiohttp.CookieJar(unsafe=True)
        jar_b = aiohttp.CookieJar(unsafe=True)
        async with aiohttp.ClientSession(cookie_jar=jar_a) as session_a, aiohttp.ClientSession(cookie_jar=jar_b) as session_b:
            csrf = await self._setup_password_and_get_csrf(session_a, "SecurePass123!")

            async with session_a.post(
                f"{self.base_url}/comfy-lock/lock",
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)
                lock_data = await r.json()
                self.assertEqual(lock_data["status"], "locked")
                self.assertTrue(lock_data["locked"])
                self.assertEqual(lock_data["lock_mode"], "in_place")

            async with session_a.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)
            async with session_b.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)

            async with session_a.post(
                f"{self.base_url}/comfy-lock/unlock",
                json={"password": "SecurePass123!"},
            ) as r:
                self.assertEqual(r.status, 200)
                unlock_data = await r.json()
                self.assertEqual(unlock_data["status"], "unlocked")
                self.assertFalse(unlock_data["locked"])
                self.assertTrue(unlock_data["authenticated"])
                cookies = session_a.cookie_jar.filter_cookies(yarl.URL(self.base_url))
                self.assertIn("comfy_lock_session", cookies)

            async with session_a.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 200)
                data = await r.json()
                self.assertIn("secret_workflow_data", data["workflows"])

            # Browser B without cookie stays rejected
            async with session_b.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)

            # Re-locking invalidates Browser A's cookie immediately
            async with session_a.post(
                f"{self.base_url}/comfy-lock/lock",
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            async with session_a.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)

    async def test_prefix_confusion_blocked_when_locked(self):
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "PrefixPass123!")
            await session.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            async with session.get(f"{self.base_url}/comfy-lock-evil") as r:
                self.assertEqual(r.status, 401)

    async def test_websocket_preserved_while_locked(self):
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "SocketPass123!")
            await session.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            async with session.ws_connect(f"{self.base_url}/ws") as ws:
                msg = await ws.receive_str()
                self.assertEqual(msg, "connected")

    async def test_html_navigation_shows_lock_page(self):
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "NavPass123!")
            await session.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            async with aiohttp.ClientSession() as anon_session:
                async with anon_session.get(
                    f"{self.base_url}/",
                    headers={"Accept": "text/html", "Sec-Fetch-Dest": "document"},
                ) as r:
                    self.assertEqual(r.status, 200)
                    text = await r.text()
                    self.assertIn("ComfyUI Screen Locked", text)

    async def test_path_traversal_and_encoding_defense(self):
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "PathPass123!")
            await session.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            async with session.get(f"{self.base_url}/%68istory") as r:
                self.assertEqual(r.status, 401)

            async with session.get(f"{self.base_url}/comfy-lock/../history") as r:
                self.assertEqual(r.status, 401)

    async def test_csrf_protection_on_mutations(self):
        async with aiohttp.ClientSession() as session:
            await self._setup_password_and_get_csrf(session, "CsrfPass123!")

            async with session.post(f"{self.base_url}/comfy-lock/lock") as r:
                self.assertEqual(r.status, 403)

            async with session.post(
                f"{self.base_url}/comfy-lock/lock",
                headers={CSRF_HEADER_NAME: "wrong_token"},
            ) as r:
                self.assertEqual(r.status, 403)

    async def test_cancel_pending_lock_rolls_back_aborted_navigation(self):
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "CancelNavPass!1")

            async with session.post(
                f"{self.base_url}/comfy-lock/lock",
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            async with session.post(f"{self.base_url}/comfy-lock/cancel-lock") as r:
                self.assertEqual(r.status, 403)

            async with session.post(
                f"{self.base_url}/comfy-lock/cancel-lock",
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)
                data = await r.json()
                self.assertTrue(data["cancelled"])

            async with session.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 200)

            async with session.post(
                f"{self.base_url}/comfy-lock/lock",
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            async with session.get(f"{self.base_url}/comfy-lock") as r:
                self.assertEqual(r.status, 200)

            async with session.post(
                f"{self.base_url}/comfy-lock/cancel-lock",
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 409)

            async with session.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)

    async def test_brute_force_rate_limiting(self):
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "RateLimitPass!1")
            await session.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            for i in range(1, 4):
                async with session.post(
                    f"{self.base_url}/comfy-lock/unlock",
                    json={"password": f"WrongPass{i}"},
                ) as r:
                    self.assertEqual(r.status, 401)

            async with session.post(
                f"{self.base_url}/comfy-lock/unlock",
                json={"password": "WrongPass4"},
            ) as r:
                self.assertEqual(r.status, 401)
                data = await r.json()
                self.assertGreater(data.get("lockout_remaining", 0), 0)

            async with session.post(
                f"{self.base_url}/comfy-lock/unlock",
                json={"password": "WrongPass5"},
            ) as r:
                self.assertEqual(r.status, 429)

    async def test_change_password_revokes_other_sessions(self):
        jar_a = aiohttp.CookieJar(unsafe=True)
        jar_b = aiohttp.CookieJar(unsafe=True)
        async with aiohttp.ClientSession(cookie_jar=jar_a) as session_a, aiohttp.ClientSession(cookie_jar=jar_b) as session_b:
            csrf = await self._setup_password_and_get_csrf(session_a, "OldPass123!")
            await session_a.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            await session_a.post(f"{self.base_url}/comfy-lock/unlock", json={"password": "OldPass123!"})
            await session_b.post(f"{self.base_url}/comfy-lock/unlock", json={"password": "OldPass123!"})

            async with session_a.post(
                f"{self.base_url}/comfy-lock/password",
                json={"current_password": "OldPass123!", "new_password": "NewStrongPass!9"},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            # Session A gets rotated valid cookie, Session B is immediately revoked
            async with session_a.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 200)
            async with session_b.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)

            # Too-short new password returns 400
            async with session_a.post(
                f"{self.base_url}/comfy-lock/password",
                json={"current_password": "NewStrongPass!9", "new_password": "a"},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 400)

    def test_lock_and_blocked_pages_escape_xss(self):
        evil = '";alert(1);//<script>alert(2)</script>'
        lock_html = render_lock_page_html(evil, queue_remaining=2, is_generating=True)
        self.assertNotIn("<script>alert(2)</script>", lock_html)

        blocked_html = render_remote_blocked_html(client_ip="<img src=x onerror=alert(1)>", reason="blacklisted")
        self.assertNotIn("<img src=x onerror=alert(1)>", blocked_html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", blocked_html)


if __name__ == "__main__":
    unittest.main()
