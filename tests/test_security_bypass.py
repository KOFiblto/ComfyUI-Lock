"""
Integration and security tests for ComfyUI-Lock:
1. Route protection while locked (401 for API, lock page for document navigation)
2. Real session cookie authentication:
   - Unauthenticated request is rejected (401)
   - Browser with valid session cookie passes through (200)
   - Browser B without session cookie remains rejected (401)
   - Locking server immediately invalidates existing session cookies
3. Path traversal & percent-encoding defense
4. CSRF protection on mutation routes
5. Progressive rate-limiting against brute force
6. WebSocket allowed through so reconnect loops are preserved
"""

import asyncio
import os
import shutil
import sys
import unittest
import uuid
import aiohttp
from aiohttp import web

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.routes import CSRF_HEADER_NAME, setup_vaultlock_on_app
from backend.state import VaultLockState, resolve_user_data_dir


class TestSecurityAndSessionAuth(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        base_dir = resolve_user_data_dir()
        self.test_dir = os.path.join(base_dir, "_test_runs", f"sec_{uuid.uuid4().hex[:10]}")
        os.makedirs(self.test_dir, exist_ok=True)

        self.state = VaultLockState(user_dir=self.test_dir)
        self.app = web.Application()

        # Install middleware and routes
        setup_vaultlock_on_app(self.app, self.state)

        # Mock protected ComfyUI endpoints
        rt = web.RouteTableDef()

        @rt.get("/")
        async def handle_root(request):
            return web.Response(text="<html><body>COMFYUI_CANVAS</body></html>", content_type="text/html")

        @rt.get("/history")
        async def handle_history(request):
            return web.json_response({"workflows": ["secret_workflow_data"]})

        @rt.get("/view")
        async def handle_view(request):
            return web.Response(text="PNG_IMAGE_BYTES", content_type="image/png")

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
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir, ignore_errors=True)
        parent = os.path.dirname(self.test_dir)
        if os.path.exists(parent) and not os.listdir(parent):
            try:
                os.rmdir(parent)
            except OSError:
                pass

    async def _setup_password_and_get_csrf(self, session: aiohttp.ClientSession, password: str = "TestPass123!") -> str:
        async with session.get(f"{self.base_url}/comfy-lock/status") as r:
            self.assertEqual(r.status, 200)
            data = await r.json()
            csrf = data["csrf_token"]

        async with session.post(
            f"{self.base_url}/comfy-lock/setup",
            json={"new_password": password},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)

        return csrf

    async def test_session_cookie_authentication_and_isolation(self):
        """
        Verify real session-based authentication:
        - Unlocking browser A issues a cookie.
        - Browser A can access protected APIs.
        - Browser B (lacking cookie) is REJECTED with 401.
        - Locking server invalidates Browser A's cookie immediately.
        """
        jar_a = aiohttp.CookieJar(unsafe=True)
        jar_b = aiohttp.CookieJar(unsafe=True)
        async with aiohttp.ClientSession(cookie_jar=jar_a) as session_a, aiohttp.ClientSession(cookie_jar=jar_b) as session_b:
            csrf = await self._setup_password_and_get_csrf(session_a, "SecurePass123!")

            # Lock the server
            async with session_a.post(
                f"{self.base_url}/comfy-lock/lock",
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            # Both session A and B are locked out initially
            async with session_a.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)
            async with session_b.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)

            # Session A unlocks with correct password
            async with session_a.post(
                f"{self.base_url}/comfy-lock/unlock",
                json={"password": "SecurePass123!"},
            ) as r:
                self.assertEqual(r.status, 200)
                import yarl
                self.assertIn("comfy_lock_session", session_a.cookie_jar.filter_cookies(yarl.URL(self.base_url)))

            # Session A can now access protected APIs!
            async with session_a.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 200)
                data = await r.json()
                self.assertIn("secret_workflow_data", data["workflows"])

            # Session B (e.g. other user on LAN) has NO session cookie -> MUST BE 401!
            async with session_b.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)

            # Now Session A locks the server again
            async with session_a.post(
                f"{self.base_url}/comfy-lock/lock",
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            # Session A's old session cookie is now invalidated!
            async with session_a.get(f"{self.base_url}/history") as r:
                self.assertEqual(r.status, 401)

    async def test_websocket_preserved_while_locked(self):
        """WebSocket requests must connect and not be brutally killed or blocked with 403."""
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "SocketPass123!")
            await session.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            # Connect websocket while locked
            async with session.ws_connect(f"{self.base_url}/ws") as ws:
                msg = await ws.receive_str()
                self.assertEqual(msg, "connected")

    async def test_html_navigation_shows_lock_page(self):
        """Browser navigation (GET /) receives lock page HTML when locked."""
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "NavPass123!")
            await session.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            # Fresh unauthenticated session navigates to /
            async with aiohttp.ClientSession() as anon_session:
                async with anon_session.get(
                    f"{self.base_url}/",
                    headers={"Accept": "text/html", "Sec-Fetch-Dest": "document"},
                ) as r:
                    self.assertEqual(r.status, 200)
                    text = await r.text()
                    self.assertIn("ComfyUI Screen Locked", text)

    async def test_path_traversal_and_encoding_defense(self):
        """Percent-encoded and path-traversal attempts to access protected routes are blocked."""
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "PathPass123!")
            await session.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            # %68istory = history
            async with session.get(f"{self.base_url}/%68istory") as r:
                self.assertEqual(r.status, 401)

            # /comfy-lock/../history
            async with session.get(f"{self.base_url}/comfy-lock/../history") as r:
                self.assertEqual(r.status, 401)

    async def test_csrf_protection_on_mutations(self):
        """Mutation routes require valid CSRF token."""
        async with aiohttp.ClientSession() as session:
            await self._setup_password_and_get_csrf(session, "CsrfPass123!")

            # Missing CSRF header on lock
            async with session.post(f"{self.base_url}/comfy-lock/lock") as r:
                self.assertEqual(r.status, 403)

            # Invalid CSRF header
            async with session.post(
                f"{self.base_url}/comfy-lock/lock",
                headers={CSRF_HEADER_NAME: "wrong_token"},
            ) as r:
                self.assertEqual(r.status, 403)

    async def test_brute_force_rate_limiting(self):
        """Failed unlock attempts trigger progressive lockout (429)."""
        async with aiohttp.ClientSession() as session:
            csrf = await self._setup_password_and_get_csrf(session, "RateLimitPass!1")
            await session.post(f"{self.base_url}/comfy-lock/lock", headers={CSRF_HEADER_NAME: csrf})

            for i in range(1, 4):
                async with session.post(
                    f"{self.base_url}/comfy-lock/unlock",
                    json={"password": f"WrongPass{i}"},
                ) as r:
                    self.assertEqual(r.status, 401)

            # 4th wrong attempt triggers lockout
            async with session.post(
                f"{self.base_url}/comfy-lock/unlock",
                json={"password": "WrongPass4"},
            ) as r:
                self.assertEqual(r.status, 401)
                data = await r.json()
                self.assertGreater(data.get("lockout_remaining", 0), 0)

            # Subsequent attempt during lockout returns 429
            async with session.post(
                f"{self.base_url}/comfy-lock/unlock",
                json={"password": "WrongPass5"},
            ) as r:
                self.assertEqual(r.status, 429)


if __name__ == "__main__":
    unittest.main()
