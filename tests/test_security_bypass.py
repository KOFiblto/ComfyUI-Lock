"""
Full-stack aiohttp integration & adversarial penetration tests for ComfyUI VaultLock.
Runs on an ephemeral loopback port (127.0.0.1:0) completely isolated from any running ComfyUI instance.

Tests:
1. Complete HTTP/API/Static/Subapp (/internal/*) route blocking while locked
2. URL percent-encoding & path traversal bypass defenses (/%61pi/history, /comfy-lock/../history)
3. Active WebSocket forced disconnection on lock & /ws upgrade blocking while locked
4. Drive-by browser CSRF defenses (Sec-Fetch-Site: cross-site, Origin/Host mismatch, missing X-ComfyLock-CSRF-Token)
5. Two-step single-use ephemeral ticket enforcement on admin routes (/setup, /password, /settings)
6. Pre-lock session cookie replay rejection while locked
7. Continuous background generation execution while locked (zero interruption, zero data leakage)
8. Full AES-256-GCM browser storage vault round-trip on lock -> unlock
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

FAST_KDF = {"algorithm": "scrypt", "n": 2**14, "r": 8, "p": 1}


class MockPromptQueue:
    def __init__(self):
        self.pending = []
        self.completed = []

    def get_tasks_remaining(self) -> int:
        return len(self.pending)


class MockInternalRoutes:
    def __init__(self):
        self._app = web.Application()
        rt = web.RouteTableDef()

        @rt.get("/logs")
        async def get_logs(request):
            return web.json_response(["SENSITIVE_INTERNAL_LOG_LINE"])

        @rt.get("/files/{dir_type}")
        async def get_files(request):
            return web.json_response(["secret_output_0001.png"])

        self._app.add_routes(rt)

    def get_app(self):
        return self._app


class MockPromptServer:
    def __init__(self):
        self.sockets = {}
        self.sockets_metadata = {}
        self.prompt_queue = MockPromptQueue()
        self.internal_routes = MockInternalRoutes()


class TestSecurityAndBypasses(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        base_dir = resolve_user_data_dir()
        self.test_dir = os.path.join(base_dir, "_test_runs", f"sec_{uuid.uuid4().hex[:10]}")
        os.makedirs(self.test_dir, exist_ok=True)

        self.mock_server = MockPromptServer()
        self.state = VaultLockState(user_dir=self.test_dir, kdf_params=FAST_KDF)
        self.app = web.Application()

        # Install VaultLock middleware & routes
        setup_vaultlock_on_app(self.app, self.state, prompt_server=self.mock_server)
        self.app.add_subapp("/internal", self.mock_server.internal_routes.get_app())

        # Register mock ComfyUI core endpoints
        core = web.RouteTableDef()

        @core.get("/")
        async def index(request):
            return web.Response(text="<html><body>COMFYUI_MAIN_CANVAS_UNLOCKED</body></html>", content_type="text/html")

        @core.get("/history")
        @core.get("/api/history")
        async def history(request):
            return web.json_response({"prompt_1": {"secret": "PRIVATE_WORKFLOW_HISTORY"}})

        @core.get("/queue")
        @core.get("/api/queue")
        async def queue(request):
            return web.json_response({"queue_running": [], "queue_pending": []})

        @core.get("/view")
        @core.get("/api/view")
        async def view_img(request):
            return web.Response(body=b"PNG_IMAGE_BYTES_SECRET", content_type="image/png")

        @core.get("/userdata/{path:.*}")
        @core.get("/api/userdata/{path:.*}")
        async def userdata(request):
            return web.json_response({"workflow": "SECRET_SAVED_WORKFLOW"})

        @core.post("/prompt")
        @core.post("/api/prompt")
        async def post_prompt(request):
            return web.json_response({"prompt_id": "12345"})

        @core.post("/interrupt")
        @core.post("/api/interrupt")
        async def post_interrupt(request):
            return web.Response(status=200)

        @core.get("/ws")
        async def ws_handler(request):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            sid = request.rel_url.query.get("clientId", "client_1")
            self.mock_server.sockets[sid] = ws
            self.mock_server.sockets_metadata[sid] = {}
            try:
                await ws.send_json({"type": "status", "data": {"sid": sid}})
                async for msg in ws:
                    if msg.type == aiohttp.WSMsgType.TEXT:
                        await ws.send_json({"type": "echo", "data": msg.data})
            finally:
                self.mock_server.sockets.pop(sid, None)
            return ws

        self.app.add_routes(core)

        self.runner = web.AppRunner(self.app, access_log=None)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await self.site.start()
        sockets = self.site._server.sockets
        self.port = sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.session = aiohttp.ClientSession()

    async def asyncTearDown(self):
        await self.session.close()
        await self.runner.cleanup()
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir, ignore_errors=True)
        parent = os.path.dirname(self.test_dir)
        if os.path.exists(parent) and not os.listdir(parent):
            try:
                os.rmdir(parent)
            except OSError:
                pass

    async def _setup_password_and_get_csrf(self, password: str = "SuperVaultPass!2026") -> str:
        async with self.session.get(f"{self.base_url}/comfy-lock/status") as r:
            self.assertEqual(r.status, 200)
            st = await r.json()
            csrf = st["csrf_token"]

        # Step 1: Request single-use ticket
        async with self.session.post(
            f"{self.base_url}/comfy-lock/ticket",
            json={"action": "set_password"},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)
            ticket = (await r.json())["ticket"]

        # Step 2: Set password with ticket
        async with self.session.post(
            f"{self.base_url}/comfy-lock/setup",
            json={"ticket": ticket, "new_password": password},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)
            data = await r.json()
            self.assertTrue(data["ok"])

        return csrf

    async def test_full_lock_blocks_all_routes_and_disconnects_websockets(self):
        csrf = await self._setup_password_and_get_csrf("FortressKey#42")

        # 1. Verify unlocked access works for HTTP and WebSockets
        async with self.session.get(f"{self.base_url}/history") as r:
            self.assertEqual(r.status, 200)
            self.assertIn("PRIVATE_WORKFLOW_HISTORY", await r.text())

        ws = await self.session.ws_connect(f"{self.base_url}/ws?clientId=active_tab")
        first_ws_msg = await ws.receive_json(timeout=2.0)
        self.assertEqual(first_ws_msg["type"], "status")
        self.assertIn("active_tab", self.mock_server.sockets)

        # 2. Engage VaultLock with browser localStorage workflow payload
        browser_storage = {
            "local": {"Comfy.PreviousWorkflow": '{"prompt":"CONFIDENTIAL_PROMPT_DATA"}'},
            "session": {"tab_state": "1"},
        }
        async with self.session.post(
            f"{self.base_url}/comfy-lock/lock",
            json={"browser_storage": browser_storage},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)
            lock_resp = await r.json()
            self.assertTrue(lock_resp["locked"])
            self.assertEqual(lock_resp["status"]["closed_websockets"], 1)

        # 3. Verify existing WebSocket was forcibly closed by server!
        close_msg = await ws.receive(timeout=2.0)
        self.assertIn(close_msg.type, (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSING, aiohttp.WSMsgType.CLOSED))
        self.assertEqual(len(self.mock_server.sockets), 0)

        # 4. Verify new WebSocket connections are rejected with 403 while locked
        with self.assertRaises(aiohttp.WSServerHandshakeError) as ctx:
            await self.session.ws_connect(f"{self.base_url}/ws?clientId=attacker_tab")
        self.assertEqual(ctx.exception.status, 403)

        # 5. Verify GET / returns the standalone Lock Screen HTML (and NOT the ComfyUI canvas)
        async with self.session.get(f"{self.base_url}/", headers={"Accept": "text/html"}) as r:
            self.assertEqual(r.status, 200)
            html_body = await r.text()
            self.assertIn("ComfyUI VaultLock", html_body)
            self.assertNotIn("COMFYUI_MAIN_CANVAS_UNLOCKED", html_body)
            self.assertIn("no-store", r.headers.get("Cache-Control", ""))
            self.assertIn("Content-Security-Policy", r.headers)

        # 6. Verify ALL API, view, userdata, internal, and encoded/traversal routes are blocked (401)
        blocked_get_paths = [
            "/history",
            "/api/history",
            "/queue",
            "/api/queue",
            "/view?filename=ComfyUI_00001_.png",
            "/api/view?filename=ComfyUI_00001_.png",
            "/userdata/workflows/my_workflow.json",
            "/api/userdata/workflows/my_workflow.json",
            "/internal/logs",
            "/internal/files/output",
            # URL-encoded & path-traversal bypass attempts:
            "/%61pi/history",
            "/%68istory",
            "/comfy-lock/../history",
            "/comfy-lock/screen/../../view?filename=secret.png",
            "//api///history",
        ]
        for path in blocked_get_paths:
            async with self.session.get(f"{self.base_url}{path}") as r:
                body = await r.text()
                self.assertEqual(r.status, 401, f"Path {path} was not blocked! Status={r.status}")
                self.assertNotIn("PRIVATE_WORKFLOW_HISTORY", body)
                self.assertNotIn("PNG_IMAGE_BYTES_SECRET", body)
                self.assertNotIn("SECRET_SAVED_WORKFLOW", body)
                self.assertNotIn("SENSITIVE_INTERNAL_LOG_LINE", body)

        blocked_post_paths = ["/prompt", "/api/prompt", "/interrupt", "/api/interrupt"]
        for path in blocked_post_paths:
            async with self.session.post(f"{self.base_url}{path}", json={"prompt": {}}) as r:
                self.assertEqual(r.status, 401, f"POST {path} was not blocked!")

        # 7. Verify cookie forgery / replay cannot bypass lock while is_locked is True
        forged_cookies = {"comfy_vaultlock_session": "forged.nonce.tag"}
        async with self.session.get(f"{self.base_url}/history", cookies=forged_cookies) as r:
            self.assertEqual(r.status, 401)

        # 8. Unlock with valid password and verify browser storage restoration & route restoration
        async with self.session.post(
            f"{self.base_url}/comfy-lock/unlock",
            json={"password": "FortressKey#42"},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)
            unlock_data = await r.json()
            self.assertTrue(unlock_data["unlocked"])
            self.assertEqual(
                unlock_data["restored_storage"]["local"]["Comfy.PreviousWorkflow"],
                '{"prompt":"CONFIDENTIAL_PROMPT_DATA"}',
            )

        # Verify routes work again after unlock
        async with self.session.get(f"{self.base_url}/history") as r:
            self.assertEqual(r.status, 200)
            self.assertIn("PRIVATE_WORKFLOW_HISTORY", await r.text())

    async def test_csrf_and_two_step_ticket_defenses(self):
        csrf = await self._setup_password_and_get_csrf("CsrfTestPass!1")

        # 1. Cross-site Sec-Fetch-Site must be rejected with 403
        async with self.session.post(
            f"{self.base_url}/comfy-lock/lock",
            json={},
            headers={
                CSRF_HEADER_NAME: csrf,
                "Sec-Fetch-Site": "cross-site",
            },
        ) as r:
            self.assertEqual(r.status, 403)
        self.assertFalse(self.state.is_locked)

        # 2. Mismatched Origin and Host must be rejected with 403
        async with self.session.post(
            f"{self.base_url}/comfy-lock/lock",
            json={},
            headers={
                CSRF_HEADER_NAME: csrf,
                "Origin": "https://evil-attacker.example.com",
            },
        ) as r:
            self.assertEqual(r.status, 403)
        self.assertFalse(self.state.is_locked)

        # 3. Missing X-ComfyLock-CSRF-Token header must be rejected with 403
        async with self.session.post(f"{self.base_url}/comfy-lock/lock", json={}) as r:
            self.assertEqual(r.status, 403)
        self.assertFalse(self.state.is_locked)

        # 4. Settings update without a valid 2-step ticket must be rejected with 403
        async with self.session.post(
            f"{self.base_url}/comfy-lock/settings",
            json={"ticket": "invalid_ticket", "settings": {"restart_mode": "always_unlocked"}},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 403)

        # 5. Valid 2-step ticket succeeds once, and replay of the same ticket fails with 403
        async with self.session.post(
            f"{self.base_url}/comfy-lock/ticket",
            json={"action": "update_settings"},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            ticket = (await r.json())["ticket"]

        async with self.session.post(
            f"{self.base_url}/comfy-lock/settings",
            json={"ticket": ticket, "settings": {"restart_mode": "always_locked"}},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)

        # Replay same ticket -> must fail with 403!
        async with self.session.post(
            f"{self.base_url}/comfy-lock/settings",
            json={"ticket": ticket, "settings": {"restart_mode": "always_unlocked"}},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 403)

    async def test_continuous_background_generation_while_locked(self):
        csrf = await self._setup_password_and_get_csrf("GenWhileLocked!9")

        # Queue 3 jobs in MockPromptQueue
        self.mock_server.prompt_queue.pending = ["job_1", "job_2", "job_3"]

        # Lock the server
        async with self.session.post(
            f"{self.base_url}/comfy-lock/lock",
            json={},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)

        # Check anonymous status while locked: shows queue_remaining=3 without leaking job details
        async with self.session.get(f"{self.base_url}/comfy-lock/status") as r:
            st = await r.json()
            self.assertTrue(st["is_locked"])
            self.assertEqual(st["queue_remaining"], 3)
            self.assertTrue(st["is_generating"])

        # Simulate background prompt_worker completing all 3 jobs while locked
        while self.mock_server.prompt_queue.pending:
            await asyncio.sleep(0.02)
            done_job = self.mock_server.prompt_queue.pending.pop(0)
            self.mock_server.prompt_queue.completed.append(f"{done_job}_output.png")

        self.assertEqual(len(self.mock_server.prompt_queue.completed), 3)

        # Verify server is STILL locked and /comfy-lock/status now shows queue_remaining=0
        async with self.session.get(f"{self.base_url}/comfy-lock/status") as r:
            st = await r.json()
            self.assertTrue(st["is_locked"])
            self.assertEqual(st["queue_remaining"], 0)
            self.assertFalse(st["is_generating"])

    async def test_oversized_json_payload_dos_rejected(self):
        csrf = await self._setup_password_and_get_csrf("DosGuardPass!9")
        async with self.session.post(
            f"{self.base_url}/comfy-lock/lock",
            json={},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)

        # Send >8KB payload to /comfy-lock/unlock -> rejected by _read_bounded_json with HTTP 400
        huge_payload = {"password": "A" * 50_000}
        async with self.session.post(
            f"{self.base_url}/comfy-lock/unlock",
            json=huge_payload,
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 400)
            body = await r.json()
            self.assertIn("oversized", body.get("error", "").lower())

    async def test_concurrent_parallel_brute_force_serialized(self):
        csrf = await self._setup_password_and_get_csrf("ParallelGuard!9")
        async with self.session.post(
            f"{self.base_url}/comfy-lock/lock",
            json={},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)

        async def _attempt_wrong(idx: int):
            async with self.session.post(
                f"{self.base_url}/comfy-lock/unlock",
                json={"password": f"WrongParallel#{idx}"},
                headers={CSRF_HEADER_NAME: csrf},
            ) as resp:
                return resp.status, await resp.json()

        # Launch 7 concurrent brute-force attempts simultaneously
        results = await asyncio.gather(*[_attempt_wrong(i) for i in range(7)])

        # Serialized via asyncio.Lock: 4th attempt engages 5s lockout, and subsequent parallel attempts receive HTTP 429
        self.assertEqual(self.state.failed_attempts, 4)
        self.assertGreater(self.state.get_remaining_lockout(), 0.0)
        self.assertEqual(sum(1 for code, _ in results if code == 429), 3)

    async def test_filesystem_emergency_unlock_restores_browser_storage_via_status(self):
        csrf = await self._setup_password_and_get_csrf("FsRestorePass!9")
        vault_payload = {
            "local": {"Comfy.Workflow": '{"nodes":[{"id":99}]}'},
            "session": {"tab": "active"},
        }
        async with self.session.post(
            f"{self.base_url}/comfy-lock/lock",
            json={"browser_storage": vault_payload},
            headers={CSRF_HEADER_NAME: csrf},
        ) as r:
            self.assertEqual(r.status, 200)

        # Simulate a fresh unauthenticated lock screen browser session polling /comfy-lock/status
        # after the administrator drops UNLOCK_NOW in the user data directory
        with open(os.path.join(self.test_dir, "UNLOCK_NOW"), "w", encoding="utf-8") as fh:
            fh.write("unlock")

        async with aiohttp.ClientSession() as anon_session:
            async with anon_session.get(f"{self.base_url}/comfy-lock/status") as r:
                self.assertEqual(r.status, 200)
                st = await r.json()
                self.assertFalse(st["is_locked"])
                self.assertTrue(st.get("csrf_token"))
                self.assertEqual(st.get("restored_storage"), vault_payload)

            # Subsequent status poll should not re-emit restored_storage (vault file was consumed & wiped)
            async with anon_session.get(f"{self.base_url}/comfy-lock/status") as r2:
                st2 = await r2.json()
                self.assertIsNone(st2.get("restored_storage"))


if __name__ == "__main__":
    unittest.main()



