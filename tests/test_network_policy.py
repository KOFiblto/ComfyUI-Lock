"""
Comprehensive unit & integration tests for ComfyUI-Lock Remote / LAN Access Policy:
- Default allow_all permits remote IPs
- Loopback invariant: 127.0.0.1, ::1, ::ffff:127.0.0.1 NEVER blocked in ANY mode
  (even block_non_local, empty whitelist, or blacklist containing 0.0.0.0/0 & 127.0.0.1)
- block_non_local, whitelist (IP + CIDR + IPv4-mapped IPv6), blacklist
- X-Forwarded-For spoofing ignored by default
- allow_remote_password_bypass (valid cookie vs unauthenticated redirect/403 vs explicit blacklist still blocked)
- Strictly localhost-only /comfy-lock/network-policy & /comfy-lock/setup (403 for remote)
- Invalid IP/CIDR returns 400
- Recent blocked log ring buffer & clear-log endpoint
- get_network_exposure() detection for 0.0.0.0, ::, 127.0.0.1
- lock_mode API persistence (in_place default vs hard_unload)
"""

import os
import shutil
import sys
import tempfile
import unittest
from aiohttp import web

sys.path.insert(0, os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from backend.middleware import create_vaultlock_middleware
from backend.routes import CSRF_HEADER_NAME, register_vaultlock_routes
from backend.state import (
    VaultLockState,
    evaluate_network_policy,
    get_network_exposure,
    is_loopback_ip,
    normalize_ip,
)


def _make_remote_app(state: VaultLockState) -> web.Application:
    """Create an aiohttp app whose middleware sees request.remote from X-Test-Remote header for unit tests."""
    inner_mw = create_vaultlock_middleware(state)

    @web.middleware
    async def spoof_remote_for_test(request: web.Request, handler):
        test_remote = request.headers.get("X-Test-Remote")
        if test_remote is not None:
            request = request.clone(remote=test_remote)
        return await inner_mw(request, handler)

    app = web.Application(middlewares=[spoof_remote_for_test])
    rt = web.RouteTableDef()
    register_vaultlock_routes(rt, state)

    @rt.get("/")
    async def handle_root(request):
        return web.Response(text="<html>COMFYUI</html>", content_type="text/html")

    @rt.get("/api/history")
    async def handle_history(request):
        return web.json_response({"ok": True})

    @rt.get("/ws")
    async def handle_ws(request):
        return web.Response(text="ws-ok")

    app.add_routes(rt)
    return app


class TestNetworkPolicyUnits(unittest.TestCase):
    def test_ip_normalization_and_loopback(self):
        self.assertEqual(str(normalize_ip("::ffff:192.168.1.5")), "192.168.1.5")
        self.assertEqual(str(normalize_ip("::ffff:127.0.0.1")), "127.0.0.1")
        self.assertEqual(str(normalize_ip("[::1]")), "::1")
        self.assertTrue(is_loopback_ip("127.0.0.1"))
        self.assertTrue(is_loopback_ip("127.0.5.9"))
        self.assertTrue(is_loopback_ip("::1"))
        self.assertTrue(is_loopback_ip("::ffff:127.0.0.1"))
        self.assertFalse(is_loopback_ip("192.168.1.10"))
        self.assertFalse(is_loopback_ip("::ffff:192.168.1.10"))
        self.assertFalse(is_loopback_ip("not-an-ip"))

    def test_loopback_never_blocked_in_any_mode(self):
        loopbacks = ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"]
        policies = [
            {"mode": "block_non_local", "whitelist": [], "blacklist": []},
            {"mode": "whitelist", "whitelist": [], "blacklist": []},
            {"mode": "whitelist", "whitelist": ["10.0.0.1"], "blacklist": []},
            {"mode": "blacklist", "whitelist": [], "blacklist": ["0.0.0.0/0", "::/0", "127.0.0.1", "::1"]},
        ]
        for policy in policies:
            for ip in loopbacks:
                decision, _ = evaluate_network_policy(ip, policy, has_password=True, is_authenticated=False)
                self.assertEqual(decision, "allow", f"Loopback {ip} blocked under {policy}")

    def test_whitelist_and_blacklist_matching(self):
        wl_policy = {
            "mode": "whitelist",
            "whitelist": ["192.168.1.42", "10.0.0.0/24", "100.64.0.0/10"],
            "blacklist": [],
            "allow_remote_password_bypass": False,
        }
        self.assertEqual(evaluate_network_policy("192.168.1.42", wl_policy)[0], "allow")
        self.assertEqual(evaluate_network_policy("::ffff:192.168.1.42", wl_policy)[0], "allow")
        self.assertEqual(evaluate_network_policy("10.0.0.99", wl_policy)[0], "allow")
        self.assertEqual(evaluate_network_policy("100.100.1.5", wl_policy)[0], "allow")
        self.assertEqual(evaluate_network_policy("192.168.1.43", wl_policy)[0], "block")

        bl_policy = {
            "mode": "blacklist",
            "whitelist": [],
            "blacklist": ["192.168.1.50", "203.0.113.0/24"],
            "allow_remote_password_bypass": True,
        }
        self.assertEqual(
            evaluate_network_policy("192.168.1.50", bl_policy, has_password=True, is_authenticated=False)[0],
            "block",
        )
        # Even authenticated cookie does NOT bypass explicit blacklist
        self.assertEqual(
            evaluate_network_policy("203.0.113.5", bl_policy, has_password=True, is_authenticated=True)[0],
            "block",
        )
        self.assertEqual(evaluate_network_policy("::ffff:192.168.1.50", bl_policy)[0], "block")
        self.assertEqual(evaluate_network_policy("192.168.1.51", bl_policy)[0], "allow")

    def test_network_exposure_detection(self):
        exp_v4 = get_network_exposure(listen_address="0.0.0.0", port=8188)
        self.assertTrue(exp_v4["is_exposed"])
        self.assertEqual(exp_v4["listen_address"], "0.0.0.0")
        self.assertEqual(exp_v4["port"], 8188)
        self.assertIn("Exposed on LAN (0.0.0.0:8188)", exp_v4["summary"])
        self.assertIsInstance(exp_v4["local_ips"], list)

        exp_v6 = get_network_exposure(listen_address="::", port=9000)
        self.assertTrue(exp_v6["is_exposed"])
        self.assertIn("Exposed on LAN (:::9000)", exp_v6["summary"])

        exp_local = get_network_exposure(listen_address="127.0.0.1", port=8188)
        self.assertFalse(exp_local["is_exposed"])
        self.assertEqual(exp_local["summary"], "Localhost only (127.0.0.1:8188)")

        exp_local_v6 = get_network_exposure(listen_address="::1", port=8188)
        self.assertFalse(exp_local_v6["is_exposed"])


class TestNetworkPolicyHTTP(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="comfy_lock_net_")
        self.state = VaultLockState(user_dir=self.test_dir)
        self.app = _make_remote_app(self.state)
        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await self.site.start()
        port = self.site._server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{port}"

    async def asyncTearDown(self):
        await self.runner.cleanup()
        shutil.rmtree(self.test_dir, ignore_errors=True)

    async def _get_csrf(self, session):
        async with session.get(f"{self.base_url}/comfy-lock/status") as r:
            self.assertEqual(r.status, 200)
            return (await r.json())["csrf_token"]

    async def test_default_allow_all_permits_remote(self):
        import aiohttp

        async with aiohttp.ClientSession() as session:
            async with session.get(
                f"{self.base_url}/api/history",
                headers={"X-Test-Remote": "192.168.1.99"},
            ) as r:
                self.assertEqual(r.status, 200)

    async def test_block_non_local_and_spoofed_xff_ignored(self):
        import aiohttp

        async with aiohttp.ClientSession() as session:
            csrf = await self._get_csrf(session)
            async with session.post(
                f"{self.base_url}/comfy-lock/network-policy",
                json={"mode": "block_non_local"},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            # Localhost still allowed
            async with session.get(f"{self.base_url}/api/history") as r:
                self.assertEqual(r.status, 200)
            async with session.get(f"{self.base_url}/api/history", headers={"X-Test-Remote": "::1"}) as r:
                self.assertEqual(r.status, 200)
            async with session.get(f"{self.base_url}/api/history", headers={"X-Test-Remote": "::ffff:127.0.0.1"}) as r:
                self.assertEqual(r.status, 200)

            # Remote blocked even with spoofed X-Forwarded-For: 127.0.0.1
            async with session.get(
                f"{self.base_url}/api/history",
                headers={"X-Test-Remote": "192.168.1.55", "X-Forwarded-For": "127.0.0.1"},
            ) as r:
                self.assertEqual(r.status, 403)

            # HTML navigation gets 403 HTML page
            async with session.get(
                f"{self.base_url}/",
                headers={"X-Test-Remote": "192.168.1.55", "Accept": "text/html"},
            ) as r:
                self.assertEqual(r.status, 403)
                text = await r.text()
                self.assertIn("Remote Access Blocked", text)

            # Blocked requests logged in recent_blocked
            async with session.get(f"{self.base_url}/comfy-lock/network-policy") as r:
                self.assertEqual(r.status, 200)
                data = await r.json()
                self.assertGreaterEqual(len(data["recent_blocked"]), 2)
                self.assertEqual(data["recent_blocked"][0]["ip"], "192.168.1.55")

            # Clear log endpoint works
            async with session.post(
                f"{self.base_url}/comfy-lock/network-policy/clear-log",
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)
                self.assertEqual((await r.json())["recent_blocked"], [])

    async def test_remote_cannot_access_admin_endpoints(self):
        import aiohttp

        async with aiohttp.ClientSession() as session:
            csrf = await self._get_csrf(session)

            # Remote GET /comfy-lock/network-policy -> 403
            async with session.get(
                f"{self.base_url}/comfy-lock/network-policy",
                headers={"X-Test-Remote": "192.168.1.55"},
            ) as r:
                self.assertEqual(r.status, 403)

            # Remote POST /comfy-lock/network-policy -> 403
            async with session.post(
                f"{self.base_url}/comfy-lock/network-policy",
                json={"mode": "allow_all"},
                headers={"X-Test-Remote": "192.168.1.55", CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 403)

            # Remote POST /comfy-lock/setup -> 403
            async with session.post(
                f"{self.base_url}/comfy-lock/setup",
                json={"password": "AttackerPassword123!"},
                headers={"X-Test-Remote": "192.168.1.55", CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 403)

    async def test_invalid_ip_cidr_returns_400_and_loopback_stripped(self):
        import aiohttp

        async with aiohttp.ClientSession() as session:
            csrf = await self._get_csrf(session)

            for bad in (["not-an-ip"], ["999.1.1.1"], ["192.168.1.0/99"]):
                async with session.post(
                    f"{self.base_url}/comfy-lock/network-policy",
                    json={"whitelist": bad},
                    headers={CSRF_HEADER_NAME: csrf},
                ) as r:
                    self.assertEqual(r.status, 400)
                    err = await r.json()
                    self.assertIn("error", err)

            # Blacklist strips pure loopback entries while persisting valid rules
            async with session.post(
                f"{self.base_url}/comfy-lock/network-policy",
                json={"mode": "blacklist", "blacklist": ["0.0.0.0/0", "127.0.0.1", "::1", "192.168.1.77"]},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)
                data = await r.json()
                self.assertNotIn("127.0.0.1", data["blacklist"])
                self.assertNotIn("::1", data["blacklist"])
                self.assertIn("127.0.0.1", data["ignored_loopback"])
                self.assertIn("::1", data["ignored_loopback"])
                self.assertIn("192.168.1.77", data["blacklist"])

            # Localhost STILL allowed even with 0.0.0.0/0 in blacklist!
            async with session.get(f"{self.base_url}/api/history") as r:
                self.assertEqual(r.status, 200)
            # Remote IP blocked
            async with session.get(
                f"{self.base_url}/api/history",
                headers={"X-Test-Remote": "192.168.1.77"},
            ) as r:
                self.assertEqual(r.status, 403)

    async def test_allow_remote_password_bypass_flow(self):
        import aiohttp

        jar_remote = aiohttp.CookieJar(unsafe=True)
        async with aiohttp.ClientSession() as local, aiohttp.ClientSession(cookie_jar=jar_remote) as remote:
            csrf = await self._get_csrf(local)

            # Configure password from localhost
            async with local.post(
                f"{self.base_url}/comfy-lock/setup",
                json={"password": "BypassPass123!"},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            # Enable block_non_local WITH password bypass
            async with local.post(
                f"{self.base_url}/comfy-lock/network-policy",
                json={"mode": "block_non_local", "allow_remote_password_bypass": True},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            # Unauthenticated remote HTML navigation -> 302 redirect to /comfy-lock (no redirect loop!)
            async with remote.get(
                f"{self.base_url}/",
                headers={"X-Test-Remote": "192.168.1.88", "Accept": "text/html"},
                allow_redirects=False,
            ) as r:
                self.assertEqual(r.status, 302)
                self.assertEqual(r.headers["Location"], "/comfy-lock")

            # GET /comfy-lock serves the remote auth login page (200, NOT redirect back to /!)
            async with remote.get(
                f"{self.base_url}/comfy-lock",
                headers={"X-Test-Remote": "192.168.1.88", "Accept": "text/html"},
                allow_redirects=False,
            ) as r:
                self.assertEqual(r.status, 200)
                text = await r.text()
                self.assertIn("Remote Access Restricted", text)
                self.assertNotIn("EMERGENCY_UNLOCK.bat", text)

            # GET /comfy-lock/status returns 200 cleanly (never 403!)
            async with remote.get(
                f"{self.base_url}/comfy-lock/status",
                headers={"X-Test-Remote": "192.168.1.88"},
            ) as r:
                self.assertEqual(r.status, 200)
                sdata = await r.json()
                self.assertTrue(sdata["remote_auth_required"])
                self.assertFalse(sdata["client_is_local"])

            # Unauthenticated remote API request -> 403 JSON with login_url
            async with remote.get(
                f"{self.base_url}/api/history",
                headers={"X-Test-Remote": "192.168.1.88"},
            ) as r:
                self.assertEqual(r.status, 403)
                err = await r.json()
                self.assertEqual(err["error"], "Remote access restricted")
                self.assertEqual(err["login_url"], "/comfy-lock")

            # Remote unlocks via password -> receives signed cookie
            async with remote.post(
                f"{self.base_url}/comfy-lock/unlock",
                json={"password": "BypassPass123!"},
                headers={"X-Test-Remote": "192.168.1.88"},
            ) as r:
                self.assertEqual(r.status, 200)
                self.assertTrue((await r.json())["authenticated"])

            # Now remote can access ComfyUI APIs and /!
            async with remote.get(
                f"{self.base_url}/api/history",
                headers={"X-Test-Remote": "192.168.1.88"},
            ) as r:
                self.assertEqual(r.status, 200)

            # Even authenticated remote CANNOT touch /comfy-lock/network-policy!
            async with remote.get(
                f"{self.base_url}/comfy-lock/network-policy",
                headers={"X-Test-Remote": "192.168.1.88"},
            ) as r:
                self.assertEqual(r.status, 403)

            # Switching to explicit blacklist still blocks even with valid session cookie
            async with local.post(
                f"{self.base_url}/comfy-lock/network-policy",
                json={"mode": "blacklist", "blacklist": ["192.168.1.88"], "allow_remote_password_bypass": True},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            async with remote.get(
                f"{self.base_url}/api/history",
                headers={"X-Test-Remote": "192.168.1.88"},
            ) as r:
                self.assertEqual(r.status, 403)

    async def test_policy_persists_across_restart_and_lock_mode_api(self):
        import aiohttp

        async with aiohttp.ClientSession() as session:
            csrf = await self._get_csrf(session)
            async with session.post(
                f"{self.base_url}/comfy-lock/network-policy",
                json={
                    "mode": "whitelist",
                    "whitelist": ["192.168.1.42", "10.0.0.0/24"],
                    "allow_remote_password_bypass": True,
                },
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

            async with session.post(
                f"{self.base_url}/comfy-lock/settings",
                json={"lock_mode": "hard_unload"},
                headers={CSRF_HEADER_NAME: csrf},
            ) as r:
                self.assertEqual(r.status, 200)

        restarted = VaultLockState(user_dir=self.test_dir)
        policy = restarted.get_network_policy()
        self.assertEqual(policy["mode"], "whitelist")
        self.assertEqual(policy["whitelist"], ["192.168.1.42", "10.0.0.0/24"])
        self.assertTrue(policy["allow_remote_password_bypass"])
        self.assertEqual(restarted.settings["lock_mode"], "hard_unload")


if __name__ == "__main__":
    unittest.main()
