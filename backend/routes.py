"""
HTTP API routes for ComfyUI VaultLock (/comfy-lock/*).

Complies strictly with COMFYUI_PUBLISHING_RULES.md and SECURITY_AUDIT_PLAYBOOK.md:
- Rule 5: Loopback IP verification on administrative endpoints + Sec-Fetch-Site != 'cross-site'
  + Host/Origin matching + custom cryptographic header X-ComfyLock-CSRF-Token.
- Rule 6: Two-step ephemeral single-use ticket handshake (/comfy-lock/ticket) in RAM with
  short TTL for sensitive administrative mutations (password setup, password change, settings).
"""

import ipaddress
import json
import logging
import os
import secrets
import urllib.parse
from typing import Any, Dict, Optional

from aiohttp import web

from .lock_page import render_lock_page_html
from .middleware import LOCK_PAGE_SECURITY_HEADERS, close_all_websockets
from .state import VaultLockState

logger = logging.getLogger("ComfyUI-VaultLock")

SESSION_COOKIE_NAME = "comfy_vaultlock_session"
CSRF_HEADER_NAME = "X-ComfyLock-CSRF-Token"


def is_loopback_peer(request: web.Request) -> bool:
    """Return True if the connecting client IP is a local loopback address."""
    peername = request.transport.get_extra_info("peername") if request.transport else None
    client_ip = peername[0] if (peername and isinstance(peername, (tuple, list))) else ""
    if not client_ip:
        remote = getattr(request, "remote", "") or ""
        client_ip = remote
    if not client_ip:
        return False
    if client_ip.lower() == "localhost":
        return True
    # Strip IPv6 zone index if present (e.g. ::1%lo0)
    clean_ip = client_ip.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean_ip)
        if addr.is_loopback:
            return True
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped and addr.ipv4_mapped.is_loopback:
            return True
        return False
    except ValueError:
        return False


def verify_same_origin_and_fetch_metadata(request: web.Request) -> bool:
    """
    Defend against drive-by cross-site browser requests (Rule 5 of SECURITY_AUDIT_PLAYBOOK.md).
    1. Rejects Sec-Fetch-Site: cross-site.
    2. Verifies Origin header matches Host header when present.
    """
    sec_fetch_site = request.headers.get("Sec-Fetch-Site", "").strip().lower()
    if sec_fetch_site == "cross-site":
        return False

    origin = request.headers.get("Origin", "").strip()
    host = request.headers.get("Host", "").strip()
    if origin and host:
        if origin.lower() == "null":
            return False
        parsed_origin = urllib.parse.urlparse(origin)
        origin_netloc = (parsed_origin.netloc or "").lower()
        host_lower = host.lower()
        if origin_netloc and host_lower and origin_netloc != host_lower:
            # Check hostname-only match if port was omitted on one side
            origin_host = (parsed_origin.hostname or "").lower()
            host_parsed = urllib.parse.urlsplit("//" + host_lower)
            if origin_host != (host_parsed.hostname or "").lower():
                return False

    return True


def verify_csrf_request(request: web.Request, state: VaultLockState) -> bool:
    """Verify both same-origin fetch metadata and the custom X-ComfyLock-CSRF-Token header."""
    if not verify_same_origin_and_fetch_metadata(request):
        return False
    supplied_token = request.headers.get(CSRF_HEADER_NAME, "").strip()
    if not supplied_token:
        return False
    return secrets.compare_digest(supplied_token, state.csrf_token)


def get_queue_remaining_count(prompt_server: Any) -> int:
    """Safely read the number of remaining tasks in ComfyUI's prompt_queue."""
    if prompt_server is None:
        return 0
    try:
        pq = getattr(prompt_server, "prompt_queue", None)
        if pq is not None and hasattr(pq, "get_tasks_remaining"):
            return int(pq.get_tasks_remaining())
    except Exception:
        pass
    return 0


def _set_session_cookie(response: web.StreamResponse, token: str, max_age: int) -> None:
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        max_age=max_age,
        path="/",
        httponly=True,
        samesite="Strict",
    )


async def _read_bounded_json(request: web.Request, max_bytes: int = 16384) -> Dict[str, Any]:
    """Read and parse a JSON object with a strict byte limit to prevent payload DoS."""
    if request.content_length is not None and request.content_length > max_bytes:
        raise ValueError("Payload exceeds maximum allowed size.")
    raw = await request.content.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("Payload exceeds maximum allowed size.")
    if not raw:
        return {}
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON object required.")
    return parsed


def register_vaultlock_routes(
    routes: web.RouteTableDef,
    state: VaultLockState,
    prompt_server: Optional[Any] = None,
) -> None:
    """Register /comfy-lock/* routes on ComfyUI's RouteTableDef."""

    @routes.get("/comfy-lock")
    @routes.get("/comfy-lock/screen")
    async def handle_lock_screen(request: web.Request) -> web.Response:
        state.check_filesystem_overrides()
        if not state.is_locked:
            raise web.HTTPFound(location="/", headers={"Cache-Control": "no-store"})
        html = render_lock_page_html(state.csrf_token)
        return web.Response(
            text=html,
            content_type="text/html",
            headers=LOCK_PAGE_SECURITY_HEADERS,
        )

    @routes.get("/comfy-lock/status")
    async def handle_status(request: web.Request) -> web.Response:
        if not verify_same_origin_and_fetch_metadata(request):
            return web.json_response({"error": "Cross-site requests forbidden."}, status=403)

        q_rem = get_queue_remaining_count(prompt_server)
        payload = state.get_public_status(queue_remaining=q_rem)
        payload["csrf_token"] = state.csrf_token
        payload["is_local_client"] = is_loopback_peer(request)

        # If unlocked (e.g. after a live filesystem emergency unlock) and a storage vault
        # file is still waiting to be restored, include it once for the local browser.
        if not state.is_locked and os.path.isfile(state.storage_vault_path):
            if is_loopback_peer(request):
                restored = state.load_and_clear_encrypted_browser_storage()
                if restored:
                    payload["restored_storage"] = restored

        return web.json_response(
            payload,
            headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
        )

    @routes.post("/comfy-lock/ticket")
    async def handle_issue_ticket(request: web.Request) -> web.Response:
        """
        Step 1 of the 2-step ephemeral ticket handshake (Rule 6 of SECURITY_AUDIT_PLAYBOOK.md).
        Requires local loopback + valid CSRF header.
        """
        if not is_loopback_peer(request):
            return web.json_response(
                {"error": "Administrative actions are restricted to local loopback (127.0.0.1 / ::1)."},
                status=403,
            )
        if not verify_csrf_request(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)

        try:
            body = await _read_bounded_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid or oversized JSON body."}, status=400)

        action = body.get("action", "")
        if action not in ("set_password", "change_password", "update_settings"):
            return web.json_response({"error": "Invalid ticket action."}, status=400)

        if state.is_locked:
            return web.json_response({"error": "Cannot issue admin tickets while locked."}, status=401)

        ticket = state.ticket_manager.issue_ticket(action=action, ttl=45)
        return web.json_response(
            {"ticket": ticket, "action": action, "ttl": 45},
            headers={"Cache-Control": "no-store"},
        )

    @routes.post("/comfy-lock/setup")
    async def handle_setup_password(request: web.Request) -> web.Response:
        """Set the initial VaultLock password (requires loopback + CSRF + 2-step ticket)."""
        if not is_loopback_peer(request):
            return web.json_response(
                {"error": "Password setup is restricted to local loopback (127.0.0.1 / ::1)."},
                status=403,
            )
        if not verify_csrf_request(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)

        try:
            body = await _read_bounded_json(request, max_bytes=16384)
        except Exception:
            return web.json_response({"error": "Invalid or oversized JSON body."}, status=400)

        ticket = str(body.get("ticket", ""))
        if not state.ticket_manager.consume_ticket(ticket, "set_password"):
            return web.json_response(
                {"error": "Missing, expired, or invalid 2-step authorization ticket."},
                status=403,
            )

        new_password = body.get("new_password", "")
        optional_settings = body.get("settings")
        try:
            await state.set_initial_password(new_password)
            if isinstance(optional_settings, dict):
                await state.update_settings(optional_settings)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except PermissionError as exc:
            return web.json_response({"error": str(exc)}, status=403)

        ua = request.headers.get("User-Agent", "")
        cookie_token = state.issue_session_cookie_for_unlocked(user_agent=ua)
        q_rem = get_queue_remaining_count(prompt_server)
        resp = web.json_response(
            {"ok": True, "status": state.get_public_status(queue_remaining=q_rem)},
            headers={"Cache-Control": "no-store"},
        )
        _set_session_cookie(resp, cookie_token, state._get_cookie_ttl_seconds())
        return resp

    @routes.post("/comfy-lock/password")
    async def handle_change_password(request: web.Request) -> web.Response:
        """Change an existing password (requires loopback + CSRF + 2-step ticket + current password)."""
        if not is_loopback_peer(request):
            return web.json_response(
                {"error": "Password changes are restricted to local loopback (127.0.0.1 / ::1)."},
                status=403,
            )
        if not verify_csrf_request(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)
        if state.is_locked:
            return web.json_response({"error": "Cannot change password while locked."}, status=401)

        try:
            body = await _read_bounded_json(request, max_bytes=16384)
        except Exception:
            return web.json_response({"error": "Invalid or oversized JSON body."}, status=400)

        ticket = str(body.get("ticket", ""))
        if not state.ticket_manager.consume_ticket(ticket, "change_password"):
            return web.json_response(
                {"error": "Missing, expired, or invalid 2-step authorization ticket."},
                status=403,
            )

        current_password = body.get("current_password", "")
        new_password = body.get("new_password", "")

        try:
            await state.change_password(current_password, new_password)
        except TimeoutError as exc:
            return web.json_response(
                {"error": str(exc), "lockout_remaining": state.get_remaining_lockout()},
                status=429,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except PermissionError as exc:
            return web.json_response(
                {"error": str(exc), "lockout_remaining": state.get_remaining_lockout()},
                status=401,
            )

        ua = request.headers.get("User-Agent", "")
        cookie_token = state.issue_session_cookie_for_unlocked(user_agent=ua)
        q_rem = get_queue_remaining_count(prompt_server)
        resp = web.json_response(
            {"ok": True, "status": state.get_public_status(queue_remaining=q_rem)},
            headers={"Cache-Control": "no-store"},
        )
        _set_session_cookie(resp, cookie_token, state._get_cookie_ttl_seconds())
        return resp

    @routes.post("/comfy-lock/settings")
    async def handle_update_settings(request: web.Request) -> web.Response:
        """Update VaultLock settings (requires loopback + CSRF + 2-step ticket)."""
        if not is_loopback_peer(request):
            return web.json_response(
                {"error": "Settings changes are restricted to local loopback (127.0.0.1 / ::1)."},
                status=403,
            )
        if not verify_csrf_request(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)
        if state.is_locked:
            return web.json_response({"error": "Cannot modify settings while locked."}, status=401)

        try:
            body = await _read_bounded_json(request, max_bytes=16384)
        except Exception:
            return web.json_response({"error": "Invalid or oversized JSON body."}, status=400)

        ticket = str(body.get("ticket", ""))
        if not state.ticket_manager.consume_ticket(ticket, "update_settings"):
            return web.json_response(
                {"error": "Missing, expired, or invalid 2-step authorization ticket."},
                status=403,
            )

        settings_in = body.get("settings", {})
        current_pw = body.get("current_password")
        if not isinstance(settings_in, dict):
            return web.json_response({"error": "settings must be an object."}, status=400)

        try:
            updated = await state.update_settings(settings_in, current_password=current_pw)
        except TimeoutError as exc:
            return web.json_response(
                {"error": str(exc), "lockout_remaining": state.get_remaining_lockout()},
                status=429,
            )
        except PermissionError as exc:
            return web.json_response({"error": str(exc)}, status=401)

        q_rem = get_queue_remaining_count(prompt_server)
        return web.json_response(
            {"ok": True, "settings": updated, "status": state.get_public_status(queue_remaining=q_rem)},
            headers={"Cache-Control": "no-store"},
        )

    @routes.post("/comfy-lock/lock")
    async def handle_lock_now(request: web.Request) -> web.Response:
        """
        Engage VaultLock immediately:
        1. Encrypt supplied browser storage (localStorage / sessionStorage) with AES-256-GCM.
        2. Set is_locked = True and increment lock_epoch.
        3. Disconnect all active WebSockets so no live preview images or node events leak.
        """
        if not verify_csrf_request(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)

        try:
            body = await _read_bounded_json(request, max_bytes=10 * 1024 * 1024)
        except Exception:
            body = {}

        browser_storage = body.get("browser_storage")
        try:
            status = await state.lock_now(browser_storage=browser_storage)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)

        closed_ws = await close_all_websockets(prompt_server)
        status["closed_websockets"] = closed_ws
        resp = web.json_response(
            {"ok": True, "locked": True, "status": status},
            headers={"Cache-Control": "no-store"},
        )
        resp.del_cookie(SESSION_COOKIE_NAME, path="/")
        return resp

    @routes.post("/comfy-lock/unlock")
    async def handle_unlock(request: web.Request) -> web.Response:
        """
        Verify password and unlock VaultLock.
        Protected by CSRF header, asyncio.Lock serialization, Scrypt + AES-256-GCM verification,
        and progressive exponential backoff rate limiting.
        """
        if not verify_csrf_request(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)

        try:
            body = await _read_bounded_json(request, max_bytes=8192)
        except Exception:
            return web.json_response({"error": "Invalid or oversized JSON body."}, status=400)

        password = body.get("password", "")
        if not isinstance(password, str) or not password:
            return web.json_response({"error": "Password is required."}, status=400)

        ua = request.headers.get("User-Agent", "")
        try:
            session_token, restored_storage = await state.unlock_with_password(
                password=password,
                user_agent=ua,
            )
        except TimeoutError as exc:
            return web.json_response(
                {
                    "unlocked": False,
                    "error": str(exc),
                    "lockout_remaining": state.get_remaining_lockout(),
                    "failed_attempts": state.failed_attempts,
                },
                status=429,
                headers={"Cache-Control": "no-store"},
            )
        except PermissionError as exc:
            rem = state.get_remaining_lockout()
            msg = str(exc)
            if rem > 0:
                msg = f"Invalid password. Locked out for {int(rem) + 1}s."
            return web.json_response(
                {
                    "unlocked": False,
                    "error": msg,
                    "lockout_remaining": rem,
                    "failed_attempts": state.failed_attempts,
                },
                status=401,
                headers={"Cache-Control": "no-store"},
            )

        q_rem = get_queue_remaining_count(prompt_server)
        resp = web.json_response(
            {
                "ok": True,
                "unlocked": True,
                "lock_epoch": state.lock_epoch,
                "restored_storage": restored_storage,
                "status": state.get_public_status(queue_remaining=q_rem),
            },
            headers={"Cache-Control": "no-store"},
        )
        _set_session_cookie(resp, session_token, state._get_cookie_ttl_seconds())
        return resp


def setup_vaultlock_on_app(
    app: web.Application,
    state: VaultLockState,
    prompt_server: Optional[Any] = None,
) -> None:
    """
    Install middleware and register both /comfy-lock/* and /api/comfy-lock/* routes
    directly on an aiohttp.web.Application (used for standalone testing or late binding).
    """
    from .middleware import install_middleware_on_app

    install_middleware_on_app(app, state, prompt_server=prompt_server)
    rt = web.RouteTableDef()
    register_vaultlock_routes(rt, state, prompt_server=prompt_server)
    api_rt = web.RouteTableDef()
    for route in rt:
        if isinstance(route, web.RouteDef):
            api_rt.route(route.method, "/api" + route.path)(route.handler, **route.kwargs)
    app.add_routes(rt)
    app.add_routes(api_rt)

