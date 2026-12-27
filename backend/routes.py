"""
HTTP API route handlers for ComfyUI-Lock.
Handles lock/unlock, password setup/change, settings, and Remote/LAN Access Policy.
"""

import json
import logging
from typing import Any, Dict, Optional

from aiohttp import web

from .auth_utils import verify_csrf_token
from .middleware import get_queue_counts
from .state import (
    VaultLockState,
    get_client_ip_str,
    get_network_exposure,
    is_loopback_ip,
    is_request_local,
)

logger = logging.getLogger("ComfyUI-Lock")

CSRF_HEADER_NAME = "X-ComfyLock-CSRF-Token"
SESSION_COOKIE_NAME = "comfy_lock_session"
NO_STORE_HEADERS = {"Cache-Control": "no-store, no-cache, must-revalidate"}


async def _read_json(request: web.Request, max_bytes: int = 16384) -> Dict[str, Any]:
    """Read and parse JSON payload with size bounding."""
    raw = await request.content.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("Payload exceeds maximum allowed size.")
    if not raw:
        return {}
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON object required.")
    return parsed


def _verify_csrf(request: web.Request, state: VaultLockState) -> bool:
    """Verify the X-ComfyLock-CSRF-Token header."""
    token = request.headers.get(CSRF_HEADER_NAME)
    return verify_csrf_token(token, state.csrf_token)


def _set_session_cookie(resp: web.Response, token: str) -> None:
    resp.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        max_age=86400 * 7,
        path="/",
        httponly=True,
        samesite="Lax",
    )


def register_vaultlock_routes(
    routes: web.RouteTableDef,
    state: VaultLockState,
    prompt_server: Optional[Any] = None,
) -> None:
    """Register /comfy-lock/* endpoints."""

    @routes.get("/comfy-lock/status")
    async def handle_status(request: web.Request) -> web.Response:
        state.check_inactivity_timeout()
        client_ip = get_client_ip_str(request, trust_proxy_headers=False)
        client_is_local = is_loopback_ip(client_ip)
        authenticated = state.is_request_authenticated(request)
        q_running, q_pending = get_queue_counts(prompt_server)
        q_total = q_running + q_pending

        status = state.get_public_status()
        status["authenticated"] = authenticated
        status["queue_running"] = q_running
        status["queue_pending"] = q_pending
        status["queue_remaining"] = q_total
        status["is_generating"] = q_total > 0
        status["client_is_local"] = client_is_local

        decision, _ = state.evaluate_remote_access(client_ip, authenticated)
        status["remote_auth_required"] = decision == "require_auth"

        policy = state.get_network_policy()
        exposure = get_network_exposure()
        if not client_is_local and not authenticated:
            # Avoid leaking private LAN whitelist/blacklist or host IPs to unauthenticated remote callers
            policy = {
                "mode": policy["mode"],
                "whitelist": [],
                "blacklist": [],
                "allow_remote_password_bypass": policy["allow_remote_password_bypass"],
            }
            exposure = {
                **exposure,
                "local_ips": [],
            }

        status["network_policy"] = policy
        status["network_exposure"] = exposure

        return web.json_response(status, headers=NO_STORE_HEADERS)

    @routes.post("/comfy-lock/unlock")
    async def handle_unlock(request: web.Request) -> web.Response:
        client_is_local = is_request_local(request)
        if not client_is_local and not state.has_password():
            return web.json_response(
                {"error": "Password must be configured from localhost before remote authentication."},
                status=403,
                headers=NO_STORE_HEADERS,
            )

        try:
            body = await _read_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid JSON body."}, status=400, headers=NO_STORE_HEADERS)

        password = body.get("password", "")
        if not isinstance(password, str):
            return web.json_response({"error": "Password required."}, status=400, headers=NO_STORE_HEADERS)

        try:
            session_token = await state.unlock_with_password(password)
        except TimeoutError as exc:
            return web.json_response(
                {
                    "error": str(exc),
                    "lockout_remaining": state.get_remaining_lockout(),
                    "failed_attempts": state.failed_attempts,
                },
                status=429,
                headers=NO_STORE_HEADERS,
            )
        except PermissionError as exc:
            return web.json_response(
                {
                    "error": str(exc),
                    "lockout_remaining": state.get_remaining_lockout(),
                    "failed_attempts": state.failed_attempts,
                },
                status=401,
                headers=NO_STORE_HEADERS,
            )

        resp = web.json_response(
            {
                "status": "unlocked",
                "locked": False,
                "authenticated": True,
                "ok": True,
                "unlocked": True,
                "server_locked": state.is_locked,
            },
            headers=NO_STORE_HEADERS,
        )
        _set_session_cookie(resp, session_token)
        return resp

    @routes.post("/comfy-lock/lock")
    async def handle_lock(request: web.Request) -> web.Response:
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403, headers=NO_STORE_HEADERS)

        pending = True
        try:
            body = await _read_json(request, max_bytes=1024)
            if "pending" in body and isinstance(body["pending"], bool):
                pending = body["pending"]
        except Exception:
            pass

        public_status = state.lock_now(pending=pending)
        resp = web.json_response(
            {
                "status": "locked",
                "locked": True,
                "lock_mode": public_status["lock_mode"],
                "ok": True,
            },
            headers=NO_STORE_HEADERS,
        )
        resp.del_cookie(SESSION_COOKIE_NAME, path="/")
        return resp

    @routes.post("/comfy-lock/cancel-lock")
    async def handle_cancel_lock(request: web.Request) -> web.Response:
        """Roll back a just-requested lock if the browser cancelled navigation."""
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403, headers=NO_STORE_HEADERS)

        if not is_request_local(request) and not state.is_request_authenticated(request):
            return web.json_response({"error": "Forbidden."}, status=403, headers=NO_STORE_HEADERS)

        cancelled = state.cancel_pending_lock()
        return web.json_response(
            {
                "ok": cancelled,
                "cancelled": cancelled,
                "status": state.get_public_status(),
            },
            status=200 if cancelled else 409,
            headers=NO_STORE_HEADERS,
        )

    @routes.post("/comfy-lock/setup")
    async def handle_setup(request: web.Request) -> web.Response:
        if not is_request_local(request):
            return web.json_response(
                {"error": "Initial password setup is restricted to localhost."},
                status=403,
                headers=NO_STORE_HEADERS,
            )

        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403, headers=NO_STORE_HEADERS)

        if state.has_password():
            return web.json_response({"error": "Password already configured."}, status=400, headers=NO_STORE_HEADERS)

        try:
            body = await _read_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid JSON body."}, status=400, headers=NO_STORE_HEADERS)

        new_password = body.get("password")
        if new_password is None:
            new_password = body.get("new_password", "")

        try:
            await state.set_initial_password(new_password)
            settings_payload = body.get("settings")
            if isinstance(settings_payload, dict):
                await state.update_settings(settings_payload)
        except (ValueError, PermissionError) as exc:
            return web.json_response({"error": str(exc)}, status=400, headers=NO_STORE_HEADERS)

        token = state.session_manager.create_session(state.auth_epoch)
        resp = web.json_response(
            {
                "status": "ok",
                "configured": True,
                "ok": True,
                "locked": state.is_locked,
                "lock_mode": state.settings["lock_mode"],
            },
            headers=NO_STORE_HEADERS,
        )
        _set_session_cookie(resp, token)
        return resp

    @routes.post("/comfy-lock/password")
    async def handle_password(request: web.Request) -> web.Response:
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403, headers=NO_STORE_HEADERS)

        client_is_local = is_request_local(request)
        authenticated = state.is_request_authenticated(request)
        if not client_is_local and not authenticated:
            return web.json_response(
                {"error": "Password changes require localhost or an authenticated session."},
                status=403,
                headers=NO_STORE_HEADERS,
            )
        if state.is_locked and not authenticated:
            return web.json_response(
                {"error": "Authentication required to change password while locked."},
                status=401,
                headers=NO_STORE_HEADERS,
            )

        try:
            body = await _read_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid JSON body."}, status=400, headers=NO_STORE_HEADERS)

        curr_pw = body.get("current_password", "")
        new_pw = body.get("new_password", "")

        try:
            await state.change_password(curr_pw, new_pw)
        except TimeoutError as exc:
            return web.json_response({"error": str(exc)}, status=429, headers=NO_STORE_HEADERS)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400, headers=NO_STORE_HEADERS)
        except PermissionError as exc:
            return web.json_response({"error": str(exc)}, status=401, headers=NO_STORE_HEADERS)

        token = state.session_manager.create_session(state.auth_epoch)
        resp = web.json_response(
            {
                "status": "ok",
                "ok": True,
                "configured": True,
            },
            headers=NO_STORE_HEADERS,
        )
        _set_session_cookie(resp, token)
        return resp

    @routes.post("/comfy-lock/settings")
    async def handle_settings(request: web.Request) -> web.Response:
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403, headers=NO_STORE_HEADERS)

        client_is_local = is_request_local(request)
        authenticated = state.is_request_authenticated(request)
        if not client_is_local and not authenticated:
            return web.json_response(
                {"error": "Updating settings requires localhost or an authenticated session."},
                status=403,
                headers=NO_STORE_HEADERS,
            )
        if state.is_locked and not authenticated:
            return web.json_response(
                {"error": "Authentication required to update settings while locked."},
                status=401,
                headers=NO_STORE_HEADERS,
            )

        try:
            body = await _read_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid JSON body."}, status=400, headers=NO_STORE_HEADERS)

        # Accept both flat {restart_mode?, lock_mode?, auto_lock_minutes?, private_settings?} and nested {settings: {...}}
        if isinstance(body.get("settings"), dict):
            settings_dict = body["settings"]
        else:
            settings_dict = {
                k: body[k] for k in ("restart_mode", "lock_mode", "auto_lock_minutes") if k in body
            }

        private_updates = None
        if "private_settings" in body:
            private_updates = body["private_settings"]
        elif isinstance(body.get("settings"), dict) and "private_settings" in body["settings"]:
            private_updates = body["settings"]["private_settings"]

        if private_updates is not None:
            if not isinstance(private_updates, dict):
                return web.json_response(
                    {"error": "private_settings must be a JSON object."},
                    status=400,
                    headers=NO_STORE_HEADERS,
                )
            # Security guard: prevent bypassing Private Mode by toggling its settings off while active.
            if (
                state.is_private
                and state.private_settings.get("require_password_to_exit", True)
                and state.has_password()
            ):
                password = body.get("password", "")
                if not isinstance(password, str) or not password:
                    return web.json_response(
                        {
                            "error": "Password required to modify Private Mode settings while Private Mode is active.",
                            "lockout_remaining": state.get_remaining_lockout(),
                            "failed_attempts": state.failed_attempts,
                        },
                        status=401,
                        headers=NO_STORE_HEADERS,
                    )
                try:
                    await state.verify_shared_password(password)
                except TimeoutError as exc:
                    return web.json_response(
                        {
                            "error": str(exc),
                            "lockout_remaining": state.get_remaining_lockout(),
                            "failed_attempts": state.failed_attempts,
                        },
                        status=429,
                        headers=NO_STORE_HEADERS,
                    )
                except PermissionError as exc:
                    return web.json_response(
                        {
                            "error": str(exc),
                            "lockout_remaining": state.get_remaining_lockout(),
                            "failed_attempts": state.failed_attempts,
                        },
                        status=401,
                        headers=NO_STORE_HEADERS,
                    )

        try:
            updated = await state.update_settings(settings_dict)
            updated_private = (
                state.update_private_settings(private_updates)
                if private_updates is not None
                else state.get_private_settings()
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400, headers=NO_STORE_HEADERS)

        return web.json_response(
            {
                "ok": True,
                "status": "ok",
                "restart_mode": updated["restart_mode"],
                "lock_mode": updated["lock_mode"],
                "auto_lock_minutes": updated["auto_lock_minutes"],
                "settings": updated,
                "is_private": state.is_private,
                "private_mode": state.is_private,
                "private_settings": updated_private,
            },
            headers=NO_STORE_HEADERS,
        )

    @routes.post("/comfy-lock/private-mode")
    async def handle_private_mode(request: web.Request) -> web.Response:
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403, headers=NO_STORE_HEADERS)

        client_is_local = is_request_local(request)
        authenticated = state.is_request_authenticated(request)
        if not client_is_local and not authenticated:
            return web.json_response(
                {"error": "Private Mode requires localhost or an authenticated session."},
                status=403,
                headers=NO_STORE_HEADERS,
            )
        if state.is_locked and not authenticated:
            return web.json_response(
                {"error": "Authentication required to toggle Private Mode while locked."},
                status=401,
                headers=NO_STORE_HEADERS,
            )

        try:
            body = await _read_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid JSON body."}, status=400, headers=NO_STORE_HEADERS)

        enabled = body.get("enabled")
        if not isinstance(enabled, bool):
            return web.json_response(
                {"error": "Field 'enabled' must be a boolean."},
                status=400,
                headers=NO_STORE_HEADERS,
            )

        if enabled:
            public_status = state.set_private_mode(True)
            return web.json_response(
                {
                    "ok": True,
                    "is_private": True,
                    "private_mode": True,
                    "private_settings": public_status["private_settings"],
                    "status": public_status,
                },
                headers=NO_STORE_HEADERS,
            )

        password = body.get("password", "")
        if not isinstance(password, str):
            return web.json_response({"error": "Password must be a string."}, status=400, headers=NO_STORE_HEADERS)

        try:
            public_status = await state.exit_private_mode_with_password(password)
        except TimeoutError as exc:
            return web.json_response(
                {
                    "error": str(exc),
                    "lockout_remaining": state.get_remaining_lockout(),
                    "failed_attempts": state.failed_attempts,
                },
                status=429,
                headers=NO_STORE_HEADERS,
            )
        except PermissionError as exc:
            return web.json_response(
                {
                    "error": str(exc),
                    "lockout_remaining": state.get_remaining_lockout(),
                    "failed_attempts": state.failed_attempts,
                },
                status=401,
                headers=NO_STORE_HEADERS,
            )

        return web.json_response(
            {
                "ok": True,
                "is_private": False,
                "private_mode": False,
                "private_settings": public_status["private_settings"],
                "status": public_status,
            },
            headers=NO_STORE_HEADERS,
        )

    @routes.get("/comfy-lock/network-policy")
    async def handle_get_network_policy(request: web.Request) -> web.Response:
        if not is_request_local(request):
            return web.json_response(
                {"error": "Network policy can only be viewed from localhost."},
                status=403,
                headers=NO_STORE_HEADERS,
            )
        if state.is_locked and not state.is_request_authenticated(request):
            return web.json_response(
                {"error": "Authentication required while locked."},
                status=401,
                headers=NO_STORE_HEADERS,
            )

        policy = state.get_network_policy()
        return web.json_response(
            {
                **policy,
                "network_exposure": get_network_exposure(),
                "recent_blocked": state.get_recent_blocked(),
            },
            headers=NO_STORE_HEADERS,
        )

    @routes.post("/comfy-lock/network-policy")
    async def handle_set_network_policy(request: web.Request) -> web.Response:
        if not is_request_local(request):
            return web.json_response(
                {"error": "Network policy can only be modified from localhost."},
                status=403,
                headers=NO_STORE_HEADERS,
            )
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403, headers=NO_STORE_HEADERS)
        if state.is_locked and not state.is_request_authenticated(request):
            return web.json_response(
                {"error": "Authentication required to update network policy while locked."},
                status=401,
                headers=NO_STORE_HEADERS,
            )

        try:
            body = await _read_json(request, max_bytes=32768)
        except Exception as exc:
            return web.json_response({"error": f"Invalid JSON body: {exc}"}, status=400, headers=NO_STORE_HEADERS)

        try:
            updated_policy, ignored_loopback = state.update_network_policy(body)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400, headers=NO_STORE_HEADERS)

        return web.json_response(
            {
                "ok": True,
                **updated_policy,
                "ignored_loopback": ignored_loopback,
                "network_exposure": get_network_exposure(),
                "recent_blocked": state.get_recent_blocked(),
            },
            headers=NO_STORE_HEADERS,
        )

    @routes.post("/comfy-lock/network-policy/clear-log")
    async def handle_clear_network_log(request: web.Request) -> web.Response:
        if not is_request_local(request):
            return web.json_response(
                {"error": "Network policy log can only be cleared from localhost."},
                status=403,
                headers=NO_STORE_HEADERS,
            )
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403, headers=NO_STORE_HEADERS)
        if state.is_locked and not state.is_request_authenticated(request):
            return web.json_response(
                {"error": "Authentication required while locked."},
                status=401,
                headers=NO_STORE_HEADERS,
            )

        state.clear_recent_blocked()
        return web.json_response({"ok": True, "recent_blocked": []}, headers=NO_STORE_HEADERS)


def setup_vaultlock_on_app(
    app: web.Application,
    state: VaultLockState,
    prompt_server: Optional[Any] = None,
) -> None:
    """Helper for testing or late binding."""
    from .middleware import install_middleware_on_app

    install_middleware_on_app(app, state, prompt_server=prompt_server)
    rt = web.RouteTableDef()
    register_vaultlock_routes(rt, state, prompt_server=prompt_server)
    app.add_routes(rt)
