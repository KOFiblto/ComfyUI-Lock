"""
HTTP API route handlers for ComfyUI-Lock.
All administrative actions require a valid CSRF token header and authentication.
No IP loopback restrictions (works seamlessly on LAN and behind reverse proxies).
"""

import json
import logging
from typing import Any, Dict, Optional

from aiohttp import web

from .crypto import verify_csrf_token
from .state import VaultLockState

logger = logging.getLogger("ComfyUI-Lock")

CSRF_HEADER_NAME = "X-ComfyLock-CSRF-Token"
SESSION_COOKIE_NAME = "comfy_lock_session"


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


def _get_queue_remaining(prompt_server: Optional[Any]) -> int:
    if prompt_server is None:
        return 0
    pq = getattr(prompt_server, "prompt_queue", None)
    if pq is not None and hasattr(pq, "get_tasks_remaining"):
        try:
            return int(pq.get_tasks_remaining())
        except Exception:
            pass
    return 0


def register_vaultlock_routes(
    routes: web.RouteTableDef,
    state: VaultLockState,
    prompt_server: Optional[Any] = None,
) -> None:
    """Register /comfy-lock/* endpoints."""

    @routes.get("/comfy-lock/status")
    async def handle_status(request: web.Request) -> web.Response:
        status = state.get_public_status()
        status["authenticated"] = state.is_request_authenticated(request)
        q_rem = _get_queue_remaining(prompt_server)
        status["queue_remaining"] = q_rem
        status["is_generating"] = q_rem > 0
        return web.json_response(
            status,
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )

    @routes.post("/comfy-lock/unlock")
    async def handle_unlock(request: web.Request) -> web.Response:
        try:
            body = await _read_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid JSON body."}, status=400)

        password = body.get("password", "")
        if not isinstance(password, str):
            return web.json_response({"error": "Password required."}, status=400)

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
            )
        except PermissionError as exc:
            return web.json_response(
                {
                    "error": str(exc),
                    "lockout_remaining": state.get_remaining_lockout(),
                    "failed_attempts": state.failed_attempts,
                },
                status=401,
            )

        resp = web.json_response(
            {"ok": True, "unlocked": True, "status": state.get_public_status()},
            headers={"Cache-Control": "no-store"},
        )
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            session_token,
            max_age=86400 * 7,
            path="/",
            httponly=True,
            samesite="Lax",
        )
        return resp

    @routes.post("/comfy-lock/lock")
    async def handle_lock(request: web.Request) -> web.Response:
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)

        status = state.lock_now()
        resp = web.json_response(
            {"ok": True, "locked": True, "status": status},
            headers={"Cache-Control": "no-store"},
        )
        resp.del_cookie(SESSION_COOKIE_NAME, path="/")
        return resp

    @routes.post("/comfy-lock/setup")
    async def handle_setup(request: web.Request) -> web.Response:
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)

        if state.has_password():
            return web.json_response({"error": "Password already configured."}, status=400)

        try:
            body = await _read_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid JSON body."}, status=400)

        new_password = body.get("new_password", "")
        try:
            await state.set_initial_password(new_password)
            if "settings" in body and isinstance(body["settings"], dict):
                await state.update_settings(body["settings"])
        except (ValueError, PermissionError) as exc:
            return web.json_response({"error": str(exc)}, status=400)

        # Issue session token so setup creator is logged in
        token = state.session_manager.create_session(state.auth_epoch)
        resp = web.json_response(
            {"ok": True, "status": state.get_public_status()},
            headers={"Cache-Control": "no-store"},
        )
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            token,
            max_age=86400 * 7,
            path="/",
            httponly=True,
            samesite="Lax",
        )
        return resp

    @routes.post("/comfy-lock/password")
    async def handle_password(request: web.Request) -> web.Response:
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)

        try:
            body = await _read_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid JSON body."}, status=400)

        curr_pw = body.get("current_password", "")
        new_pw = body.get("new_password", "")

        try:
            await state.change_password(curr_pw, new_pw)
        except TimeoutError as exc:
            return web.json_response({"error": str(exc)}, status=429)
        except (ValueError, PermissionError) as exc:
            return web.json_response({"error": str(exc)}, status=401)

        token = state.session_manager.create_session(state.auth_epoch)
        resp = web.json_response(
            {"ok": True, "status": state.get_public_status()},
            headers={"Cache-Control": "no-store"},
        )
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            token,
            max_age=86400 * 7,
            path="/",
            httponly=True,
            samesite="Lax",
        )
        return resp

    @routes.post("/comfy-lock/settings")
    async def handle_settings(request: web.Request) -> web.Response:
        if not _verify_csrf(request, state):
            return web.json_response({"error": "CSRF verification failed."}, status=403)

        # Must be authenticated or server is unlocked
        if state.is_locked and not state.is_request_authenticated(request):
            return web.json_response({"error": "Authentication required to update settings."}, status=401)

        try:
            body = await _read_json(request, max_bytes=4096)
        except Exception:
            return web.json_response({"error": "Invalid JSON body."}, status=400)

        settings_dict = body.get("settings")
        if not isinstance(settings_dict, dict):
            return web.json_response({"error": "settings dictionary required."}, status=400)

        updated = await state.update_settings(settings_dict)
        return web.json_response(
            {"ok": True, "settings": updated, "status": state.get_public_status()},
            headers={"Cache-Control": "no-store"},
        )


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
