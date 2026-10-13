"""
Aiohttp server-level gatekeeper middleware for ComfyUI VaultLock.

Intercepts all HTTP, static, /api/*, /internal/*, and WebSocket (/ws) requests at index 0
of the middleware chain. When locked:
- Disconnects all active WebSockets so no live preview images or node progress leak.
- Rejects new WebSocket upgrades (/ws, /api/ws) with 403 Forbidden.
- Redirects or renders the standalone Lock Screen for HTML document navigations.
- Blocks all API, /view, /userdata, /history, /queue, /prompt, /internal, and static
  extension routes with 401 Unauthorized.
- Preserves continuous background GPU workflow execution in PromptExecutor/prompt_worker.
"""

import logging
import posixpath
import urllib.parse
from typing import Any, Optional

from aiohttp import web

from .lock_page import render_lock_page_html
from .state import VaultLockState

logger = logging.getLogger("ComfyUI-VaultLock")

PUBLIC_LOCK_PATHS = frozenset({
    "/comfy-lock",
    "/comfy-lock/screen",
    "/comfy-lock/status",
    "/comfy-lock/unlock",
    "/api/comfy-lock",
    "/api/comfy-lock/screen",
    "/api/comfy-lock/status",
    "/api/comfy-lock/unlock",
})

SENSITIVE_NO_STORE_PREFIXES = (
    "/view",
    "/api/view",
    "/history",
    "/api/history",
    "/queue",
    "/api/queue",
    "/prompt",
    "/api/prompt",
    "/userdata",
    "/api/userdata",
    "/internal",
    "/api/jobs",
    "/comfy-lock",
    "/api/comfy-lock",
)

LOCK_PAGE_SECURITY_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'unsafe-inline'; "
        "style-src 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    ),
}


def normalize_request_path(raw_path: str) -> str:
    """
    Decode percent-encoding and normalize path segments to prevent bypasses
    such as /%61pi/history, //api//history, or /comfy-lock/../history.
    """
    if not raw_path:
        return "/"
    decoded = urllib.parse.unquote(raw_path)
    # Strip query string if present in raw_path
    decoded = decoded.split("?", 1)[0].split("#", 1)[0]
    cleaned = decoded.replace("\\", "/")
    norm = posixpath.normpath(cleaned)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


async def close_all_websockets(prompt_server: Any) -> int:
    """
    Immediately close all active WebSocket connections on PromptServer so no
    live preview images or node execution events leak while locked.
    Background GPU execution in prompt_worker continues undisturbed.
    """
    if prompt_server is None:
        return 0
    sockets_dict = getattr(prompt_server, "sockets", None)
    if not isinstance(sockets_dict, dict) or not sockets_dict:
        return 0

    closed_count = 0
    for sid, ws in list(sockets_dict.items()):
        sockets_dict.pop(sid, None)
        try:
            if ws is not None and not ws.closed:
                await ws.close(code=4001, message=b"ComfyUI VaultLock engaged")
                closed_count += 1
        except Exception:
            pass

    meta_dict = getattr(prompt_server, "sockets_metadata", None)
    if isinstance(meta_dict, dict):
        meta_dict.clear()

    return closed_count


def _is_websocket_request(request: web.Request, norm_path: str) -> bool:
    if norm_path in ("/ws", "/api/ws"):
        return True
    upgrade = request.headers.get("Upgrade", "").lower()
    connection = request.headers.get("Connection", "").lower()
    return upgrade == "websocket" or "upgrade" in connection


def _is_html_navigation_request(request: web.Request, norm_path: str) -> bool:
    if request.method != "GET":
        return False
    if norm_path in ("/", "/index.html"):
        return True
    sec_dest = request.headers.get("Sec-Fetch-Dest", "").lower()
    sec_mode = request.headers.get("Sec-Fetch-Mode", "").lower()
    if sec_dest == "document" or sec_mode == "navigate":
        return True
    accept = request.headers.get("Accept", "").lower()
    if "text/html" in accept and not norm_path.startswith((
        "/api/",
        "/view",
        "/history",
        "/queue",
        "/prompt",
        "/userdata",
        "/internal",
        "/extensions/",
        "/object_info",
        "/system_stats",
        "/models",
        "/embeddings",
    )):
        return True
    return False


def create_vaultlock_middleware(state: VaultLockState, prompt_server: Optional[Any] = None):
    """Create the index-0 aiohttp gatekeeper middleware bound to VaultLockState."""

    @web.middleware
    async def vaultlock_middleware(request: web.Request, handler):
        norm_path = normalize_request_path(request.path)

        # Track whether lock state flips from unlocked -> locked due to inactivity timer
        was_locked = state.is_locked
        is_authenticated = state.is_request_authenticated()
        if not was_locked and state.is_locked:
            await close_all_websockets(prompt_server)

        # Always allow public lock screen & unlock endpoints through to their handlers
        if norm_path in PUBLIC_LOCK_PATHS:
            if norm_path in ("/comfy-lock", "/comfy-lock/screen", "/api/comfy-lock", "/api/comfy-lock/screen"):
                if not state.is_locked:
                    # Already unlocked -> redirect browser back to ComfyUI root
                    raise web.HTTPFound(location="/", headers={"Cache-Control": "no-store"})
                html = render_lock_page_html(state.csrf_token)
                return web.Response(
                    text=html,
                    content_type="text/html",
                    headers=LOCK_PAGE_SECURITY_HEADERS,
                )
            response = await handler(request)
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            return response

        # Enforce lock when state.is_locked is True (is_authenticated is False)
        if not is_authenticated:
            if _is_websocket_request(request, norm_path):
                return web.Response(
                    status=403,
                    text="Forbidden: ComfyUI is locked by VaultLock.",
                    headers={"Cache-Control": "no-store"},
                )

            if _is_html_navigation_request(request, norm_path):
                html = render_lock_page_html(state.csrf_token)
                return web.Response(
                    text=html,
                    content_type="text/html",
                    headers=LOCK_PAGE_SECURITY_HEADERS,
                )

            return web.json_response(
                {
                    "error": "locked",
                    "message": "ComfyUI is locked by VaultLock. Please authenticate at /comfy-lock.",
                    "is_locked": True,
                },
                status=401,
                headers={
                    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                    "X-ComfyLock-Status": "locked",
                },
            )

        # Server is unlocked: update activity timestamp and execute downstream handler
        if not norm_path.startswith(("/comfy-lock/status", "/api/comfy-lock/status")):
            state.touch_activity()

        response = await handler(request)

        # Prevent browser disk caching of sensitive workflow/image responses so they
        # cannot be inspected in DevTools Network/Application cache after locking.
        if isinstance(response, web.StreamResponse):
            if norm_path == "/" or norm_path.startswith(SENSITIVE_NO_STORE_PREFIXES):
                response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
                response.headers["Pragma"] = "no-cache"

        return response

    return vaultlock_middleware


def install_middleware_on_app(
    app: web.Application,
    state: VaultLockState,
    prompt_server: Optional[Any] = None,
) -> None:
    """
    Insert the VaultLock gatekeeper middleware at index 0 of `app.middlewares`
    and any registered subapps (such as `/internal`).
    """
    mw = create_vaultlock_middleware(state, prompt_server=prompt_server)
    setattr(mw, "__comfy_vaultlock_mw__", True)

    # Avoid duplicate insertion
    if not any(getattr(m, "__comfy_vaultlock_mw__", False) for m in app.middlewares):
        app.middlewares.insert(0, mw)

    # Also guard /internal subapp if PromptServer has internal_routes
    if prompt_server is not None and hasattr(prompt_server, "internal_routes"):
        try:
            internal_app = prompt_server.internal_routes.get_app()
            if internal_app is not None and not any(
                getattr(m, "__comfy_vaultlock_mw__", False) for m in internal_app.middlewares
            ):
                internal_app.middlewares.insert(0, mw)
        except Exception as exc:
            logger.debug("Could not attach middleware to internal_routes subapp: %s", exc)
