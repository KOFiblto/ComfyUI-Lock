"""
Aiohttp gatekeeper middleware for ComfyUI-Lock.
Intercepts requests at index 0 of the middleware chain.
When locked, unauthenticated requests are prevented from accessing ComfyUI APIs
or workflow data, while preserving WebSockets and background GPU generations.
"""

import logging
import posixpath
import urllib.parse
from typing import Any, Optional

from aiohttp import web

from .lock_page import render_lock_page_html
from .state import VaultLockState

logger = logging.getLogger("ComfyUI-Lock")

ALLOWED_UNAUTHENTICATED_PREFIXES = (
    "/comfy-lock",
    "/api/comfy-lock",
    "/extensions/ComfyUI-Lock",
    "/favicon.ico",
)

LOCK_PAGE_SECURITY_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def normalize_request_path(raw_path: str) -> str:
    """Decode percent-encoding and normalize path to prevent traversal tricks."""
    if not raw_path:
        return "/"
    decoded = urllib.parse.unquote(raw_path).split("?", 1)[0].split("#", 1)[0]
    cleaned = decoded.replace("\\", "/")
    norm = posixpath.normpath(cleaned)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def _is_html_navigation(request: web.Request, norm_path: str) -> bool:
    """Check if the request is a top-level browser page navigation."""
    if request.method != "GET":
        return False
    if norm_path in ("/", "/index.html"):
        return True
    dest = request.headers.get("Sec-Fetch-Dest", "").lower()
    mode = request.headers.get("Sec-Fetch-Mode", "").lower()
    if dest == "document" or mode == "navigate":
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
    )):
        return True
    return False


def create_vaultlock_middleware(state: VaultLockState, prompt_server: Optional[Any] = None):
    """Create the gatekeeper middleware."""

    @web.middleware
    async def vaultlock_middleware(request: web.Request, handler):
        # 1. Debounced check of filesystem emergency overrides
        state.check_filesystem_overrides_debounced()

        # 2. Path normalization
        norm_path = normalize_request_path(request.path)

        q_rem = 0
        if prompt_server is not None:
            pq = getattr(prompt_server, "prompt_queue", None)
            if pq is not None and hasattr(pq, "get_tasks_remaining"):
                try:
                    q_rem = int(pq.get_tasks_remaining())
                except Exception:
                    pass

        # 3. Always allow public lock endpoints and frontend extension static files
        if any(norm_path.startswith(prefix) for prefix in ALLOWED_UNAUTHENTICATED_PREFIXES):
            if norm_path in ("/comfy-lock", "/comfy-lock/screen", "/api/comfy-lock", "/api/comfy-lock/screen"):
                if not state.is_locked:
                    raise web.HTTPFound(location="/", headers={"Cache-Control": "no-store"})
                html = render_lock_page_html(state.csrf_token, queue_remaining=q_rem, is_generating=(q_rem > 0))
                return web.Response(
                    text=html,
                    content_type="text/html",
                    headers=LOCK_PAGE_SECURITY_HEADERS,
                )
            return await handler(request)

        # 4. Check if unlocked
        if not state.is_locked:
            state.check_inactivity_timeout()
            if not norm_path.startswith(("/comfy-lock", "/api/comfy-lock")):
                state.record_activity()
            return await handler(request)

        # 5. Server is locked: check if THIS specific browser session is authenticated!
        if state.is_request_authenticated(request):
            state.record_activity()
            return await handler(request)

        # 6. Unauthenticated request while locked:
        # Do not block WebSockets with 403 (avoids crashing ComfyUI's reconnect loop)
        upgrade = request.headers.get("Upgrade", "").lower()
        if norm_path in ("/ws", "/api/ws") or upgrade == "websocket":
            return await handler(request)

        # Browser document navigation gets the standalone lock screen HTML
        if _is_html_navigation(request, norm_path):
            html = render_lock_page_html(state.csrf_token, queue_remaining=q_rem, is_generating=(q_rem > 0))
            return web.Response(
                text=html,
                content_type="text/html",
                headers=LOCK_PAGE_SECURITY_HEADERS,
            )

        # API, image view, history, prompt requests get 401 Unauthorized
        return web.json_response(
            {
                "error": "locked",
                "message": "ComfyUI is locked. Please unlock in your browser.",
                "is_locked": True,
            },
            status=401,
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )

    return vaultlock_middleware


def install_middleware_on_app(
    app: web.Application,
    state: VaultLockState,
    prompt_server: Optional[Any] = None,
) -> None:
    """Attach middleware at index 0 of ComfyUI's web app."""
    mw = create_vaultlock_middleware(state, prompt_server=prompt_server)
    setattr(mw, "__comfy_vaultlock_mw__", True)

    if not any(getattr(m, "__comfy_vaultlock_mw__", False) for m in app.middlewares):
        app.middlewares.insert(0, mw)

    # Attach to /internal subapp if present
    if prompt_server is not None and hasattr(prompt_server, "internal_routes"):
        try:
            internal_app = prompt_server.internal_routes.get_app()
            if internal_app is not None and not any(
                getattr(m, "__comfy_vaultlock_mw__", False) for m in internal_app.middlewares
            ):
                internal_app.middlewares.insert(0, mw)
        except Exception as exc:
            logger.debug("Could not attach middleware to internal_routes: %s", exc)
