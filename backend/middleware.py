"""
Aiohttp firewall & gatekeeper middleware for ComfyUI-Lock.
Intercepts requests at index 0 of the middleware chain:
  1. Emergency filesystem recovery sentinels (debounced).
  2. Remote / LAN Access Policy (independent firewall; loopback NEVER blocked).
  3. Lock screen & session-cookie API gatekeeper (preserves WebSockets & background jobs).
  4. Private Mode backend media/metadata redaction & WebSocket binary preview gate.
"""

import base64
import functools
import logging
import posixpath
import urllib.parse
from typing import Any, Optional, Tuple

from aiohttp import web

from .lock_page import render_lock_page_html, render_remote_blocked_html
from .state import VaultLockState, get_client_ip_str, is_loopback_ip

logger = logging.getLogger("ComfyUI-Lock")

# Pre-baked 1x1 dark neutral (#16181f) PNG decoded once at module load (no Pillow required)
_PRIVATE_PLACEHOLDER_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGMQk5AHAACVAE4UmWyOAAAAAElFTkSuQmCC"
)

_PRIVATE_MEDIA_EXACT_PATHS = (
    "/view",
    "/api/view",
    "/saturnnodes/folder_lora_loader/get_preview",
    "/saturnnodes/character_presets/get_preview",
)

_PRIVATE_METADATA_EXACT_PATHS = (
    "/saturnnodes/get_image_prompt",
)

_PRIVATE_METADATA_PREFIXES = (
    "/view_metadata",
    "/api/view_metadata",
)

_WS_PREVIEW_EVENT_TYPES = (1, 4)  # PREVIEW_IMAGE, PREVIEW_IMAGE_WITH_METADATA

ALLOWED_UNAUTHENTICATED_PREFIXES = (
    "/comfy-lock",
    "/api/comfy-lock",
    "/extensions/ComfyUI-Lock",
)

LOCK_SCREEN_PATHS = (
    "/comfy-lock",
    "/comfy-lock/screen",
    "/api/comfy-lock",
    "/api/comfy-lock/screen",
)

REMOTE_AUTH_ALLOWED_PATHS = (
    "/comfy-lock/status",
    "/comfy-lock/unlock",
    "/favicon.ico",
)

API_PATH_PREFIXES = (
    "/api/",
    "/view",
    "/history",
    "/queue",
    "/prompt",
    "/userdata",
    "/internal",
    "/extensions/",
    "/comfy-lock/",
)

NO_STORE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
}

LOCK_PAGE_SECURITY_HEADERS = {
    **NO_STORE_HEADERS,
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


def _path_matches_prefix(norm_path: str, prefix: str) -> bool:
    """Match an exact path or path segment prefix (avoids matching /comfy-lock-evil)."""
    return norm_path == prefix or norm_path.startswith(prefix + "/")


def _is_private_media_path(norm_path: str) -> bool:
    """Return True if norm_path serves image/preview/asset media bytes."""
    if norm_path in _PRIVATE_MEDIA_EXACT_PATHS:
        return True
    if norm_path.startswith("/api/assets/") and norm_path.endswith("/content"):
        return True
    return False


def _is_private_metadata_path(norm_path: str) -> bool:
    """Return True if norm_path exposes image/model prompt metadata."""
    if norm_path in _PRIVATE_METADATA_EXACT_PATHS:
        return True
    return any(_path_matches_prefix(norm_path, p) for p in _PRIVATE_METADATA_PREFIXES)


def _private_mode_masks_backend(state: VaultLockState) -> bool:
    return bool(state.is_private and state.private_settings.get("mask_backend_media", True))


def _maybe_private_mode_response(state: VaultLockState, norm_path: str) -> Optional[web.Response]:
    """Return a redacted response when Private Mode backend masking is active."""
    if not _private_mode_masks_backend(state):
        return None
    if _is_private_media_path(norm_path):
        return web.Response(
            body=_PRIVATE_PLACEHOLDER_PNG,
            status=200,
            content_type="image/png",
            headers={
                **NO_STORE_HEADERS,
                "X-Content-Type-Options": "nosniff",
                "X-ComfyLock-Private-Masked": "1",
            },
        )
    if _is_private_metadata_path(norm_path):
        return web.json_response(
            {"redacted": True, "private_mode": True},
            status=200,
            headers=NO_STORE_HEADERS,
        )
    return None


def _is_websocket_request(request: web.Request, norm_path: str) -> bool:
    upgrade = request.headers.get("Upgrade", "").lower()
    return norm_path in ("/ws", "/api/ws") or upgrade == "websocket"


def _is_html_navigation(request: web.Request, norm_path: str) -> bool:
    """Check if the request is a top-level browser page navigation."""
    if request.method != "GET":
        return False
    if norm_path in ("/", "/index.html"):
        return True
    if _is_websocket_request(request, norm_path):
        return False
    dest = request.headers.get("Sec-Fetch-Dest", "").lower()
    mode = request.headers.get("Sec-Fetch-Mode", "").lower()
    if dest == "document" or mode == "navigate":
        return True
    accept = request.headers.get("Accept", "").lower()
    if "text/html" in accept and not any(
        _path_matches_prefix(norm_path, p.rstrip("/")) for p in API_PATH_PREFIXES
    ):
        return True
    return False


def get_queue_counts(prompt_server: Optional[Any]) -> Tuple[int, int]:
    """Return (queue_running, queue_pending) safely from ComfyUI's prompt_queue without deepcopy."""
    if prompt_server is None:
        return 0, 0
    pq = getattr(prompt_server, "prompt_queue", None)
    if pq is None:
        return 0, 0

    if hasattr(pq, "currently_running") and hasattr(pq, "queue"):
        try:
            mutex = getattr(pq, "mutex", None)
            if mutex is not None:
                with mutex:
                    return len(pq.currently_running), len(pq.queue)
            return len(pq.currently_running), len(pq.queue)
        except Exception:
            pass

    if hasattr(pq, "get_tasks_remaining"):
        try:
            remaining = max(0, int(pq.get_tasks_remaining()))
            return (1, remaining - 1) if remaining > 0 else (0, 0)
        except Exception:
            pass

    if hasattr(pq, "get_current_queue"):
        try:
            current = pq.get_current_queue()
            if isinstance(current, (tuple, list)) and len(current) >= 2:
                return len(current[0]), len(current[1])
        except Exception:
            pass

    return 0, 0


def create_vaultlock_middleware(state: VaultLockState, prompt_server: Optional[Any] = None):
    """Create the combined Remote/LAN firewall + VaultLock gatekeeper middleware."""

    @web.middleware
    async def vaultlock_middleware(request: web.Request, handler):
        # 1. Debounced check of filesystem emergency overrides
        state.check_filesystem_overrides_debounced()

        # 2. Path normalization & client IP extraction (never trusts spoofable X-Forwarded-For by default)
        norm_path = normalize_request_path(request.path)
        client_ip = get_client_ip_str(request, trust_proxy_headers=False)
        is_local = is_loopback_ip(client_ip)
        is_authenticated = state.is_request_authenticated(request)
        is_ws = _is_websocket_request(request, norm_path)

        # 3. Remote / LAN Access Policy (runs BEFORE ComfyUI routes AND Lock checks)
        policy_decision, policy_reason = state.evaluate_remote_access(client_ip, is_authenticated)

        if policy_decision == "block":
            state.record_blocked_request(client_ip, norm_path, request.method, policy_reason)
            if is_ws or not _is_html_navigation(request, norm_path):
                return web.json_response(
                    {
                        "error": "Remote access blocked by ComfyUI-Lock network policy",
                        "reason": policy_reason,
                    },
                    status=403,
                    headers=NO_STORE_HEADERS,
                )
            html = render_remote_blocked_html(client_ip=client_ip, reason=policy_reason)
            return web.Response(
                text=html,
                content_type="text/html",
                status=403,
                headers=LOCK_PAGE_SECURITY_HEADERS,
            )

        if policy_decision == "require_auth":
            # Allow the login page HTML, status polling (200), unlock POST, and favicon
            if norm_path in LOCK_SCREEN_PATHS:
                if state.is_locked:
                    state.confirm_pending_lock()
                q_running, q_pending = get_queue_counts(prompt_server)
                q_rem = q_running + q_pending
                html = render_lock_page_html(
                    state.csrf_token,
                    queue_remaining=q_rem,
                    is_generating=(q_rem > 0),
                    remote_auth_mode=True,
                    show_recovery_hint=False,
                )
                return web.Response(
                    text=html,
                    content_type="text/html",
                    headers=LOCK_PAGE_SECURITY_HEADERS,
                )

            if norm_path in REMOTE_AUTH_ALLOWED_PATHS:
                return await handler(request)

            state.record_blocked_request(client_ip, norm_path, request.method, policy_reason)
            if not is_ws and _is_html_navigation(request, norm_path):
                raise web.HTTPFound(location="/comfy-lock", headers=NO_STORE_HEADERS)

            return web.json_response(
                {
                    "error": "Remote access restricted",
                    "login_url": "/comfy-lock",
                },
                status=403,
                headers=NO_STORE_HEADERS,
            )

        # 4. Public lock endpoints and frontend extension static files
        is_public_lock_path = norm_path == "/favicon.ico" or any(
            _path_matches_prefix(norm_path, prefix) for prefix in ALLOWED_UNAUTHENTICATED_PREFIXES
        )
        if is_public_lock_path:
            if norm_path in LOCK_SCREEN_PATHS:
                if not state.is_locked or is_authenticated:
                    raise web.HTTPFound(location="/", headers=NO_STORE_HEADERS)
                # The lock screen actually loaded, so the lock is no longer pending.
                state.confirm_pending_lock()
                q_running, q_pending = get_queue_counts(prompt_server)
                q_rem = q_running + q_pending
                html = render_lock_page_html(
                    state.csrf_token,
                    queue_remaining=q_rem,
                    is_generating=(q_rem > 0),
                    remote_auth_mode=False,
                    show_recovery_hint=is_local,
                )
                return web.Response(
                    text=html,
                    content_type="text/html",
                    headers=LOCK_PAGE_SECURITY_HEADERS,
                )
            return await handler(request)

        # 5. Check if unlocked (and re-check inactivity auto-lock before letting request through)
        if not state.is_locked:
            just_locked = state.check_inactivity_timeout()
            if not just_locked:
                state.record_activity()
                private_resp = _maybe_private_mode_response(state, norm_path)
                if private_resp is not None:
                    return private_resp
                return await handler(request)

        # 6. Server is locked: check if THIS browser session is authenticated
        if is_authenticated:
            state.record_activity()
            private_resp = _maybe_private_mode_response(state, norm_path)
            if private_resp is not None:
                return private_resp
            return await handler(request)

        # 7. Unauthenticated request while locked:
        # Preserve WebSockets so ComfyUI's reconnect loop isn't broken
        if is_ws:
            return await handler(request)

        # Browser document navigation gets the standalone lock screen HTML
        if _is_html_navigation(request, norm_path):
            state.confirm_pending_lock()
            q_running, q_pending = get_queue_counts(prompt_server)
            q_rem = q_running + q_pending
            html = render_lock_page_html(
                state.csrf_token,
                queue_remaining=q_rem,
                is_generating=(q_rem > 0),
                remote_auth_mode=False,
                show_recovery_hint=is_local,
            )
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
            headers=NO_STORE_HEADERS,
        )

    return vaultlock_middleware


def install_private_ws_gate(prompt_server: Any, state: VaultLockState) -> None:
    """
    Idempotently wrap PromptServer binary preview senders so PREVIEW_IMAGE (1)
    and PREVIEW_IMAGE_WITH_METADATA (4) frames are dropped silently while Private Mode
    backend media masking is active. JSON progress/status/execution frames pass through.
    """
    if prompt_server is None:
        return

    orig_send_bytes = getattr(prompt_server, "send_bytes", None)
    if callable(orig_send_bytes) and not getattr(orig_send_bytes, "__comfy_lock_private_ws_gate__", False):
        @functools.wraps(orig_send_bytes)
        async def _gated_send_bytes(event, data, sid=None):
            if _private_mode_masks_backend(state) and event in _WS_PREVIEW_EVENT_TYPES:
                return
            return await orig_send_bytes(event, data, sid=sid)

        setattr(_gated_send_bytes, "__comfy_lock_private_ws_gate__", True)
        prompt_server.send_bytes = _gated_send_bytes

    orig_send_img_meta = getattr(prompt_server, "send_image_with_metadata", None)
    if callable(orig_send_img_meta) and not getattr(orig_send_img_meta, "__comfy_lock_private_ws_gate__", False):
        @functools.wraps(orig_send_img_meta)
        async def _gated_send_image_with_metadata(image_data, metadata=None, sid=None):
            if _private_mode_masks_backend(state):
                return
            return await orig_send_img_meta(image_data, metadata=metadata, sid=sid)

        setattr(_gated_send_image_with_metadata, "__comfy_lock_private_ws_gate__", True)
        prompt_server.send_image_with_metadata = _gated_send_image_with_metadata


def install_middleware_on_app(
    app: web.Application,
    state: VaultLockState,
    prompt_server: Optional[Any] = None,
) -> None:
    """Attach middleware at index 0 of ComfyUI's web app and /internal subapp."""
    mw = create_vaultlock_middleware(state, prompt_server=prompt_server)
    setattr(mw, "__comfy_vaultlock_mw__", True)

    if not any(getattr(m, "__comfy_vaultlock_mw__", False) for m in app.middlewares):
        app.middlewares.insert(0, mw)

    if prompt_server is not None and hasattr(prompt_server, "internal_routes"):
        try:
            internal_app = prompt_server.internal_routes.get_app()
            if internal_app is not None and not any(
                getattr(m, "__comfy_vaultlock_mw__", False) for m in internal_app.middlewares
            ):
                internal_app.middlewares.insert(0, mw)
        except Exception as exc:
            logger.debug("Could not attach middleware to internal_routes: %s", exc)
