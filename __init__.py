"""
ComfyUI-Lock
Screen, API lock, and Remote / LAN Access Policy extension for ComfyUI.
"""

import logging
from typing import Any, Dict, Optional

from .backend.middleware import install_middleware_on_app, install_private_ws_gate
from .backend.routes import register_vaultlock_routes
from .backend.state import VaultLockState

logger = logging.getLogger("ComfyUI-Lock")

WEB_DIRECTORY = "./web"
NODE_CLASS_MAPPINGS: Dict[str, Any] = {}
NODE_DISPLAY_NAME_MAPPINGS: Dict[str, str] = {}

_LOCK_STATE: Optional[VaultLockState] = None


def get_lock_state() -> VaultLockState:
    global _LOCK_STATE
    if _LOCK_STATE is None:
        _LOCK_STATE = VaultLockState()
    return _LOCK_STATE


def _setup_prompt_server() -> None:
    try:
        import server  # type: ignore

        prompt_server = getattr(server.PromptServer, "instance", None)
        if prompt_server is None:
            return

        state = get_lock_state()
        install_middleware_on_app(prompt_server.app, state, prompt_server=prompt_server)
        install_private_ws_gate(prompt_server, state)
        register_vaultlock_routes(prompt_server.routes, state, prompt_server=prompt_server)

        status_label = "LOCKED" if state.is_locked else "UNLOCKED"
        pw_label = "configured" if state.has_password() else "not set"
        logger.info(
            "[ComfyUI-Lock] Active (state=%s, password=%s, lock_mode=%s, restart_mode=%s, network_policy=%s)",
            status_label,
            pw_label,
            state.settings.get("lock_mode", "in_place"),
            state.settings.get("restart_mode", "persist"),
            state.get_network_policy().get("mode", "allow_all"),
        )
    except ImportError:
        pass
    except Exception as exc:
        logger.error("[ComfyUI-Lock] Failed to initialize server integration: %s", exc)


_setup_prompt_server()

__all__ = [
    "NODE_CLASS_MAPPINGS",
    "NODE_DISPLAY_NAME_MAPPINGS",
    "WEB_DIRECTORY",
    "get_lock_state",
]
