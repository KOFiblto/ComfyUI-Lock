"""
ComfyUI VaultLock (ComfyUI-Lock)
High-security AES-256-GCM web screen & API lock extension for ComfyUI.
"""

import logging
from typing import Any, Dict, Optional

from .backend.middleware import install_middleware_on_app
from .backend.routes import register_vaultlock_routes
from .backend.state import VaultLockState

logger = logging.getLogger("ComfyUI-VaultLock")

WEB_DIRECTORY = "./web"
NODE_CLASS_MAPPINGS: Dict[str, Any] = {}
NODE_DISPLAY_NAME_MAPPINGS: Dict[str, str] = {}

_VAULTLOCK_STATE: Optional[VaultLockState] = None


def get_vaultlock_state() -> VaultLockState:
    global _VAULTLOCK_STATE
    if _VAULTLOCK_STATE is None:
        _VAULTLOCK_STATE = VaultLockState()
    return _VAULTLOCK_STATE


def _setup_prompt_server() -> None:
    try:
        import server  # type: ignore

        prompt_server = getattr(server.PromptServer, "instance", None)
        if prompt_server is None:
            return

        state = get_vaultlock_state()
        install_middleware_on_app(prompt_server.app, state, prompt_server=prompt_server)
        register_vaultlock_routes(prompt_server.routes, state, prompt_server=prompt_server)

        status_label = "LOCKED" if state.is_locked else "UNLOCKED"
        pw_label = "configured" if state.has_password() else "not set"
        logger.info(
            "[ComfyUI VaultLock] Active (state=%s, password=%s, restart_mode=%s, lock_type=%s)",
            status_label,
            pw_label,
            state.settings.get("restart_mode", "persist"),
            state.settings.get("lock_type", "vault"),
        )
    except ImportError:
        # Running outside ComfyUI server context (e.g. standalone CLI or unit tests)
        pass
    except Exception as exc:
        logger.error("[ComfyUI VaultLock] Failed to initialize server integration: %s", exc)


_setup_prompt_server()

__all__ = [
    "NODE_CLASS_MAPPINGS",
    "NODE_DISPLAY_NAME_MAPPINGS",
    "WEB_DIRECTORY",
    "get_vaultlock_state",
]
