#!/usr/bin/env sh
# Cross-platform POSIX (Linux / macOS) emergency unlock script for ComfyUI VaultLock.
# Usage:
#   ./emergency_unlock.sh                  # Unlock immediately (keeps password)
#   ./emergency_unlock.sh --reset-password # Unlock immediately AND clear password

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
USER_LOCK_DIR="$SCRIPT_DIR/../../user/default/ComfyUI-Lock"

mkdir -p "$USER_LOCK_DIR"

if [ "${1:-}" = "--reset-password" ]; then
    echo "reset" > "$USER_LOCK_DIR/RESET_NOW"
    if command -v python3 >/dev/null 2>&1; then
        python3 "$SCRIPT_DIR/unlock_cli.py" --reset-password
    elif command -v python >/dev/null 2>&1; then
        python "$SCRIPT_DIR/unlock_cli.py" --reset-password
    else
        rm -f "$USER_LOCK_DIR/lock_vault.json" "$USER_LOCK_DIR/lock_state.json"
        echo "[VaultLock] Password reset and unlocked via filesystem."
    fi
else
    echo "unlock" > "$USER_LOCK_DIR/UNLOCK_NOW"
    if command -v python3 >/dev/null 2>&1; then
        python3 "$SCRIPT_DIR/unlock_cli.py" --unlock
    elif command -v python >/dev/null 2>&1; then
        python "$SCRIPT_DIR/unlock_cli.py" --unlock
    else
        rm -f "$USER_LOCK_DIR/lock_state.json"
        echo "[VaultLock] Unlocked via filesystem (password preserved)."
    fi
fi
