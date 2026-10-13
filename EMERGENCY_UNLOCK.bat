@echo off
setlocal
title ComfyUI VaultLock - Emergency Unlock (Keep Password)
echo ======================================================================
echo   ComfyUI VaultLock - Instant Emergency Unlock (Keep Password)
echo ======================================================================
echo.

set "EXT_DIR=%~dp0"
set "USER_LOCK_DIR=%EXT_DIR%..\..\user\default\ComfyUI-Lock"

if not exist "%USER_LOCK_DIR%" (
    mkdir "%USER_LOCK_DIR%" 2>nul
)

:: Write UNLOCK_NOW sentinel directly so even without Python in PATH, live ComfyUI unlocks immediately
echo unlock> "%USER_LOCK_DIR%\UNLOCK_NOW"

:: Also run unlock_cli.py if embedded or system Python is available
if exist "%EXT_DIR%..\..\..\python_embeded\python.exe" (
    "%EXT_DIR%..\..\..\python_embeded\python.exe" "%EXT_DIR%unlock_cli.py" --unlock
) else (
    where python >nul 2>nul
    if %ERRORLEVEL% EQU 0 (
        python "%EXT_DIR%unlock_cli.py" --unlock
    ) else (
        if exist "%USER_LOCK_DIR%\lock_state.json" del /f /q "%USER_LOCK_DIR%\lock_state.json"
        echo [VaultLock] Emergency UNLOCK_NOW signal written to:
        echo   %USER_LOCK_DIR%\UNLOCK_NOW
    )
)

echo.
echo Done! Your running ComfyUI browser tab will unlock automatically within 1-2 seconds.
pause
