@echo off
setlocal
title ComfyUI VaultLock - Emergency Password Reset ^& Unlock
echo ======================================================================
echo   ComfyUI VaultLock - Emergency Password Reset ^& Instant Unlock
echo ======================================================================
echo.

set "EXT_DIR=%~dp0"
set "USER_LOCK_DIR=%EXT_DIR%..\..\user\default\ComfyUI-Lock"

if not exist "%USER_LOCK_DIR%" (
    mkdir "%USER_LOCK_DIR%" 2>nul
)

:: Write RESET_NOW sentinel directly so live ComfyUI resets and unlocks immediately
echo reset> "%USER_LOCK_DIR%\RESET_NOW"

if exist "%EXT_DIR%..\..\..\python_embeded\python.exe" (
    "%EXT_DIR%..\..\..\python_embeded\python.exe" "%EXT_DIR%unlock_cli.py" --reset-password
) else (
    where python >nul 2>nul
    if %ERRORLEVEL% EQU 0 (
        python "%EXT_DIR%unlock_cli.py" --reset-password
    ) else (
        if exist "%USER_LOCK_DIR%\lock_vault.json" del /f /q "%USER_LOCK_DIR%\lock_vault.json"
        if exist "%USER_LOCK_DIR%\lock_state.json" del /f /q "%USER_LOCK_DIR%\lock_state.json"
        echo [VaultLock] Password vault deleted and RESET_NOW signal written.
    )
)

echo.
echo Done! Password has been cleared and ComfyUI is now unlocked.
pause
