@echo off
rem SPDX-FileCopyrightText: 2026 autodesa
rem SPDX-License-Identifier: GPL-3.0-or-later

setlocal DisableDelayedExpansion
cd /d "%~dp0"

set "PYTHONHOME="
set "PYTHONPATH="
set "PYTHONNOUSERSITE=1"

if not exist "%~dp0setup_windows.bat" (
    echo setup_windows.bat was not found in this folder.
    pause
    exit /b 1
)

call "%~dp0setup_windows.bat" --no-pause --launch
if errorlevel 1 (
    echo.
    echo The application could not be started.
    pause
    exit /b 1
)

exit /b 0
