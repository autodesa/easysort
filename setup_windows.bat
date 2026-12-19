@echo off
rem SPDX-FileCopyrightText: 2026 autodesa
rem SPDX-License-Identifier: GPL-3.0-or-later

setlocal DisableDelayedExpansion
cd /d "%~dp0"

set "NO_PAUSE="
set "LAUNCH_GUI="

:parse_arguments
if "%~1"=="" goto arguments_parsed
if /I "%~1"=="--no-pause" (
    set "NO_PAUSE=1"
    shift
    goto parse_arguments
)
if /I "%~1"=="--launch" (
    set "LAUNCH_GUI=1"
    shift
    goto parse_arguments
)
echo Unknown setup option: %~1
goto setup_failed

:arguments_parsed
set "PYTHONHOME="
set "PYTHONPATH="
set "PYTHONNOUSERSITE=1"

if not exist "%~dp0setup_app.py" (
    echo setup_app.py was not found in this folder.
    goto setup_failed
)
if not exist "%~dp0requirements.txt" (
    echo requirements.txt was not found in this folder.
    goto setup_failed
)

where py.exe >nul 2>nul
if errorlevel 1 goto check_python_command
py.exe -3 -c "import sys, tkinter; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if not errorlevel 1 goto use_python_launcher

:check_python_command
where python.exe >nul 2>nul
if errorlevel 1 goto python_missing
python.exe -c "import sys, tkinter; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if not errorlevel 1 goto use_python_command

:python_missing
echo Python 3.10 or later was not found.
echo Install Python 3.10 or later from https://www.python.org/downloads/windows/
echo During installation, enable the Python launcher and Tcl/Tk options.
goto setup_failed

:use_python_launcher
if defined LAUNCH_GUI (
    py.exe -3 "%~dp0setup_app.py" --launch
) else (
    py.exe -3 "%~dp0setup_app.py"
)
set "SETUP_RESULT=%ERRORLEVEL%"
goto setup_finished

:use_python_command
if defined LAUNCH_GUI (
    python.exe "%~dp0setup_app.py" --launch
) else (
    python.exe "%~dp0setup_app.py"
)
set "SETUP_RESULT=%ERRORLEVEL%"

:setup_finished
if not "%SETUP_RESULT%"=="0" goto setup_failed_with_code
echo.
echo Setup completed successfully.
echo Ollama and its model are not installed automatically.
echo Run "ollama list" to check the models available on this computer.
if not defined NO_PAUSE pause
exit /b 0

:setup_failed_with_code
echo.
echo Setup failed with exit code %SETUP_RESULT%.
echo Review the message above, then run setup_windows.bat again.
if not defined NO_PAUSE pause
exit /b %SETUP_RESULT%

:setup_failed
echo.
echo Setup could not be completed.
if not defined NO_PAUSE pause
exit /b 1
