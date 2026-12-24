@echo off
rem SPDX-FileCopyrightText: 2026 autodesa
rem SPDX-License-Identifier: GPL-3.0-or-later

setlocal DisableDelayedExpansion
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"

rem Developer-only build script. End users receive dist\EasySort, which does
rem not require Python, a virtual environment, BAT files, or PowerShell.
set "BASE_PYTHON=%~dp0.python-runtime\python.exe"
set "BUILD_ENV=%~dp0.build-venv"
set "BUILD_PYTHON=%BUILD_ENV%\Scripts\python.exe"
set "RUNTIME_CACHE=%~dp0.release-cache\python"
set "WHEELHOUSE=%~dp0.windows-wheelhouse"
set "SOURCE_COMMIT="
set "SOURCE_REPOSITORY="

if not exist "%~dp0requirements.txt" goto missing_files
if not exist "%~dp0requirements-build.txt" goto missing_files
if not exist "%~dp0requirements-windows.lock" goto missing_files
if not exist "%~dp0EasySort.spec" goto missing_files
if not exist "%~dp0LICENSE" goto missing_files
if not exist "%~dp0LICENSE.md" goto missing_files
if not exist "%~dp0SOURCE_CODE.md" goto missing_files
if not exist "%~dp0STORE_EULA.md" goto missing_files
if not exist "%~dp0PRIVACY.md" goto missing_files
if not exist "%~dp0STORE_RELEASE_CHECKLIST.md" goto missing_files
if not exist "%~dp0USER_GUIDE.md" goto missing_files
if not exist "%~dp0USER_GUIDE.ja.md" goto missing_files
if not exist "%~dp0USER_GUIDE.zh-CN.md" goto missing_files
if not exist "%~dp0tests\fixtures\pdfium-smoke.pdf" goto missing_files
if not exist "%~dp0tools\build_compliance.py" goto missing_files
if not exist "%~dp0tools\source_repository.py" goto missing_files
if not exist "%~dp0tools\prepare_third_party_sources.py" goto missing_files
if not exist "%~dp0tools\prepare_pydantic_cargo_sources.py" goto missing_files
if not exist "%~dp0tools\prepare_windows_python_runtime.py" goto missing_files
if not exist "%~dp0tools\prepare_windows_wheelhouse.py" goto missing_files
if not exist "%~dp0tools\audit_windows_binaries.py" goto missing_files
if not exist "%~dp0tools\windows_lock.py" goto missing_files
if not exist "%~dp0release\third_party_sources.json" goto missing_files
if not exist "%~dp0release\pydantic_core_cargo_sources.json" goto missing_files
if not exist "%~dp0release\windows_python_runtime_manifest.json" goto missing_files
if not exist "%~dp0release\windows_binary_source_map.json" goto missing_files
if not exist "%~dp0release\README.md" goto missing_files
where git.exe >nul 2>nul
if errorlevel 1 goto source_metadata_missing
git rev-parse --is-inside-work-tree >nul 2>nul
if errorlevel 1 goto source_metadata_missing
for /f "delims=" %%I in ('git status --porcelain --untracked-files=normal') do goto source_tree_dirty
for /f "delims=" %%I in ('git rev-parse --verify HEAD') do set "SOURCE_COMMIT=%%I"
if not defined SOURCE_COMMIT goto source_metadata_missing

where py.exe >nul 2>nul
if errorlevel 1 goto python_missing
for /f "delims=" %%I in ('git remote get-url origin ^| py.exe -3 tools\source_repository.py') do set "SOURCE_REPOSITORY=%%I"
if not defined SOURCE_REPOSITORY goto source_metadata_missing
py.exe -3 "%~dp0tools\prepare_windows_python_runtime.py" --output "%~dp0.python-runtime" --cache "%RUNTIME_CACHE%"
if errorlevel 1 goto runtime_failed

"%BASE_PYTHON%" -c "import sys; raise SystemExit(0 if sys.version_info[:3] == (3, 14, 10) and getattr(sys, '_is_gil_enabled', lambda: True)() else 1)"
if errorlevel 1 goto python_version_wrong
"%BASE_PYTHON%" -m venv --clear "%BUILD_ENV%"
if errorlevel 1 goto build_environment_failed
"%BUILD_PYTHON%" -c "import sys; raise SystemExit(0 if sys.prefix != sys.base_prefix and sys.version_info[:3] == (3, 14, 10) else 1)"
if errorlevel 1 goto build_environment_failed

"%BUILD_PYTHON%" -m pip download --disable-pip-version-check --dest "%WHEELHOUSE%" --only-binary=:all: --platform win_amd64 --python-version 3.14 --implementation cp --abi cp314 --no-deps --require-hashes -r requirements-windows.lock
if errorlevel 1 goto wheelhouse_failed
"%BUILD_PYTHON%" -m pip install --disable-pip-version-check --no-index --find-links "%WHEELHOUSE%" --require-hashes --only-binary=:all: -r requirements-windows.lock
if errorlevel 1 goto build_failed
"%BUILD_PYTHON%" "%~dp0tools\prepare_windows_wheelhouse.py" --output "%WHEELHOUSE%"
if errorlevel 1 goto wheelhouse_failed
"%BUILD_PYTHON%" "%~dp0tools\prepare_windows_wheelhouse.py" --output "%WHEELHOUSE%" --verify-only
if errorlevel 1 goto wheelhouse_failed
"%BUILD_PYTHON%" "%~dp0tools\windows_lock.py" verify
if errorlevel 1 goto build_failed
"%BUILD_PYTHON%" -m pip check
if errorlevel 1 goto build_failed

"%BUILD_PYTHON%" -m unittest discover -s tests -v
if errorlevel 1 goto build_failed

"%BUILD_PYTHON%" -m PyInstaller --noconfirm --clean EasySort.spec
if errorlevel 1 goto build_failed

if not exist "%~dp0dist\EasySort\EasySort.exe" goto output_missing
if not exist "%~dp0dist\EasySort\EasySortWorker.exe" goto output_missing
"%~dp0dist\EasySort\EasySortWorker.exe" --help >nul
if errorlevel 1 goto smoke_test_failed
"%~dp0dist\EasySort\EasySortWorker.exe" --pdf-smoke-test "%~dp0tests\fixtures\pdfium-smoke.pdf" >nul
if errorlevel 1 goto pdf_smoke_test_failed

"%BUILD_PYTHON%" "%~dp0tools\build_compliance.py" --output "%~dp0dist\EasySort" --lock "%~dp0requirements-windows.lock" --runtime-manifest "%~dp0release\windows_python_runtime_manifest.json"
if errorlevel 1 goto compliance_failed

"%BUILD_PYTHON%" "%~dp0tools\prepare_third_party_sources.py" --lock "%~dp0requirements-windows.lock" --profile standard --output "%~dp0dist\EasySort\Third-Party Sources" --cache "%~dp0.release-cache" --allow-release-blockers
if errorlevel 1 goto source_materials_failed
"%BUILD_PYTHON%" "%~dp0tools\prepare_pydantic_cargo_sources.py" prepare --main-source-bundle "%~dp0dist\EasySort\Third-Party Sources" --output "%~dp0dist\EasySort\Third-Party Sources\pydantic-core-cargo" --cache "%~dp0.release-cache\cargo"
if errorlevel 1 goto cargo_source_materials_failed
"%BUILD_PYTHON%" "%~dp0tools\prepare_pydantic_cargo_sources.py" verify --main-source-bundle "%~dp0dist\EasySort\Third-Party Sources" --output "%~dp0dist\EasySort\Third-Party Sources\pydantic-core-cargo"
if errorlevel 1 goto cargo_source_materials_failed
copy /Y "%~dp0release\README.md" "%~dp0dist\EasySort\Third-Party Sources\README.md" >nul
if errorlevel 1 goto build_failed

dir /b /s "%~dp0dist\EasySort\*pymupdf*" >nul 2>nul
if not errorlevel 1 goto obsolete_pymupdf_found
dir /b /s "%~dp0dist\EasySort\*libmupdf*" >nul 2>nul
if not errorlevel 1 goto obsolete_pymupdf_found

copy /Y "%~dp0LICENSE" "%~dp0dist\EasySort\LICENSE" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0LICENSE.md" "%~dp0dist\EasySort\LICENSE.md" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0SOURCE_CODE.md" "%~dp0dist\EasySort\SOURCE_CODE.md" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0STORE_EULA.md" "%~dp0dist\EasySort\STORE_EULA.md" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0PRIVACY.md" "%~dp0dist\EasySort\PRIVACY.md" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0release\windows_python_runtime_manifest.json" "%~dp0dist\EasySort\WINDOWS-PYTHON-RUNTIME-MANIFEST.json" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0.python-runtime\LICENSE.txt" "%~dp0dist\EasySort\PYTHON-RUNTIME-LICENSE.txt" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0STORE_RELEASE_CHECKLIST.md" "%~dp0dist\EasySort\STORE_RELEASE_CHECKLIST.md" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0requirements-windows.lock" "%~dp0dist\EasySort\requirements-windows.lock" >nul
if errorlevel 1 goto build_failed
copy /Y "%WHEELHOUSE%\wheelhouse-manifest.json" "%~dp0dist\EasySort\WINDOWS-WHEELHOUSE-MANIFEST.json" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0USER_GUIDE.md" "%~dp0dist\EasySort\USER_GUIDE.md" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0USER_GUIDE.ja.md" "%~dp0dist\EasySort\USER_GUIDE.ja.md" >nul
if errorlevel 1 goto build_failed
copy /Y "%~dp0USER_GUIDE.zh-CN.md" "%~dp0dist\EasySort\USER_GUIDE.zh-CN.md" >nul
if errorlevel 1 goto build_failed

git archive --format=zip --output="%~dp0dist\EasySort\EasySort-Source.zip" "%SOURCE_COMMIT%"
if errorlevel 1 goto source_archive_failed

set "BUILD_INFO=%~dp0dist\EasySort\BUILD-INFO.txt"
for /f "usebackq delims=" %%I in (`"%BUILD_PYTHON%" "%~dp0tools\windows_lock.py" digest`) do set "LOCK_SHA256=%%I"
if not defined LOCK_SHA256 goto build_failed
> "%BUILD_INFO%" echo EasySort development build metadata
>> "%BUILD_INFO%" echo License: GPL-3.0-or-later
>> "%BUILD_INFO%" echo Build-Profile: standard
>> "%BUILD_INFO%" echo Source-Commit: %SOURCE_COMMIT%
>> "%BUILD_INFO%" echo Source-Repository: %SOURCE_REPOSITORY%
>> "%BUILD_INFO%" echo Source-Tree: %SOURCE_REPOSITORY%/tree/%SOURCE_COMMIT%
>> "%BUILD_INFO%" echo Source-Archive-URL: %SOURCE_REPOSITORY%/archive/%SOURCE_COMMIT%.zip
>> "%BUILD_INFO%" echo Application-Source-Archive-In-Package: EasySort-Source.zip
>> "%BUILD_INFO%" echo Dependency-Lock: requirements-windows.lock
>> "%BUILD_INFO%" echo Dependency-Lock-SHA256: %LOCK_SHA256%
>> "%BUILD_INFO%" echo Dependency-Wheelhouse-Manifest: WINDOWS-WHEELHOUSE-MANIFEST.json
>> "%BUILD_INFO%" echo Python-Runtime-Manifest: WINDOWS-PYTHON-RUNTIME-MANIFEST.json
>> "%BUILD_INFO%" echo Python-Runtime-License: PYTHON-RUNTIME-LICENSE.txt
>> "%BUILD_INFO%" echo Third-Party-Source-Manifest: Third-Party Sources\manifest.json
>> "%BUILD_INFO%" echo Pydantic-Cargo-Source-Manifest: Third-Party Sources\pydantic-core-cargo\manifest.json
>> "%BUILD_INFO%" echo Automated-Release-Content-Verified: false - protected verification has not run
>> "%BUILD_INFO%" echo Public-Release-Ready: false - resolve every release_blocker first
if errorlevel 1 goto build_failed

"%BUILD_PYTHON%" "%~dp0tools\audit_windows_binaries.py" --bundle "%~dp0dist\EasySort" --output "%~dp0dist\EasySort\WINDOWS-BINARY-INVENTORY.json" --policy "%~dp0release\windows_binary_source_map.json" --source-manifest "%~dp0dist\EasySort\Third-Party Sources\manifest.json" --lock "%~dp0requirements-windows.lock" --wheelhouse "%WHEELHOUSE%" --runtime-manifest "%~dp0release\windows_python_runtime_manifest.json" --allow-incomplete --resolve-source-blocker
if errorlevel 1 goto binary_audit_failed

if not exist "%~dp0dist\EasySort\LICENSE" goto compliance_missing
if not exist "%~dp0dist\EasySort\LICENSE.md" goto compliance_missing
if not exist "%~dp0dist\EasySort\SOURCE_CODE.md" goto compliance_missing
if not exist "%~dp0dist\EasySort\STORE_EULA.md" goto compliance_missing
if not exist "%~dp0dist\EasySort\PRIVACY.md" goto compliance_missing
if not exist "%~dp0dist\EasySort\WINDOWS-PYTHON-RUNTIME-MANIFEST.json" goto compliance_missing
if not exist "%~dp0dist\EasySort\PYTHON-RUNTIME-LICENSE.txt" goto compliance_missing
if not exist "%~dp0dist\EasySort\STORE_RELEASE_CHECKLIST.md" goto compliance_missing
if not exist "%~dp0dist\EasySort\requirements-windows.lock" goto compliance_missing
if not exist "%~dp0dist\EasySort\WINDOWS-WHEELHOUSE-MANIFEST.json" goto compliance_missing
if not exist "%~dp0dist\EasySort\BUILD-INFO.txt" goto compliance_missing
if not exist "%~dp0dist\EasySort\WINDOWS-BINARY-INVENTORY.json" goto compliance_missing
if not exist "%~dp0dist\EasySort\EasySort-Source.zip" goto compliance_missing
if not exist "%~dp0dist\EasySort\THIRD_PARTY_NOTICES.md" goto compliance_missing
if not exist "%~dp0dist\EasySort\Third-Party Licenses\manifest.json" goto compliance_missing
if not exist "%~dp0dist\EasySort\Third-Party Sources\manifest.json" goto compliance_missing
if not exist "%~dp0dist\EasySort\Third-Party Sources\README.md" goto compliance_missing
if not exist "%~dp0dist\EasySort\Third-Party Sources\pydantic_core_cargo_sources.json" goto compliance_missing
if not exist "%~dp0dist\EasySort\Third-Party Sources\pydantic-core-cargo\manifest.json" goto compliance_missing
if not exist "%~dp0dist\EasySort\Third-Party Sources\pydantic-core-cargo\THIRD_PARTY_NOTICES.md" goto compliance_missing

py.exe -3 "%~dp0tools\prepare_windows_python_runtime.py" --output "%~dp0.python-runtime" --cache "%RUNTIME_CACHE%" --verify-only
if errorlevel 1 goto runtime_mutated

echo.
echo Windows application created successfully:
echo   %~dp0dist\EasySort\EasySort.exe
echo.
echo Distribute the complete dist\EasySort folder. End users should start
echo EasySort.exe; EasySortWorker.exe is an internal processing component.
echo This is a development package. Complete STORE_RELEASE_CHECKLIST.md before publication.
exit /b 0

:python_missing
echo A Python 3 launcher was not found. Python is used only to bootstrap and
echo verify the fixed CPython 3.14.10 developer runtime; end users do not need it.
exit /b 1

:python_version_wrong
echo The verified .python-runtime is not normal-GIL CPython 3.14.10.
exit /b 1

:runtime_failed
echo The fixed CPython 3.14.10 runtime could not be downloaded or verified
echo against the reviewed manifest.
echo Review the error above. Do not use an unverified replacement runtime.
exit /b 1

:runtime_mutated
echo The fixed CPython runtime changed during the build. The package is rejected.
exit /b 1

:build_environment_failed
echo The separate developer build environment could not be prepared.
exit /b 1

:missing_files
echo A required build file is missing. Run this script from a complete source checkout.
exit /b 1

:source_metadata_missing
echo Git metadata and git.exe are required to identify the corresponding source.
exit /b 1

:source_tree_dirty
echo The source tree has uncommitted changes. Commit them before creating a distributable build.
exit /b 1

:output_missing
echo PyInstaller finished, but the expected executables were not created.
exit /b 1

:smoke_test_failed
echo The worker executable was created but did not pass its startup check.
exit /b 1

:pdf_smoke_test_failed
echo The packaged PDF component could not render the smoke-test document.
exit /b 1

:compliance_failed
echo Third-party license collection failed.
exit /b 1

:source_materials_failed
echo Exact third-party source preparation failed.
exit /b 1

:cargo_source_materials_failed
echo Exact pydantic-core Rust crate source preparation failed.
exit /b 1

:wheelhouse_failed
echo The exact Windows wheelhouse could not be downloaded or verified.
exit /b 1

:binary_audit_failed
echo The final Windows binary inventory could not be created or verified.
exit /b 1

:compliance_missing
echo Required GPL source or third-party compliance files are missing from the application.
exit /b 1

:source_archive_failed
echo The exact corresponding-source archive could not be created.
exit /b 1

:obsolete_pymupdf_found
echo Obsolete PyMuPDF files remain in the application output.
exit /b 1

:build_failed
echo.
echo The Windows application build failed. Review the output above.
exit /b 1
