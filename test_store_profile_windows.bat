@echo off
rem SPDX-FileCopyrightText: 2026 autodesa
rem SPDX-License-Identifier: GPL-3.0-or-later

setlocal DisableDelayedExpansion
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"

rem Developer validation only. This script does not create a publishable MSIX.
set "BASE_PYTHON=%~dp0.python-runtime\python.exe"
set "BUILD_ENV=%~dp0.build-store-venv"
set "BUILD_PYTHON=%BUILD_ENV%\Scripts\python.exe"
set "WHEELHOUSE=%~dp0.windows-store-wheelhouse"
set "RELEASE_CACHE=%~dp0.release-cache"
set "RUNTIME_CACHE=%RELEASE_CACHE%\python"
set "VCLIBS_FRAMEWORK=%RELEASE_CACHE%\vclibs\Microsoft.VCLibs.x64.14.00.Desktop.appx"
set "EASYSORT_BUILD_PROFILE=store-no-heif"
set "SOURCE_COMMIT="
set "SOURCE_REPOSITORY="

if not exist "requirements-windows-store.lock" goto missing_files
if not exist "requirements-store.txt" goto missing_files
if not exist "requirements-build.txt" goto missing_files
if not exist "EasySortStore.spec" goto missing_files
if not exist "tools\verify_store_profile.py" goto missing_files
if not exist "tools\source_repository.py" goto missing_files
if not exist "tools\audit_local_network_policy.py" goto missing_files
if not exist "tools\prepare_windows_wheelhouse.py" goto missing_files
if not exist "tools\prepare_third_party_sources.py" goto missing_files
if not exist "tools\prepare_pydantic_cargo_sources.py" goto missing_files
if not exist "tools\prepare_store_vclibs.py" goto missing_files
if not exist "tools\prepare_windows_python_runtime.py" goto missing_files
if not exist "release\third_party_sources.json" goto missing_files
if not exist "release\pydantic_core_cargo_sources.json" goto missing_files
if not exist "release\local_only_network_policy.json" goto missing_files
if not exist "release\windows_numpy_toolchain.json" goto missing_files
if not exist "release\windows_python_runtime_manifest.json" goto missing_files
if not exist "tools\audit_windows_binaries.py" goto missing_files
if not exist "tools\build_msix.py" goto missing_files
if not exist "tools\verify_msix_roundtrip.py" goto missing_files
if not exist "tests\fixtures\pdfium-smoke.pdf" goto missing_files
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
py.exe -3 tools\prepare_windows_python_runtime.py --output "%~dp0.python-runtime" --cache "%RUNTIME_CACHE%"
if errorlevel 1 goto runtime_failed

"%BASE_PYTHON%" -c "import sys; raise SystemExit(0 if sys.version_info[:3] == (3, 14, 10) and getattr(sys, '_is_gil_enabled', lambda: True)() else 1)"
if errorlevel 1 goto wrong_python
"%BASE_PYTHON%" -m venv --clear "%BUILD_ENV%"
if errorlevel 1 goto build_environment_failed
"%BUILD_PYTHON%" -c "import sys; raise SystemExit(0 if sys.prefix != sys.base_prefix and sys.version_info[:3] == (3, 14, 10) else 1)"
if errorlevel 1 goto build_environment_failed

"%BUILD_PYTHON%" -m pip download --disable-pip-version-check --dest "%WHEELHOUSE%" --only-binary=:all: --platform win_amd64 --python-version 3.14 --implementation cp --abi cp314 --no-deps --require-hashes -r requirements-windows-store.lock
if errorlevel 1 goto wheelhouse_failed
"%BUILD_PYTHON%" -m pip install --disable-pip-version-check --no-index --find-links "%WHEELHOUSE%" --require-hashes --only-binary=:all: -r requirements-windows-store.lock
if errorlevel 1 goto failed
"%BUILD_PYTHON%" tools\prepare_windows_wheelhouse.py --lock requirements-windows-store.lock --output "%WHEELHOUSE%"
if errorlevel 1 goto wheelhouse_failed
"%BUILD_PYTHON%" tools\prepare_windows_wheelhouse.py --lock requirements-windows-store.lock --output "%WHEELHOUSE%" --verify-only
if errorlevel 1 goto wheelhouse_failed
"%BUILD_PYTHON%" tools\windows_lock.py verify requirements-windows-store.lock --requirements requirements-store.txt requirements-build.txt
if errorlevel 1 goto failed
"%BUILD_PYTHON%" -m pip check
if errorlevel 1 goto failed
"%BUILD_PYTHON%" -m unittest discover -s tests -v
if errorlevel 1 goto failed

"%BUILD_PYTHON%" -m PyInstaller --noconfirm --clean EasySortStore.spec
if errorlevel 1 goto failed
if not exist "dist\EasySort\EasySort.exe" goto output_missing
if not exist "dist\EasySort\EasySortWorker.exe" goto output_missing

"%BUILD_PYTHON%" tools\prepare_store_vclibs.py download-framework --output "%VCLIBS_FRAMEWORK%"
if errorlevel 1 goto vclibs_failed
"%BUILD_PYTHON%" tools\prepare_store_vclibs.py patch --bundle "dist\EasySort" --lock requirements-windows-store.lock --wheelhouse "%WHEELHOUSE%" --framework-appx "%VCLIBS_FRAMEWORK%" --output "dist\EasySort\STORE-VCLIBS-EVIDENCE.json"
if errorlevel 1 goto vclibs_failed
copy /Y "release\windows_numpy_toolchain.json" "dist\EasySort\windows_numpy_toolchain.json" >nul
if errorlevel 1 goto vclibs_failed
"%BUILD_PYTHON%" tools\prepare_store_vclibs.py verify --policy "dist\EasySort\windows_numpy_toolchain.json" --bundle "dist\EasySort" --evidence "dist\EasySort\STORE-VCLIBS-EVIDENCE.json"
if errorlevel 1 goto vclibs_failed
if not exist "dist\EasySort\STORE-VCLIBS-EVIDENCE.json" goto vclibs_failed
"dist\EasySort\EasySortWorker.exe" --numpy-vclibs-smoke-test
if errorlevel 1 goto vclibs_failed

copy /Y "requirements-windows-store.lock" "dist\EasySort\requirements-windows-store.lock" >nul
if errorlevel 1 goto failed
copy /Y "%WHEELHOUSE%\wheelhouse-manifest.json" "dist\EasySort\WINDOWS-STORE-WHEELHOUSE-MANIFEST.json" >nul
if errorlevel 1 goto failed
copy /Y "release\windows_python_runtime_manifest.json" "dist\EasySort\WINDOWS-PYTHON-RUNTIME-MANIFEST.json" >nul
if errorlevel 1 goto failed
copy /Y ".python-runtime\LICENSE.txt" "dist\EasySort\PYTHON-RUNTIME-LICENSE.txt" >nul
if errorlevel 1 goto failed
for /f "usebackq delims=" %%I in (`"%BUILD_PYTHON%" tools\windows_lock.py digest requirements-windows-store.lock`) do set "LOCK_SHA256=%%I"
if not defined LOCK_SHA256 goto failed
> "dist\EasySort\BUILD-INFO.txt" echo EasySort Store-profile development build metadata
>> "dist\EasySort\BUILD-INFO.txt" echo Build-Profile: store-no-heif
>> "dist\EasySort\BUILD-INFO.txt" echo Dependency-Lock: requirements-windows-store.lock
>> "dist\EasySort\BUILD-INFO.txt" echo Dependency-Lock-SHA256: %LOCK_SHA256%
>> "dist\EasySort\BUILD-INFO.txt" echo Dependency-Wheelhouse-Manifest: WINDOWS-STORE-WHEELHOUSE-MANIFEST.json
>> "dist\EasySort\BUILD-INFO.txt" echo Python-Runtime-Manifest: WINDOWS-PYTHON-RUNTIME-MANIFEST.json
>> "dist\EasySort\BUILD-INFO.txt" echo Python-Runtime-License: PYTHON-RUNTIME-LICENSE.txt
>> "dist\EasySort\BUILD-INFO.txt" echo NumPy-Toolchain-Policy: windows_numpy_toolchain.json
>> "dist\EasySort\BUILD-INFO.txt" echo Store-VCLibs-Evidence: STORE-VCLIBS-EVIDENCE.json
>> "dist\EasySort\BUILD-INFO.txt" echo Automated-Release-Content-Verified: false - protected verification has not run
>> "dist\EasySort\BUILD-INFO.txt" echo Public-Release-Ready: false - developer validation only
if errorlevel 1 goto failed

"dist\EasySort\EasySortWorker.exe" --build-profile | findstr /x /c:"Build profile: store-no-heif; HEIC/HEIF: disabled" >nul
if errorlevel 1 goto profile_failed
"dist\EasySort\EasySortWorker.exe" --pdf-smoke-test "tests\fixtures\pdfium-smoke.pdf"
if errorlevel 1 goto failed
"%BUILD_PYTHON%" tools\verify_store_profile.py --bundle "dist\EasySort" --worker "dist\EasySort\EasySortWorker.exe"
if errorlevel 1 goto profile_failed
"%BUILD_PYTHON%" tools\build_compliance.py --output "dist\EasySort" --requirements requirements-store.txt requirements-build.txt --lock requirements-windows-store.lock --runtime-manifest release\windows_python_runtime_manifest.json
if errorlevel 1 goto failed
"%BUILD_PYTHON%" tools\prepare_third_party_sources.py --lock requirements-windows-store.lock --profile store-no-heif --output "dist\EasySort\Third-Party Sources" --cache "%RELEASE_CACHE%" --allow-release-blockers
if errorlevel 1 goto source_materials_failed
copy /Y "release\README.md" "dist\EasySort\Third-Party Sources\README.md" >nul
if errorlevel 1 goto source_materials_failed
"%BUILD_PYTHON%" tools\prepare_pydantic_cargo_sources.py prepare --main-source-bundle "dist\EasySort\Third-Party Sources" --output "dist\EasySort\Third-Party Sources\pydantic-core-cargo" --cache "%RELEASE_CACHE%\cargo"
if errorlevel 1 goto cargo_source_materials_failed
"%BUILD_PYTHON%" tools\prepare_pydantic_cargo_sources.py verify --main-source-bundle "dist\EasySort\Third-Party Sources" --output "dist\EasySort\Third-Party Sources\pydantic-core-cargo"
if errorlevel 1 goto cargo_source_materials_failed
if not exist "dist\EasySort\Third-Party Sources\pydantic_core_cargo_sources.json" goto cargo_source_materials_failed
if not exist "dist\EasySort\Third-Party Sources\pydantic-core-cargo\manifest.json" goto cargo_source_materials_failed
if not exist "dist\EasySort\Third-Party Sources\pydantic-core-cargo\THIRD_PARTY_NOTICES.md" goto cargo_source_materials_failed

set "BUNDLE=%~dp0dist\EasySort"
for %%F in (LICENSE LICENSE.md SOURCE_CODE.md STORE_EULA.md PRIVACY.md STORE_RELEASE_CHECKLIST.md USER_GUIDE.md USER_GUIDE.ja.md USER_GUIDE.zh-CN.md) do copy /Y "%~dp0%%F" "%BUNDLE%\%%F" >nul
if errorlevel 1 goto compliance_missing
copy /Y "release\local_only_network_policy.json" "%BUNDLE%\LOCAL-NETWORK-POLICY.json" >nul
if errorlevel 1 goto compliance_missing
for /f "delims=" %%I in ('git status --porcelain --untracked-files=normal') do goto source_tree_dirty
git archive --format=zip --output="%BUNDLE%\EasySort-Source.zip" "%SOURCE_COMMIT%"
if errorlevel 1 goto source_archive_failed
for /f "usebackq delims=" %%I in (`"%BUILD_PYTHON%" -c "import hashlib,pathlib; print(hashlib.sha256(pathlib.Path(r'%BUNDLE%\Third-Party Licenses\manifest.json').read_bytes()).hexdigest())"`) do set "LICENSE_MANIFEST_SHA256=%%I"
if not defined LICENSE_MANIFEST_SHA256 goto compliance_missing
for /f "usebackq delims=" %%I in (`"%BUILD_PYTHON%" -c "import hashlib,pathlib; print(hashlib.sha256(pathlib.Path(r'%BUNDLE%\THIRD_PARTY_NOTICES.md').read_bytes()).hexdigest())"`) do set "THIRD_PARTY_NOTICES_SHA256=%%I"
if not defined THIRD_PARTY_NOTICES_SHA256 goto compliance_missing
> "%BUNDLE%\BUILD-INFO.txt" echo EasySort Store-profile development candidate metadata
>> "%BUNDLE%\BUILD-INFO.txt" echo License: GPL-3.0-or-later
>> "%BUNDLE%\BUILD-INFO.txt" echo Build-Profile: store-no-heif
>> "%BUNDLE%\BUILD-INFO.txt" echo Source-Commit: %SOURCE_COMMIT%
>> "%BUNDLE%\BUILD-INFO.txt" echo Source-Repository: %SOURCE_REPOSITORY%
>> "%BUNDLE%\BUILD-INFO.txt" echo Source-Tree: %SOURCE_REPOSITORY%/tree/%SOURCE_COMMIT%
>> "%BUNDLE%\BUILD-INFO.txt" echo Source-Archive-URL: %SOURCE_REPOSITORY%/archive/%SOURCE_COMMIT%.zip
>> "%BUNDLE%\BUILD-INFO.txt" echo Application-Source-Archive-In-Package: EasySort-Source.zip
>> "%BUNDLE%\BUILD-INFO.txt" echo Dependency-Lock: requirements-windows-store.lock
>> "%BUNDLE%\BUILD-INFO.txt" echo Dependency-Lock-SHA256: %LOCK_SHA256%
>> "%BUNDLE%\BUILD-INFO.txt" echo Dependency-Wheelhouse-Manifest: WINDOWS-STORE-WHEELHOUSE-MANIFEST.json
>> "%BUNDLE%\BUILD-INFO.txt" echo Third-Party-Source-Manifest: Third-Party Sources\manifest.json
>> "%BUNDLE%\BUILD-INFO.txt" echo Pydantic-Cargo-Source-Manifest: Third-Party Sources\pydantic-core-cargo\manifest.json
>> "%BUNDLE%\BUILD-INFO.txt" echo Local-Network-Policy: LOCAL-NETWORK-POLICY.json
>> "%BUNDLE%\BUILD-INFO.txt" echo Local-Network-Audit: LOCAL-NETWORK-AUDIT.json
>> "%BUNDLE%\BUILD-INFO.txt" echo Python-Runtime-Manifest: WINDOWS-PYTHON-RUNTIME-MANIFEST.json
>> "%BUNDLE%\BUILD-INFO.txt" echo Python-Runtime-License: PYTHON-RUNTIME-LICENSE.txt
>> "%BUNDLE%\BUILD-INFO.txt" echo NumPy-Toolchain-Policy: windows_numpy_toolchain.json
>> "%BUNDLE%\BUILD-INFO.txt" echo Store-VCLibs-Evidence: STORE-VCLIBS-EVIDENCE.json
>> "%BUNDLE%\BUILD-INFO.txt" echo Third-Party-License-Manifest: Third-Party Licenses/manifest.json
>> "%BUNDLE%\BUILD-INFO.txt" echo Third-Party-License-Manifest-SHA256: %LICENSE_MANIFEST_SHA256%
>> "%BUNDLE%\BUILD-INFO.txt" echo Third-Party-Notices: THIRD_PARTY_NOTICES.md
>> "%BUNDLE%\BUILD-INFO.txt" echo Third-Party-Notices-SHA256: %THIRD_PARTY_NOTICES_SHA256%
>> "%BUNDLE%\BUILD-INFO.txt" echo Automated-Release-Content-Verified: false - protected verification has not run
>> "%BUNDLE%\BUILD-INFO.txt" echo Public-Release-Ready: false - external publisher authorization required
if errorlevel 1 goto compliance_missing

"%BUILD_PYTHON%" tools\audit_local_network_policy.py generate --source-archive "%BUNDLE%\EasySort-Source.zip" --source-commit "%SOURCE_COMMIT%" --lock "%BUNDLE%\requirements-windows-store.lock" --policy "%BUNDLE%\LOCAL-NETWORK-POLICY.json" --output "%BUNDLE%\LOCAL-NETWORK-AUDIT.json"
if errorlevel 1 goto network_audit_failed
"%BUILD_PYTHON%" tools\audit_local_network_policy.py verify --source-archive "%BUNDLE%\EasySort-Source.zip" --source-commit "%SOURCE_COMMIT%" --lock "%BUNDLE%\requirements-windows-store.lock" --policy "%BUNDLE%\LOCAL-NETWORK-POLICY.json" --evidence "%BUNDLE%\LOCAL-NETWORK-AUDIT.json"
if errorlevel 1 goto network_audit_failed

"%BUILD_PYTHON%" tools\audit_windows_binaries.py --bundle "%BUNDLE%" --output "%BUNDLE%\WINDOWS-BINARY-INVENTORY.json" --policy release\windows_binary_source_map.json --source-manifest "%BUNDLE%\Third-Party Sources\manifest.json" --lock requirements-windows-store.lock --wheelhouse "%WHEELHOUSE%" --runtime-manifest release\windows_python_runtime_manifest.json --resolve-source-blocker
if errorlevel 1 goto binary_audit_failed
"%BUILD_PYTHON%" tools\build_spdx_sbom.py --bundle "%BUNDLE%"
if errorlevel 1 goto sbom_failed
"%BUILD_PYTHON%" tools\build_spdx_sbom.py --bundle "%BUNDLE%" --verify-only
if errorlevel 1 goto sbom_failed
"%BUILD_PYTHON%" tools\verify_store_profile.py --bundle "%BUNDLE%" --worker "%BUNDLE%\EasySortWorker.exe"
if errorlevel 1 goto profile_failed
"%BUILD_PYTHON%" tools\prepare_store_vclibs.py verify --policy "%BUNDLE%\windows_numpy_toolchain.json" --bundle "%BUNDLE%" --evidence "%BUNDLE%\STORE-VCLIBS-EVIDENCE.json"
if errorlevel 1 goto vclibs_failed
if not exist "%BUNDLE%\WINDOWS-PYTHON-RUNTIME-MANIFEST.json" goto compliance_missing
if not exist "%BUNDLE%\PYTHON-RUNTIME-LICENSE.txt" goto compliance_missing
if not exist "%BUNDLE%\STORE-VCLIBS-EVIDENCE.json" goto vclibs_failed
if not exist "%BUNDLE%\windows_numpy_toolchain.json" goto vclibs_failed

set "CANDIDATE_ROOT=%~dp0artifacts\store-development-%RANDOM%-%RANDOM%"
mkdir "%CANDIDATE_ROOT%" >nul 2>nul
if errorlevel 1 goto msix_failed
"%BUILD_PYTHON%" tools\build_msix.py --input "%BUNDLE%" --staging "%~dp0build\msix\store-development-staging" --identity-name EasySort.DevelopmentCandidate --publisher "CN=EasySort Development Candidate" --version 1.0.0.0 --display-name "EasySort Development Candidate" --allow-placeholder-assets --development-candidate --stage-only
if errorlevel 1 goto msix_failed
"%BUILD_PYTHON%" tools\verify_msix_roundtrip.py package --staging "%~dp0build\msix\store-development-staging" --output "%CANDIDATE_ROOT%\EasySort-Store-development-unsigned.msix" --unpack-dir "%CANDIDATE_ROOT%\unpacked" --identity-name EasySort.DevelopmentCandidate --publisher "CN=EasySort Development Candidate" --version 1.0.0.0 --require BUILD-INFO.txt --require requirements-windows-store.lock --require WINDOWS-STORE-WHEELHOUSE-MANIFEST.json --require WINDOWS-PYTHON-RUNTIME-MANIFEST.json --require PYTHON-RUNTIME-LICENSE.txt --require windows_numpy_toolchain.json --require STORE-VCLIBS-EVIDENCE.json --require LOCAL-NETWORK-POLICY.json --require LOCAL-NETWORK-AUDIT.json --require EASYSORT-SPDX-SBOM.spdx.json
if errorlevel 1 goto msix_failed
py.exe -3 tools\prepare_windows_python_runtime.py --output "%~dp0.python-runtime" --cache "%RUNTIME_CACHE%" --verify-only
if errorlevel 1 goto runtime_mutated

echo.
echo Store codec profile validation passed.
echo HEIC and HEIF are disabled, and pillow-heif/libheif/libde265/x265 are absent.
echo Unsigned development candidate: %CANDIDATE_ROOT%\EasySort-Store-development-unsigned.msix
echo This uses placeholder identity/assets, remains release-blocked, and must never be submitted.
exit /b 0

:missing_files
echo A required Store-profile build file is missing.
exit /b 1

:source_metadata_missing
echo Git metadata and git.exe are required to bind the Store candidate to source.
exit /b 1

:source_tree_dirty
echo Commit all source changes before creating source-bound Store evidence.
exit /b 1

:python_missing
echo A Python 3 launcher is required only to bootstrap and verify the fixed
echo CPython 3.14.10 developer runtime. End users do not need Python.
exit /b 1

:wrong_python
echo The verified .python-runtime is not normal-GIL CPython 3.14.10.
exit /b 1

:runtime_failed
echo The fixed CPython 3.14.10 runtime could not be downloaded or verified
echo against the reviewed manifest.
exit /b 1

:runtime_mutated
echo The fixed CPython runtime changed during Store validation. The candidate is rejected.
exit /b 1

:build_environment_failed
echo The separate Store developer build environment could not be prepared.
exit /b 1

:vclibs_failed
echo The Store VCLibs framework transform or its evidence verification failed.
exit /b 1

:wheelhouse_failed
echo The exact Store-profile Windows wheelhouse could not be downloaded or verified.
exit /b 1

:output_missing
echo PyInstaller did not create both Store-profile executables.
exit /b 1

:profile_failed
echo The Store build contains an excluded HEIC/HEIF component or wrong profile.
exit /b 1

:source_materials_failed
echo Exact Store-profile third-party source preparation failed.
exit /b 1

:cargo_source_materials_failed
echo Exact pydantic-core Rust crate source preparation failed.
exit /b 1

:binary_audit_failed
echo The Store candidate binary inventory is incomplete.
exit /b 1

:sbom_failed
echo The deterministic Store SPDX SBOM could not be generated or verified.
exit /b 1

:network_audit_failed
echo The Store candidate local-only first-party network audit failed.
exit /b 1

:compliance_missing
echo Required Store candidate compliance material is missing.
exit /b 1

:source_archive_failed
echo The exact Git source archive could not be created.
exit /b 1

:msix_failed
echo The unsigned development candidate MSIX could not be staged or roundtrip verified.
exit /b 1

:failed
echo Store codec profile validation failed. Review the output above.
exit /b 1
