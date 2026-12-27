# -*- mode: python ; coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build the windowed EasySort GUI and its hidden-console worker together."""

from pathlib import Path
import os
import ssl

from tools.store_runtime_policy import exclude_app_local_ucrt


project_dir = Path(SPECPATH)
runtime_hook = str(project_dir / 'pyinstaller_runtime.py')
build_profile = os.environ.get('EASYSORT_BUILD_PROFILE', 'standard')
if build_profile not in {'standard', 'store-no-heif'}:
    raise RuntimeError(f'Unsupported EasySort build profile: {build_profile!r}')
store_no_heif = build_profile == 'store-no-heif'
runtime_hooks = [runtime_hook]
analysis_excludes = []
if store_no_heif:
    runtime_hooks.append(str(project_dir / 'pyinstaller_store_runtime.py'))
    analysis_excludes.append('pillow_heif')
shared_datas = []
# Managed build environments can add a companion CA policy file beside
# ssl.py. Include it only when that interpreter requires and provides it.
rejected_ca_file = Path(ssl.__file__).resolve().parent / 'codex-rejected-cas.pem'
if rejected_ca_file.is_file():
    shared_datas.append((str(rejected_ca_file), '.'))
shared_hidden_imports = [
    # These modules are imported lazily by sort_photos_ai_v2.py.
    'cv2',
    'pypdfium2',
    # The official PyInstaller hook collects the platform PDFium binary from
    # this companion package.
    'pypdfium2_raw',
]

gui_analysis = Analysis(
    [str(project_dir / 'sort_photos_ai_gui.py')],
    pathex=[str(project_dir)],
    binaries=[],
    datas=shared_datas,
    hiddenimports=shared_hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=runtime_hooks,
    excludes=analysis_excludes,
    noarchive=False,
    optimize=0,
)

worker_analysis = Analysis(
    [str(project_dir / 'sort_photos_ai_worker.py')],
    pathex=[str(project_dir)],
    binaries=[],
    datas=shared_datas,
    hiddenimports=shared_hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=runtime_hooks,
    excludes=['tkinter', *analysis_excludes],
    noarchive=False,
    optimize=0,
)

# PyInstaller app-locally collects the UCRT and its API-set forwarders to
# support pre-Windows-10 systems.  The Store package has MinVersion
# 10.0.19041.0, where these files are OS components serviced by Windows
# Update.  Remove them from both analyses before MERGE; the Store profile
# verifier independently rejects any copy that reappears in the final bundle.
if store_no_heif:
    gui_analysis.binaries = exclude_app_local_ucrt(gui_analysis.binaries)
    worker_analysis.binaries = exclude_app_local_ucrt(worker_analysis.binaries)

# Share Python and third-party runtime files between both executables. The
# worker remains a console executable so the GUI can capture its UTF-8 output,
# but CREATE_NO_WINDOW prevents a console window from appearing to users.
MERGE(
    (gui_analysis, 'EasySort', 'EasySort'),
    (worker_analysis, 'EasySortWorker', 'EasySortWorker'),
)

gui_pyz = PYZ(gui_analysis.pure)
gui_exe = EXE(
    gui_pyz,
    gui_analysis.scripts,
    [],
    exclude_binaries=True,
    name='EasySort',
    manifest=str(project_dir / 'EasySort.gui.manifest'),
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

worker_pyz = PYZ(worker_analysis.pure)
worker_exe = EXE(
    worker_pyz,
    worker_analysis.scripts,
    [],
    exclude_binaries=True,
    name='EasySortWorker',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

distribution = COLLECT(
    gui_exe,
    gui_analysis.binaries,
    gui_analysis.datas,
    worker_exe,
    worker_analysis.binaries,
    worker_analysis.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='EasySort',
)
