# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Packaged worker entry point for EasySort.

The Windows GUI launches this executable with CREATE_NO_WINDOW and captures its
standard output. Keeping the worker separate lets the windowed GUI stay free
of a console while preserving the existing command-line processing pipeline.
"""

import hashlib
import os
import re
import sys
from pathlib import Path

from build_profile import BUILD_PROFILE, HEIF_ENABLED
from sort_photos_ai_v2 import main, preview_pdf


PDF_SMOKE_TEST_OPTION = '--pdf-smoke-test'
BUILD_PROFILE_OPTION = '--build-profile'
NUMPY_VCLIBS_SMOKE_TEST_OPTION = '--numpy-vclibs-smoke-test'
REQUIRE_STORE_FRAMEWORK_OPTION = '--require-store-framework'


def _loaded_msvcp140_paths():
    """Return loaded msvcp140.dll paths without invoking a shell command."""
    if os.name != 'nt':
        raise RuntimeError('The NumPy VCLibs smoke test requires Windows.')
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    psapi = ctypes.WinDLL('psapi', use_last_error=True)
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.EnumProcessModules.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE), wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD)]
    psapi.EnumProcessModules.restype = wintypes.BOOL
    psapi.GetModuleFileNameExW.argtypes = [
        wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
    psapi.GetModuleFileNameExW.restype = wintypes.DWORD
    process = kernel32.GetCurrentProcess()
    modules = (wintypes.HMODULE * 2048)()
    needed = wintypes.DWORD()
    if not psapi.EnumProcessModules(
            process, modules, ctypes.sizeof(modules), ctypes.byref(needed)):
        raise RuntimeError('Could not enumerate loaded Windows modules.')
    count = min(needed.value // ctypes.sizeof(wintypes.HMODULE), len(modules))
    result = []
    for module in modules[:count]:
        buffer = ctypes.create_unicode_buffer(32768)
        if psapi.GetModuleFileNameExW(
                process, module, buffer, len(buffer)):
            path = buffer.value
            if Path(path).name.casefold() == 'msvcp140.dll':
                result.append(path)
    if not result:
        raise RuntimeError(
            'NumPy loaded, but msvcp140.dll was not found in the process.')
    return sorted(set(result), key=str.casefold)


def _is_store_vclibs_runtime(path):
    normalized = path.replace('/', '\\').casefold()
    return bool(re.search(
        r'(?:^|\\)windowsapps\\'
        r'microsoft\.vclibs\.140\.00\.uwpdesktop_'
        r'[^\\]+_x64__8wekyb3d8bbwe\\msvcp140\.dll$',
        normalized))


def _sha256_and_size(path):
    """Hash a loaded runtime through the package-context file access token."""
    digest = hashlib.sha256()
    size = 0
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def numpy_vclibs_smoke_test(*, require_store_framework=False):
    """Exercise transformed NumPy extensions and report their MSVC runtime."""
    import numpy

    matrix = numpy.array([[1.0, 2.0], [3.0, 5.0]], dtype=numpy.float64)
    determinant = float(numpy.linalg.det(matrix))
    spectrum = numpy.fft.fft(numpy.array([0.0, 1.0, 0.0, -1.0]))
    if not numpy.isfinite(determinant) or not numpy.all(numpy.isfinite(spectrum)):
        raise RuntimeError('NumPy VCLibs smoke calculations were not finite.')
    paths = _loaded_msvcp140_paths()
    if require_store_framework and not any(
            _is_store_vclibs_runtime(path) for path in paths):
        raise RuntimeError(
            'msvcp140.dll was not loaded from the installed Microsoft Store '
            'VCLibs framework package.')
    print(f'NumPy VCLibs smoke test passed: NumPy {numpy.__version__}')
    for path in paths:
        print(f'Loaded msvcp140.dll: {path}')
        digest, size = _sha256_and_size(path)
        print(
            'Loaded msvcp140.dll bytes: '
            f'SHA256={digest} Size={size} Path={path}')
    return paths


def worker_main():
    """Run the worker or the build-only packaged PDF rendering check."""
    if len(sys.argv) == 3 and sys.argv[1] == PDF_SMOKE_TEST_OPTION:
        previews = preview_pdf(Path(sys.argv[2]))
        if not previews:
            raise RuntimeError('The PDF smoke test produced no preview image.')
        print(f'PDF smoke test passed: {len(previews)} preview image(s)')
        return 0
    if sys.argv[1:] == [BUILD_PROFILE_OPTION]:
        heif_status = 'enabled' if HEIF_ENABLED else 'disabled'
        print(f'Build profile: {BUILD_PROFILE}; HEIC/HEIF: {heif_status}')
        return 0
    if sys.argv[1:] in (
            [NUMPY_VCLIBS_SMOKE_TEST_OPTION],
            [NUMPY_VCLIBS_SMOKE_TEST_OPTION, REQUIRE_STORE_FRAMEWORK_OPTION]):
        numpy_vclibs_smoke_test(
            require_store_framework=(
                REQUIRE_STORE_FRAMEWORK_OPTION in sys.argv[1:]))
        return 0
    return main()


if __name__ == '__main__':
    raise SystemExit(worker_main())
