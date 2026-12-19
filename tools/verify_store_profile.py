#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Prove that a Microsoft Store build obeys its codec/runtime profile."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from packaging.utils import canonicalize_name

try:
    from tools import prepare_windows_wheelhouse
    from tools import prepare_store_vclibs
    from tools import store_runtime_policy
    from tools import windows_lock
except ImportError:  # Direct execution from the tools directory.
    import prepare_windows_wheelhouse  # type: ignore[no-redef]
    import prepare_store_vclibs  # type: ignore[no-redef]
    import store_runtime_policy  # type: ignore[no-redef]
    import windows_lock  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STORE_LOCK = PROJECT_ROOT / 'requirements-windows-store.lock'
DEFAULT_STANDARD_LOCK = PROJECT_ROOT / 'requirements-windows.lock'
STORE_LOCK_NAME = 'requirements-windows-store.lock'
STORE_WHEELHOUSE_MANIFEST_NAME = 'WINDOWS-STORE-WHEELHOUSE-MANIFEST.json'
STANDARD_EVIDENCE_NAMES = (
    'requirements-windows.lock',
    'WINDOWS-WHEELHOUSE-MANIFEST.json',
)
FORBIDDEN_PACKAGES = frozenset({'pillow-heif'})
FORBIDDEN_PATH_FRAGMENTS = (
    'pillow_heif',
    'libheif',
    'libde265',
    'x265',
)
SOURCE_EVIDENCE_ROOTS = frozenset({
    'third-party sources',
})
EXPECTED_WORKER_OUTPUT = (
    'Build profile: store-no-heif; HEIC/HEIF: disabled')
PRIVATE_MSVC_RUNTIME = re.compile(
    r'^msvcp140(?:-[0-9a-f]{32})?\.dll$', re.IGNORECASE)


class StoreProfileError(RuntimeError):
    """A Store package violates the reviewed dependency/runtime profile."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _read_lock(path: Path):
    try:
        return windows_lock.parse_lock(path.read_text(encoding='utf-8'))
    except OSError as exc:
        raise StoreProfileError(f'Cannot read dependency lock: {path}') from exc
    except windows_lock.LockError as exc:
        raise StoreProfileError(str(exc)) from exc


def verify_store_lock(store_lock: Path, standard_lock: Path) -> int:
    """Require the Store lock to be the reviewed lock minus pillow-heif."""
    store = _read_lock(store_lock)
    standard = _read_lock(standard_lock)
    forbidden = {
        canonicalize_name(name) for name in FORBIDDEN_PACKAGES}
    present = sorted(forbidden.intersection(store))
    if present:
        raise StoreProfileError(
            'Store dependency lock contains forbidden packages: '
            + ', '.join(present))
    expected = {
        name: value for name, value in standard.items()
        if name not in forbidden
    }
    if store != expected:
        missing = sorted(set(expected).difference(store))
        extra = sorted(set(store).difference(expected))
        changed = sorted(
            name for name in set(store).intersection(expected)
            if store[name] != expected[name])
        details = []
        if missing:
            details.append('missing=' + ','.join(missing))
        if extra:
            details.append('extra=' + ','.join(extra))
        if changed:
            details.append('changed=' + ','.join(changed))
        raise StoreProfileError(
            'Store lock must equal the reviewed Windows lock with only '
            'pillow-heif removed: ' + '; '.join(details))
    return len(store)


def verify_dependency_evidence(bundle_root: Path, store_lock: Path) -> None:
    """Require the exact Store lock/manifest and reject standard evidence."""
    present = [
        name for name in STANDARD_EVIDENCE_NAMES
        if (bundle_root / name).exists()
    ]
    if present:
        raise StoreProfileError(
            'Store application bundle contains standard-profile dependency '
            'evidence: ' + ', '.join(present))
    bundled_lock = bundle_root / STORE_LOCK_NAME
    bundled_manifest = bundle_root / STORE_WHEELHOUSE_MANIFEST_NAME
    try:
        if (_sha256_file(bundled_lock) != _sha256_file(store_lock)):
            raise StoreProfileError(
                'Bundled Store lock does not match the reviewed Store lock.')
        wheels = prepare_windows_wheelhouse.parse_lock(bundled_lock)
        manifest = json.loads(bundled_manifest.read_text(encoding='utf-8'))
    except prepare_windows_wheelhouse.WheelhouseError as exc:
        raise StoreProfileError(
            f'Bundled Store lock is invalid: {exc}') from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise StoreProfileError(
            'Store dependency evidence is missing or invalid.') from exc
    expected = prepare_windows_wheelhouse.render_manifest(
        wheels, _sha256_file(bundled_lock))
    if manifest != expected:
        raise StoreProfileError(
            'Store wheelhouse manifest does not match the bundled Store lock.')


def verify_source_profile_evidence(bundle_root: Path) -> None:
    """When present, bind corresponding sources to the same Store lock."""
    manifest_path = bundle_root / 'Third-Party Sources' / 'manifest.json'
    if not manifest_path.exists():
        return
    bundled_lock = bundle_root / STORE_LOCK_NAME
    try:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        wheels = prepare_windows_wheelhouse.parse_lock(bundled_lock)
    except (OSError, UnicodeError, json.JSONDecodeError,
            prepare_windows_wheelhouse.WheelhouseError) as exc:
        raise StoreProfileError(
            'Store corresponding-source profile evidence is invalid.') from exc
    locked_target = {
        wheel.name: (wheel.version, wheel.sha256) for wheel in wheels}
    target_values = [
        value for key, value in manifest.get('target', {}).items()
        if key.endswith('_wheel') and isinstance(value, dict)
    ]
    generated_target = {
        canonicalize_name(str(value.get('package', ''))): (
            str(value.get('version', '')), str(value.get('sha256', '')))
        for value in target_values
    }
    if (manifest.get('build_profile') != 'store-no-heif'
            or manifest.get('dependency_lock_filename') != STORE_LOCK_NAME
            or manifest.get('dependency_lock_sha256')
            != _sha256_file(bundled_lock)
            or manifest.get('locked_package_count') != len(wheels)
            or len(generated_target) != len(target_values)
            or generated_target != locked_target):
        raise StoreProfileError(
            'Store corresponding-source manifest is not bound to the exact '
            'Store profile and dependency lock.')


def verify_bundle(
        bundle_root: Path, store_lock: Path = DEFAULT_STORE_LOCK, *,
        verify_vclibs: bool = True) -> int:
    """Reject excluded module or native-library names anywhere in the bundle."""
    if not bundle_root.is_dir() or bundle_root.is_symlink():
        raise StoreProfileError(
            f'Store application bundle is missing or unsafe: {bundle_root}')
    verify_dependency_evidence(bundle_root, store_lock)
    verify_source_profile_evidence(bundle_root)
    checked = 0
    for path in bundle_root.rglob('*'):
        if path.is_symlink():
            raise StoreProfileError(
                f'Store application bundle contains a symlink: {path}')
        relative = path.relative_to(bundle_root).as_posix().casefold()
        normalized = relative.replace('-', '_')
        first_component = relative.split('/', 1)[0]
        matches = [] if first_component in SOURCE_EVIDENCE_ROOTS else [
            item for item in FORBIDDEN_PATH_FRAGMENTS if item in normalized]
        if matches:
            raise StoreProfileError(
                'Store application bundle contains an excluded HEIC/HEIF '
                f'component: {relative} ({", ".join(matches)})')
        if (path.is_file() and first_component not in SOURCE_EVIDENCE_ROOTS
                and PRIVATE_MSVC_RUNTIME.fullmatch(path.name)):
            raise StoreProfileError(
                'Store application bundle redistributes a private MSVCP '
                f'runtime instead of using Microsoft.VCLibs: {relative}')
        if (path.is_file()
                and store_runtime_policy.is_app_local_ucrt(path.name)):
            raise StoreProfileError(
                'Store application bundle contains an app-local UCRT/API-set '
                'DLL instead of using the Windows 10+ system runtime: '
                f'{relative}')
        if path.is_file():
            checked += 1
    notice = bundle_root / 'THIRD_PARTY_NOTICES.md'
    if notice.exists():
        try:
            notice_text = notice.read_text(encoding='utf-8').casefold().replace(
                '-', '_')
        except (OSError, UnicodeError) as exc:
            raise StoreProfileError(
                'Store third-party notice cannot be read.') from exc
        matches = [
            item for item in FORBIDDEN_PATH_FRAGMENTS
            if item in notice_text
        ]
        if matches:
            raise StoreProfileError(
                'Store third-party notice claims an excluded HEIC/HEIF '
                'component: ' + ', '.join(matches))
    if checked == 0:
        raise StoreProfileError('Store application bundle contains no files.')
    if verify_vclibs:
        try:
            numpy_policy = bundle_root / 'windows_numpy_toolchain.json'
            if not numpy_policy.is_file():
                numpy_policy = prepare_store_vclibs.DEFAULT_POLICY
            prepare_store_vclibs.verify_bundle(
                bundle_root,
                bundle_root / prepare_store_vclibs.EVIDENCE_NAME,
                numpy_policy)
        except prepare_store_vclibs.VCLibsError as exc:
            raise StoreProfileError(
                f'Store VCLibs transform is invalid: {exc}') from exc
    return checked


def verify_worker(worker: Path) -> None:
    """Run the packaged worker and confirm the pinned capability profile."""
    if not worker.is_file() or worker.is_symlink():
        raise StoreProfileError(
            f'Store worker executable is missing or unsafe: {worker}')
    try:
        completed = subprocess.run(
            [str(worker), '--build-profile'],
            check=False, shell=False, capture_output=True, text=True,
            encoding='utf-8', errors='replace', timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StoreProfileError(
            f'Could not inspect the Store worker profile: {exc}') from exc
    output = completed.stdout.strip()
    if completed.returncode != 0 or output != EXPECTED_WORKER_OUTPUT:
        raise StoreProfileError(
            'Store worker did not report the required codec profile: '
            f'exit={completed.returncode}, output={output!r}')


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Verify the EasySort Store codec/runtime profile')
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--store-lock', type=Path, default=DEFAULT_STORE_LOCK)
    parser.add_argument(
        '--standard-lock', type=Path, default=DEFAULT_STANDARD_LOCK)
    parser.add_argument('--worker', type=Path)
    parser.add_argument(
        '--skip-worker', action='store_true',
        help='Only for static tests on a non-Windows host')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        packages = verify_store_lock(args.store_lock, args.standard_lock)
        files = verify_bundle(args.bundle, args.store_lock)
        if not args.skip_worker:
            worker = args.worker or args.bundle / 'EasySortWorker.exe'
            verify_worker(worker)
    except StoreProfileError as exc:
        print(f'Store profile verification failed: {exc}', file=sys.stderr)
        return 1
    print(
        f'Store codec/runtime profile verified: {packages} locked packages, '
        f'{files} bundled files, HEIC/HEIF and app-local UCRT absent.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
