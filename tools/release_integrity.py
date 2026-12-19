#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Cryptographically bind packaged release metadata to reviewed Git inputs."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

try:
    from tools import prepare_windows_wheelhouse
except ImportError:  # Direct execution from the tools directory.
    import prepare_windows_wheelhouse  # type: ignore[no-redef]


HEX_COMMIT = re.compile(r'^[0-9a-f]{40}(?:[0-9a-f]{24})?$')
HEX_SHA256 = re.compile(r'^[0-9a-f]{64}$')


class ReleaseIntegrityError(RuntimeError):
    """A packaged file is not bound to the reviewed release revision."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def read_build_info(path: Path) -> dict[str, str]:
    if not path.is_file() or path.is_symlink():
        raise ReleaseIntegrityError(f'BUILD-INFO is missing or unsafe: {path}')
    try:
        lines = path.read_text(encoding='utf-8-sig').splitlines()
    except (OSError, UnicodeError) as exc:
        raise ReleaseIntegrityError('BUILD-INFO cannot be read as UTF-8.') from exc
    values: dict[str, str] = {}
    for number, line in enumerate(lines, 1):
        if not line.strip() or ':' not in line:
            continue
        name, value = line.split(':', 1)
        name = name.strip()
        value = value.strip()
        if not name or not value:
            raise ReleaseIntegrityError(
                f'BUILD-INFO has an empty field at line {number}.')
        if name in values:
            raise ReleaseIntegrityError(
                f'BUILD-INFO field is duplicated: {name}')
        values[name] = value
    return values


def _run_git(project_root: Path, arguments: list[str], *, binary: bool = True):
    command = ['git', '-C', str(project_root), *arguments]
    try:
        completed = subprocess.run(
            command, check=False, shell=False, capture_output=True)
    except OSError as exc:
        raise ReleaseIntegrityError(f'Could not start git: {exc}') from exc
    if completed.returncode:
        diagnostic = completed.stderr.decode('utf-8', errors='replace').strip()
        raise ReleaseIntegrityError(
            f'Git could not verify release inputs: {diagnostic[:500]}')
    return completed.stdout if binary else completed.stdout.decode('utf-8')


def verify_commit(project_root: Path, commit: str) -> str:
    commit = commit.casefold()
    if not HEX_COMMIT.fullmatch(commit):
        raise ReleaseIntegrityError(
            'Source-Commit must be a full 40- or 64-character lowercase Git id.')
    resolved = _run_git(
        project_root, ['rev-parse', '--verify', f'{commit}^{{commit}}'],
        binary=False).strip().casefold()
    if resolved != commit:
        raise ReleaseIntegrityError(
            f'Source-Commit does not resolve exactly: {commit} -> {resolved}')
    return commit


def git_blob(project_root: Path, commit: str, relative: PurePosixPath) -> bytes:
    if (relative.is_absolute()
            or any(part in ('', '.', '..') for part in relative.parts)):
        raise ReleaseIntegrityError(f'Unsafe repository path: {relative}')
    return _run_git(
        project_root, ['show', f'{commit}:{relative.as_posix()}'])


def _zip_inventory(path: Path, label: str) -> dict[str, tuple[int, str]]:
    if not path.is_file() or path.is_symlink():
        raise ReleaseIntegrityError(f'{label} is missing or unsafe: {path}')
    result: dict[str, tuple[int, str]] = {}
    folded: dict[str, str] = {}
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                relative = PurePosixPath(info.filename)
                if (relative.is_absolute()
                        or any(part in ('', '.', '..') for part in relative.parts)
                        or '\\' in info.filename):
                    raise ReleaseIntegrityError(
                        f'{label} contains an unsafe path: {info.filename!r}')
                if info.is_dir():
                    continue
                normalized = relative.as_posix()
                key = normalized.casefold()
                if key in folded:
                    raise ReleaseIntegrityError(
                        f'{label} contains a duplicate path: '
                        f'{folded[key]}, {normalized}')
                folded[key] = normalized
                data = archive.read(info)
                mode = (info.external_attr >> 16) & 0xFFFF
                result[normalized] = (mode, hashlib.sha256(data).hexdigest())
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        if isinstance(exc, ReleaseIntegrityError):
            raise
        raise ReleaseIntegrityError(f'{label} is not a readable ZIP archive.') from exc
    if not result:
        raise ReleaseIntegrityError(f'{label} contains no files.')
    return result


def verify_source_archive(
        project_root: Path, commit: str, packaged_archive: Path) -> int:
    """Compare logical ZIP content to ``git archive`` for the exact commit."""
    with tempfile.TemporaryDirectory(prefix='easysort-git-archive-') as temporary:
        expected = Path(temporary) / 'expected-source.zip'
        _run_git(project_root, [
            'archive', '--format=zip', f'--output={expected}', commit,
        ])
        expected_inventory = _zip_inventory(expected, 'Expected Git source archive')
    actual_inventory = _zip_inventory(packaged_archive, 'Packaged source archive')
    if actual_inventory != expected_inventory:
        missing = sorted(set(expected_inventory).difference(actual_inventory))
        extra = sorted(set(actual_inventory).difference(expected_inventory))
        changed = sorted(
            name for name in set(actual_inventory).intersection(expected_inventory)
            if actual_inventory[name] != expected_inventory[name])
        details = []
        if missing:
            details.append('missing=' + ', '.join(missing[:10]))
        if extra:
            details.append('extra=' + ', '.join(extra[:10]))
        if changed:
            details.append('changed=' + ', '.join(changed[:10]))
        raise ReleaseIntegrityError(
            'Packaged source archive does not match Source-Commit: '
            + '; '.join(details))
    return len(actual_inventory)


def verify_repository_files(
        bundle: Path, project_root: Path, commit: str,
        mappings: dict[Path, PurePosixPath]) -> int:
    """Require packaged policy/lock documents to equal blobs at Source-Commit."""
    for packaged_relative, repository_relative in mappings.items():
        if (packaged_relative.is_absolute()
                or any(part in ('', '.', '..') for part in packaged_relative.parts)):
            raise ReleaseIntegrityError(
                f'Unsafe packaged repository file path: {packaged_relative}')
        packaged = bundle / packaged_relative
        if not packaged.is_file() or packaged.is_symlink():
            raise ReleaseIntegrityError(
                f'Repository-bound package file is missing: {packaged_relative}')
        expected = git_blob(project_root, commit, repository_relative)
        if packaged.read_bytes() != expected:
            raise ReleaseIntegrityError(
                'Packaged file differs from Source-Commit: '
                f'{packaged_relative} != {repository_relative}')
    return len(mappings)


def verify_lock_and_wheelhouse_manifest(
        bundle: Path, *, lock_relative: Path,
        wheelhouse_manifest_relative: Path) -> int:
    lock = bundle / lock_relative
    manifest_path = bundle / wheelhouse_manifest_relative
    if not lock.is_file() or lock.is_symlink():
        raise ReleaseIntegrityError(f'Packaged dependency lock is unsafe: {lock}')
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ReleaseIntegrityError(
            f'Packaged wheelhouse manifest is unsafe: {manifest_path}')
    try:
        wheels = prepare_windows_wheelhouse.parse_lock(lock)
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError,
            prepare_windows_wheelhouse.WheelhouseError) as exc:
        raise ReleaseIntegrityError(
            'Packaged lock or wheelhouse manifest is invalid.') from exc
    expected = prepare_windows_wheelhouse.render_manifest(
        wheels, sha256_file(lock))
    if manifest != expected:
        raise ReleaseIntegrityError(
            'Packaged wheelhouse manifest does not match the packaged lock.')
    return len(wheels)


def verify_release_binding(
        bundle: Path, project_root: Path, *,
        repository_files: dict[Path, PurePosixPath],
        lock_relative: Path, wheelhouse_manifest_relative: Path,
        source_archive_relative: Path = Path('EasySort-Source.zip'),
        expected_repository_url: str | None = None,
        require_source_locations: bool = False) -> dict:
    """Verify the full source/docs/lock binding used by MSIX release gates."""
    build_info = read_build_info(bundle / 'BUILD-INFO.txt')
    commit = verify_commit(project_root, build_info.get('Source-Commit', ''))
    if require_source_locations and expected_repository_url is None:
        raise ReleaseIntegrityError(
            'Strict source-location verification needs an expected repository.')
    if expected_repository_url is not None:
        expected_repository_url = expected_repository_url.rstrip('/')
        if build_info.get('Source-Repository') != expected_repository_url:
            raise ReleaseIntegrityError(
                'BUILD-INFO Source-Repository is not the reviewed repository.')
        expected_tree = f'{expected_repository_url}/tree/{commit}'
        if build_info.get('Source-Tree') != expected_tree:
            raise ReleaseIntegrityError(
                'BUILD-INFO Source-Tree does not identify Source-Commit.')
        archive_url = build_info.get('Source-Archive-URL')
        if (archive_url is not None
                and archive_url != f'{expected_repository_url}/archive/{commit}.zip'):
            raise ReleaseIntegrityError(
                'BUILD-INFO Source-Archive-URL does not identify Source-Commit.')
    if (require_source_locations
            and build_info.get('Application-Source-Archive-In-Package')
            != source_archive_relative.as_posix()):
        raise ReleaseIntegrityError(
            'BUILD-INFO does not name the packaged application source archive.')
    if build_info.get('Dependency-Lock') != lock_relative.as_posix():
        raise ReleaseIntegrityError(
            'BUILD-INFO Dependency-Lock does not name the packaged release lock.')
    lock_hash = build_info.get('Dependency-Lock-SHA256', '').casefold()
    lock_path = bundle / lock_relative
    if (not HEX_SHA256.fullmatch(lock_hash)
            or lock_hash != sha256_file(lock_path)):
        raise ReleaseIntegrityError(
            'BUILD-INFO dependency lock digest does not match the package.')
    if (build_info.get('Dependency-Wheelhouse-Manifest')
            != wheelhouse_manifest_relative.as_posix()):
        raise ReleaseIntegrityError(
            'BUILD-INFO wheelhouse manifest path does not match the package.')
    document_count = verify_repository_files(
        bundle, project_root, commit, repository_files)
    source_count = verify_source_archive(
        project_root, commit, bundle / source_archive_relative)
    wheel_count = verify_lock_and_wheelhouse_manifest(
        bundle, lock_relative=lock_relative,
        wheelhouse_manifest_relative=wheelhouse_manifest_relative)
    return {
        'source_commit': commit,
        'repository_file_count': document_count,
        'source_archive_file_count': source_count,
        'locked_wheel_count': wheel_count,
        'dependency_lock_sha256': lock_hash,
        'wheelhouse_manifest_sha256': sha256_file(
            bundle / wheelhouse_manifest_relative),
        'source_archive_sha256': sha256_file(bundle / source_archive_relative),
    }
