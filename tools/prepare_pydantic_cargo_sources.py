#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Preserve and audit every Rust crate in pydantic-core's locked graph.

Cargo.lock pins registry package checksums, which are the SHA-256 digests of
the corresponding ``.crate`` source archives.  This tool turns that lock into
an independently verifiable source and license bundle for the Windows wheel.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
from contextlib import contextmanager
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import quote


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = PROJECT_ROOT / 'release' / 'pydantic_core_cargo_sources.json'
OUTPUT_MANIFEST = 'manifest.json'
NOTICE_NAME = 'THIRD_PARTY_NOTICES.md'
ARCHIVE_DIR = 'archives'
LICENSE_DIR = 'licenses'
CHUNK_SIZE = 1024 * 1024
CRATES_SOURCE = 'registry+https://github.com/rust-lang/crates.io-index'
HEX_SHA256 = re.compile(r'^[0-9a-f]{64}$')
SAFE_NAME = re.compile(r'^[A-Za-z0-9_-]+$')
SAFE_VERSION = re.compile(r'^[A-Za-z0-9+._-]+$')
LICENSE_NAME = re.compile(
    r'^(?:licen[cs]e|copying|notice|unlicense|authors?|copyright)'
    r'(?:[._-].*)?$',
    flags=re.IGNORECASE)
WINDOWS_FORBIDDEN = re.compile(r'[<>:"\\|?*\x00-\x1f]')
WINDOWS_RESERVED = frozenset({
    'aux', 'clock$', 'con', 'nul', 'prn',
    *(f'com{number}' for number in range(1, 10)),
    *(f'lpt{number}' for number in range(1, 10)),
})


class CargoSourceError(RuntimeError):
    """The Cargo source set is incomplete, changed, or unsafe."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _is_link_or_reparse_point(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, 'is_junction', None)
    if callable(is_junction) and is_junction():
        return True
    try:
        attributes = getattr(path.lstat(), 'st_file_attributes', 0)
    except FileNotFoundError:
        return False
    return bool(
        attributes & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))


def _portable_relative_path(value: str, label: str) -> PurePosixPath:
    """Validate a relative path before materializing it on Windows or POSIX."""
    path = PurePosixPath(value)
    windows_path = PureWindowsPath(value)
    if (path.is_absolute() or not path.parts
            or any(part in ('', '.', '..') for part in path.parts)
            or '\\' in value or windows_path.is_absolute()
            or bool(windows_path.drive) or bool(windows_path.root)):
        raise CargoSourceError(f'Unsafe {label}: {value!r}')
    for part in path.parts:
        basename = part.rstrip(' .').split('.', 1)[0].casefold()
        if (WINDOWS_FORBIDDEN.search(part) or part.rstrip(' .') != part
                or basename in WINDOWS_RESERVED):
            raise CargoSourceError(f'Unsafe {label}: {value!r}')
    return path


def _output_destination(root: Path, relative: str, label: str) -> Path:
    path = _portable_relative_path(relative, label)
    root_resolved = root.resolve()
    destination = root.joinpath(*path.parts)
    resolved = destination.resolve()
    if root_resolved not in resolved.parents:
        raise CargoSourceError(f'Unsafe {label}: {relative!r}')
    return destination


def _portable_leaf(value: str, label: str) -> str:
    path = _portable_relative_path(value, label)
    if len(path.parts) != 1:
        raise CargoSourceError(f'Unsafe {label}: {value!r}')
    return path.name


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(
                descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2,
                      sort_keys=True)
            stream.write('\n')
        os.replace(temporary_name, path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def cargo_lock_packages(path: Path) -> tuple[dict, ...]:
    try:
        lock = tomllib.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise CargoSourceError(f'Cannot read Cargo.lock: {path}') from exc
    packages: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for item in lock.get('package', []):
        if not isinstance(item, dict):
            raise CargoSourceError('Cargo.lock has an invalid package entry.')
        source = item.get('source')
        if source is None:
            continue
        if source != CRATES_SOURCE:
            raise CargoSourceError(
                f'Cargo.lock uses an unsupported external source: {source!r}')
        name = item.get('name')
        version = item.get('version')
        checksum = item.get('checksum')
        if (not isinstance(name, str) or not SAFE_NAME.fullmatch(name)
                or not isinstance(version, str)
                or not SAFE_VERSION.fullmatch(version)
                or not isinstance(checksum, str)
                or not HEX_SHA256.fullmatch(checksum)):
            raise CargoSourceError('Cargo.lock has an invalid registry package.')
        key = (name, version)
        if key in seen:
            raise CargoSourceError(
                f'Cargo.lock repeats registry package {name} {version}.')
        seen.add(key)
        filename = f'{name}-{version}.crate'
        packages.append({
            'name': name,
            'version': version,
            'filename': filename,
            'sha256': checksum,
            'url': (
                'https://static.crates.io/crates/'
                f'{quote(name, safe="-_")}/{quote(filename, safe="-_.+")}'),
        })
    if not packages:
        raise CargoSourceError('Cargo.lock has no crates.io packages.')
    return tuple(sorted(packages, key=lambda value: (
        value['name'].casefold(), value['version'])))


def render_config(
        cargo_lock: Path, *, parent_source_id: str,
        parent_version: str,
        parent_source_archive: Path | None = None,
        extracted_license_material_count: int | None = None) -> dict:
    result = {
        'schema_version': 1,
        'id': f'pydantic-core-{parent_version}-cargo-vendor',
        'parent_source_id': parent_source_id,
        'parent_version': parent_version,
        'cargo_lock_sha256': sha256_file(cargo_lock),
        'packages': list(cargo_lock_packages(cargo_lock)),
    }
    if extracted_license_material_count is not None:
        if extracted_license_material_count < 0:
            raise CargoSourceError(
                'Extracted license material count must not be negative.')
        result['extracted_license_material_count'] = (
            extracted_license_material_count)
    if parent_source_archive is not None:
        if (not parent_source_archive.is_file()
                or _is_link_or_reparse_point(parent_source_archive)):
            raise CargoSourceError(
                f'Parent source archive is unsafe: {parent_source_archive}')
        result.update({
            'parent_source_filename': parent_source_archive.name,
            'parent_source_sha256': sha256_file(parent_source_archive),
        })
    return result


@contextmanager
def cargo_lock_input(
        config_path: Path, cargo_lock: Path | None,
        parent_source_archive: Path | None):
    """Yield Cargo.lock directly or extract it from the exact parent sdist."""
    if cargo_lock is not None:
        yield cargo_lock
        return
    if parent_source_archive is None:
        raise CargoSourceError(
            'Either Cargo.lock or the pydantic-core source archive is required.')
    try:
        if not config_path.is_file() or _is_link_or_reparse_point(config_path):
            raise CargoSourceError(
                f'Cargo source config is unsafe: {config_path}')
        config = json.loads(config_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CargoSourceError(
            f'Cargo source config is invalid: {config_path}') from exc
    expected_name = config.get('parent_source_filename')
    expected_digest = config.get('parent_source_sha256')
    try:
        safe_expected_name = (
            _portable_leaf(expected_name, 'parent source filename')
            if isinstance(expected_name, str) else None)
    except CargoSourceError:
        safe_expected_name = None
    if (not isinstance(expected_name, str)
            or safe_expected_name != expected_name
            or parent_source_archive.name != expected_name
            or not isinstance(expected_digest, str)
            or not HEX_SHA256.fullmatch(expected_digest)
            or not parent_source_archive.is_file()
            or _is_link_or_reparse_point(parent_source_archive)
            or sha256_file(parent_source_archive) != expected_digest):
        raise CargoSourceError(
            'pydantic-core source archive filename or SHA-256 does not match.')
    try:
        with tarfile.open(parent_source_archive, mode='r:gz') as archive:
            candidates = []
            for member in archive.getmembers():
                path = PurePosixPath(member.name)
                if (path.is_absolute()
                        or any(part in ('', '.', '..') for part in path.parts)):
                    raise CargoSourceError(
                        f'Unsafe pydantic-core source member: {member.name!r}')
                if len(path.parts) == 2 and path.parts[1] == 'Cargo.lock':
                    if not member.isfile():
                        raise CargoSourceError(
                            'pydantic-core Cargo.lock is not a regular file.')
                    candidates.append(member)
            if len(candidates) != 1:
                raise CargoSourceError(
                    'pydantic-core source must contain exactly one Cargo.lock.')
            source = archive.extractfile(candidates[0])
            if source is None:
                raise CargoSourceError(
                    'Could not read pydantic-core Cargo.lock.')
            data = source.read()
    except (OSError, tarfile.TarError) as exc:
        raise CargoSourceError(
            'Could not inspect the pydantic-core source archive.') from exc
    if hashlib.sha256(data).hexdigest() != config.get('cargo_lock_sha256'):
        raise CargoSourceError(
            'Cargo.lock in pydantic-core source does not match the config.')
    descriptor, temporary_name = tempfile.mkstemp(
        prefix='pydantic-core-', suffix='-Cargo.lock')
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
        yield temporary
    finally:
        temporary.unlink(missing_ok=True)


def parent_archive_from_main_bundle(
        config_path: Path, main_source_bundle: Path) -> Path:
    try:
        config = json.loads(config_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CargoSourceError(
            f'Cargo source config is invalid: {config_path}') from exc
    filename = config.get('parent_source_filename')
    try:
        safe_filename = (
            _portable_leaf(filename, 'parent source filename')
            if isinstance(filename, str) else None)
    except CargoSourceError:
        safe_filename = None
    if not isinstance(filename, str) or safe_filename != filename:
        raise CargoSourceError('Cargo source config has no safe parent archive.')
    if (not main_source_bundle.is_dir()
            or _is_link_or_reparse_point(main_source_bundle)):
        raise CargoSourceError(
            f'Main source bundle is unsafe: {main_source_bundle}')
    return main_source_bundle / ARCHIVE_DIR / filename


def attach_to_main_bundle(
        config_path: Path, main_source_bundle: Path,
        cargo_output: Path, cargo_manifest: dict) -> None:
    """Mark the main generated manifest only after the nested set verifies."""
    main_source_bundle = main_source_bundle.resolve()
    cargo_output = cargo_output.resolve()
    if cargo_output.parent != main_source_bundle:
        raise CargoSourceError(
            'Cargo source output must be directly inside the main source bundle.')
    bundled_config = main_source_bundle / config_path.name
    if bundled_config.exists() or bundled_config.is_symlink():
        if (not bundled_config.is_file()
                or _is_link_or_reparse_point(bundled_config)
                or sha256_file(bundled_config) != sha256_file(config_path)):
            raise CargoSourceError(
                'Bundled Cargo source config is unsafe or changed.')
    else:
        shutil.copyfile(config_path, bundled_config)
    main_manifest_path = main_source_bundle / OUTPUT_MANIFEST
    try:
        main = json.loads(main_manifest_path.read_text(encoding='utf-8'))
        config = json.loads(config_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CargoSourceError(
            'Main or Cargo source manifest is invalid.') from exc
    supplemental = main.get('supplemental_source_sets')
    matching = [
        item for item in supplemental or []
        if isinstance(item, dict) and item.get('id') == config.get('id')]
    material_count = sum(
        len(package.get('license_materials', []))
        for package in cargo_manifest.get('packages', []))
    if (len(matching) != 1
            or matching[0].get('parent_source_id')
            != config.get('parent_source_id')
            or matching[0].get('manifest') != config_path.name
            or matching[0].get('source_archive_count')
            != len(cargo_manifest.get('packages', []))
            or matching[0].get('extracted_license_material_count')
            != material_count
            or cargo_manifest.get('id') != config.get('id')
            or cargo_manifest.get('parent_source_id')
            != config.get('parent_source_id')
            or cargo_manifest.get('release_blockers')):
        raise CargoSourceError(
            'Main source manifest does not trust this Cargo source set.')
    parent_sources = [
        item for item in main.get('sources', [])
        if isinstance(item, dict)
        and item.get('id') == config.get('parent_source_id')]
    if (len(parent_sources) != 1
            or parent_sources[0].get('filename')
            != config.get('parent_source_filename')
            or parent_sources[0].get('sha256')
            != config.get('parent_source_sha256')):
        raise CargoSourceError(
            'Main source manifest has a different pydantic-core source.')
    blockers = [
        item for item in main.get('release_blockers', [])
        if isinstance(item, dict)
        and item.get('id') == 'pydantic-cargo-vendor-bundle-not-attached']
    if len(blockers) != 1:
        raise CargoSourceError(
            'Main source manifest lacks the Cargo attachment blocker.')
    blocker = blockers[0]
    original = str(blocker.get('description', ''))
    if not original:
        raise CargoSourceError('Cargo attachment blocker has no description.')
    digest = sha256_file(cargo_output / OUTPUT_MANIFEST)
    blocker.update({
        'resolved': True,
        'description': (
            original.split(' Attached and verified ', 1)[0]
            + ' Attached and verified '
            f'{len(cargo_manifest["packages"])} crate archives; '
            f'nested manifest SHA-256 {digest}.'),
    })
    _atomic_json(main_manifest_path, main)


def verify_main_attachment(
        config_path: Path, main_source_bundle: Path,
        cargo_output: Path, cargo_manifest: dict) -> None:
    main_source_bundle = main_source_bundle.resolve()
    cargo_output = cargo_output.resolve()
    if cargo_output.parent != main_source_bundle:
        raise CargoSourceError(
            'Cargo source output must be directly inside the main source bundle.')
    try:
        main = json.loads(
            (main_source_bundle / OUTPUT_MANIFEST).read_text(encoding='utf-8'))
        config = json.loads(config_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CargoSourceError('Main source manifest is invalid.') from exc
    supplemental = main.get('supplemental_source_sets')
    matching = [
        item for item in supplemental or []
        if isinstance(item, dict) and item.get('id') == config.get('id')]
    parent_sources = [
        item for item in main.get('sources', [])
        if isinstance(item, dict)
        and item.get('id') == config.get('parent_source_id')]
    blockers = [
        item for item in main.get('release_blockers', [])
        if isinstance(item, dict)
        and item.get('id') == 'pydantic-cargo-vendor-bundle-not-attached']
    digest = sha256_file(cargo_output / OUTPUT_MANIFEST)
    bundled_config = main_source_bundle / config_path.name
    material_count = sum(
        len(package.get('license_materials', []))
        for package in cargo_manifest.get('packages', []))
    if (not bundled_config.is_file()
            or _is_link_or_reparse_point(bundled_config)
            or sha256_file(bundled_config) != sha256_file(config_path)
            or len(matching) != 1
            or matching[0].get('parent_source_id')
            != config.get('parent_source_id')
            or matching[0].get('manifest') != config_path.name
            or matching[0].get('source_archive_count')
            != len(cargo_manifest.get('packages', []))
            or matching[0].get('extracted_license_material_count')
            != material_count
            or len(parent_sources) != 1
            or parent_sources[0].get('filename')
            != config.get('parent_source_filename')
            or parent_sources[0].get('sha256')
            != config.get('parent_source_sha256')
            or len(blockers) != 1 or not blockers[0].get('resolved', False)
            or f'nested manifest SHA-256 {digest}.'
            not in str(blockers[0].get('description', ''))
            or cargo_manifest.get('id') != config.get('id')
            or cargo_manifest.get('release_blockers')):
        raise CargoSourceError(
            'Main source manifest does not record the verified Cargo bundle.')


def load_config(path: Path, cargo_lock: Path) -> dict:
    if not path.is_file() or _is_link_or_reparse_point(path):
        raise CargoSourceError(f'Cargo source config is unsafe: {path}')
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CargoSourceError(f'Cargo source config is invalid: {path}') from exc
    if (not isinstance(value, dict) or value.get('schema_version') != 1
            or not isinstance(value.get('id'), str)
            or not isinstance(value.get('parent_source_id'), str)
            or not isinstance(value.get('parent_version'), str)
            or not isinstance(value.get('parent_source_filename'), str)
            or not isinstance(value.get('parent_source_sha256'), str)
            or not HEX_SHA256.fullmatch(value['parent_source_sha256'])
            or not isinstance(
                value.get('extracted_license_material_count'), int)
            or value['extracted_license_material_count'] < 0
            or value.get('cargo_lock_sha256') != sha256_file(cargo_lock)):
        raise CargoSourceError(
            'Cargo source config does not match the selected Cargo.lock.')
    if (_portable_leaf(
            value['parent_source_filename'], 'parent source filename')
            != value['parent_source_filename']):
        raise CargoSourceError(
            'Cargo source config has an unsafe parent source filename.')
    expected = cargo_lock_packages(cargo_lock)
    if value.get('packages') != list(expected):
        raise CargoSourceError(
            'Cargo source config package list does not match Cargo.lock.')
    package_keys = {
        (item['name'], item['version']) for item in expected}
    supplemental = value.get('supplemental_license_files', [])
    if not isinstance(supplemental, list):
        raise CargoSourceError('Supplemental Cargo license list is invalid.')
    seen_outputs: set[str] = set()
    seen_filenames: set[str] = set()
    for item in supplemental:
        if (not isinstance(item, dict)
                or (item.get('package_name'), item.get('package_version'))
                not in package_keys
                or not isinstance(item.get('filename'), str)
                or Path(item['filename']).name != item['filename']
                or not isinstance(item.get('url'), str)
                or not item['url'].startswith('https://')
                or not isinstance(item.get('sha256'), str)
                or not HEX_SHA256.fullmatch(item['sha256'])):
            raise CargoSourceError(
                'Supplemental Cargo license entry is invalid.')
        if (_portable_leaf(
                item['filename'], 'supplemental license filename')
                != item['filename']):
            raise CargoSourceError(
                'Supplemental Cargo license filename is unsafe.')
        key = (
            f'{item["package_name"]}-{item["package_version"]}/'
            f'{item["filename"]}').casefold()
        if key in seen_outputs:
            raise CargoSourceError(
                'Supplemental Cargo license output is duplicated.')
        seen_outputs.add(key)
        folded_filename = item['filename'].casefold()
        if folded_filename in seen_filenames:
            raise CargoSourceError(
                'Supplemental Cargo license filename is duplicated.')
        seen_filenames.add(folded_filename)
    return value


def _verified_copy(source: Path, destination: Path, digest: str) -> bool:
    if _is_link_or_reparse_point(source):
        raise CargoSourceError(f'Invalid cached crate source: {source}')
    if not source.exists():
        return False
    if (not source.is_file()
            or sha256_file(source) != digest):
        raise CargoSourceError(f'Invalid cached crate source: {source}')
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    return True


def _store_verified_cache_file(
        source: Path, destination: Path, digest: str) -> None:
    """Populate an absent cache entry without following an attacker link."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, 'O_BINARY', 0)
    flags |= getattr(os, 'O_NOFOLLOW', 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(destination, flags, 0o644)
    except FileExistsError:
        if (_is_link_or_reparse_point(destination)
                or not destination.is_file()
                or sha256_file(destination) != digest):
            raise CargoSourceError(
                f'Unsafe existing cache entry: {destination}')
        return
    except OSError as exc:
        raise CargoSourceError(
            f'Could not create cache entry: {destination}') from exc
    try:
        with (source.open('rb') as input_stream,
              os.fdopen(descriptor, 'wb') as output_stream):
            descriptor = None
            shutil.copyfileobj(input_stream, output_stream, CHUNK_SIZE)
        if sha256_file(destination) != digest:
            raise CargoSourceError(
                f'New cache entry failed verification: {destination}')
    except Exception:
        if descriptor is not None:
            os.close(descriptor)
        destination.unlink(missing_ok=True)
        raise


def _download(package: dict, destination: Path, timeout: float) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{destination.name}.', suffix='.download',
        dir=destination.parent)
    temporary = Path(temporary_name)
    try:
        with (os.fdopen(descriptor, 'wb') as output,
              urllib.request.urlopen(
                  urllib.request.Request(
                      package['url'], headers={
                          'User-Agent': 'EasySort-source-audit/1',
                      }), timeout=timeout) as response):
            shutil.copyfileobj(response, output, CHUNK_SIZE)
        if sha256_file(temporary) != package['sha256']:
            raise CargoSourceError(
                f'Downloaded crate hash mismatch: {package["filename"]}')
        os.replace(temporary, destination)
    except (OSError, urllib.error.URLError) as exc:
        raise CargoSourceError(
            f'Could not download crate source: {package["url"]}') from exc
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
        temporary.unlink(missing_ok=True)


def _safe_archive_members(
        archive: tarfile.TarFile, package: dict) -> dict[str, tarfile.TarInfo]:
    expected_root = f'{package["name"]}-{package["version"]}'
    result: dict[str, tarfile.TarInfo] = {}
    for member in archive.getmembers():
        windows_path = PureWindowsPath(member.name)
        path = PurePosixPath(member.name)
        if ('\\' in member.name or windows_path.is_absolute()
                or bool(windows_path.drive) or bool(windows_path.root)
                or path.is_absolute() or len(path.parts) < 1
                or path.parts[0] != expected_root
                or any(part in ('', '.', '..') for part in path.parts)):
            raise CargoSourceError(
                f'Unsafe crate archive member: {member.name!r}')
        if not (member.isfile() or member.isdir()):
            raise CargoSourceError(
                f'Unsupported crate archive member: {member.name!r}')
        relative = PurePosixPath(*path.parts[1:]).as_posix()
        if not relative or member.isdir():
            continue
        if relative in result:
            raise CargoSourceError(
                f'Duplicate crate archive member: {member.name!r}')
        result[relative] = member
    if 'Cargo.toml' not in result:
        raise CargoSourceError(
            f'Crate archive lacks Cargo.toml: {package["filename"]}')
    return result


def _safe_license_file(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise CargoSourceError('Crate license-file metadata is invalid.')
    path = _portable_relative_path(value, 'crate license-file')
    return path.as_posix()


def _verify_exact_output_tree(output: Path, expected_files: set[str]) -> None:
    """Reject undeclared files, directories, links, and reparse points."""
    expected_paths: set[PurePosixPath] = set()
    expected_directories: set[PurePosixPath] = set()
    for value in expected_files:
        path = PurePosixPath(value)
        if (path.is_absolute() or not path.parts
                or any(part in ('', '.', '..') for part in path.parts)):
            raise CargoSourceError(
                f'Expected Cargo output path is unsafe: {value!r}')
        expected_paths.add(path)
        expected_directories.update(
            parent for parent in path.parents
            if parent != PurePosixPath('.'))

    actual_files: set[PurePosixPath] = set()

    def walk(directory: Path, relative: PurePosixPath | None = None) -> None:
        try:
            entries = list(os.scandir(directory))
        except OSError as exc:
            raise CargoSourceError(
                f'Could not inspect Cargo source output: {directory}') from exc
        for entry in entries:
            child = Path(entry.path)
            child_relative = (
                PurePosixPath(entry.name) if relative is None
                else relative / entry.name)
            if _is_link_or_reparse_point(child):
                raise CargoSourceError(
                    f'Cargo source output contains an unsafe link: '
                    f'{child_relative.as_posix()}')
            try:
                if entry.is_dir(follow_symlinks=False):
                    if child_relative not in expected_directories:
                        raise CargoSourceError(
                            'Cargo source output has an unexpected directory: '
                            f'{child_relative.as_posix()}')
                    walk(child, child_relative)
                elif entry.is_file(follow_symlinks=False):
                    actual_files.add(child_relative)
                else:
                    raise CargoSourceError(
                        'Cargo source output contains a special file: '
                        f'{child_relative.as_posix()}')
            except OSError as exc:
                raise CargoSourceError(
                    f'Could not inspect Cargo source output: {child}') from exc

    walk(output)
    if actual_files != expected_paths:
        unexpected = sorted(
            path.as_posix() for path in actual_files - expected_paths)
        missing = sorted(
            path.as_posix() for path in expected_paths - actual_files)
        details = []
        if unexpected:
            details.append('unexpected: ' + ', '.join(unexpected))
        if missing:
            details.append('missing: ' + ', '.join(missing))
        raise CargoSourceError(
            'Cargo source output file inventory changed ('
            + '; '.join(details) + ').')


def inspect_and_extract(
        archive_path: Path, package: dict, license_root: Path, *,
        extract: bool) -> dict:
    if (not archive_path.is_file()
            or _is_link_or_reparse_point(archive_path)
            or sha256_file(archive_path) != package['sha256']):
        raise CargoSourceError(
            f'Crate source is missing or changed: {package["filename"]}')
    try:
        with tarfile.open(archive_path, mode='r:gz') as archive:
            members = _safe_archive_members(archive, package)
            cargo_file = archive.extractfile(members['Cargo.toml'])
            if cargo_file is None:
                raise CargoSourceError('Could not read crate Cargo.toml.')
            metadata = tomllib.loads(cargo_file.read().decode('utf-8'))
            package_metadata = metadata.get('package')
            if not isinstance(package_metadata, dict):
                raise CargoSourceError('Crate Cargo.toml lacks [package].')
            if (package_metadata.get('name') != package['name']
                    or str(package_metadata.get('version'))
                    != package['version']):
                raise CargoSourceError(
                    f'Crate metadata mismatch: {package["filename"]}')
            expression = package_metadata.get('license')
            if expression is not None and not isinstance(expression, str):
                raise CargoSourceError('Crate license expression is invalid.')
            license_file = _safe_license_file(
                package_metadata.get('license-file'))
            selected = {
                relative for relative in members
                if LICENSE_NAME.fullmatch(PurePosixPath(relative).name)
            }
            if license_file is not None:
                if license_file not in members:
                    raise CargoSourceError(
                        f'Crate license-file is absent: '
                        f'{package["filename"]} / {license_file}')
                selected.add(license_file)
            materials: list[dict] = []
            component = f'{package["name"]}-{package["version"]}'
            component_root = license_root / component
            for relative in sorted(selected):
                source = archive.extractfile(members[relative])
                if source is None:
                    raise CargoSourceError(
                        f'Could not read crate license material: {relative}')
                data = source.read()
                destination = _output_destination(
                    component_root, relative, 'crate license output')
                if extract:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(data)
                materials.append({
                    'path': destination.relative_to(
                        license_root.parent).as_posix(),
                    'source_member': relative,
                    'sha256': hashlib.sha256(data).hexdigest(),
                })
    except (OSError, UnicodeError, tarfile.TarError,
            tomllib.TOMLDecodeError) as exc:
        raise CargoSourceError(
            f'Could not inspect crate source: {package["filename"]}') from exc
    return {
        **package,
        'size': archive_path.stat().st_size,
        'license': expression,
        'license_file': license_file,
        'license_materials': materials,
        'license_materials_complete': bool(materials),
    }


def render_notice(config: dict, packages: list[dict]) -> str:
    lines = [
        '# Rust crate notices for pydantic-core',
        '',
        'These exact crates form the reviewed locked registry graph for '
        f'pydantic-core {config["parent_version"]}. Cargo may select only a '
        'target-specific subset for a particular wheel. The complete '
        '`.crate` source archives and any license/notice files shipped inside '
        'them are retained with this document.',
        '',
    ]
    for package in packages:
        expression = package.get('license') or '(license-file only)'
        lines.extend([
            f'## {package["name"]} {package["version"]}',
            '',
            f'- License metadata: `{expression}`',
            f'- Source: <{package["url"]}>',
            f'- SHA-256: `{package["sha256"]}`',
        ])
        for material in package['license_materials']:
            lines.append(f'- License material: `{material["path"]}`')
        if not package['license_materials']:
            lines.append(
                '- Packaged license file: none; inspect the preserved source '
                'archive and license metadata before public release.')
        lines.append('')
    return '\n'.join(lines).rstrip() + '\n'


def apply_supplemental_materials(
        config: dict, packages: list[dict], supplemental_root: Path,
        license_root: Path, *, extract: bool) -> None:
    by_key = {
        (item['name'], item['version']): item for item in packages}
    for item in config.get('supplemental_license_files', []):
        package = by_key[(item['package_name'], item['package_version'])]
        source = supplemental_root / item['filename']
        if (not source.is_file() or _is_link_or_reparse_point(source)
                or sha256_file(source) != item['sha256']):
            raise CargoSourceError(
                f'Supplemental license file is missing or changed: '
                f'{item["filename"]}')
        component = f'{package["name"]}-{package["version"]}'
        destination = _output_destination(
            license_root / component, item['filename'],
            'supplemental license output')
        if extract:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        package['license_materials'].append({
            'path': destination.relative_to(
                license_root.parent).as_posix(),
            'source_url': item['url'],
            'sha256': item['sha256'],
        })
        package['license_materials'] = sorted(
            package['license_materials'], key=lambda value: value['path'])
        package['license_materials_complete'] = True


def prepare(
        config_path: Path, cargo_lock: Path, output: Path, *,
        cache: Path | None = None, timeout: float = 120.0,
        allow_missing_license_files: bool = False) -> dict:
    config = load_config(config_path, cargo_lock)
    requested_output = output.absolute()
    if requested_output.exists() or requested_output.is_symlink():
        raise CargoSourceError(
            f'Cargo source output must not already exist: {requested_output}')
    output = requested_output
    archive_root = output / ARCHIVE_DIR
    license_root = output / LICENSE_DIR
    supplemental_root = output / 'supplemental-license-files'
    cache_root = cache.absolute() if cache is not None else None
    if (cache_root is not None
            and (_is_link_or_reparse_point(cache_root)
                 or (cache_root.exists() and not cache_root.is_dir()))):
        raise CargoSourceError(f'Cargo source cache is unsafe: {cache_root}')
    archive_root.mkdir(parents=True)
    license_root.mkdir()
    if config.get('supplemental_license_files'):
        supplemental_root.mkdir()
    if cache_root is not None:
        cache_root.mkdir(parents=True, exist_ok=True)
    generated: list[dict] = []
    try:
        for package in config['packages']:
            archive = archive_root / package['filename']
            copied = False
            if cache_root is not None:
                copied = _verified_copy(
                    cache_root / package['filename'], archive,
                    package['sha256'])
            if not copied:
                _download(package, archive, timeout)
                if cache_root is not None:
                    destination = cache_root / package['filename']
                    _store_verified_cache_file(
                        archive, destination, package['sha256'])
            generated.append(inspect_and_extract(
                archive, package, license_root, extract=True))
        for item in config.get('supplemental_license_files', []):
            destination = supplemental_root / item['filename']
            copied = False
            if cache_root is not None:
                copied = _verified_copy(
                    cache_root / ('license-' + item['filename']),
                    destination, item['sha256'])
            if not copied:
                _download(item, destination, timeout)
                if cache_root is not None:
                    cached = cache_root / ('license-' + item['filename'])
                    _store_verified_cache_file(
                        destination, cached, item['sha256'])
        apply_supplemental_materials(
            config, generated, supplemental_root, license_root,
            extract=True)
        material_count = sum(
            len(item['license_materials']) for item in generated)
        if material_count != config['extracted_license_material_count']:
            raise CargoSourceError(
                'Extracted Cargo license material count changed: '
                f'expected {config["extracted_license_material_count"]}, '
                f'got {material_count}.')
        missing = [
            f'{item["name"]} {item["version"]}' for item in generated
            if not item['license_materials_complete']]
        if missing and not allow_missing_license_files:
            raise CargoSourceError(
                'Crates without packaged license files: ' + ', '.join(missing))
        notice = render_notice(config, generated)
        (output / NOTICE_NAME).write_text(
            notice, encoding='utf-8', newline='\n')
        result = {
            **config,
            'packages': generated,
            'release_blockers': ([{
                'id': 'rust-crates-without-packaged-license-files',
                'resolved': False,
                'packages': missing,
            }] if missing else []),
            'notice_sha256': hashlib.sha256(
                notice.encode('utf-8')).hexdigest(),
        }
        _atomic_json(output / OUTPUT_MANIFEST, result)
        return result
    except Exception:
        shutil.rmtree(output, ignore_errors=True)
        raise


def verify_output(
        config_path: Path, cargo_lock: Path, output: Path, *,
        allow_missing_license_files: bool = False) -> dict:
    config = load_config(config_path, cargo_lock)
    if not output.is_dir() or _is_link_or_reparse_point(output):
        raise CargoSourceError(f'Cargo source output is unsafe: {output}')
    try:
        recorded = json.loads(
            (output / OUTPUT_MANIFEST).read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CargoSourceError('Generated Cargo source manifest is invalid.') from exc
    generated: list[dict] = []
    for package in config['packages']:
        generated.append(inspect_and_extract(
            output / ARCHIVE_DIR / package['filename'], package,
            output / LICENSE_DIR, extract=False))
    apply_supplemental_materials(
        config, generated, output / 'supplemental-license-files',
        output / LICENSE_DIR, extract=False)
    material_count = sum(
        len(item['license_materials']) for item in generated)
    if material_count != config['extracted_license_material_count']:
        raise CargoSourceError(
            'Extracted Cargo license material count changed: '
            f'expected {config["extracted_license_material_count"]}, '
            f'got {material_count}.')
    missing = [
        f'{item["name"]} {item["version"]}' for item in generated
        if not item['license_materials_complete']]
    if missing and not allow_missing_license_files:
        raise CargoSourceError(
            'Crates without packaged license files: ' + ', '.join(missing))
    for package in generated:
        for material in package['license_materials']:
            path = output.joinpath(*PurePosixPath(material['path']).parts)
            if (not path.is_file() or _is_link_or_reparse_point(path)
                    or sha256_file(path) != material['sha256']):
                raise CargoSourceError(
                    f'Cargo license material is missing or changed: {path}')
    notice = render_notice(config, generated)
    notice_path = output / NOTICE_NAME
    if (not notice_path.is_file() or _is_link_or_reparse_point(notice_path)
            or notice_path.read_text(encoding='utf-8') != notice):
        raise CargoSourceError('Cargo third-party notice is missing or changed.')
    expected = {
        **config,
        'packages': generated,
        'release_blockers': ([{
            'id': 'rust-crates-without-packaged-license-files',
            'resolved': False,
            'packages': missing,
        }] if missing else []),
        'notice_sha256': hashlib.sha256(
            notice.encode('utf-8')).hexdigest(),
    }
    if recorded != expected:
        raise CargoSourceError(
            'Generated Cargo source manifest does not match its files.')
    expected_files = {OUTPUT_MANIFEST, NOTICE_NAME}
    expected_files.update(
        f'{ARCHIVE_DIR}/{package["filename"]}'
        for package in config['packages'])
    expected_files.update(
        material['path']
        for package in generated
        for material in package['license_materials'])
    expected_files.update(
        f'supplemental-license-files/{item["filename"]}'
        for item in config.get('supplemental_license_files', []))
    _verify_exact_output_tree(output, expected_files)
    return expected


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Prepare exact Rust crate sources for pydantic-core')
    subparsers = parser.add_subparsers(dest='command', required=True)
    generate = subparsers.add_parser('generate-config')
    generate.add_argument('--cargo-lock', type=Path, required=True)
    generate.add_argument('--parent-source-id', required=True)
    generate.add_argument('--parent-version', required=True)
    generate.add_argument('--parent-source-archive', type=Path, required=True)
    generate.add_argument(
        '--extracted-license-material-count', type=int, required=True)
    generate.add_argument('--output', type=Path, required=True)
    prepare_parser = subparsers.add_parser('prepare')
    verify_parser = subparsers.add_parser('verify')
    for action in (prepare_parser, verify_parser):
        action.add_argument('--config', type=Path, default=DEFAULT_CONFIG)
        source = action.add_mutually_exclusive_group(required=True)
        source.add_argument('--cargo-lock', type=Path)
        source.add_argument('--parent-source-archive', type=Path)
        source.add_argument('--main-source-bundle', type=Path)
        action.add_argument('--output', type=Path, required=True)
        action.add_argument(
            '--allow-missing-license-files', action='store_true')
    prepare_parser.add_argument('--cache', type=Path)
    prepare_parser.add_argument('--timeout', type=float, default=120.0)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'generate-config':
            value = render_config(
                args.cargo_lock,
                parent_source_id=args.parent_source_id,
                parent_version=args.parent_version,
                parent_source_archive=args.parent_source_archive,
                extracted_license_material_count=
                args.extracted_license_material_count)
            # Keep separately reviewed license supplements when regenerating
            # the Cargo.lock-derived package list for the same source version.
            if args.output.is_file():
                try:
                    previous = json.loads(
                        args.output.read_text(encoding='utf-8'))
                except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                    raise CargoSourceError(
                        f'Existing Cargo source config is invalid: '
                        f'{args.output}') from exc
                for field in ('supplemental_license_files',):
                    if field in previous:
                        value[field] = previous[field]
            _atomic_json(args.output, value)
            load_config(args.output, args.cargo_lock)
            print(
                f'Wrote {len(value["packages"])} Cargo packages to '
                f'{args.output}.')
        elif args.command == 'prepare':
            parent_archive = args.parent_source_archive
            if args.main_source_bundle is not None:
                parent_archive = parent_archive_from_main_bundle(
                    args.config, args.main_source_bundle)
            with cargo_lock_input(
                    args.config, args.cargo_lock,
                    parent_archive) as cargo_lock:
                value = prepare(
                    args.config, cargo_lock, args.output,
                    cache=args.cache, timeout=args.timeout,
                    allow_missing_license_files=
                    args.allow_missing_license_files)
            if args.main_source_bundle is not None:
                attach_to_main_bundle(
                    args.config, args.main_source_bundle,
                    args.output, value)
            print(
                f'Prepared {len(value["packages"])} exact Rust crate sources '
                f'in {args.output}.')
        else:
            parent_archive = args.parent_source_archive
            if args.main_source_bundle is not None:
                parent_archive = parent_archive_from_main_bundle(
                    args.config, args.main_source_bundle)
            with cargo_lock_input(
                    args.config, args.cargo_lock,
                    parent_archive) as cargo_lock:
                value = verify_output(
                    args.config, cargo_lock, args.output,
                    allow_missing_license_files=
                    args.allow_missing_license_files)
            if args.main_source_bundle is not None:
                verify_main_attachment(
                    args.config, args.main_source_bundle,
                    args.output, value)
            print(
                f'Verified {len(value["packages"])} exact Rust crate sources '
                f'in {args.output}.')
    except CargoSourceError as exc:
        print(f'Cargo source preparation failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
