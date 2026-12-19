#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Download and verify the exact third-party source materials for a release.

The committed manifest contains immutable URLs and reviewed SHA-256 values.
Official release jobs must run without ``--allow-release-blockers`` so an
unresolved audit item cannot silently produce a publishable package.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = PROJECT_ROOT / 'release' / 'third_party_sources.json'
DEFAULT_LOCK = PROJECT_ROOT / 'requirements-windows.lock'
STANDARD_BUILD_PROFILE = 'standard'
STORE_BUILD_PROFILE = 'store-no-heif'
BUILD_PROFILES = (STANDARD_BUILD_PROFILE, STORE_BUILD_PROFILE)
STORE_EXCLUDED_TARGET_PACKAGES = frozenset({'pillow-heif'})
ARCHIVE_DIR = 'archives'
LICENSE_DIR = 'licenses'
OUTPUT_MANIFEST = 'manifest.json'
CHUNK_SIZE = 1024 * 1024
LOCK_ENTRY = re.compile(
    r'^(?P<name>[A-Za-z0-9_.-]+)==(?P<version>[^\s]+) '
    r'--hash=sha256:(?P<digest>[0-9a-f]{64})$')
GIT_OBJECT = re.compile(r'^[0-9a-f]{40}$')


class SourceMaterialError(RuntimeError):
    """A source archive, license material, or release gate is invalid."""


def _is_link_or_reparse_point(path: Path) -> bool:
    """Return whether *path* can redirect file operations elsewhere.

    Windows directory junctions are not reported by ``is_symlink()``.  Check
    both the Python 3.12 junction API and the underlying reparse-point bit so
    managed release directories cannot escape their reviewed roots.
    """
    if path.is_symlink():
        return True
    is_junction = getattr(path, 'is_junction', None)
    if callable(is_junction) and is_junction():
        return True
    try:
        attributes = getattr(path.lstat(), 'st_file_attributes', 0)
    except FileNotFoundError:
        return False
    reparse_flag = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)
    return bool(attributes & reparse_flag)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_leaf(value: str, label: str) -> str:
    path = PurePosixPath(value)
    if (not value or path.is_absolute() or len(path.parts) != 1
            or path.parts[0] in ('.', '..') or '\\' in value):
        raise SourceMaterialError(f'Unsafe {label}: {value!r}')
    return value


def _safe_relative(value: str, label: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if (not value or path.is_absolute()
            or any(part in ('', '.', '..') for part in path.parts)
            or '\\' in value):
        raise SourceMaterialError(f'Unsafe {label}: {value!r}')
    return path


def load_manifest(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        raise SourceMaterialError(f'Cannot read source manifest: {path}') from exc
    if data.get('schema_version') != 1:
        raise SourceMaterialError('Unsupported third-party source schema.')
    sources = data.get('sources')
    blockers = data.get('release_blockers')
    if not isinstance(sources, list) or not sources:
        raise SourceMaterialError('Source manifest has no source entries.')
    if not isinstance(blockers, list):
        raise SourceMaterialError('Source manifest has no release_blockers list.')

    for key, value in data.get('target', {}).items():
        if not key.endswith('_wheel'):
            continue
        if not isinstance(value, dict):
            raise SourceMaterialError(f'Invalid target wheel: {key}')
        if not str(value.get('package', '')).strip():
            raise SourceMaterialError(f'Target wheel lacks package name: {key}')
        if not str(value.get('version', '')).strip():
            raise SourceMaterialError(f'Target wheel lacks version: {key}')
        _safe_leaf(str(value.get('filename', '')), 'target wheel filename')
        digest = str(value.get('sha256', ''))
        if len(digest) != 64 or any(char not in '0123456789abcdef' for char in digest):
            raise SourceMaterialError(f'Invalid target wheel SHA-256: {key}')

    ids: set[str] = set()
    filenames: set[str] = set()
    for entry in sources:
        if not isinstance(entry, dict):
            raise SourceMaterialError('Invalid source entry.')
        source_id = _safe_leaf(str(entry.get('id', '')), 'source id')
        filename = _safe_leaf(str(entry.get('filename', '')), 'archive filename')
        if source_id in ids or filename.casefold() in filenames:
            raise SourceMaterialError(f'Duplicate source id or filename: {source_id}')
        ids.add(source_id)
        filenames.add(filename.casefold())
        digest = str(entry.get('sha256', ''))
        if len(digest) != 64 or any(char not in '0123456789abcdef' for char in digest):
            raise SourceMaterialError(f'Invalid SHA-256 for {source_id}.')
        size = entry.get('size')
        if (size is not None
                and (not isinstance(size, int) or isinstance(size, bool)
                     or size <= 0)):
            raise SourceMaterialError(
                f'Invalid optional archive size for {source_id}.')
        urls = entry.get('urls')
        if not isinstance(urls, list) or not urls:
            raise SourceMaterialError(f'No source URL for {source_id}.')
        if any(not isinstance(url, str) or not url.startswith('https://')
               for url in urls):
            raise SourceMaterialError(f'Only HTTPS source URLs are allowed: {source_id}')
        if any('/+archive/' in url for url in urls):
            raise SourceMaterialError(
                f'Byte-unstable Gitiles archives are not allowed for '
                f'{source_id}; use a hash/size-pinned immutable release '
                'artifact or declare an exact Git source instead.')
        materials = entry.get('materials', [])
        if not isinstance(materials, list):
            raise SourceMaterialError(f'Invalid materials list for {source_id}.')
        material_outputs: set[str] = set()
        for material in materials:
            if not isinstance(material, dict):
                raise SourceMaterialError(f'Invalid material for {source_id}.')
            _safe_relative(str(material.get('member', '')), 'archive member')
            output = _safe_relative(str(material.get('output', '')), 'material output')
            folded = output.as_posix().casefold()
            if folded in material_outputs:
                raise SourceMaterialError(
                    f'Duplicate material output for {source_id}: {output}')
            material_outputs.add(folded)

    # Supplemental sets may name either a regular source or a Git source as
    # their parent. Git sources are fully validated below, but their IDs must
    # be visible while validating this earlier manifest section.
    declared_git_ids = {
        item.get('id') for item in data.get('git_sources', [])
        if isinstance(item, dict) and isinstance(item.get('id'), str)
    }
    supplemental_ids: set[str] = set()
    supplemental = data.get('supplemental_source_sets', [])
    if not isinstance(supplemental, list):
        raise SourceMaterialError('Invalid supplemental source set list.')
    for entry in supplemental:
        if not isinstance(entry, dict):
            raise SourceMaterialError('Invalid supplemental source set.')
        source_id = _safe_leaf(
            str(entry.get('id', '')), 'supplemental source id')
        parent_id = _safe_leaf(
            str(entry.get('parent_source_id', '')),
            'supplemental parent source id')
        manifest_name = _safe_leaf(
            str(entry.get('manifest', '')),
            'supplemental source manifest')
        if (source_id in ids or source_id in declared_git_ids
                or source_id in supplemental_ids):
            raise SourceMaterialError(
                f'Duplicate supplemental source id: {source_id}')
        if parent_id not in ids and parent_id not in declared_git_ids:
            raise SourceMaterialError(
                f'Unknown supplemental parent source: {parent_id}')
        config_path = path.parent / manifest_name
        if (not config_path.is_file()
                or _is_link_or_reparse_point(config_path)):
            raise SourceMaterialError(
                f'Supplemental source manifest is missing: {manifest_name}')
        try:
            config = json.loads(config_path.read_text(encoding='utf-8'))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise SourceMaterialError(
                f'Supplemental source manifest is invalid: '
                f'{manifest_name}') from exc
        if not isinstance(config, dict):
            raise SourceMaterialError(
                f'Supplemental source manifest must be an object: '
                f'{manifest_name}')
        common_matches = (
            config.get('schema_version') == 1
            and config.get('id') == source_id
            and config.get('parent_source_id') == parent_id)
        packages = config.get('packages')
        if isinstance(packages, list):
            kind_matches = (
                bool(packages)
                and entry.get('source_archive_count') == len(packages)
                and isinstance(
                    entry.get('extracted_license_material_count'), int)
                and entry['extracted_license_material_count'] > 0
                and entry['extracted_license_material_count']
                == config.get('extracted_license_material_count'))
        else:
            counts = config.get('material_counts')
            auxiliary_count = config.get('observed_auxiliary_material_count')
            binary_count = None
            if (isinstance(counts, dict)
                    and isinstance(auxiliary_count, int)
                    and not isinstance(auxiliary_count, bool)):
                cipd_count = counts.get('cipd')
                gcs_count = counts.get('gcs')
                if (isinstance(cipd_count, int)
                        and not isinstance(cipd_count, bool)
                        and isinstance(gcs_count, int)
                        and not isinstance(gcs_count, bool)):
                    binary_count = cipd_count + gcs_count + auxiliary_count
            attachment = entry.get('attachment')
            audit_name = entry.get('binary_material_audit')
            try:
                safe_attachment = _safe_leaf(
                    str(attachment), 'supplemental attachment directory')
                safe_audit_name = _safe_leaf(
                    str(audit_name), 'supplemental binary-material audit')
            except SourceMaterialError:
                safe_attachment = None
                safe_audit_name = None
            kind_matches = (
                config.get('complete') is False
                and isinstance(config.get('dependencies'), list)
                and isinstance(counts, dict)
                and safe_attachment == attachment
                and safe_audit_name == audit_name
                and entry.get('git_archive_count') == counts.get('git')
                and entry.get('binary_material_archive_count')
                == binary_count)
            kind_matches = bool(kind_matches) and (
                entry.get('deps_evidence_count')
                == 1 + len(config.get('recursive_deps', [])))
            if kind_matches:
                audit_path = path.parent / str(audit_name)
                try:
                    audit = json.loads(audit_path.read_text(encoding='utf-8'))
                except (OSError, UnicodeError, json.JSONDecodeError):
                    kind_matches = False
                else:
                    kind_matches = (
                        isinstance(audit, dict)
                        and audit.get('schema_version') == 1
                        and audit.get('pdfium_source_id') == parent_id
                        and audit.get('material_count')
                        == entry.get('binary_material_archive_count')
                        and audit.get('complete') is False
                        and audit.get('source_mapping_complete') is False
                        and audit.get('license_mapping_complete') is False)
        if not common_matches or not kind_matches:
            raise SourceMaterialError(
                f'Supplemental source manifest does not match: {source_id}')
        supplemental_ids.add(source_id)

    git_sources = data.get('git_sources', [])
    if not isinstance(git_sources, list):
        raise SourceMaterialError('Invalid git_sources list.')
    for entry in git_sources:
        if not isinstance(entry, dict):
            raise SourceMaterialError('Invalid Git source entry.')
        source_id = _safe_leaf(str(entry.get('id', '')), 'source id')
        filename = _safe_leaf(str(entry.get('filename', '')), 'archive filename')
        if (source_id in ids or source_id in supplemental_ids
                or filename.casefold() in filenames):
            raise SourceMaterialError(f'Duplicate source id or filename: {source_id}')
        ids.add(source_id)
        filenames.add(filename.casefold())
        digest = str(entry.get('sha256', ''))
        if len(digest) != 64 or any(
                char not in '0123456789abcdef' for char in digest):
            raise SourceMaterialError(f'Invalid SHA-256 for {source_id}.')
        size = entry.get('size')
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise SourceMaterialError(f'Invalid archive size for {source_id}.')
        repository = entry.get('repository')
        if not isinstance(repository, str) or not repository.startswith('https://'):
            raise SourceMaterialError(
                f'Only HTTPS Git repositories are allowed: {source_id}')
        for field in ('commit', 'tree'):
            if not isinstance(entry.get(field), str) or not GIT_OBJECT.fullmatch(
                    entry[field]):
                raise SourceMaterialError(
                    f'Invalid Git {field} for {source_id}.')
        prefix = entry.get('archive_prefix')
        if (not isinstance(prefix, str) or not prefix.endswith('/')
                or '/' in prefix[:-1] or '\\' in prefix):
            raise SourceMaterialError(
                f'Invalid archive prefix for {source_id}.')
        _safe_leaf(prefix[:-1], 'archive prefix')
        materials = entry.get('materials', [])
        if not isinstance(materials, list):
            raise SourceMaterialError(f'Invalid materials list for {source_id}.')
        material_outputs: set[str] = set()
        for material in materials:
            if not isinstance(material, dict):
                raise SourceMaterialError(f'Invalid material for {source_id}.')
            member = _safe_relative(
                str(material.get('member', '')), 'archive member')
            if not member.as_posix().startswith(prefix):
                raise SourceMaterialError(
                    f'Git material is outside archive prefix for {source_id}.')
            output = _safe_relative(
                str(material.get('output', '')), 'material output')
            folded = output.as_posix().casefold()
            if folded in material_outputs:
                raise SourceMaterialError(
                    f'Duplicate material output for {source_id}: {output}')
            material_outputs.add(folded)

    target_packages = {
        _canonical_name(wheel['package'])
        for key, wheel in data.get('target', {}).items()
        if key.endswith('_wheel')
    }
    package_source_map = data.get('package_source_map', {})
    if not isinstance(package_source_map, dict):
        raise SourceMaterialError('Invalid package_source_map.')
    if set(package_source_map) != target_packages:
        missing = sorted(target_packages - set(package_source_map))
        extra = sorted(set(package_source_map) - target_packages)
        raise SourceMaterialError(
            f'Package/source mapping does not match reviewed wheels: '
            f'missing={missing}, extra={extra}')
    available_source_ids = ids | supplemental_ids
    for package, mapped_ids in package_source_map.items():
        if _canonical_name(package) != package or not isinstance(
                mapped_ids, list) or not mapped_ids:
            raise SourceMaterialError(
                f'Invalid package/source mapping for {package}.')
        if (len(set(mapped_ids)) != len(mapped_ids)
                or any(not isinstance(source_id, str)
                       or source_id not in available_source_ids
                       for source_id in mapped_ids)):
            raise SourceMaterialError(
                f'Unknown or duplicate source mapping for {package}.')

    blocker_ids: set[str] = set()
    for blocker in blockers:
        if not isinstance(blocker, dict):
            raise SourceMaterialError('Invalid release blocker.')
        blocker_id = _safe_leaf(str(blocker.get('id', '')), 'release blocker id')
        if blocker_id in blocker_ids:
            raise SourceMaterialError(f'Duplicate release blocker: {blocker_id}')
        blocker_ids.add(blocker_id)
        if not isinstance(blocker.get('resolved'), bool):
            raise SourceMaterialError(f'Invalid resolved flag for {blocker_id}.')
        if not str(blocker.get('description', '')).strip():
            raise SourceMaterialError(f'Missing blocker description: {blocker_id}.')
    if ('pydantic-core-2.50.4-cargo-vendor' in supplemental_ids
            and 'pydantic-cargo-vendor-bundle-not-attached'
            not in blocker_ids):
        raise SourceMaterialError(
            'Supplemental Cargo sources require an explicit attachment blocker.')
    if ('pdfium-159.0.8149.0-windows-toolchained-deps'
            in supplemental_ids
            and 'pdfium-material-bundle-not-attached' not in blocker_ids):
        raise SourceMaterialError(
            'Supplemental PDFium sources require an explicit attachment blocker.')
    return data


def _verify_archive(path: Path, entry: dict) -> None:
    if not path.is_file() or _is_link_or_reparse_point(path):
        raise SourceMaterialError(f'Source archive is missing: {path}')
    expected_size = entry.get('size')
    if expected_size is not None and path.stat().st_size != expected_size:
        raise SourceMaterialError(
            f'Size mismatch for {entry["filename"]}: expected '
            f'{expected_size}, got {path.stat().st_size}')
    actual = sha256_file(path)
    if actual != entry['sha256']:
        raise SourceMaterialError(
            f'SHA-256 mismatch for {entry["filename"]}: '
            f'expected {entry["sha256"]}, got {actual}')


def _copy_from_cache(cache_file: Path, destination: Path, entry: dict) -> bool:
    if not cache_file.exists():
        return False
    _verify_archive(cache_file, entry)
    temporary = destination.with_name(f'.{destination.name}.{os.getpid()}.tmp')
    try:
        shutil.copyfile(cache_file, temporary)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    return True


def _store_in_cache(source: Path, cache_file: Path, entry: dict) -> None:
    """Persist a verified download so later audits can run offline."""
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    if cache_file.exists():
        _verify_archive(cache_file, entry)
        return
    temporary = cache_file.with_name(
        f'.{cache_file.name}.{os.getpid()}.tmp')
    try:
        shutil.copyfile(source, temporary)
        _verify_archive(temporary, entry)
        os.replace(temporary, cache_file)
    finally:
        temporary.unlink(missing_ok=True)


def _download(entry: dict, destination: Path, timeout: float) -> None:
    errors: list[str] = []
    for url in entry['urls']:
        temporary = destination.with_name(f'.{destination.name}.{os.getpid()}.tmp')
        try:
            request = urllib.request.Request(
                url, headers={'User-Agent': 'EasySort source-material builder/1'})
            digest = hashlib.sha256()
            with urllib.request.urlopen(request, timeout=timeout) as response, \
                    temporary.open('wb') as stream:
                while True:
                    chunk = response.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    digest.update(chunk)
                    stream.write(chunk)
            actual = digest.hexdigest()
            if actual != entry['sha256']:
                raise SourceMaterialError(
                    f'SHA-256 mismatch from {url}: expected '
                    f'{entry["sha256"]}, got {actual}')
            os.replace(temporary, destination)
            return
        except Exception as exc:  # report every immutable mirror that failed
            errors.append(f'{url}: {exc}')
        finally:
            temporary.unlink(missing_ok=True)
    raise SourceMaterialError(
        f'Could not obtain {entry["filename"]}: ' + ' | '.join(errors))


def _run_checked(
        command: list[str], *, timeout: float, env: dict[str, str],
        stdout=None) -> str:
    capture_stdout = stdout is None
    try:
        completed = subprocess.run(
            command, check=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture_stdout else stdout,
            stderr=subprocess.PIPE, text=capture_stdout, env=env,
            timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SourceMaterialError(
            f'Could not run source-generation command: {command[0]}') from exc
    if completed.returncode:
        error = completed.stderr
        if isinstance(error, bytes):
            error = error.decode('utf-8', errors='replace')
        raise SourceMaterialError(
            f'Source-generation command failed ({command[0]}): '
            f'{str(error).strip()[:2000]}')
    return completed.stdout.strip() if isinstance(completed.stdout, str) else ''


def _find_gzip(git: str) -> str:
    direct = shutil.which('gzip')
    if direct:
        return direct
    git_path = Path(git).resolve()
    candidates = (
        git_path.with_name('gzip.exe'),
        git_path.parent.parent / 'usr' / 'bin' / 'gzip.exe',
        git_path.parent.parent / 'bin' / 'gzip.exe',
    )
    for candidate in candidates:
        if candidate.is_file() and not _is_link_or_reparse_point(candidate):
            return str(candidate)
    raise SourceMaterialError(
        'GNU gzip is required to generate deterministic Git source archives.')


def _build_git_archive(
        entry: dict, destination: Path, *, timeout: float) -> None:
    git = shutil.which('git')
    if not git:
        raise SourceMaterialError(
            f'Git is required to prepare source {entry["id"]}.')
    gzip = _find_gzip(git)
    environment = os.environ.copy()
    environment.update({
        'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_TERMINAL_PROMPT': '0',
        'LC_ALL': 'C',
    })
    with tempfile.TemporaryDirectory(
            prefix=f'.{entry["id"]}.', dir=destination.parent) as temporary_name:
        temporary = Path(temporary_name)
        repository = temporary / 'repository.git'
        raw_tar = temporary / 'source.tar'
        generated = temporary / entry['filename']
        _run_checked(
            [git, '-c', 'protocol.file.allow=never', 'init', '--bare',
             str(repository)], timeout=timeout, env=environment)
        _run_checked(
            [git, '-C', str(repository), '-c', 'protocol.file.allow=never',
             'fetch', '--no-tags', '--depth=1', entry['repository'],
             entry['commit']], timeout=timeout, env=environment)
        commit = _run_checked(
            [git, '-C', str(repository), 'rev-parse',
             'FETCH_HEAD^{commit}'], timeout=timeout, env=environment)
        if commit != entry['commit']:
            raise SourceMaterialError(
                f'Git commit mismatch for {entry["id"]}: '
                f'expected {entry["commit"]}, got {commit}')
        tree = _run_checked(
            [git, '-C', str(repository), 'rev-parse',
             'FETCH_HEAD^{tree}'], timeout=timeout, env=environment)
        if tree != entry['tree']:
            raise SourceMaterialError(
                f'Git tree mismatch for {entry["id"]}: '
                f'expected {entry["tree"]}, got {tree}')
        with raw_tar.open('wb') as stream:
            _run_checked(
                [git, '-C', str(repository), 'archive', '--format=tar',
                 f'--prefix={entry["archive_prefix"]}', entry['commit']],
                timeout=timeout, env=environment, stdout=stream)
        with generated.open('wb') as stream:
            _run_checked(
                [gzip, '-n', '-6', '-c', str(raw_tar)], timeout=timeout,
                env=environment, stdout=stream)
        # GNU gzip records the build operating system in byte 9.  Normalize
        # it to Unix so Git for Windows and Linux create one reviewed byte
        # stream; -n already fixes mtime and omits the input filename.
        with generated.open('r+b') as stream:
            header = stream.read(10)
            if header[:9] != b'\x1f\x8b\x08\x00\x00\x00\x00\x00\x00':
                raise SourceMaterialError(
                    f'GNU gzip did not produce a canonical header for '
                    f'{entry["id"]}.')
            stream.seek(9)
            stream.write(b'\x03')
        _verify_archive(generated, entry)
        os.replace(generated, destination)


def _verify_material_file(root: Path, relative: Path, expected: bytes) -> None:
    path = root
    for part in relative.parts:
        path = path / part
        if _is_link_or_reparse_point(path):
            raise SourceMaterialError(f'Unsafe license material: {path}')
    if (not path.is_file() or path.stat().st_size != len(expected)
            or path.read_bytes() != expected):
        raise SourceMaterialError(f'Missing or changed license material: {path}')


def _process_materials(
        archive: Path, entry: dict, license_root: Path, *,
        verify_only: bool) -> list[dict]:
    output_root = license_root / entry['id']
    if (_is_link_or_reparse_point(output_root)
            or (output_root.exists() and not output_root.is_dir())):
        raise SourceMaterialError(f'Unsafe material output path: {output_root}')
    if not verify_only:
        if output_root.exists():
            shutil.rmtree(output_root)
        output_root.mkdir(parents=True)
    copied: list[dict] = []
    try:
        source_tar = tarfile.open(archive, mode='r:*')
    except (OSError, tarfile.TarError) as exc:
        raise SourceMaterialError(f'Invalid source archive: {archive}') from exc
    with source_tar:
        for material in entry.get('materials', []):
            member_name = PurePosixPath(material['member']).as_posix()
            try:
                member = source_tar.getmember(member_name)
            except KeyError as exc:
                raise SourceMaterialError(
                    f'Required license material is missing from {archive.name}: '
                    f'{member_name}') from exc
            if not member.isfile() or member.size > 8 * 1024 * 1024:
                raise SourceMaterialError(
                    f'Unsafe license material in {archive.name}: {member_name}')
            source = source_tar.extractfile(member)
            if source is None:
                raise SourceMaterialError(
                    f'Cannot read license material from {archive.name}: {member_name}')
            relative = Path(*PurePosixPath(material['output']).parts)
            destination = output_root / relative
            with source:
                if verify_only:
                    _verify_material_file(output_root, relative, source.read())
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with destination.open('wb') as target:
                        shutil.copyfileobj(source, target)
            copied.append({
                'path': destination.relative_to(license_root.parent).as_posix(),
                'sha256': sha256_file(destination),
                'source_member': member_name,
            })
    return copied


def unresolved_blockers(manifest: dict) -> list[dict]:
    return [item for item in manifest['release_blockers'] if not item['resolved']]


def _canonical_name(value: str) -> str:
    return re.sub(r'[-_.]+', '-', value).lower()


def parse_release_lock(path: Path) -> dict[str, tuple[str, str]]:
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except OSError as exc:
        raise SourceMaterialError(f'Cannot read Windows release lock: {path}') from exc
    result: dict[str, tuple[str, str]] = {}
    for number, original in enumerate(lines, 1):
        line = original.strip()
        if not line or line.startswith('#'):
            continue
        match = LOCK_ENTRY.fullmatch(line)
        if match is None:
            raise SourceMaterialError(
                f'Invalid Windows release lock line {number}: {original}')
        name = _canonical_name(match.group('name'))
        if name in result:
            raise SourceMaterialError(f'Duplicate package in Windows lock: {name}')
        result[name] = (match.group('version'), match.group('digest'))
    if not result:
        raise SourceMaterialError('Windows release lock contains no packages.')
    return result


def target_for_profile(target: dict, build_profile: str) -> dict:
    """Return the reviewed wheel target allowed for one immutable profile."""
    if build_profile not in BUILD_PROFILES:
        raise SourceMaterialError(
            f'Unsupported source build profile: {build_profile}')
    result = json.loads(json.dumps(target))
    if build_profile == STORE_BUILD_PROFILE:
        result = {
            key: value for key, value in result.items()
            if not (key.endswith('_wheel') and isinstance(value, dict)
                    and _canonical_name(str(value.get('package', '')))
                    in STORE_EXCLUDED_TARGET_PACKAGES)
        }
    return result


def verify_target_lock(
        manifest: dict, lock_path: Path, *,
        build_profile: str = STANDARD_BUILD_PROFILE) -> int:
    """Prove that the reviewed Windows wheels are exactly the locked wheels."""
    locked = parse_release_lock(lock_path)
    if build_profile == STORE_BUILD_PROFILE:
        forbidden = sorted(STORE_EXCLUDED_TARGET_PACKAGES.intersection(locked))
        if forbidden:
            raise SourceMaterialError(
                'Store dependency lock contains excluded packages: '
                + ', '.join(forbidden))
    checked = 0
    reviewed: set[str] = set()
    for key, wheel in manifest.get('target', {}).items():
        if not key.endswith('_wheel'):
            continue
        name = _canonical_name(wheel['package'])
        if name in reviewed:
            raise SourceMaterialError(
                f'Manifest repeats reviewed package: {wheel["package"]}')
        reviewed.add(name)
        actual = locked.get(name)
        if actual is None:
            raise SourceMaterialError(
                f'Windows release lock lacks reviewed package: {wheel["package"]}')
        expected = (wheel['version'], wheel['sha256'])
        if actual != expected:
            raise SourceMaterialError(
                f'Windows lock no longer matches reviewed {wheel["package"]}: '
                f'expected {expected[0]} / {expected[1]}, got '
                f'{actual[0]} / {actual[1]}')
        checked += 1
    if reviewed and reviewed != set(locked):
        missing = sorted(set(locked) - reviewed)
        extra = sorted(reviewed - set(locked))
        raise SourceMaterialError(
            f'Reviewed wheel set does not exactly match Windows lock: '
            f'missing={missing}, extra={extra}')
    return checked


def _resolve_lock_blocker(
        manifest: dict, lock_path: Path, *, build_profile: str) -> dict:
    # Work on a JSON-compatible deep copy; never mutate the committed input.
    result = json.loads(json.dumps(manifest))
    result['target'] = target_for_profile(
        result.get('target', {}), build_profile)
    selected_packages = {
        _canonical_name(wheel['package'])
        for key, wheel in result['target'].items()
        if key.endswith('_wheel')
    }
    result['package_source_map'] = {
        package: source_ids
        for package, source_ids in result.get('package_source_map', {}).items()
        if package in selected_packages
    }
    result['build_profile'] = build_profile
    result['dependency_lock_filename'] = lock_path.name
    result['dependency_lock_sha256'] = sha256_file(lock_path)
    result['locked_package_count'] = len(parse_release_lock(lock_path))
    checked = verify_target_lock(
        result, lock_path, build_profile=build_profile)
    if not checked:
        return result
    for blocker in result['release_blockers']:
        if blocker['id'] == 'final-windows-lock-not-cross-checked':
            blocker['resolved'] = True
            blocker['description'] += (
                f' Automatically verified against {lock_path.name} '
                f'for {checked} reviewed wheels.')
            break
    else:
        raise SourceMaterialError(
            'Manifest lacks final-windows-lock-not-cross-checked blocker.')
    return result


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write('\n')
        os.replace(temporary_name, path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def prepare(
        manifest_path: Path, output: Path, *, cache: Path | None = None,
        verify_only: bool = False, allow_release_blockers: bool = False,
        timeout: float = 120.0, lock_path: Path = DEFAULT_LOCK,
        build_profile: str = STANDARD_BUILD_PROFILE) -> dict:
    manifest = _resolve_lock_blocker(
        load_manifest(manifest_path), lock_path,
        build_profile=build_profile)
    requested_output = output.absolute()
    if (_is_link_or_reparse_point(requested_output)
            or (requested_output.exists() and not requested_output.is_dir())):
        raise SourceMaterialError(
            f'Unsafe source-material output path: {requested_output}')
    output = requested_output.resolve()
    if not verify_only:
        output.mkdir(parents=True, exist_ok=True)
    archive_root = output / ARCHIVE_DIR
    license_root = output / LICENSE_DIR
    for managed_root in (archive_root, license_root):
        if (_is_link_or_reparse_point(managed_root)
                or (managed_root.exists() and not managed_root.is_dir())):
            raise SourceMaterialError(
                f'Unsafe source-material directory: {managed_root}')
        if not verify_only:
            managed_root.mkdir(exist_ok=True)

    cache_root: Path | None = None
    if cache is not None and not verify_only:
        requested_cache = cache.absolute()
        if (requested_cache.exists()
                and (_is_link_or_reparse_point(requested_cache)
                     or not requested_cache.is_dir())):
            raise SourceMaterialError(
                f'Unsafe source-material cache path: {requested_cache}')
        cache_root = requested_cache.resolve()
        cache_root.mkdir(parents=True, exist_ok=True)

    generated_sources: list[dict] = []
    for source_entry in manifest['sources']:
        archive = archive_root / source_entry['filename']
        if not archive.exists() and not verify_only:
            copied = False
            if cache_root is not None:
                copied = _copy_from_cache(
                    cache_root / source_entry['filename'], archive, source_entry)
            if not copied:
                _download(source_entry, archive, timeout)
                if cache_root is not None:
                    _store_in_cache(
                        archive, cache_root / source_entry['filename'],
                        source_entry)
        _verify_archive(archive, source_entry)
        materials = _process_materials(
            archive, source_entry, license_root, verify_only=verify_only)
        generated = dict(source_entry)
        generated['size'] = archive.stat().st_size
        generated['license_files'] = materials
        generated_sources.append(generated)

    generated_git_sources: list[dict] = []
    for source_entry in manifest.get('git_sources', []):
        archive = archive_root / source_entry['filename']
        if not archive.exists() and not verify_only:
            copied = False
            if cache_root is not None:
                copied = _copy_from_cache(
                    cache_root / source_entry['filename'], archive,
                    source_entry)
            if not copied:
                _build_git_archive(
                    source_entry, archive, timeout=timeout)
                if cache_root is not None:
                    _store_in_cache(
                        archive, cache_root / source_entry['filename'],
                        source_entry)
        _verify_archive(archive, source_entry)
        materials = _process_materials(
            archive, source_entry, license_root, verify_only=verify_only)
        generated = dict(source_entry)
        generated['size'] = archive.stat().st_size
        generated['license_files'] = materials
        generated_git_sources.append(generated)

    generated_manifest = dict(manifest)
    generated_manifest['sources'] = generated_sources
    generated_manifest['git_sources'] = generated_git_sources
    # Later build steps attach evidence and resolve blockers in this file.
    # An archive audit must neither reset those records nor trust their flags.
    if not verify_only:
        _atomic_json(output / OUTPUT_MANIFEST, generated_manifest)

    blockers = unresolved_blockers(manifest)
    if blockers and not allow_release_blockers:
        names = ', '.join(item['id'] for item in blockers)
        raise SourceMaterialError(f'Unresolved public-release blockers: {names}')
    return generated_manifest


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Prepare exact corresponding-source archives for EasySort')
    parser.add_argument('--manifest', type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument('--lock', type=Path, default=DEFAULT_LOCK)
    parser.add_argument(
        '--profile', '--build-profile', dest='build_profile',
        choices=BUILD_PROFILES,
        default=STANDARD_BUILD_PROFILE)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument(
        '--cache', type=Path,
        help='Optional directory containing pre-downloaded, hash-verified archives')
    parser.add_argument(
        '--verify-only', action='store_true',
        help='Check existing archives and extracted licenses offline without '
             'modifying the output')
    parser.add_argument(
        '--allow-release-blockers', action='store_true',
        help='Audit-only: generate materials even while release blockers remain')
    parser.add_argument('--timeout', type=float, default=120.0)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = prepare(
            args.manifest, args.output, cache=args.cache,
            verify_only=args.verify_only,
            allow_release_blockers=args.allow_release_blockers,
            timeout=args.timeout, lock_path=args.lock,
            build_profile=args.build_profile)
    except SourceMaterialError as exc:
        print(f'Third-party source preparation failed: {exc}', file=os.sys.stderr)
        return 1
    print(
        f'Verified {len(result["sources"]) + len(result.get("git_sources", []))} '
        f'exact third-party source archives '
        f'in {args.output}.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
