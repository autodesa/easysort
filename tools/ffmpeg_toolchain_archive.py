#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record and offline-verify the Ubuntu archive used for FFmpeg relinking.

The network-facing collection step is deliberately kept in
``collect_ffmpeg_toolchain_archive.sh``.  This module only reads local files.
It validates the package/source/license mapping created inside the reviewed
container, hashes every retained byte, and then verifies the resulting tree
without contacting Ubuntu or any other service.

The collector runs ``gpgv`` with the retained Ubuntu keyring.  For portable
offline verification (including Windows), the committed profile's reviewed
keyring hash, accepted signing fingerprint, and four exact InRelease hashes
are the trust anchors.  The verifier then follows each InRelease checksum to
the retained Packages/Sources indexes and from those indexes to every payload;
it never treats a newly generated manifest hash as its own trust root.
"""

from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath, PureWindowsPath


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROFILE = PROJECT_ROOT / 'release' / 'ffmpeg_relink_profile.json'
MANIFEST_NAME = 'manifest.json'
BINARY_MAP = PurePosixPath('metadata/binary-packages.tsv')
SOURCE_MAP = PurePosixPath('metadata/source-packages.tsv')
TOOLCHAIN_REPORT = PurePosixPath('metadata/toolchain-report.txt')
SIGNATURE_MAP = PurePosixPath('metadata/inrelease-signatures.tsv')
ARCHIVE_ID = 'ffmpeg-ubuntu-toolchain-offline-archive'
HEX_SHA256 = re.compile(r'^[0-9a-f]{64}$')
SAFE_FIELD = re.compile(r'^[^\x00-\x1f\x7f]+$')
WINDOWS_FORBIDDEN = re.compile(r'[<>:"\\|?*\x00-\x1f]')
WINDOWS_RESERVED = frozenset({
    'aux', 'clock$', 'con', 'nul', 'prn',
    *(f'com{number}' for number in range(1, 10)),
    *(f'lpt{number}' for number in range(1, 10)),
})
CHUNK_SIZE = 1024 * 1024


class ToolchainArchiveError(RuntimeError):
    """The retained Ubuntu toolchain is incomplete, changed, or unsafe."""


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


def _safe_relative(value: str, label: str) -> PurePosixPath:
    path = PurePosixPath(value)
    windows = PureWindowsPath(value)
    if (not value or path.is_absolute() or not path.parts or '\\' in value
            or windows.is_absolute() or windows.drive or windows.root
            or any(part in ('', '.', '..') for part in path.parts)):
        raise ToolchainArchiveError(f'Unsafe {label}: {value!r}')
    for part in path.parts:
        basename = part.rstrip(' .').split('.', 1)[0].casefold()
        if (WINDOWS_FORBIDDEN.search(part) or part.rstrip(' .') != part
                or basename in WINDOWS_RESERVED):
            raise ToolchainArchiveError(f'Unsafe {label}: {value!r}')
    return path


def _local_path(root: Path, relative: str, label: str) -> Path:
    value = _safe_relative(relative, label)
    return root.joinpath(*value.parts)


def _load_json(path: Path, label: str) -> dict:
    if _is_link_or_reparse_point(path) or not path.is_file():
        raise ToolchainArchiveError(f'{label} is missing or unsafe: {path}')
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ToolchainArchiveError(f'{label} is not valid JSON: {path}') from exc
    if not isinstance(value, dict):
        raise ToolchainArchiveError(f'{label} must contain a JSON object.')
    return value


def _atomic_json(path: Path, value: dict) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2,
                      sort_keys=True)
            stream.write('\n')
        os.replace(temporary_name, path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def _load_profile(path: Path) -> dict:
    try:
        from tools import ffmpeg_relink
    except ModuleNotFoundError:  # Direct ``python tools/...`` execution.
        sys.path.insert(0, str(PROJECT_ROOT))
        from tools import ffmpeg_relink
    try:
        return ffmpeg_relink.load_profile(path)
    except ffmpeg_relink.RelinkError as exc:
        raise ToolchainArchiveError(str(exc)) from exc


def _verify_report(path: Path, profile: dict) -> dict:
    try:
        from tools import ffmpeg_relink
    except ModuleNotFoundError:
        sys.path.insert(0, str(PROJECT_ROOT))
        from tools import ffmpeg_relink
    if _is_link_or_reparse_point(path) or not path.is_file():
        raise ToolchainArchiveError(
            f'FFmpeg toolchain report is missing or unsafe: {path}')
    if path.stat().st_size > 64 * 1024:
        raise ToolchainArchiveError('FFmpeg toolchain report is too large.')
    try:
        return ffmpeg_relink.verify_toolchain_report(
            path.read_text(encoding='utf-8'), profile)
    except (OSError, UnicodeError, ffmpeg_relink.RelinkError) as exc:
        raise ToolchainArchiveError(str(exc)) from exc


def _read_tsv(path: Path, fields: int, label: str) -> list[tuple[str, ...]]:
    if _is_link_or_reparse_point(path) or not path.is_file():
        raise ToolchainArchiveError(f'{label} is missing or unsafe: {path}')
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except (OSError, UnicodeError) as exc:
        raise ToolchainArchiveError(f'{label} is not UTF-8 text.') from exc
    if not lines:
        raise ToolchainArchiveError(f'{label} is empty.')
    result: list[tuple[str, ...]] = []
    for line in lines:
        values = tuple(line.split('\t'))
        if (len(values) != fields or any(not value for value in values)
                or any(not SAFE_FIELD.fullmatch(value) for value in values)):
            raise ToolchainArchiveError(f'{label} has an invalid row.')
        result.append(values)
    return result


def _dpkg_deb_metadata(path: Path) -> tuple[str, str, str]:
    try:
        completed = subprocess.run(
            [
                'dpkg-deb', '--show',
                '--showformat=${Package}\t${Version}\t${Architecture}',
                str(path),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding='utf-8')
    except FileNotFoundError as exc:
        raise ToolchainArchiveError(
            'dpkg-deb is required while recording the archive. The generated '
            'manifest can subsequently be verified without dpkg or network '
            'access.') from exc
    except subprocess.CalledProcessError as exc:
        raise ToolchainArchiveError(
            f'dpkg-deb rejected retained package: {path.name}') from exc
    values = tuple(completed.stdout.split('\t'))
    if (len(values) != 3 or any(not value for value in values)
            or any(not SAFE_FIELD.fullmatch(value) for value in values)):
        raise ToolchainArchiveError(
            f'dpkg-deb returned invalid metadata for {path.name}.')
    return values


def _ar_members(path: Path) -> dict[str, bytes]:
    data = path.read_bytes()
    if not data.startswith(b'!<arch>\n'):
        raise ToolchainArchiveError(f'Invalid Debian ar archive: {path.name}')
    offset = 8
    result: dict[str, bytes] = {}
    while offset < len(data):
        if offset + 60 > len(data):
            raise ToolchainArchiveError(
                f'Truncated Debian ar header: {path.name}')
        header = data[offset:offset + 60]
        if header[58:60] != b'`\n':
            raise ToolchainArchiveError(
                f'Invalid Debian ar header: {path.name}')
        try:
            size = int(header[48:58].decode('ascii').strip())
            raw_name = header[:16].decode('ascii').rstrip()
        except (UnicodeDecodeError, ValueError) as exc:
            raise ToolchainArchiveError(
                f'Invalid Debian ar metadata: {path.name}') from exc
        offset += 60
        if size < 0 or offset + size > len(data):
            raise ToolchainArchiveError(
                f'Invalid Debian ar member size: {path.name}')
        payload = data[offset:offset + size]
        offset += size + (size % 2)
        if raw_name.startswith('#1/'):
            try:
                name_size = int(raw_name[3:])
                name = payload[:name_size].decode('utf-8')
            except (UnicodeDecodeError, ValueError) as exc:
                raise ToolchainArchiveError(
                    f'Invalid Debian ar extended name: {path.name}') from exc
            if name_size > len(payload):
                raise ToolchainArchiveError(
                    f'Invalid Debian ar extended name: {path.name}')
            payload = payload[name_size:]
        else:
            name = raw_name.removesuffix('/')
        if (not name or '/' in name or '\\' in name or name in result):
            raise ToolchainArchiveError(
                f'Unsafe or duplicate Debian ar member: {name!r}')
        result[name] = payload
    if offset != len(data):
        raise ToolchainArchiveError(
            f'Invalid Debian ar padding: {path.name}')
    return result


def _deb_data_tar(path: Path) -> bytes:
    members = _ar_members(path)
    candidates = [
        (name, payload) for name, payload in members.items()
        if name == 'data.tar' or name.startswith('data.tar.')]
    if len(candidates) != 1:
        raise ToolchainArchiveError(
            f'Debian package has no unique data archive: {path.name}')
    name, payload = candidates[0]
    try:
        if name == 'data.tar':
            return payload
        if name.endswith('.gz'):
            return gzip.decompress(payload)
        if name.endswith('.xz'):
            return lzma.decompress(payload)
        if name.endswith('.bz2'):
            return bz2.decompress(payload)
        if name.endswith('.zst'):
            try:
                from compression import zstd  # type: ignore[attr-defined]
            except (ImportError, ModuleNotFoundError):
                completed = subprocess.run(
                    ['dpkg-deb', '--fsys-tarfile', str(path)],
                    check=True, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE)
                return completed.stdout
            return zstd.decompress(payload)
    except FileNotFoundError as exc:
        raise ToolchainArchiveError(
            'Python zstd support or dpkg-deb is required to verify Ubuntu '
            'package copyright materials.') from exc
    except (OSError, EOFError, lzma.LZMAError,
            subprocess.CalledProcessError) as exc:
        raise ToolchainArchiveError(
            f'Could not decompress Debian data archive: {path.name}') from exc
    raise ToolchainArchiveError(
        f'Unsupported Debian data archive compression: {name}')


def _deb_member(path: Path, member_name: str) -> tuple[int, str]:
    relative = _safe_relative(member_name, 'Debian copyright member')
    normalized = relative.as_posix()
    try:
        with tarfile.open(
                fileobj=io.BytesIO(_deb_data_tar(path)), mode='r:') as stream:
            matches = []
            for member in stream.getmembers():
                value = member.name.removeprefix('./')
                if value == normalized:
                    matches.append(member)
            if len(matches) != 1 or not matches[0].isfile():
                raise ToolchainArchiveError(
                    f'Debian package lacks regular copyright member '
                    f'{normalized}: {path.name}')
            extracted = stream.extractfile(matches[0])
            if extracted is None:
                raise ToolchainArchiveError(
                    f'Could not read Debian copyright member: {path.name}')
            data = extracted.read()
    except (tarfile.TarError, OSError) as exc:
        raise ToolchainArchiveError(
            f'Invalid Debian data tar archive: {path.name}') from exc
    return len(data), hashlib.sha256(data).hexdigest()


def _verify_license_materials(
        root: Path, binaries: list[dict]) -> None:
    packages = {item['package']: item for item in binaries}
    cache: dict[tuple[str, str], tuple[int, str]] = {}
    for item in binaries:
        owner = item.get('license_owner_package')
        member = item.get('license_member')
        if not isinstance(owner, str) or not isinstance(member, str):
            raise ToolchainArchiveError(
                f'Package license origin is incomplete: {item["package"]}')
        owner_item = packages.get(owner)
        if owner_item is None:
            raise ToolchainArchiveError(
                f'Package license owner is not retained: {owner}')
        cache_key = (owner, member)
        actual = cache.get(cache_key)
        if actual is None:
            actual = _deb_member(
                _local_path(root, owner_item['deb_path'],
                            'license-owner .deb path'),
                member)
            cache[cache_key] = actual
        if actual != (item['license_size'], item['license_sha256']):
            raise ToolchainArchiveError(
                f'Retained copyright file differs from signed .deb member: '
                f'{item["package"]}')


def _record_file(root: Path, path: Path, role: str) -> dict:
    if (_is_link_or_reparse_point(path) or not path.is_file()
            or path == root / MANIFEST_NAME):
        raise ToolchainArchiveError(f'Unsafe retained toolchain file: {path}')
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError as exc:
        raise ToolchainArchiveError(
            f'Toolchain file is outside the archive: {path}') from exc
    _safe_relative(relative, 'retained toolchain path')
    return {
        'path': relative,
        'role': role,
        'sha256': sha256_file(path),
        'size': path.stat().st_size,
    }


def _payload_tree_sha256(records: list[dict] | dict[str, dict]) -> str:
    values = list(records.values()) if isinstance(records, dict) else records
    canonical = json.dumps(
        sorted(values, key=lambda item: item['path']),
        ensure_ascii=True, separators=(',', ':'), sort_keys=True)
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def _verify_directory_tree(root: Path, file_paths: set[str]) -> None:
    expected: set[str] = set()
    for value in file_paths:
        path = PurePosixPath(value)
        for parent in path.parents:
            if str(parent) != '.':
                expected.add(parent.as_posix())
    actual: set[str] = set()
    folded: set[str] = set()
    for path in sorted(root.rglob('*')):
        if not path.is_dir() or _is_link_or_reparse_point(path):
            continue
        relative = path.relative_to(root).as_posix()
        _safe_relative(relative, 'toolchain archive directory')
        value = relative.casefold()
        if value in folded:
            raise ToolchainArchiveError(
                f'Case-insensitive duplicate toolchain directory: {relative}')
        folded.add(value)
        actual.add(relative)
    if actual != expected:
        raise ToolchainArchiveError(
            'Toolchain archive has missing or extra directories: '
            f'{sorted(actual ^ expected)!r}')


def _normalized_inventory(packages: list[dict]) -> str:
    return ''.join(sorted(
        [
            f'package:{item["package"]}={item["version"]}\n'
            for item in packages
        ] + [
            f'package-meta:{item["package"]}='
            f'{item["architecture"]}|{item["source_package"]}|'
            f'{item["source_version"]}\n'
            for item in packages
        ]))


def _snapshot_policy(profile: dict) -> dict:
    environment = profile['build_environment']
    snapshot = environment.get('apt_snapshot')
    if not isinstance(snapshot, dict):
        raise ToolchainArchiveError(
            'FFmpeg profile has no immutable Ubuntu snapshot policy.')
    return snapshot


def _expected_repository_paths(profile: dict) -> set[str]:
    snapshot = _snapshot_policy(profile)
    result = {
        'repository-metadata/ubuntu.sources',
        'repository-metadata/ubuntu-archive-keyring.gpg',
        *(
            f'repository-metadata/{item["filename"]}'
            for item in snapshot['inrelease']
        ),
    }
    for suite in snapshot['suites']:
        for component in snapshot['components']:
            result.add(
                f'repository-metadata/indexes/{suite}/{component}/'
                'binary-amd64/Packages.xz')
            result.add(
                f'repository-metadata/indexes/{suite}/{component}/'
                'source/Sources.xz')
    return result


def _expected_ubuntu_sources(profile: dict) -> bytes:
    snapshot = _snapshot_policy(profile)
    return (
        'Types: deb deb-src\n'
        f'URIs: {snapshot["uri"]}\n'
        f'Suites: {" ".join(snapshot["suites"])}\n'
        f'Components: {" ".join(snapshot["components"])}\n'
        f'Signed-By: {snapshot["signed_by"]}\n'
    ).encode('utf-8')


def _deb822_paragraphs(data: bytes, label: str):
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ToolchainArchiveError(f'{label} is not UTF-8 text.') from exc
    fields: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines() + ['']:
        if not line:
            if fields:
                yield fields
                fields = {}
                current = None
            continue
        if line[0] in ' \t':
            if current is None:
                raise ToolchainArchiveError(
                    f'{label} has an invalid continuation line.')
            fields[current] += '\n' + line[1:]
            continue
        if ':' not in line:
            raise ToolchainArchiveError(f'{label} has an invalid field line.')
        name, value = line.split(':', 1)
        if not name or name in fields:
            raise ToolchainArchiveError(
                f'{label} has a duplicate or empty field.')
        current = name
        fields[name] = value.lstrip()


def _inrelease_sha256(path: Path) -> dict[str, tuple[int, str]]:
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except (OSError, UnicodeError) as exc:
        raise ToolchainArchiveError(
            f'Ubuntu InRelease is not valid UTF-8: {path.name}') from exc
    try:
        start = lines.index('SHA256:') + 1
    except ValueError as exc:
        raise ToolchainArchiveError(
            f'Ubuntu InRelease lacks SHA256 indexes: {path.name}') from exc
    values: dict[str, tuple[int, str]] = {}
    for line in lines[start:]:
        if not line.startswith(' '):
            break
        parts = line.split(maxsplit=2)
        if len(parts) != 3:
            raise ToolchainArchiveError(
                f'Ubuntu InRelease has invalid SHA256 metadata: {path.name}')
        digest, size_text, relative = parts
        if (not HEX_SHA256.fullmatch(digest)
                or not size_text.isdigit()
                or relative in values):
            raise ToolchainArchiveError(
                f'Ubuntu InRelease has invalid SHA256 metadata: {path.name}')
        values[relative] = (int(size_text), digest)
    if not values:
        raise ToolchainArchiveError(
            f'Ubuntu InRelease has no SHA256 entries: {path.name}')
    return values


def _source_checksums(value: str, label: str) -> dict[str, tuple[int, str]]:
    result: dict[str, tuple[int, str]] = {}
    for line in value.splitlines():
        if not line:
            continue
        parts = line.split()
        if len(parts) != 3:
            raise ToolchainArchiveError(
                f'{label} has invalid Checksums-Sha256 data.')
        digest, size_text, filename = parts
        if (not HEX_SHA256.fullmatch(digest) or not size_text.isdigit()
                or PurePosixPath(filename).name != filename
                or filename in result):
            raise ToolchainArchiveError(
                f'{label} has invalid Checksums-Sha256 data.')
        result[filename] = (int(size_text), digest)
    if not result:
        raise ToolchainArchiveError(
            f'{label} has no Checksums-Sha256 data.')
    return result


def _binary_source_identity(fields: dict[str, str]) -> tuple[str, str]:
    package = fields.get('Package', '')
    version = fields.get('Version', '')
    source = fields.get('Source', '')
    if not source:
        return package, version
    match = re.fullmatch(r'([a-z0-9][a-z0-9+.-]*)(?: \(([^()]+)\))?', source)
    if match is None:
        raise ToolchainArchiveError(
            f'Ubuntu Packages entry has invalid Source field: {source!r}')
    return match.group(1), match.group(2) or version


def _verify_repository_chain(
        root: Path, profile: dict, binaries: list[dict],
        sources: list[dict], records: dict[str, dict]) -> None:
    """Verify pinned InRelease -> index -> retained archive hashes."""
    snapshot = _snapshot_policy(profile)
    keyring_relative = 'repository-metadata/ubuntu-archive-keyring.gpg'
    keyring = records.get(keyring_relative)
    if (not isinstance(keyring, dict)
            or keyring.get('role') != 'archive-keyring'
            or keyring.get('sha256') != snapshot['keyring_sha256']):
        raise ToolchainArchiveError(
            'Retained Ubuntu archive keyring differs from the trust anchor.')
    sources_relative = 'repository-metadata/ubuntu.sources'
    sources_record = records.get(sources_relative)
    sources_path = _local_path(
        root, sources_relative, 'retained Ubuntu source configuration')
    if (not isinstance(sources_record, dict)
            or sources_record.get('role') != 'repository-metadata'
            or sources_path.read_bytes() != _expected_ubuntu_sources(profile)):
        raise ToolchainArchiveError(
            'Retained Ubuntu source configuration differs from the profile.')

    signature_relative = SIGNATURE_MAP.as_posix()
    signature_record = records.get(signature_relative)
    if (not isinstance(signature_record, dict)
            or signature_record.get('role') != 'signature-verification'):
        raise ToolchainArchiveError(
            'Ubuntu InRelease signature-verification evidence is missing.')
    signature_rows = _read_tsv(
        _local_path(root, signature_relative, 'signature map path'),
        2, 'Ubuntu InRelease signature map')
    expected_suites = set(snapshot['suites'])
    if ({suite for suite, _fingerprint in signature_rows}
            != expected_suites
            or len(signature_rows) != len(expected_suites)
            or any(fingerprint not in snapshot['accepted_signing_fingerprints']
                   for _suite, fingerprint in signature_rows)):
        raise ToolchainArchiveError(
            'Ubuntu InRelease signature evidence is stale or untrusted.')

    inrelease_by_suite = {
        item['suite']: item for item in snapshot['inrelease']}
    index_records: dict[str, dict] = {}
    for suite in snapshot['suites']:
        trust = inrelease_by_suite[suite]
        relative = f'repository-metadata/{trust["filename"]}'
        record = records.get(relative)
        if (not isinstance(record, dict)
                or record.get('role') != 'repository-metadata'
                or record.get('size') != trust['size']
                or record.get('sha256') != trust['sha256']):
            raise ToolchainArchiveError(
                f'Pinned Ubuntu InRelease changed: {suite}')
        checksums = _inrelease_sha256(
            _local_path(root, relative, 'Ubuntu InRelease path'))
        for component in snapshot['components']:
            for kind, filename in (
                    ('binary-amd64', 'Packages.xz'),
                    ('source', 'Sources.xz')):
                repository_path = f'{component}/{kind}/{filename}'
                retained = (
                    f'repository-metadata/indexes/{suite}/'
                    f'{repository_path}')
                index = records.get(retained)
                expected = checksums.get(repository_path)
                if (not isinstance(index, dict)
                        or index.get('role') != 'repository-index'
                        or expected is None
                        or (index.get('size'), index.get('sha256')) != expected):
                    raise ToolchainArchiveError(
                        'Ubuntu repository index does not match signed '
                        f'InRelease: {suite}/{repository_path}')
                index_records[f'{suite}/{repository_path}'] = index

    expected_index_count = (
        len(snapshot['suites']) * len(snapshot['components']) * 2)
    retained_indexes = {
        path for path, item in records.items()
        if item.get('role') == 'repository-index'}
    if (len(index_records) != expected_index_count
            or retained_indexes != {
                f'repository-metadata/indexes/{relative}'
                for relative in index_records}):
        raise ToolchainArchiveError(
            'Ubuntu repository index set is incomplete or has extras.')
    expected_repository_paths = _expected_repository_paths(profile)
    actual_repository_paths = {
        path for path in records
        if path.startswith('repository-metadata/')}
    if actual_repository_paths != expected_repository_paths:
        raise ToolchainArchiveError(
            'Ubuntu repository metadata set is incomplete or has extras.')

    binary_requirements = {
        (item['package'].split(':', 1)[0], item['version'],
         item['architecture']): item
        for item in binaries
    }
    binary_index: dict[
        tuple[str, str, str], tuple[str, int, str, str, str]] = {}
    source_requirements = {
        (item['package'], item['version']): item for item in sources}
    source_index: dict[tuple[str, str], dict[str, tuple[int, str]]] = {}
    for suite in snapshot['suites']:
        for component in snapshot['components']:
            package_relative = (
                f'repository-metadata/indexes/{suite}/{component}/'
                'binary-amd64/Packages.xz')
            try:
                package_data = lzma.decompress(
                    _local_path(root, package_relative,
                                'Ubuntu Packages index').read_bytes())
            except (OSError, lzma.LZMAError) as exc:
                raise ToolchainArchiveError(
                    f'Ubuntu Packages index is invalid: {package_relative}') \
                    from exc
            for fields in _deb822_paragraphs(
                    package_data, f'{suite}/{component}/Packages.xz'):
                key = (
                    fields.get('Package', ''), fields.get('Version', ''),
                    fields.get('Architecture', ''))
                if key not in binary_requirements:
                    continue
                filename = fields.get('Filename', '')
                size_text = fields.get('Size', '')
                digest = fields.get('SHA256', '')
                if (PurePosixPath(filename).name == ''
                        or not size_text.isdigit()
                        or not HEX_SHA256.fullmatch(digest)):
                    raise ToolchainArchiveError(
                        f'Ubuntu Packages entry is invalid: {key!r}')
                source_package, source_version = _binary_source_identity(fields)
                value = (
                    PurePosixPath(filename).name, int(size_text), digest,
                    source_package, source_version)
                previous = binary_index.get(key)
                if previous is not None and previous != value:
                    raise ToolchainArchiveError(
                        f'Conflicting signed Ubuntu package indexes: {key!r}')
                binary_index[key] = value

            source_relative = (
                f'repository-metadata/indexes/{suite}/{component}/'
                'source/Sources.xz')
            try:
                source_data = lzma.decompress(
                    _local_path(root, source_relative,
                                'Ubuntu Sources index').read_bytes())
            except (OSError, lzma.LZMAError) as exc:
                raise ToolchainArchiveError(
                    f'Ubuntu Sources index is invalid: {source_relative}') \
                    from exc
            for fields in _deb822_paragraphs(
                    source_data, f'{suite}/{component}/Sources.xz'):
                key = (fields.get('Package', ''), fields.get('Version', ''))
                if key not in source_requirements:
                    continue
                value = _source_checksums(
                    fields.get('Checksums-Sha256', ''),
                    f'Ubuntu Sources entry {key!r}')
                previous = source_index.get(key)
                if previous is not None and previous != value:
                    raise ToolchainArchiveError(
                        f'Conflicting signed Ubuntu source indexes: {key!r}')
                source_index[key] = value

    if set(binary_index) != set(binary_requirements):
        raise ToolchainArchiveError(
            'Signed Ubuntu indexes do not cover every retained .deb.')
    for key, item in binary_requirements.items():
        filename, size, digest, source_package, source_version = \
            binary_index[key]
        package, version, architecture = key
        # ``apt-get download`` percent-encodes a Debian epoch in its local
        # filename (for example ``4%3a``), while the signed repository
        # ``Filename`` omits the epoch. Bind both deterministic names in
        # addition to Package, Version, Architecture, size, and SHA-256.
        repository_version = version.split(':', 1)[-1]
        expected_repository_filename = (
            f'{package}_{repository_version}_{architecture}.deb')
        expected_local_filename = (
            f'{package}_{version.replace(":", "%3a")}_{architecture}.deb')
        expected_deb_path = f'debs/{expected_local_filename}'
        expected_license_path = (
            f'licenses/{item["package"].replace(":", "__")}.copyright')
        if (filename != expected_repository_filename
                or item['deb_path'] != expected_deb_path
                or item['license_path'] != expected_license_path
                or item['deb_size'] != size
                or item['deb_sha256'] != digest
                or item['source_package'] != source_package
                or item['source_version'] != source_version):
            raise ToolchainArchiveError(
                f'Retained .deb differs from signed Ubuntu index: {key!r}')
    if set(source_index) != set(source_requirements):
        raise ToolchainArchiveError(
            'Signed Ubuntu indexes do not cover every retained source package.')
    for key, item in source_requirements.items():
        expected_files = source_index[key]
        actual_files = {
            PurePosixPath(member['path']).name:
                (member['size'], member['sha256'])
            for member in item['files']
        }
        if actual_files != expected_files:
            raise ToolchainArchiveError(
                'Retained source package differs from signed Ubuntu index: '
                f'{key!r}')


def record_archive(
        root: Path, toolchain_report: Path, *,
        profile_path: Path = DEFAULT_PROFILE) -> dict:
    """Create a hash-complete manifest from a locally collected archive."""
    root = root.absolute()
    if (_is_link_or_reparse_point(root) or not root.is_dir()
            or (root / MANIFEST_NAME).exists()
            or (root / MANIFEST_NAME).is_symlink()):
        raise ToolchainArchiveError(
            f'Toolchain archive root is missing, unsafe, or recorded: {root}')
    profile = _load_profile(profile_path)
    report_destination = _local_path(
        root, TOOLCHAIN_REPORT.as_posix(), 'toolchain report path')
    report_destination.parent.mkdir(parents=True, exist_ok=True)
    if toolchain_report.resolve() != report_destination.resolve():
        if (_is_link_or_reparse_point(toolchain_report)
                or not toolchain_report.is_file()):
            raise ToolchainArchiveError(
                f'Toolchain report is missing or unsafe: {toolchain_report}')
        shutil.copyfile(toolchain_report, report_destination)
    report_summary = _verify_report(report_destination, profile)

    binary_rows = _read_tsv(
        _local_path(root, BINARY_MAP.as_posix(), 'binary map path'),
        10, 'FFmpeg binary-package map')
    source_rows = _read_tsv(
        _local_path(root, SOURCE_MAP.as_posix(), 'source map path'),
        3, 'FFmpeg source-package map')

    binaries: list[dict] = []
    package_keys: set[tuple[str, str]] = set()
    source_requirements: set[tuple[str, str]] = set()
    referenced_paths: dict[str, str] = {}
    file_records: dict[str, dict] = {}

    def retain(relative: str, role: str) -> dict:
        if relative in referenced_paths:
            if referenced_paths[relative] != role:
                raise ToolchainArchiveError(
                    f'Retained path has conflicting roles: {relative}')
            return file_records[relative]
        path = _local_path(root, relative, 'retained file path')
        record = _record_file(root, path, role)
        referenced_paths[relative] = role
        file_records[relative] = record
        return record

    retain(BINARY_MAP.as_posix(), 'binary-package-map')
    retain(SOURCE_MAP.as_posix(), 'source-package-map')
    retain(TOOLCHAIN_REPORT.as_posix(), 'toolchain-report')
    retain(SIGNATURE_MAP.as_posix(), 'signature-verification')

    for row in binary_rows:
        (package, version, architecture, source_package, source_version,
         deb_relative, license_relative, license_owner_package,
         license_member, installed_status) = row
        if installed_status != 'install ok installed':
            raise ToolchainArchiveError(
                f'Package was not fully installed: {package}={version}')
        key = (package, version)
        if key in package_keys:
            raise ToolchainArchiveError(
                f'Duplicate retained binary package: {package}={version}')
        package_keys.add(key)
        source_requirements.add((source_package, source_version))
        deb = retain(deb_relative, 'binary-deb')
        license_record = retain(license_relative, 'binary-license')
        actual_package, actual_version, actual_architecture = \
            _dpkg_deb_metadata(_local_path(
                root, deb_relative, 'binary package path'))
        expected_binary_name = package.split(':', 1)[0]
        if ((actual_package, actual_version, actual_architecture)
                != (expected_binary_name, version, architecture)):
            raise ToolchainArchiveError(
                f'Retained .deb identity mismatch for {package}={version}.')
        binaries.append({
            'architecture': architecture,
            'deb_path': deb['path'],
            'deb_sha256': deb['sha256'],
            'deb_size': deb['size'],
            'license_path': license_record['path'],
            'license_owner_package': license_owner_package,
            'license_member': license_member,
            'license_sha256': license_record['sha256'],
            'license_size': license_record['size'],
            'package': package,
            'source_package': source_package,
            'source_version': source_version,
            'version': version,
        })

    inventory = _normalized_inventory(binaries)
    inventory_digest = hashlib.sha256(inventory.encode('utf-8')).hexdigest()
    environment = profile['build_environment']
    if (len(binaries) != environment['package_inventory_count']
            or inventory_digest != environment['package_inventory_sha256']):
        raise ToolchainArchiveError(
            'Retained .deb inventory does not match the reviewed complete '
            'installed-package inventory.')
    _verify_license_materials(root, binaries)

    sources: list[dict] = []
    source_keys: set[tuple[str, str]] = set()
    for source_package, source_version, directory_relative in source_rows:
        key = (source_package, source_version)
        if key in source_keys:
            raise ToolchainArchiveError(
                f'Duplicate retained source package: {source_package}')
        source_keys.add(key)
        directory = _local_path(
            root, directory_relative, 'source-package directory')
        if (_is_link_or_reparse_point(directory) or not directory.is_dir()):
            raise ToolchainArchiveError(
                f'Source-package directory is missing or unsafe: {directory}')
        members: list[dict] = []
        for path in sorted(directory.iterdir(), key=lambda item: item.name):
            if _is_link_or_reparse_point(path) or not path.is_file():
                raise ToolchainArchiveError(
                    f'Unsafe source-package archive entry: {path}')
            members.append(retain(
                path.relative_to(root).as_posix(), 'source-package-file'))
        if not members or sum(
                item['path'].endswith('.dsc') for item in members) != 1:
            raise ToolchainArchiveError(
                f'Source package must retain exactly one .dsc: '
                f'{source_package}={source_version}')
        sources.append({
            'files': [
                {
                    'path': item['path'],
                    'sha256': item['sha256'],
                    'size': item['size'],
                }
                for item in members
            ],
            'package': source_package,
            'version': source_version,
        })
    if source_keys != source_requirements:
        missing = sorted(source_requirements - source_keys)
        extra = sorted(source_keys - source_requirements)
        raise ToolchainArchiveError(
            f'Source-package coverage is incomplete (missing={missing!r}, '
            f'extra={extra!r}).')
    if len(sources) != environment['package_archive_policy'][
            'expected_source_package_count']:
        raise ToolchainArchiveError(
            'Retained source-package count does not match the reviewed '
            'profile.')

    repository_directory = root / 'repository-metadata'
    if (_is_link_or_reparse_point(repository_directory)
            or not repository_directory.is_dir()):
        raise ToolchainArchiveError(
            'Signed Ubuntu repository metadata is missing or unsafe.')
    repository_records = []
    for path in sorted(repository_directory.rglob('*')):
        if _is_link_or_reparse_point(path):
            raise ToolchainArchiveError(
                f'Unsafe Ubuntu repository metadata entry: {path}')
        if path.is_dir():
            continue
        if not path.is_file():
            raise ToolchainArchiveError(
                f'Unsafe Ubuntu repository metadata entry: {path}')
        relative = path.relative_to(root).as_posix()
        if relative.endswith('/ubuntu-archive-keyring.gpg'):
            role = 'archive-keyring'
        elif relative.endswith(('/Packages.xz', '/Sources.xz')):
            role = 'repository-index'
        else:
            role = 'repository-metadata'
        repository_records.append(retain(relative, role))
    if (not repository_records
            or not any(item['path'].endswith('InRelease')
                       for item in repository_records)):
        raise ToolchainArchiveError(
            'Signed Ubuntu InRelease metadata was not retained.')

    actual_files: set[str] = set()
    casefolded: set[str] = set()
    for path in sorted(root.rglob('*')):
        if _is_link_or_reparse_point(path):
            raise ToolchainArchiveError(
                f'Link/reparse point in toolchain archive: {path}')
        if path.is_dir():
            continue
        if not path.is_file():
            raise ToolchainArchiveError(
                f'Non-regular entry in toolchain archive: {path}')
        relative = path.relative_to(root).as_posix()
        if relative == MANIFEST_NAME:
            continue
        _safe_relative(relative, 'toolchain archive path')
        folded = relative.casefold()
        if folded in casefolded:
            raise ToolchainArchiveError(
                f'Case-insensitive duplicate in toolchain archive: {relative}')
        casefolded.add(folded)
        actual_files.add(relative)
    if actual_files != set(referenced_paths):
        raise ToolchainArchiveError(
            'Toolchain archive contains unrecorded or missing files: '
            f'{sorted(actual_files ^ set(referenced_paths))!r}')
    _verify_directory_tree(root, set(referenced_paths))

    retained_files = sorted(
        file_records.values(), key=lambda item: item['path'])
    manifest = {
        'schema_version': 1,
        'id': ARCHIVE_ID,
        'status': 'complete-and-offline-verifiable',
        'profile_id': profile['id'],
        'profile_sha256': sha256_file(profile_path),
        'container_image_id': report_summary['container_image_id'],
        'snapshot': _snapshot_policy(profile),
        'package_inventory_count': len(binaries),
        'package_inventory_sha256': inventory_digest,
        'payload_tree_sha256': _payload_tree_sha256(retained_files),
        'binary_packages': sorted(
            binaries, key=lambda item: (item['package'], item['version'])),
        'source_packages': sorted(
            sources, key=lambda item: (item['package'], item['version'])),
        'files': retained_files,
    }
    _verify_repository_chain(
        root, profile, manifest['binary_packages'],
        manifest['source_packages'], file_records)
    _atomic_json(root / MANIFEST_NAME, manifest)
    return verify_archive(root, profile_path=profile_path)


def verify_archive(
        root: Path, *, profile_path: Path = DEFAULT_PROFILE,
        expected_container_image_id: str | None = None) -> dict:
    """Verify a retained toolchain tree using local bytes only."""
    root = root.absolute()
    if _is_link_or_reparse_point(root) or not root.is_dir():
        raise ToolchainArchiveError(
            f'Toolchain archive root is missing or unsafe: {root}')
    profile = _load_profile(profile_path)
    manifest = _load_json(root / MANIFEST_NAME, 'Toolchain archive manifest')
    expected_manifest_fields = {
        'schema_version', 'id', 'status', 'profile_id', 'profile_sha256',
        'container_image_id', 'snapshot', 'package_inventory_count',
        'package_inventory_sha256', 'payload_tree_sha256',
        'binary_packages', 'source_packages', 'files',
    }
    if (set(manifest) != expected_manifest_fields
            or manifest.get('schema_version') != 1
            or manifest.get('id') != ARCHIVE_ID
            or manifest.get('status') != 'complete-and-offline-verifiable'
            or manifest.get('profile_id') != profile['id']
            or manifest.get('profile_sha256') != sha256_file(profile_path)
            or manifest.get('snapshot') != _snapshot_policy(profile)):
        raise ToolchainArchiveError(
            'Toolchain archive manifest policy is stale or invalid.')
    container_image_id = manifest.get('container_image_id')
    if (not isinstance(container_image_id, str)
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', container_image_id)
            or (expected_container_image_id is not None
                and container_image_id != expected_container_image_id)):
        raise ToolchainArchiveError(
            'Toolchain archive container image id is invalid or mismatched.')

    file_values = manifest.get('files')
    if not isinstance(file_values, list) or not file_values:
        raise ToolchainArchiveError(
            'Toolchain archive has no retained-file inventory.')
    records: dict[str, dict] = {}
    folded_paths: set[str] = set()
    for item in file_values:
        if (not isinstance(item, dict)
                or set(item) != {'path', 'role', 'sha256', 'size'}):
            raise ToolchainArchiveError(
                'Toolchain retained-file record is invalid.')
        relative = item.get('path')
        digest = item.get('sha256')
        size = item.get('size')
        role = item.get('role')
        if (not isinstance(relative, str)
                or not isinstance(digest, str)
                or not HEX_SHA256.fullmatch(digest)
                or not isinstance(size, int) or size < 0
                or not isinstance(role, str) or not role):
            raise ToolchainArchiveError(
                'Toolchain retained-file record is incomplete.')
        _safe_relative(relative, 'retained toolchain path')
        folded = relative.casefold()
        if relative in records or folded in folded_paths:
            raise ToolchainArchiveError(
                f'Duplicate retained toolchain path: {relative}')
        path = _local_path(root, relative, 'retained toolchain path')
        if (_is_link_or_reparse_point(path) or not path.is_file()
                or path.stat().st_size != size
                or sha256_file(path) != digest):
            raise ToolchainArchiveError(
                f'Retained toolchain file changed: {relative}')
        folded_paths.add(folded)
        records[relative] = item

    actual_files: set[str] = set()
    actual_folded: set[str] = set()
    for path in sorted(root.rglob('*')):
        if _is_link_or_reparse_point(path):
            raise ToolchainArchiveError(
                f'Link/reparse point in toolchain archive: {path}')
        if path.is_dir():
            continue
        if not path.is_file():
            raise ToolchainArchiveError(
                f'Non-regular entry in toolchain archive: {path}')
        relative = path.relative_to(root).as_posix()
        _safe_relative(relative, 'toolchain archive path')
        folded = relative.casefold()
        if folded in actual_folded:
            raise ToolchainArchiveError(
                f'Case-insensitive duplicate in toolchain archive: {relative}')
        actual_folded.add(folded)
        actual_files.add(relative)
    if actual_files != {MANIFEST_NAME, *records}:
        raise ToolchainArchiveError(
            'Toolchain archive has missing, extra, or renamed files.')
    _verify_directory_tree(root, {MANIFEST_NAME, *records})
    if (not HEX_SHA256.fullmatch(
            str(manifest.get('payload_tree_sha256', '')))
            or manifest['payload_tree_sha256']
            != _payload_tree_sha256(records)):
        raise ToolchainArchiveError(
            'Toolchain archive payload-tree root SHA-256 is invalid.')

    binaries = manifest.get('binary_packages')
    sources = manifest.get('source_packages')
    if not isinstance(binaries, list) or not isinstance(sources, list):
        raise ToolchainArchiveError(
            'Toolchain package inventories are invalid.')
    packages: set[tuple[str, str]] = set()
    required_sources: set[tuple[str, str]] = set()
    deb_paths: set[str] = set()
    license_paths: set[str] = set()
    for item in binaries:
        if not isinstance(item, dict):
            raise ToolchainArchiveError('Binary-package record is invalid.')
        required = (
            'package', 'version', 'architecture', 'source_package',
            'source_version', 'deb_path', 'deb_sha256', 'deb_size',
            'license_path', 'license_sha256', 'license_size',
            'license_owner_package', 'license_member')
        if set(item) != set(required):
            raise ToolchainArchiveError('Binary-package record is incomplete.')
        textual = [
            item['package'], item['version'], item['architecture'],
            item['source_package'], item['source_version'], item['deb_path'],
            item['deb_sha256'], item['license_path'], item['license_sha256'],
            item['license_owner_package'], item['license_member'],
        ]
        if any(not isinstance(value, str) or not value for value in textual):
            raise ToolchainArchiveError('Binary-package record is invalid.')
        key = (item['package'], item['version'])
        if key in packages:
            raise ToolchainArchiveError(
                f'Duplicate binary-package record: {key!r}')
        packages.add(key)
        required_sources.add((item['source_package'], item['source_version']))
        for path_field, hash_field, size_field, role, used in (
                ('deb_path', 'deb_sha256', 'deb_size', 'binary-deb', deb_paths),
                ('license_path', 'license_sha256', 'license_size',
                 'binary-license', license_paths)):
            relative = item[path_field]
            record = records.get(relative)
            if (not isinstance(record, dict) or record.get('role') != role
                    or record.get('sha256') != item[hash_field]
                    or record.get('size') != item[size_field]
                    or relative in used):
                raise ToolchainArchiveError(
                    f'Binary package references invalid {role}: {relative}')
            used.add(relative)

    inventory = _normalized_inventory(binaries)
    inventory_digest = hashlib.sha256(inventory.encode('utf-8')).hexdigest()
    environment = profile['build_environment']
    if (len(binaries) != environment['package_inventory_count']
            or manifest.get('package_inventory_count') != len(binaries)
            or inventory_digest != environment['package_inventory_sha256']
            or manifest.get('package_inventory_sha256') != inventory_digest):
        raise ToolchainArchiveError(
            'Offline .deb inventory does not match the reviewed profile.')
    if deb_paths != {
            path for path, item in records.items()
            if item.get('role') == 'binary-deb'}:
        raise ToolchainArchiveError(
            'Offline .deb records are not one-to-one with binary packages.')
    if license_paths != {
            path for path, item in records.items()
            if item.get('role') == 'binary-license'}:
        raise ToolchainArchiveError(
            'Offline license records are not one-to-one with packages.')
    _verify_license_materials(root, binaries)

    actual_sources: set[tuple[str, str]] = set()
    source_file_paths: set[str] = set()
    ordered_sources = sorted(
        sources, key=lambda value: (value.get('package', ''),
                                    value.get('version', '')))
    for source_number, item in enumerate(ordered_sources, start=1):
        if (not isinstance(item, dict)
                or set(item) != {'files', 'package', 'version'}
                or not isinstance(item.get('package'), str)
                or not item['package']
                or not isinstance(item.get('version'), str)
                or not item['version']
                or not isinstance(item.get('files'), list)
                or not item['files']):
            raise ToolchainArchiveError('Source-package record is invalid.')
        key = (item['package'], item['version'])
        if key in actual_sources:
            raise ToolchainArchiveError(
                f'Duplicate source-package record: {key!r}')
        actual_sources.add(key)
        expected_source_directory = (
            f'sources/{source_number:04d}-{item["package"]}')
        dsc_count = 0
        for member in item['files']:
            if (not isinstance(member, dict)
                    or set(member) != {'path', 'sha256', 'size'}):
                raise ToolchainArchiveError(
                    'Source-package file record is invalid.')
            relative = member.get('path')
            record = records.get(relative) if isinstance(relative, str) else None
            if (not isinstance(record, dict)
                    or record.get('role') != 'source-package-file'
                    or member.get('sha256') != record.get('sha256')
                    or member.get('size') != record.get('size')
                    or relative in source_file_paths):
                raise ToolchainArchiveError(
                    f'Source package references an invalid file: {relative!r}')
            if PurePosixPath(relative).parent.as_posix() \
                    != expected_source_directory:
                raise ToolchainArchiveError(
                    f'Source package path is not canonical: {relative!r}')
            source_file_paths.add(relative)
            dsc_count += int(relative.endswith('.dsc'))
        if dsc_count != 1:
            raise ToolchainArchiveError(
                f'Source package lacks one exact .dsc: {key!r}')
    if actual_sources != required_sources:
        raise ToolchainArchiveError(
            'Offline source packages do not cover every binary package.')
    if len(sources) != environment['package_archive_policy'][
            'expected_source_package_count']:
        raise ToolchainArchiveError(
            'Offline source-package count does not match the reviewed profile.')
    if source_file_paths != {
            path for path, item in records.items()
            if item.get('role') == 'source-package-file'}:
        raise ToolchainArchiveError(
            'Offline source files are not fully mapped to source packages.')

    binary_rows = _read_tsv(
        _local_path(root, BINARY_MAP.as_posix(), 'binary map path'),
        10, 'FFmpeg binary-package map')
    expected_binary_rows = {
        (
            item['package'], item['version'], item['architecture'],
            item['source_package'], item['source_version'], item['deb_path'],
            item['license_path'], item['license_owner_package'],
            item['license_member'], 'install ok installed',
        )
        for item in binaries
    }
    if (len(binary_rows) != len(expected_binary_rows)
            or set(binary_rows) != expected_binary_rows):
        raise ToolchainArchiveError(
            'Binary-package map does not match the offline manifest.')
    source_rows = _read_tsv(
        _local_path(root, SOURCE_MAP.as_posix(), 'source map path'),
        3, 'FFmpeg source-package map')
    expected_source_rows: set[tuple[str, str, str]] = set()
    for item in sources:
        parents = {
            PurePosixPath(member['path']).parent.as_posix()
            for member in item['files']
        }
        if len(parents) != 1:
            raise ToolchainArchiveError(
                f'Source-package files span directories: {item["package"]}')
        expected_source_rows.add(
            (item['package'], item['version'], parents.pop()))
    if (len(source_rows) != len(expected_source_rows)
            or set(source_rows) != expected_source_rows):
        raise ToolchainArchiveError(
            'Source-package map does not match the offline manifest.')

    fixed_roles = {
        BINARY_MAP.as_posix(): 'binary-package-map',
        SOURCE_MAP.as_posix(): 'source-package-map',
        TOOLCHAIN_REPORT.as_posix(): 'toolchain-report',
        SIGNATURE_MAP.as_posix(): 'signature-verification',
    }
    for path, role in fixed_roles.items():
        if (records.get(path, {}).get('role') != role
                or sum(item.get('role') == role
                       for item in records.values()) != 1):
            raise ToolchainArchiveError(
                f'Toolchain archive must contain one {role}.')
    _verify_repository_chain(root, profile, binaries, sources, records)
    claimed_paths = {
        *fixed_roles, *deb_paths, *license_paths, *source_file_paths,
        *_expected_repository_paths(profile),
    }
    if set(records) != claimed_paths:
        raise ToolchainArchiveError(
            'Toolchain archive manifest contains unclaimed extra files.')
    report_path = _local_path(
        root, TOOLCHAIN_REPORT.as_posix(), 'toolchain report path')
    summary = _verify_report(report_path, profile)
    if summary['container_image_id'] != container_image_id:
        raise ToolchainArchiveError(
            'Retained toolchain report names another container image.')
    return manifest


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Record or offline-verify the FFmpeg Ubuntu toolchain')
    parser.add_argument('--profile', type=Path, default=DEFAULT_PROFILE)
    subparsers = parser.add_subparsers(dest='command', required=True)
    record = subparsers.add_parser('record')
    record.add_argument('--archive', type=Path, required=True)
    record.add_argument('--toolchain-report', type=Path, required=True)
    verify = subparsers.add_parser('verify')
    verify.add_argument('--archive', type=Path, required=True)
    verify.add_argument('--container-image-id')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'record':
            manifest = record_archive(
                args.archive, args.toolchain_report,
                profile_path=args.profile)
            print(
                'FFmpeg Ubuntu toolchain archive recorded and verified: '
                f'{args.archive} ({manifest["package_inventory_count"]} '
                'binary packages)')
        else:
            manifest = verify_archive(
                args.archive, profile_path=args.profile,
                expected_container_image_id=args.container_image_id)
            print(
                'FFmpeg Ubuntu toolchain archive verified offline: '
                f'{args.archive} ({manifest["package_inventory_count"]} '
                'binary packages)')
    except ToolchainArchiveError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
