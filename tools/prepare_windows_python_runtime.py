#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Provision the exact reviewed CPython Windows x64 runtime.

The target interpreter is not resolved through ``setup-python``.  Its full
python.org ZIP, official release-metadata checksum, size, and every runtime PE
are pinned in ``release/windows_python_runtime_manifest.json``.  Before the
interpreter is used, every extracted regular file and directory is compared
with that hash-pinned ZIP.  This also rejects added Python startup hooks such
as ``sitecustomize.py`` and ``.pth`` files that a PE-only inventory cannot see.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import tempfile
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = (
    PROJECT_ROOT / 'release' / 'windows_python_runtime_manifest.json')
DEFAULT_OUTPUT = PROJECT_ROOT / '.python-runtime'
DEFAULT_CACHE = PROJECT_ROOT / '.release-cache' / 'python'
CHUNK_SIZE = 1024 * 1024
PE_SUFFIXES = frozenset({'.dll', '.exe', '.ocx', '.pyd'})


class RuntimeProvisionError(RuntimeError):
    """The fixed Python runtime could not be verified or prepared."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _is_link_or_reparse(path: Path) -> bool:
    if path.is_symlink():
        return True
    junction = getattr(path, 'is_junction', None)
    if callable(junction) and junction():
        return True
    try:
        attributes = getattr(path.lstat(), 'st_file_attributes', 0)
    except OSError:
        return True
    # ``stat.FILE_ATTRIBUTE_REPARSE_POINT`` is available on Windows.  Use its
    # documented value as a fallback so uncommon reparse tags also fail closed.
    return bool(attributes & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))


def load_manifest(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeProvisionError(
            f'Runtime manifest cannot be read: {path}') from exc
    artifact = value.get('artifact') if isinstance(value, dict) else None
    artifact_license = (
        value.get('artifact_license') if isinstance(value, dict) else None)
    target = value.get('target') if isinstance(value, dict) else None
    files = value.get('files') if isinstance(value, dict) else None
    if (not isinstance(value, dict) or value.get('schema_version') != 1
            or not isinstance(target, dict)
            or target.get('python') != '3.14.10'
            or target.get('architecture') != 'win_amd64'
            or target.get('gil') != 'enabled'
            or not isinstance(artifact, dict)
            or not isinstance(artifact_license, dict)
            or not isinstance(files, list) or not files):
        raise RuntimeProvisionError('Runtime manifest is incomplete.')
    required_strings = (
        'filename', 'sha256', 'source_url', 'official_metadata_url',
        'official_metadata_id')
    if (any(not isinstance(artifact.get(name), str) or not artifact[name]
            for name in required_strings)
            or Path(artifact['filename']).name != artifact['filename']
            or not artifact['source_url'].startswith('https://www.python.org/')
            or not artifact['official_metadata_url'].startswith(
                'https://www.python.org/')
            or len(artifact['sha256']) != 64
            or any(char not in '0123456789abcdef' for char in artifact['sha256'])
            or not isinstance(artifact.get('size'), int)
            or isinstance(artifact['size'], bool) or artifact['size'] <= 0
            or not isinstance(artifact.get('official_metadata_size'), int)
            or isinstance(artifact['official_metadata_size'], bool)
            or artifact['official_metadata_size'] <= 0
            or not isinstance(artifact.get('official_metadata_sha256'), str)
            or len(artifact['official_metadata_sha256']) != 64
            or any(char not in '0123456789abcdef'
                   for char in artifact['official_metadata_sha256'])):
        raise RuntimeProvisionError('Runtime artifact identity is invalid.')
    if (artifact_license.get('path') != 'LICENSE.txt'
            or not isinstance(artifact_license.get('size'), int)
            or isinstance(artifact_license['size'], bool)
            or artifact_license['size'] <= 0
            or not isinstance(artifact_license.get('sha256'), str)
            or len(artifact_license['sha256']) != 64
            or any(char not in '0123456789abcdef'
                   for char in artifact_license['sha256'])):
        raise RuntimeProvisionError('Runtime artifact license identity is invalid.')
    return value


def verify_official_metadata(
        manifest: dict, cache: Path, *, timeout: float,
        allow_download: bool = True) -> dict:
    artifact = manifest['artifact']
    metadata_name = Path(
        urlparse(artifact['official_metadata_url']).path).name
    if not metadata_name or Path(metadata_name).name != metadata_name:
        raise RuntimeProvisionError('Official metadata URL has an unsafe filename.')
    cache.mkdir(parents=True, exist_ok=True)
    metadata_path = cache / metadata_name
    if metadata_path.exists():
        if not metadata_path.is_file() or _is_link_or_reparse(metadata_path):
            raise RuntimeProvisionError('Cached official metadata is unsafe.')
        metadata_bytes = metadata_path.read_bytes()
    else:
        if not allow_download:
            raise RuntimeProvisionError(
                f'Cached official metadata is missing: {metadata_path}')
        request = urllib.request.Request(
            artifact['official_metadata_url'],
            headers={'User-Agent': 'EasySort fixed-runtime provisioner/1'})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                metadata_bytes = response.read(
                    artifact['official_metadata_size'] + 1)
        except OSError as exc:
            raise RuntimeProvisionError(
                'Official python.org Windows release metadata is unavailable.') from exc
        if (len(metadata_bytes) != artifact['official_metadata_size']
                or hashlib.sha256(metadata_bytes).hexdigest()
                != artifact['official_metadata_sha256']):
            raise RuntimeProvisionError(
                'Official release metadata size or SHA-256 changed.')
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f'.{metadata_name}.', suffix='.tmp', dir=cache)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(metadata_bytes)
            os.replace(temporary_name, metadata_path)
        finally:
            Path(temporary_name).unlink(missing_ok=True)
    if (len(metadata_bytes) != artifact['official_metadata_size']
            or hashlib.sha256(metadata_bytes).hexdigest()
            != artifact['official_metadata_sha256']):
        raise RuntimeProvisionError(
            'Cached official release metadata size or SHA-256 changed.')
    try:
        metadata = json.loads(metadata_bytes.decode('utf-8'))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeProvisionError(
            'Official python.org Windows release metadata is invalid.') from exc
    matches = [
        item for item in metadata.get('versions', [])
        if isinstance(item, dict)
        and item.get('id') == artifact['official_metadata_id']]
    if len(matches) != 1:
        raise RuntimeProvisionError(
            'Official release metadata lacks the reviewed normal-GIL x64 entry.')
    entry = matches[0]
    if (entry.get('url') != artifact['source_url']
            or entry.get('hash') != {'sha256': artifact['sha256']}
            or entry.get('executable') != '.\\python.exe'
            or 'free-threaded' in str(entry.get('display-name', '')).casefold()):
        raise RuntimeProvisionError(
            'Official release metadata does not match the reviewed runtime.')
    return {
        'url': artifact['official_metadata_url'],
        'sha256': hashlib.sha256(metadata_bytes).hexdigest(),
        'entry_id': artifact['official_metadata_id'],
        'artifact_sha256': artifact['sha256'],
    }


def verify_archive(path: Path, manifest: dict) -> None:
    artifact = manifest['artifact']
    if not path.is_file() or _is_link_or_reparse(path):
        raise RuntimeProvisionError(f'Runtime archive is missing or unsafe: {path}')
    if path.stat().st_size != artifact['size']:
        raise RuntimeProvisionError('Runtime archive size does not match the manifest.')
    if sha256_file(path) != artifact['sha256']:
        raise RuntimeProvisionError('Runtime archive SHA-256 does not match the manifest.')


def download_archive(
        manifest: dict, destination: Path, *, timeout: float) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{destination.name}.', suffix='.tmp', dir=destination.parent)
    try:
        digest = hashlib.sha256()
        size = 0
        request = urllib.request.Request(
            manifest['artifact']['source_url'],
            headers={'User-Agent': 'EasySort fixed-runtime provisioner/1'})
        with os.fdopen(descriptor, 'wb') as stream, \
                urllib.request.urlopen(request, timeout=timeout) as response:
            while True:
                chunk = response.read(CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
                stream.write(chunk)
        if (size != manifest['artifact']['size']
                or digest.hexdigest() != manifest['artifact']['sha256']):
            raise RuntimeProvisionError(
                'Downloaded runtime does not match the reviewed size and SHA-256.')
        os.replace(temporary_name, destination)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def _safe_member(info: zipfile.ZipInfo, seen: set[str]) -> PurePosixPath:
    path = PurePosixPath(info.filename)
    if (path.is_absolute() or '\\' in info.filename
            or any(part in ('', '.', '..') for part in path.parts)):
        raise RuntimeProvisionError(
            f'Runtime ZIP contains an unsafe member: {info.filename!r}')
    reserved = {
        'con', 'prn', 'aux', 'nul',
        *(f'com{number}' for number in range(1, 10)),
        *(f'lpt{number}' for number in range(1, 10)),
    }
    for part in path.parts:
        device = part.split('.', 1)[0].casefold()
        if (':' in part or part.endswith((' ', '.'))
                or any(ord(character) < 32 for character in part)
                or device in reserved):
            raise RuntimeProvisionError(
                f'Runtime ZIP contains an unsafe Windows member: '
                f'{info.filename!r}')
    folded = path.as_posix().casefold()
    if folded in seen:
        raise RuntimeProvisionError(
            f'Runtime ZIP contains a case-insensitive duplicate: {info.filename}')
    seen.add(folded)
    unix_mode = info.external_attr >> 16
    file_type = stat.S_IFMT(unix_mode)
    if (info.flag_bits & 1 or stat.S_ISLNK(unix_mode)
            or stat.S_ISCHR(unix_mode) or stat.S_ISBLK(unix_mode)
            or stat.S_ISFIFO(unix_mode) or stat.S_ISSOCK(unix_mode)
            or (file_type and not (
                stat.S_ISREG(unix_mode) or stat.S_ISDIR(unix_mode)))):
        raise RuntimeProvisionError(
            f'Runtime ZIP contains an unsupported member: {info.filename}')
    return path


def _archive_inventory(archive_path: Path) -> tuple[dict[str, dict], dict[str, str]]:
    """Return the exact regular-file and directory graph in the pinned ZIP."""
    expected_files: dict[str, dict] = {}
    expected_directories: dict[str, str] = {}
    seen: set[str] = set()

    def add_directory(relative: PurePosixPath) -> None:
        value = relative.as_posix()
        folded = value.casefold()
        previous = expected_directories.get(folded)
        if previous is not None and previous != value:
            raise RuntimeProvisionError(
                'Runtime ZIP contains a case-insensitive directory collision.')
        if folded in expected_files:
            raise RuntimeProvisionError(
                'Runtime ZIP uses one path as both a file and directory.')
        expected_directories[folded] = value

    try:
        with zipfile.ZipFile(archive_path) as archive:
            for info in archive.infolist():
                relative = _safe_member(info, seen)
                parents = list(relative.parents)
                for parent in reversed(parents[:-1]):
                    add_directory(parent)
                folded = relative.as_posix().casefold()
                if info.is_dir():
                    add_directory(relative)
                    continue
                if folded in expected_directories:
                    raise RuntimeProvisionError(
                        'Runtime ZIP uses one path as both a file and directory.')
                digest = hashlib.sha256()
                size = 0
                with archive.open(info) as stream:
                    for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
                        digest.update(chunk)
                        size += len(chunk)
                if size != info.file_size:
                    raise RuntimeProvisionError(
                        f'Runtime ZIP member size changed: {relative.as_posix()}')
                expected_files[folded] = {
                    'path': relative.as_posix(),
                    'size': size,
                    'sha256': digest.hexdigest(),
                }
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        if isinstance(exc, RuntimeProvisionError):
            raise
        raise RuntimeProvisionError(
            'Runtime ZIP cannot be inventoried safely.') from exc
    return expected_files, expected_directories


def extract_archive(archive_path: Path, destination: Path) -> None:
    if destination.exists():
        raise RuntimeProvisionError(
            f'Runtime output already exists but is not verified: {destination}')
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(
        prefix=f'.{destination.name}.', dir=destination.parent))
    try:
        seen: set[str] = set()
        try:
            with zipfile.ZipFile(archive_path) as archive:
                for info in archive.infolist():
                    relative = _safe_member(info, seen)
                    target = temporary.joinpath(*relative.parts)
                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(info) as source, target.open('wb') as output:
                        shutil.copyfileobj(source, output, CHUNK_SIZE)
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            if isinstance(exc, RuntimeProvisionError):
                raise
            raise RuntimeProvisionError('Runtime ZIP cannot be extracted safely.') from exc
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def _verify_no_alternate_streams(path: Path) -> None:
    """Reject NTFS alternate data streams when the Windows API is available."""
    if os.name != 'nt':
        return
    try:
        import ctypes
        from ctypes import wintypes

        class WIN32_FIND_STREAM_DATA(ctypes.Structure):
            _fields_ = [
                ('StreamSize', ctypes.c_longlong),
                ('cStreamName', wintypes.WCHAR * 296),
            ]

        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        find_first = kernel32.FindFirstStreamW
        find_first.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.POINTER(WIN32_FIND_STREAM_DATA), wintypes.DWORD,
        ]
        find_first.restype = wintypes.HANDLE
        find_next = kernel32.FindNextStreamW
        find_next.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(WIN32_FIND_STREAM_DATA)]
        find_next.restype = wintypes.BOOL
        find_close = kernel32.FindClose
        find_close.argtypes = [wintypes.HANDLE]
        find_close.restype = wintypes.BOOL
        data = WIN32_FIND_STREAM_DATA()
        handle = find_first(str(path), 0, ctypes.byref(data), 0)
        invalid = wintypes.HANDLE(-1).value
        if handle == invalid:
            error = ctypes.get_last_error()
            # ERROR_HANDLE_EOF means the filesystem reports no streams.
            if error == 38:
                return
            raise RuntimeProvisionError(
                f'Could not inspect runtime data streams: {path}')
        streams = []
        try:
            streams.append(data.cStreamName)
            while find_next(handle, ctypes.byref(data)):
                streams.append(data.cStreamName)
            error = ctypes.get_last_error()
            if error not in (0, 38):
                raise RuntimeProvisionError(
                    f'Could not enumerate runtime data streams: {path}')
        finally:
            find_close(handle)
        if streams != ['::$DATA']:
            raise RuntimeProvisionError(
                f'Runtime file has an alternate data stream: {path}')
    except RuntimeProvisionError:
        raise
    except (AttributeError, OSError) as exc:
        raise RuntimeProvisionError(
            f'Could not verify runtime data streams: {path}') from exc


def _verify_extracted_tree(root: Path, archive_path: Path) -> None:
    expected_files, expected_directories = _archive_inventory(archive_path)
    actual_files: dict[str, Path] = {}
    actual_directories: dict[str, str] = {}

    def walk(directory: Path, relative: PurePosixPath | None = None) -> None:
        relative = relative or PurePosixPath()
        try:
            with os.scandir(directory) as iterator:
                entries = sorted(
                    iterator, key=lambda item: item.name.casefold())
        except OSError as exc:
            raise RuntimeProvisionError(
                f'Runtime directory cannot be enumerated: {directory}') from exc
        for entry in entries:
            path = Path(entry.path)
            child = relative / entry.name
            value = child.as_posix()
            folded = value.casefold()
            if _is_link_or_reparse(path):
                raise RuntimeProvisionError(
                    f'Runtime contains filesystem indirection: {value}')
            try:
                details = path.lstat()
            except OSError as exc:
                raise RuntimeProvisionError(
                    f'Runtime entry cannot be inspected: {value}') from exc
            if entry.is_dir(follow_symlinks=False):
                previous = actual_directories.get(folded)
                if previous is not None and previous != value:
                    raise RuntimeProvisionError(
                        'Runtime contains a case-insensitive directory '
                        'collision.')
                if folded in actual_files:
                    raise RuntimeProvisionError(
                        'Runtime uses one path as both a file and directory.')
                actual_directories[folded] = value
                walk(path, child)
            elif entry.is_file(follow_symlinks=False) and stat.S_ISREG(
                    details.st_mode):
                if getattr(details, 'st_nlink', 1) != 1:
                    raise RuntimeProvisionError(
                        f'Runtime contains a hard-linked file: {value}')
                if folded in actual_files or folded in actual_directories:
                    raise RuntimeProvisionError(
                        'Runtime contains a case-insensitive path collision.')
                actual_files[folded] = path
            else:
                raise RuntimeProvisionError(
                    f'Runtime contains a non-regular entry: {value}')

    walk(root)
    if set(actual_directories) != set(expected_directories):
        missing = sorted(set(expected_directories) - set(actual_directories))
        extra = sorted(set(actual_directories) - set(expected_directories))
        raise RuntimeProvisionError(
            'Runtime directory inventory does not match the reviewed ZIP '
            f'(missing={missing[:3]}, extra={extra[:3]}).')
    if set(actual_files) != set(expected_files):
        missing = sorted(set(expected_files) - set(actual_files))
        extra = sorted(set(actual_files) - set(expected_files))
        raise RuntimeProvisionError(
            'Runtime file inventory does not match the reviewed ZIP '
            f'(missing={missing[:3]}, extra={extra[:3]}).')
    for folded, path in actual_files.items():
        expected = expected_files[folded]
        _verify_no_alternate_streams(path)
        if (path.stat().st_size != expected['size']
                or sha256_file(path) != expected['sha256']):
            raise RuntimeProvisionError(
                f'Runtime file does not match the reviewed ZIP: '
                f'{expected["path"]}')


def verify_runtime(root: Path, manifest: dict, archive_path: Path) -> None:
    if not root.is_dir() or _is_link_or_reparse(root):
        raise RuntimeProvisionError(f'Runtime directory is missing or unsafe: {root}')
    _verify_extracted_tree(root, archive_path)
    expected = {item['path'].casefold(): item for item in manifest['files']}
    if len(expected) != len(manifest['files']):
        raise RuntimeProvisionError('Runtime PE manifest contains duplicate paths.')
    actual: dict[str, Path] = {}
    for relative_directory in (Path('.'), Path('DLLs')):
        directory = root / relative_directory
        if not directory.is_dir() or _is_link_or_reparse(directory):
            raise RuntimeProvisionError(
                f'Runtime directory is missing or unsafe: {relative_directory}')
        for path in directory.iterdir():
            if (path.is_file() and not _is_link_or_reparse(path)
                    and path.suffix.casefold() in PE_SUFFIXES):
                relative = path.relative_to(root).as_posix()
                folded = relative.casefold()
                if folded in actual:
                    raise RuntimeProvisionError('Runtime contains duplicate PE paths.')
                actual[folded] = path
    if set(actual) != set(expected):
        raise RuntimeProvisionError(
            'Runtime PE inventory does not exactly match the reviewed manifest.')
    for folded, path in actual.items():
        item = expected[folded]
        if (path.stat().st_size != item.get('size')
                or sha256_file(path) != item.get('sha256')):
            raise RuntimeProvisionError(
                f'Runtime PE does not match the reviewed manifest: {item["path"]}')
    license_entry = manifest['artifact_license']
    license_path = root / license_entry['path']
    if (not license_path.is_file() or _is_link_or_reparse(license_path)
            or license_path.stat().st_size != license_entry['size']
            or sha256_file(license_path) != license_entry['sha256']):
        raise RuntimeProvisionError(
            'Runtime LICENSE.txt does not match the reviewed Windows license.')
    version_file = root / 'python.exe'
    if not version_file.is_file():
        raise RuntimeProvisionError('Reviewed runtime has no python.exe.')


def prepare(
        manifest_path: Path, output: Path, cache: Path, *,
        verify_only: bool = False, timeout: float = 120.0) -> dict:
    manifest = load_manifest(manifest_path)
    output = output.absolute()
    cache = cache.absolute()
    if output.exists():
        metadata_evidence = verify_official_metadata(
            manifest, cache, timeout=timeout,
            allow_download=not verify_only)
        archive_path = cache / manifest['artifact']['filename']
        verify_archive(archive_path, manifest)
        verify_runtime(output, manifest, archive_path)
        return {
            'runtime': str(output),
            'downloaded': False,
            'verified': True,
            'official_metadata': metadata_evidence,
            'runtime_manifest_sha256': sha256_file(manifest_path),
        }
    if verify_only:
        raise RuntimeProvisionError(f'Runtime output does not exist: {output}')
    metadata_evidence = verify_official_metadata(
        manifest, cache, timeout=timeout)
    archive_path = cache / manifest['artifact']['filename']
    if archive_path.exists():
        verify_archive(archive_path, manifest)
    else:
        download_archive(manifest, archive_path, timeout=timeout)
    verify_archive(archive_path, manifest)
    extract_archive(archive_path, output)
    verify_runtime(output, manifest, archive_path)
    return {
        'runtime': str(output),
        'downloaded': True,
        'verified': True,
        'artifact': {
            'filename': manifest['artifact']['filename'],
            'size': manifest['artifact']['size'],
            'sha256': manifest['artifact']['sha256'],
        },
        'official_metadata': metadata_evidence,
        'runtime_manifest_sha256': sha256_file(manifest_path),
    }


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Provision the fixed CPython 3.14.10 Windows x64 runtime')
    parser.add_argument('--manifest', type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--cache', type=Path, default=DEFAULT_CACHE)
    parser.add_argument('--verify-only', action='store_true')
    parser.add_argument('--timeout', type=float, default=120.0)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        evidence = prepare(
            args.manifest, args.output, args.cache,
            verify_only=args.verify_only, timeout=args.timeout)
    except RuntimeProvisionError as exc:
        print(f'Windows Python runtime preparation failed: {exc}', file=os.sys.stderr)
        return 1
    print(json.dumps(evidence, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
