#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit PDFium's pinned DEPS graph for the pypdfium2 Windows wheel.

This intentionally does not execute a DEPS file.  It accepts the small,
documented expression subset used by Chromium DEPS and rejects everything
else.  The committed manifest is provisional: it records immutable revisions
and binary-object hashes, but cannot declare corresponding source complete
until every selected source/archive and its license material is bundled.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath, PureWindowsPath


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = PROJECT_ROOT / 'release' / 'pdfium_deps_sources.json'
DEFAULT_MAIN_MANIFEST = PROJECT_ROOT / 'release' / 'third_party_sources.json'
DEFAULT_BINARY_AUDIT = (
    PROJECT_ROOT / 'release' / 'pdfium_binary_materials_audit.json')
OUTPUT_MANIFEST = 'manifest.json'
EVIDENCE_DIR = 'deps-evidence'
CHUNK_SIZE = 1024 * 1024
MAX_DEPS_SIZE = 4 * 1024 * 1024
MAX_EMBEDDED_EVIDENCE_SIZE = 32 * 1024 * 1024
MAX_GO_BINARY_SIZE = 128 * 1024 * 1024
HEX40 = re.compile(r'^[0-9a-f]{40}$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')
SAFE_NAME = re.compile(r'^[A-Za-z0-9_.-]+$')
WINDOWS_FORBIDDEN = re.compile(r'[<>:"\\|?*\x00-\x1f]')
WINDOWS_RESERVED = frozenset({
    'aux', 'clock$', 'con', 'nul', 'prn',
    *(f'com{number}' for number in range(1, 10)),
    *(f'lpt{number}' for number in range(1, 10)),
})
EXPECTED_GN_ARGS = {
    'use_glib': False,
    'use_siso': False,
    'is_debug': False,
    'treat_warnings_as_errors': False,
    'is_component_build': False,
    'pdf_is_standalone': True,
    'pdf_use_partition_alloc': False,
    'pdf_enable_v8': False,
    'pdf_enable_xfa': False,
    'pdf_use_skia': False,
}
GO_BUILD_INFO_MAGIC = b'\xff Go buildinf:'
GO_MODULE_INFO_START = bytes.fromhex(
    '3077af0c9274080241e1c107e6d618e6')
GO_MODULE_INFO_END = bytes.fromhex(
    'f932433186182072008242104116d8f2')


class PdfiumDepsError(RuntimeError):
    """The PDFium dependency evidence is incomplete, changed, or unsafe."""


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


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


def _safe_leaf(value: str, label: str) -> str:
    posix = PurePosixPath(value)
    windows = PureWindowsPath(value)
    basename = value.rstrip(' .').split('.', 1)[0].casefold()
    if (not value or len(posix.parts) != 1 or posix.is_absolute()
            or '\\' in value or windows.is_absolute() or windows.drive
            or WINDOWS_FORBIDDEN.search(value) or value.rstrip(' .') != value
            or basename in WINDOWS_RESERVED or not SAFE_NAME.fullmatch(value)):
        raise PdfiumDepsError(f'Unsafe {label}: {value!r}')
    return value


def _safe_archive_member(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    windows = PureWindowsPath(value)
    if (path.is_absolute() or not path.parts or '\\' in value
            or windows.is_absolute() or windows.drive
            or any(part in ('', '.', '..') for part in path.parts)):
        raise PdfiumDepsError(f'Unsafe PDFium archive member: {value!r}')
    for part in path.parts:
        basename = part.rstrip(' .').split('.', 1)[0].casefold()
        if (WINDOWS_FORBIDDEN.search(part) or part.rstrip(' .') != part
                or basename in WINDOWS_RESERVED):
            raise PdfiumDepsError(f'Unsafe PDFium archive member: {value!r}')
    return path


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


def _run_checked(command: list[str], *, cwd: Path, env: dict[str, str],
                 timeout: float, stdout=None) -> str:
    capture = stdout is None
    try:
        result = subprocess.run(
            command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else stdout,
            stderr=subprocess.PIPE, text=capture, check=False,
            timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise PdfiumDepsError(
            f'Cannot run source command: {command[0]}') from exc
    if result.returncode:
        error = result.stderr
        if isinstance(error, bytes):
            error = error.decode('utf-8', errors='replace')
        raise PdfiumDepsError(
            f'Source command failed ({command[0]}): '
            f'{str(error).strip()[:2000]}')
    return result.stdout.strip() if isinstance(result.stdout, str) else ''


def _git_archive_names(item: dict) -> tuple[str, str]:
    slug = re.sub(r'[^A-Za-z0-9]+', '-', item['path']).strip('-').lower()
    filename = f'{slug}-{item["commit"][:12]}.tar.gz'
    prefix = f'{slug}-{item["commit"]}/'
    _safe_leaf(filename, 'Git dependency archive filename')
    return filename, prefix


def _canonical_git_archive(item: dict, destination: Path, *,
                           timeout: float = 600.0) -> dict:
    git = shutil.which('git')
    gzip = shutil.which('gzip')
    if not git or not gzip:
        raise PdfiumDepsError('Git and GNU gzip are required.')
    filename, prefix = _git_archive_names(item)
    environment = os.environ.copy()
    environment.update({
        'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_TERMINAL_PROMPT': '0',
        'LC_ALL': 'C',
    })
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
            prefix=f'.{filename}.', dir=destination.parent) as temporary_name:
        temporary = Path(temporary_name)
        repository = temporary / 'repository.git'
        raw_tar = temporary / 'source.tar'
        generated = temporary / filename
        _run_checked(
            [git, '-c', 'protocol.file.allow=never', 'init', '--bare',
             str(repository)], cwd=temporary, env=environment,
            timeout=timeout)
        _run_checked(
            [git, '-C', str(repository), '-c', 'protocol.file.allow=never',
             'fetch', '--no-tags', '--depth=1', item['repository'],
             item['commit']], cwd=temporary, env=environment,
            timeout=timeout)
        commit = _run_checked(
            [git, '-C', str(repository), 'rev-parse',
             'FETCH_HEAD^{commit}'], cwd=temporary, env=environment,
            timeout=timeout)
        tree = _run_checked(
            [git, '-C', str(repository), 'rev-parse', 'FETCH_HEAD^{tree}'],
            cwd=temporary, env=environment, timeout=timeout)
        if commit != item['commit'] or tree != item['tree']:
            raise PdfiumDepsError(
                f'Git commit/tree mismatch for PDFium dependency {item["path"]}.')
        with raw_tar.open('wb') as stream:
            _run_checked(
                [git, '-C', str(repository), 'archive', '--format=tar',
                 f'--prefix={prefix}', commit], cwd=temporary,
                env=environment, timeout=timeout, stdout=stream)
        with generated.open('wb') as stream:
            _run_checked(
                [gzip, '-n', '-6', '-c', str(raw_tar)], cwd=temporary,
                env=environment, timeout=timeout, stdout=stream)
        with generated.open('r+b') as stream:
            header = stream.read(10)
            if header[:9] != b'\x1f\x8b\x08\x00\x00\x00\x00\x00\x00':
                raise PdfiumDepsError('GNU gzip produced a non-canonical header.')
            stream.seek(9)
            stream.write(b'\x03')
        os.replace(generated, destination)
    return {
        'path': item['path'],
        'repository': item['repository'],
        'commit': item['commit'],
        'tree': item['tree'],
        'archive_filename': filename,
        'archive_prefix': prefix,
        'archive_sha256': sha256_file(destination),
        'archive_size': destination.stat().st_size,
    }


def inventory_git_sources(config: dict, output: Path, *, jobs: int = 4,
                          timeout: float = 600.0) -> dict:
    if jobs < 1 or jobs > 16:
        raise PdfiumDepsError('Git inventory jobs must be between 1 and 16.')
    if output.exists() and (
            not output.is_dir() or _is_link_or_reparse_point(output)):
        raise PdfiumDepsError(f'Unsafe Git inventory directory: {output}')
    output.mkdir(parents=True, exist_ok=True)
    entries = [item for item in config['dependencies'] if item['type'] == 'git']

    def build(item: dict) -> dict:
        filename, _prefix = _git_archive_names(item)
        destination = output / filename
        if destination.exists():
            raise PdfiumDepsError(
                f'Git inventory archive already exists: {filename}')
        return _canonical_git_archive(item, destination, timeout=timeout)

    with ThreadPoolExecutor(max_workers=jobs) as executor:
        records = list(executor.map(build, entries))
    records.sort(key=lambda item: item['path'])
    result = {
        'schema_version': 1,
        'parent_source_id': config['parent_source_id'],
        'archive_count': len(records),
        'archives': records,
    }
    _atomic_json(output / 'git-inventory.json', result)
    return result


def _exact_regular_files(root: Path, expected: set[str], label: str) -> None:
    if (not root.is_dir() or _is_link_or_reparse_point(root)):
        raise PdfiumDepsError(f'Unsafe {label} directory: {root}')
    try:
        entries = list(root.iterdir())
    except OSError as exc:
        raise PdfiumDepsError(f'Cannot inspect {label} directory.') from exc
    actual = set()
    for entry in entries:
        if (not entry.is_file() or _is_link_or_reparse_point(entry)
                or entry.name in actual):
            raise PdfiumDepsError(f'{label} inventory is not exact.')
        actual.add(entry.name)
    if actual != expected:
        raise PdfiumDepsError(f'{label} inventory is not exact.')


def verify_git_archive_inventory(config: dict, root: Path) -> dict:
    """Verify all canonical Git archives without using the network."""
    pin = config['git_archive_inventory']
    manifest_name = pin['filename']
    manifest_path = root / manifest_name
    if (not manifest_path.is_file()
            or _is_link_or_reparse_point(manifest_path)
            or manifest_path.stat().st_size != pin['size']
            or sha256_file(manifest_path) != pin['sha256']):
        raise PdfiumDepsError('Pinned PDFium Git inventory does not match.')
    try:
        inventory = json.loads(manifest_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PdfiumDepsError('Cannot read PDFium Git inventory.') from exc
    if (not isinstance(inventory, dict)
            or set(inventory) != {
                'schema_version', 'parent_source_id', 'archive_count',
                'archives'}
            or inventory.get('schema_version') != 1
            or inventory.get('parent_source_id') != config['parent_source_id']
            or inventory.get('archive_count') != pin['archive_count']
            or not isinstance(inventory.get('archives'), list)):
        raise PdfiumDepsError('Invalid PDFium Git inventory.')

    expected_items = {
        item['path']: item for item in config['dependencies']
        if item['type'] == 'git'}
    records = inventory['archives']
    if ([record.get('path') for record in records]
            != sorted(expected_items)):
        raise PdfiumDepsError('PDFium Git inventory paths changed.')
    expected_files = {manifest_name}
    exact_keys = {
        'path', 'repository', 'commit', 'tree', 'archive_filename',
        'archive_prefix', 'archive_sha256', 'archive_size'}
    for record in records:
        if not isinstance(record, dict) or set(record) != exact_keys:
            raise PdfiumDepsError('Invalid PDFium Git archive record.')
        item = expected_items[record['path']]
        filename, prefix = _git_archive_names(item)
        if (record['repository'] != item['repository']
                or record['commit'] != item['commit']
                or record['tree'] != item['tree']
                or record['archive_filename'] != filename
                or record['archive_prefix'] != prefix
                or not HEX64.fullmatch(str(record['archive_sha256']))
                or not isinstance(record['archive_size'], int)
                or isinstance(record['archive_size'], bool)
                or record['archive_size'] <= 0):
            raise PdfiumDepsError('PDFium Git archive record changed.')
        expected_files.add(filename)
        archive = root / filename
        if (not archive.is_file() or _is_link_or_reparse_point(archive)
                or archive.stat().st_size != record['archive_size']
                or sha256_file(archive) != record['archive_sha256']):
            raise PdfiumDepsError(
                f'PDFium Git archive does not match: {filename}')
    _exact_regular_files(root, expected_files, 'PDFium Git archive')
    return inventory


def _binary_material_records(config: dict) -> list[tuple[str, dict]]:
    records = [
        (f'{item["type"]}:{item["path"]}', item)
        for item in config['dependencies'] if item['type'] in ('cipd', 'gcs')]
    records.extend(
        (f'auxiliary:{item["id"]}', item)
        for item in config['observed_auxiliary_materials'])
    return records


def _verified_candidate_sources(source_mapping: dict) -> list[dict]:
    single_present = 'verified_candidate_source' in source_mapping
    multiple_present = 'verified_candidate_sources' in source_mapping
    if single_present and multiple_present:
        raise PdfiumDepsError(
            'Candidate source mapping cannot use singular and plural forms.')
    if single_present:
        return [source_mapping['verified_candidate_source']]
    if multiple_present:
        candidates = source_mapping['verified_candidate_sources']
        if not isinstance(candidates, list) or not candidates:
            raise PdfiumDepsError('Invalid candidate-source list.')
        return candidates
    return []


def load_binary_material_audit(path: Path, config: dict) -> dict:
    """Load the fail-closed audit of evidence embedded in binary materials."""
    try:
        if not path.is_file() or _is_link_or_reparse_point(path):
            raise PdfiumDepsError(
                f'Unsafe PDFium binary-material audit: {path}')
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PdfiumDepsError(
            'Cannot read PDFium binary-material audit.') from exc
    if (not isinstance(value, dict) or value.get('schema_version') != 1
            or value.get('pdfium_source_id') != config['parent_source_id']
            or value.get('complete') is not False
            or value.get('source_mapping_complete') is not False
            or value.get('license_mapping_complete') is not False):
        raise PdfiumDepsError(
            'PDFium binary-material audit must remain explicitly incomplete.')

    expected = dict(_binary_material_records(config))
    materials = value.get('materials')
    if (not isinstance(materials, list)
            or value.get('material_count') != len(materials)
            or len(materials) != len(expected)):
        raise PdfiumDepsError('PDFium binary-material audit count changed.')
    seen = set()
    candidate_sources = []
    candidate_source_filenames = set()
    shared_candidate_refs = []
    git_paths = {
        item['path'] for item in config['dependencies']
        if item['type'] == 'git'}
    for material in materials:
        if not isinstance(material, dict):
            raise PdfiumDepsError('Invalid binary-material audit record.')
        material_id = material.get('id')
        if material_id not in expected or material_id in seen:
            raise PdfiumDepsError(
                'PDFium binary-material audit identities changed.')
        seen.add(material_id)
        pin = expected[material_id]
        if (material.get('archive_filename') != pin['archive_filename']
                or material.get('sha256') != pin['sha256']
                or material.get('size') != pin['size']
                or material.get('format') not in ('zip', 'tar', 'pe')):
            raise PdfiumDepsError(
                f'PDFium binary-material audit pin changed: {material_id}')
        embedded = material.get('embedded_evidence')
        if not isinstance(embedded, list):
            raise PdfiumDepsError('Invalid embedded-evidence inventory.')
        embedded_paths = set()
        for evidence in embedded:
            if not isinstance(evidence, dict):
                raise PdfiumDepsError('Invalid embedded-evidence record.')
            evidence_path = str(evidence.get('path', ''))
            _safe_archive_member(evidence_path)
            if (evidence_path in embedded_paths
                    or not HEX64.fullmatch(str(evidence.get('sha256', '')))
                    or not isinstance(evidence.get('size'), int)
                    or isinstance(evidence.get('size'), bool)
                    or not 0 < evidence['size'] <= MAX_EMBEDDED_EVIDENCE_SIZE
                    or not isinstance(evidence.get('purpose'), str)
                    or not evidence['purpose']):
                raise PdfiumDepsError('Invalid embedded-evidence record.')
            embedded_paths.add(evidence_path)
        if material['format'] == 'pe' and embedded:
            raise PdfiumDepsError(
                'Raw PE material cannot declare archive-member evidence.')

        external = material.get('external_git_evidence', [])
        if not isinstance(external, list):
            raise PdfiumDepsError('Invalid external Git evidence inventory.')
        external_keys = set()
        for evidence in external:
            if not isinstance(evidence, dict):
                raise PdfiumDepsError('Invalid external Git evidence record.')
            dependency_path = evidence.get('git_dependency_path')
            evidence_path = str(evidence.get('path', ''))
            _safe_archive_member(evidence_path)
            key = (dependency_path, evidence_path)
            if (dependency_path not in git_paths or key in external_keys
                    or not HEX64.fullmatch(str(evidence.get('sha256', '')))
                    or not isinstance(evidence.get('size'), int)
                    or isinstance(evidence.get('size'), bool)
                    or not 0 < evidence['size'] <= MAX_EMBEDDED_EVIDENCE_SIZE
                    or not isinstance(evidence.get('purpose'), str)
                    or not evidence['purpose']):
                raise PdfiumDepsError('Invalid external Git evidence record.')
            external_keys.add(key)

        go_info = material.get('go_build_info')
        if go_info is not None:
            if (not isinstance(go_info, dict)
                    or set(go_info) != {
                        'member', 'runtime_version', 'path', 'main_module',
                        'main_version'}
                    or any(not isinstance(go_info.get(name), str)
                           or not go_info[name]
                           for name in ('runtime_version', 'path',
                                        'main_module', 'main_version'))):
                raise PdfiumDepsError('Invalid Go build-info evidence.')
            member = go_info['member']
            if material['format'] == 'pe':
                if member is not None:
                    raise PdfiumDepsError(
                        'Raw PE Go build info must use a null member.')
            elif not isinstance(member, str) or not member:
                raise PdfiumDepsError(
                    'Archived Go build info must name its member.')
            else:
                _safe_archive_member(member)
        for mapping_name in ('source_mapping', 'license_mapping'):
            mapping = material.get(mapping_name)
            if (not isinstance(mapping, dict)
                    or not isinstance(mapping.get('status'), str)
                    or not mapping['status']
                    or not isinstance(mapping.get('remaining_gap'), str)
                    or not mapping['remaining_gap']):
                raise PdfiumDepsError(
                    f'Invalid PDFium {mapping_name.replace("_", " ")}.')
        shared_candidate = material['source_mapping'].get(
            'shared_candidate_archive')
        if shared_candidate is not None:
            shared_candidate_refs.append(_safe_leaf(
                str(shared_candidate), 'shared candidate-source archive'))
        for candidate in _verified_candidate_sources(
                material['source_mapping']):
            if (not isinstance(candidate, dict)
                    or not str(candidate.get('repository', '')).startswith(
                        'https://')
                    or not HEX40.fullmatch(str(candidate.get('revision', '')))
                    or not HEX40.fullmatch(str(candidate.get('tree', '')))
                    or not HEX64.fullmatch(str(
                        candidate.get('archive_sha256', '')))
                    or not isinstance(candidate.get('archive_size'), int)
                    or isinstance(candidate.get('archive_size'), bool)
                    or candidate['archive_size'] <= 0):
                raise PdfiumDepsError(
                    'Invalid verified candidate-source record.')
            filename = _safe_leaf(
                str(candidate.get('archive_filename', '')),
                'candidate-source archive filename')
            prefix = str(candidate.get('archive_prefix', ''))
            _safe_archive_member(prefix)
            if (not prefix.endswith('/')
                    or filename in candidate_source_filenames):
                raise PdfiumDepsError(
                    'Invalid candidate-source archive identity.')
            licenses = candidate.get('license_materials')
            if not isinstance(licenses, list) or not licenses:
                raise PdfiumDepsError(
                    'Verified candidate source lacks license material.')
            license_paths = set()
            for license_item in licenses:
                if not isinstance(license_item, dict):
                    raise PdfiumDepsError(
                        'Invalid candidate-source license material.')
                license_path = str(license_item.get('path', ''))
                _safe_archive_member(license_path)
                if (license_path in license_paths
                        or not HEX64.fullmatch(str(
                            license_item.get('sha256', '')))
                        or not isinstance(license_item.get('size'), int)
                        or isinstance(license_item.get('size'), bool)
                        or not 0 < license_item['size'] \
                        <= MAX_EMBEDDED_EVIDENCE_SIZE):
                    raise PdfiumDepsError(
                        'Invalid candidate-source license material.')
                license_paths.add(license_path)
            candidate_sources.append(candidate)
            candidate_source_filenames.add(filename)
    if seen != set(expected):
        raise PdfiumDepsError(
            'PDFium binary-material audit does not cover every material.')
    if value.get('candidate_source_archive_count') != len(candidate_sources):
        raise PdfiumDepsError(
            'PDFium candidate-source archive count changed.')
    if any(name not in candidate_source_filenames
           for name in shared_candidate_refs):
        raise PdfiumDepsError(
            'Shared candidate-source archive is not pinned.')
    return value


def _read_uvarint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for _ in range(10):
        if offset >= len(data):
            raise PdfiumDepsError('Truncated Go build-info value.')
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
    raise PdfiumDepsError('Invalid Go build-info value.')


def _read_go_build_info(data: bytes) -> dict:
    offset = data.find(GO_BUILD_INFO_MAGIC)
    if offset < 0 or data.find(GO_BUILD_INFO_MAGIC, offset + 1) >= 0:
        raise PdfiumDepsError('Go build-info header is missing or ambiguous.')
    header = data[offset:offset + 32]
    if (len(header) != 32 or header[14] not in (4, 8)
            or not header[15] & 2):
        raise PdfiumDepsError('Unsupported Go build-info encoding.')
    cursor = offset + 32
    values = []
    for _ in range(2):
        length, cursor = _read_uvarint(data, cursor)
        if length > MAX_GO_BINARY_SIZE or cursor + length > len(data):
            raise PdfiumDepsError('Invalid Go build-info length.')
        values.append(data[cursor:cursor + length])
        cursor += length
    module_data = values[1]
    if (len(module_data) < 32
            or not module_data.startswith(GO_MODULE_INFO_START)
            or not module_data.endswith(GO_MODULE_INFO_END)):
        raise PdfiumDepsError('Invalid Go module-info framing.')
    try:
        runtime_version = values[0].decode('utf-8')
        lines = module_data[16:-16].decode('utf-8').splitlines()
    except UnicodeError as exc:
        raise PdfiumDepsError('Invalid UTF-8 in Go build info.') from exc
    path_lines = [line.split('\t') for line in lines if line.startswith('path\t')]
    module_lines = [line.split('\t') for line in lines if line.startswith('mod\t')]
    if (len(path_lines) != 1 or len(path_lines[0]) != 2
            or len(module_lines) != 1 or len(module_lines[0]) < 3):
        raise PdfiumDepsError('Incomplete Go build info.')
    return {
        'runtime_version': runtime_version,
        'path': path_lines[0][1],
        'main_module': module_lines[0][1],
        'main_version': module_lines[0][2],
    }


def _verify_evidence_bytes(data: bytes, evidence: dict, label: str) -> None:
    if (len(data) != evidence['size']
            or sha256_bytes(data) != evidence['sha256']):
        raise PdfiumDepsError(f'PDFium embedded evidence changed: {label}')


def _verify_embedded_material_evidence(
        archive: Path, material: dict) -> tuple[int, int]:
    evidence = material['embedded_evidence']
    go_expected = material.get('go_build_info')
    go_data = None
    try:
        if material['format'] == 'zip':
            with zipfile.ZipFile(archive) as source:
                infos: dict[str, list[zipfile.ZipInfo]] = {}
                for info in source.infolist():
                    infos.setdefault(info.filename, []).append(info)
                for item in evidence:
                    matches = infos.get(item['path'], [])
                    if (len(matches) != 1 or matches[0].is_dir()
                            or matches[0].file_size != item['size']):
                        raise PdfiumDepsError(
                            f'PDFium embedded evidence is missing: '
                            f'{archive.name}:{item["path"]}')
                    data = source.read(matches[0])
                    _verify_evidence_bytes(
                        data, item, f'{archive.name}:{item["path"]}')
                if go_expected is not None:
                    matches = infos.get(go_expected['member'], [])
                    if (len(matches) != 1 or matches[0].is_dir()
                            or matches[0].file_size > MAX_GO_BINARY_SIZE):
                        raise PdfiumDepsError(
                            f'PDFium Go binary is missing: {archive.name}')
                    go_data = source.read(matches[0])
        elif material['format'] == 'tar':
            remaining = {item['path']: item for item in evidence}
            seen = set()
            # Streaming avoids repeatedly decompressing the large Rust XZ
            # archive when several reviewed notices occur near its end.
            with tarfile.open(archive, mode='r|*') as source:
                for member in source:
                    item = remaining.get(member.name)
                    if item is None:
                        continue
                    if member.name in seen or not member.isreg() \
                            or member.size != item['size']:
                        raise PdfiumDepsError(
                            f'PDFium embedded evidence is ambiguous: '
                            f'{archive.name}:{item["path"]}')
                    stream = source.extractfile(member)
                    if stream is None:
                        raise PdfiumDepsError(
                            f'Cannot read PDFium embedded evidence: '
                            f'{archive.name}:{item["path"]}')
                    _verify_evidence_bytes(
                        stream.read(), item,
                        f'{archive.name}:{item["path"]}')
                    seen.add(member.name)
            if seen != set(remaining):
                missing = sorted(set(remaining) - seen)[0]
                raise PdfiumDepsError(
                    f'PDFium embedded evidence is missing: '
                    f'{archive.name}:{missing}')
        elif go_expected is not None:
            if archive.stat().st_size > MAX_GO_BINARY_SIZE:
                raise PdfiumDepsError('PDFium Go binary is unexpectedly large.')
            go_data = archive.read_bytes()
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        raise PdfiumDepsError(
            f'Cannot inspect PDFium binary material: {archive.name}') from exc
    if go_expected is not None:
        actual = _read_go_build_info(go_data or b'')
        expected = {
            key: go_expected[key]
            for key in ('runtime_version', 'path', 'main_module', 'main_version')}
        if actual != expected:
            raise PdfiumDepsError(
                f'PDFium Go build info changed: {archive.name}')
    return len(evidence), int(go_expected is not None)


def verify_external_git_evidence(
        audit: dict, root: Path, inventory: dict) -> int:
    """Verify binary-material license/source evidence in pinned Git archives."""
    records = {record['path']: record for record in inventory['archives']}
    verified = 0
    for material in audit['materials']:
        for evidence in material.get('external_git_evidence', []):
            record = records[evidence['git_dependency_path']]
            archive = root / record['archive_filename']
            member_name = record['archive_prefix'] + evidence['path']
            try:
                with tarfile.open(archive, mode='r:gz') as source:
                    matches = [
                        member for member in source.getmembers()
                        if member.name == member_name]
                    if (len(matches) != 1 or not matches[0].isreg()
                            or matches[0].size != evidence['size']):
                        raise PdfiumDepsError(
                            f'PDFium external Git evidence is missing: '
                            f'{evidence["git_dependency_path"]}:'
                            f'{evidence["path"]}')
                    stream = source.extractfile(matches[0])
                    if stream is None:
                        raise PdfiumDepsError(
                            'Cannot read PDFium external Git evidence.')
                    _verify_evidence_bytes(
                        stream.read(), evidence,
                        f'{evidence["git_dependency_path"]}:'
                        f'{evidence["path"]}')
            except (OSError, tarfile.TarError) as exc:
                raise PdfiumDepsError(
                    'Cannot inspect PDFium external Git evidence.') from exc
            verified += 1
    return verified


def verify_candidate_source_archives(audit: dict, root: Path) -> dict:
    """Verify fetched main-project candidates without claiming binary parity."""
    candidates = [
        candidate
        for item in audit['materials']
        for candidate in _verified_candidate_sources(item['source_mapping'])]
    expected_files = {item['archive_filename'] for item in candidates}
    _exact_regular_files(root, expected_files, 'PDFium candidate source')
    license_count = 0
    for candidate in candidates:
        archive = root / candidate['archive_filename']
        if (archive.stat().st_size != candidate['archive_size']
                or sha256_file(archive) != candidate['archive_sha256']):
            raise PdfiumDepsError(
                f'PDFium candidate source does not match: {archive.name}')
        remaining = {
            candidate['archive_prefix'] + item['path']: item
            for item in candidate['license_materials']}
        seen = set()
        try:
            with tarfile.open(archive, mode='r|gz') as source:
                for member in source:
                    item = remaining.get(member.name)
                    if item is None:
                        continue
                    if (member.name in seen or not member.isreg()
                            or member.size != item['size']):
                        raise PdfiumDepsError(
                            f'Candidate-source license is ambiguous: '
                            f'{archive.name}:{member.name}')
                    stream = source.extractfile(member)
                    if stream is None:
                        raise PdfiumDepsError(
                            'Cannot read candidate-source license material.')
                    _verify_evidence_bytes(
                        stream.read(), item,
                        f'{archive.name}:{member.name}')
                    seen.add(member.name)
                    if seen == set(remaining):
                        break
        except (OSError, tarfile.TarError) as exc:
            raise PdfiumDepsError(
                f'Cannot inspect PDFium candidate source: {archive.name}') \
                from exc
        if seen != set(remaining):
            raise PdfiumDepsError(
                f'Candidate-source license is missing: {archive.name}')
        license_count += len(seen)
    return {
        'archive_count': len(candidates),
        'license_material_count': license_count,
        'bound_to_binary': False,
    }


def verify_binary_material_archives(
        config: dict, root: Path, *, audit: dict | None = None) -> dict:
    """Verify pinned CIPD/GCS and observed auxiliary archive bytes offline."""
    records = _binary_material_records(config)
    audit_records = (
        {item['id']: item for item in audit['materials']}
        if audit is not None else {})
    expected_files = set()
    verified = []
    embedded_evidence_count = 0
    go_build_info_count = 0
    for material_id, record in records:
        filename = _validate_artifact_pin(record, material_id)
        if filename in expected_files:
            raise PdfiumDepsError(
                f'Duplicate PDFium binary material filename: {filename}')
        expected_files.add(filename)
        archive = root / filename
        if (not archive.is_file() or _is_link_or_reparse_point(archive)
                or archive.stat().st_size != record['size']
                or sha256_file(archive) != record['sha256']):
            raise PdfiumDepsError(
                f'PDFium binary material does not match: {filename}')
        if audit is not None:
            evidence_count, go_count = _verify_embedded_material_evidence(
                archive, audit_records[material_id])
            embedded_evidence_count += evidence_count
            go_build_info_count += go_count
        verified.append({
            'id': material_id,
            'filename': filename,
            'sha256': record['sha256'],
            'size': record['size'],
        })
    _exact_regular_files(root, expected_files, 'PDFium binary material')
    return {
        'schema_version': 1,
        'archive_count': len(verified),
        'archives': verified,
        'embedded_evidence_count': embedded_evidence_count,
        'go_build_info_count': go_build_info_count,
        'corresponding_source_complete': False,
    }


class _DepsEvaluator:
    """Strict evaluator for data-only Chromium DEPS assignments."""

    def __init__(self, custom_vars: dict | None = None):
        self.custom_vars = custom_vars or {}
        self.scope: dict = {}

    def evaluate(self, text: str, *, filename: str = 'DEPS') -> dict:
        try:
            tree = ast.parse(text, filename=filename, mode='exec')
        except SyntaxError as exc:
            raise PdfiumDepsError(f'Invalid DEPS syntax: {filename}') from exc
        for statement in tree.body:
            if (not isinstance(statement, ast.Assign)
                    or len(statement.targets) != 1
                    or not isinstance(statement.targets[0], ast.Name)):
                raise PdfiumDepsError(
                    f'Unsupported DEPS statement in {filename}: '
                    f'{statement.__class__.__name__}')
            name = statement.targets[0].id
            if name in self.scope:
                raise PdfiumDepsError(
                    f'Duplicate DEPS assignment in {filename}: {name}')
            self.scope[name] = self._value(statement.value)
        return self.scope

    def _value(self, node: ast.AST):
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, int, bool, type(None))):
                return node.value
            raise PdfiumDepsError('Unsupported DEPS constant.')
        if isinstance(node, ast.List):
            return [self._value(item) for item in node.elts]
        if isinstance(node, ast.Tuple):
            return tuple(self._value(item) for item in node.elts)
        if isinstance(node, ast.Dict):
            if any(key is None for key in node.keys):
                raise PdfiumDepsError('DEPS dictionary unpacking is forbidden.')
            result = {}
            for key_node, value_node in zip(node.keys, node.values):
                key = self._value(key_node)
                if not isinstance(key, str) or key in result:
                    raise PdfiumDepsError('Invalid or duplicate DEPS key.')
                result[key] = self._value(value_node)
            return result
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._value(node.left)
            right = self._value(node.right)
            if (isinstance(left, str) and isinstance(right, str)):
                return left + right
            if (isinstance(left, list) and isinstance(right, list)):
                return left + right
            raise PdfiumDepsError('DEPS addition is restricted to like types.')
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in ('Str', 'Var') and len(node.args) == 1
                and not node.keywords):
            argument = self._value(node.args[0])
            if not isinstance(argument, str):
                raise PdfiumDepsError('DEPS helper argument must be a string.')
            if node.func.id == 'Str':
                return argument
            if argument in self.custom_vars:
                return self.custom_vars[argument]
            variables = self.scope.get('vars')
            if not isinstance(variables, dict) or argument not in variables:
                raise PdfiumDepsError(f'Unknown DEPS Var: {argument}')
            return variables[argument]
        raise PdfiumDepsError(
            f'Unsupported DEPS expression: {node.__class__.__name__}')


def parse_deps(text: str, *, custom_vars: dict | None = None,
               filename: str = 'DEPS') -> dict:
    return _DepsEvaluator(custom_vars).evaluate(text, filename=filename)


def _condition_value(node: ast.AST, variables: dict,
                     references: frozenset[str]):
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (str, bool, type(None))):
            return node.value
        raise PdfiumDepsError('Unsupported DEPS condition constant.')
    if isinstance(node, ast.Name):
        if node.id in references:
            raise PdfiumDepsError(f'Cyclic DEPS condition variable: {node.id}')
        if node.id in ('True', 'False', 'None'):
            return {'True': True, 'False': False, 'None': None}[node.id]
        if node.id not in variables:
            # Match depot_tools: unrecognised bare names are string values.
            return node.id
        value = variables[node.id]
        if not isinstance(value, str):
            return value
        try:
            expression = ast.parse(value, mode='eval')
        except SyntaxError as exc:
            raise PdfiumDepsError(
                f'Invalid DEPS condition variable: {node.id}') from exc
        return _condition_value(
            expression.body, variables, references | frozenset((node.id,)))
    if isinstance(node, ast.Tuple):
        return tuple(
            _condition_value(item, variables, references)
            for item in node.elts)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
        values = [
            _condition_value(item, variables, references)
            for item in node.values]
        if any(not isinstance(value, bool) for value in values):
            raise PdfiumDepsError('DEPS boolean operands must be bool.')
        return (all(values) if isinstance(node.op, ast.And) else any(values))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        value = _condition_value(node.operand, variables, references)
        if not isinstance(value, bool):
            raise PdfiumDepsError('DEPS not operand must be bool.')
        return not value
    if isinstance(node, ast.Compare) and len(node.ops) == 1 \
            and len(node.comparators) == 1:
        left = _condition_value(node.left, variables, references)
        right = _condition_value(node.comparators[0], variables, references)
        operator = node.ops[0]
        if isinstance(operator, ast.Eq):
            return left == right
        if isinstance(operator, ast.NotEq):
            return left != right
        if isinstance(operator, ast.In) and isinstance(right, tuple):
            return left in right
        raise PdfiumDepsError('Unsupported DEPS comparison operator.')
    raise PdfiumDepsError(
        f'Unsupported DEPS condition: {node.__class__.__name__}')


def evaluate_condition(condition: str, variables: dict,
                       references: frozenset[str] = frozenset()) -> bool:
    if not isinstance(condition, str):
        raise PdfiumDepsError('DEPS condition must be a string.')
    try:
        expression = ast.parse(condition, mode='eval')
    except SyntaxError as exc:
        raise PdfiumDepsError(f'Invalid DEPS condition: {condition!r}') from exc
    result = _condition_value(expression.body, variables, references)
    if not isinstance(result, bool):
        raise PdfiumDepsError(
            f'DEPS condition did not resolve to bool: {condition!r}')
    return result


def _effective_vars(scope: dict, profile: dict,
                    parent_vars: dict | None = None) -> dict:
    local = scope.get('vars', {})
    if not isinstance(local, dict):
        raise PdfiumDepsError('DEPS vars must be a dictionary.')
    result = dict(local)
    if parent_vars:
        result.update(parent_vars)
    result.update({
        'checkout_android': False,
        'checkout_chromeos': False,
        'checkout_fuchsia': False,
        'checkout_ios': False,
        'checkout_linux': False,
        'checkout_mac': False,
        'checkout_win': True,
        'checkout_arm': False,
        'checkout_arm64': False,
        'checkout_x86': False,
        'checkout_mips': False,
        'checkout_mips64': False,
        'checkout_ppc': False,
        'checkout_riscv64': False,
        'checkout_s390': False,
        'checkout_x64': True,
        'checkout_loong64': False,
        'host_os': 'win',
        'host_cpu': 'x64',
    })
    custom = profile.get('custom_vars', {})
    if not isinstance(custom, dict):
        raise PdfiumDepsError('build_profile.custom_vars must be an object.')
    result.update(custom)
    return result


def selected_dependencies(
        scope: dict, *, origin: str, profile: dict,
        parent_vars: dict | None = None) -> tuple[list[dict], dict]:
    """Return selected Git/CIPD/GCS material records and effective vars."""
    deps = scope.get('deps')
    if not isinstance(deps, dict):
        raise PdfiumDepsError('DEPS deps must be a dictionary.')
    variables = _effective_vars(scope, profile, parent_vars)
    selected: list[dict] = []
    for path, raw_value in deps.items():
        if not isinstance(path, str):
            raise PdfiumDepsError('DEPS path must be a string.')
        value = {'url': raw_value} if isinstance(raw_value, str) else raw_value
        if not isinstance(value, dict):
            raise PdfiumDepsError(f'Invalid dependency: {path}')
        condition = value.get('condition')
        if condition is not None and not evaluate_condition(
                condition, variables):
            continue
        dep_type = value.get('dep_type', 'git')
        base = {'origin': origin, 'path': path, 'type': dep_type}
        if dep_type == 'git':
            url = value.get('url')
            if not isinstance(url, str) or '@' not in url:
                raise PdfiumDepsError(f'Git dependency is not pinned: {path}')
            repository, commit = url.rsplit('@', 1)
            if not repository.startswith('https://') or not HEX40.fullmatch(commit):
                raise PdfiumDepsError(f'Invalid Git pin: {path}')
            selected.append(base | {
                'repository': repository,
                'commit': commit,
            })
        elif dep_type == 'cipd':
            packages = value.get('packages')
            if not isinstance(packages, list) or not packages:
                raise PdfiumDepsError(f'CIPD dependency has no packages: {path}')
            for package in packages:
                if (not isinstance(package, dict)
                        or not isinstance(package.get('package'), str)
                        or not isinstance(package.get('version'), str)):
                    raise PdfiumDepsError(f'Invalid CIPD package: {path}')
                selected.append(base | {
                    'package': package['package'],
                    'version': package['version'],
                })
        elif dep_type == 'gcs':
            bucket = value.get('bucket')
            objects = value.get('objects')
            if not isinstance(bucket, str) or not isinstance(objects, list):
                raise PdfiumDepsError(f'Invalid GCS dependency: {path}')
            for item in objects:
                if not isinstance(item, dict):
                    raise PdfiumDepsError(f'Invalid GCS object: {path}')
                object_condition = item.get('condition')
                if object_condition is not None and not evaluate_condition(
                        object_condition, variables):
                    continue
                name = item.get('object_name')
                digest = item.get('sha256sum')
                size = item.get('size_bytes')
                if (not isinstance(name, str) or not isinstance(digest, str)
                        or not HEX64.fullmatch(digest)
                        or not isinstance(size, int) or isinstance(size, bool)
                        or size <= 0):
                    raise PdfiumDepsError(f'Invalid GCS object: {path}')
                selected.append(base | {
                    'bucket': bucket,
                    'object_name': name,
                    'sha256': digest,
                    'size': size,
                    **({'output_file': item['output_file']}
                       if isinstance(item.get('output_file'), str) else {}),
                })
        else:
            raise PdfiumDepsError(
                f'Unsupported DEPS dependency type {dep_type!r}: {path}')
    selected.sort(key=lambda item: (
        item['origin'], item['path'], item['type'],
        item.get('repository', ''), item.get('package', ''),
        item.get('object_name', '')))
    return selected, variables


def selected_hooks(scope: dict, variables: dict) -> list[dict]:
    hooks = scope.get('hooks', [])
    if not isinstance(hooks, list):
        raise PdfiumDepsError('DEPS hooks must be a list.')
    selected = []
    for hook in hooks:
        if (not isinstance(hook, dict)
                or not isinstance(hook.get('name'), str)
                or not isinstance(hook.get('action'), list)
                or any(not isinstance(part, str)
                       for part in hook.get('action', []))):
            raise PdfiumDepsError('Invalid DEPS hook.')
        condition = hook.get('condition')
        if condition is not None and not evaluate_condition(
                condition, variables):
            continue
        selected.append({
            'name': hook['name'],
            'action': hook['action'],
        })
    return selected


def _validate_dependency(item: dict) -> None:
    if not isinstance(item, dict):
        raise PdfiumDepsError('Invalid dependency manifest entry.')
    for name in ('origin', 'path', 'type'):
        if not isinstance(item.get(name), str) or not item[name]:
            raise PdfiumDepsError(f'Dependency lacks {name}.')
    dep_type = item['type']
    if dep_type == 'git':
        if (not str(item.get('repository', '')).startswith('https://')
                or not HEX40.fullmatch(str(item.get('commit', '')))
                or not HEX40.fullmatch(str(item.get('tree', '')))):
            raise PdfiumDepsError('Invalid Git dependency entry.')
    elif dep_type == 'cipd':
        if (not isinstance(item.get('package'), str)
                or not isinstance(item.get('version'), str)):
            raise PdfiumDepsError('Invalid CIPD dependency entry.')
        _validate_artifact_pin(item, 'CIPD dependency')
    elif dep_type == 'gcs':
        if (not isinstance(item.get('bucket'), str)
                or not isinstance(item.get('object_name'), str)
                or not HEX64.fullmatch(str(item.get('sha256', '')))
                or not isinstance(item.get('size'), int)
                or isinstance(item.get('size'), bool) or item['size'] <= 0):
            raise PdfiumDepsError('Invalid GCS dependency entry.')
        _validate_artifact_pin(item, 'GCS dependency')
    else:
        raise PdfiumDepsError(f'Invalid dependency type: {dep_type!r}')


def _validate_artifact_pin(item: dict, label: str) -> str:
    filename = _safe_leaf(
        str(item.get('archive_filename', '')), f'{label} archive filename')
    if (not HEX64.fullmatch(str(item.get('sha256', '')))
            or not isinstance(item.get('size'), int)
            or isinstance(item.get('size'), bool) or item['size'] <= 0):
        raise PdfiumDepsError(f'Invalid {label} archive pin.')
    return filename


def _graph_dependency(item: dict) -> dict:
    keys = {
        'git': ('origin', 'path', 'type', 'repository', 'commit'),
        'cipd': ('origin', 'path', 'type', 'package', 'version'),
        'gcs': (
            'origin', 'path', 'type', 'bucket', 'object_name', 'sha256',
            'size', 'output_file'),
    }[item['type']]
    return {key: item[key] for key in keys if key in item}


def load_config(path: Path) -> dict:
    try:
        if not path.is_file() or _is_link_or_reparse_point(path):
            raise PdfiumDepsError(f'Unsafe PDFium DEPS manifest: {path}')
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PdfiumDepsError(
            f'Cannot read PDFium DEPS manifest: {path}') from exc
    if (not isinstance(value, dict) or value.get('schema_version') != 1
            or value.get('complete') is not False):
        raise PdfiumDepsError(
            'PDFium DEPS manifest must be schema 1 and fail closed.')
    for name in ('id', 'parent_source_id', 'parent_source_filename'):
        _safe_leaf(str(value.get(name, '')), name)
    for name in ('parent_commit', 'parent_tree'):
        if not HEX40.fullmatch(str(value.get(name, ''))):
            raise PdfiumDepsError(f'Invalid {name}.')
    for name in ('parent_source_sha256', 'root_deps_sha256'):
        if not HEX64.fullmatch(str(value.get(name, ''))):
            raise PdfiumDepsError(f'Invalid {name}.')
    _safe_archive_member(str(value.get('root_deps_member', '')))
    if (not isinstance(value.get('parent_source_size'), int)
            or value['parent_source_size'] <= 0):
        raise PdfiumDepsError('Invalid parent source size.')
    profile = value.get('build_profile')
    if (not isinstance(profile, dict) or profile.get('host_os') != 'win'
            or profile.get('host_cpu') != 'x64'
            or profile.get('custom_vars', {}).get(
                'checkout_configuration') != 'minimal'
            or profile.get('environment', {}).get(
                'DEPOT_TOOLS_WIN_TOOLCHAIN') != '0'
            or profile.get('gn_args') != EXPECTED_GN_ARGS):
        raise PdfiumDepsError('Unexpected PDFium build profile.')
    dependencies = value.get('dependencies')
    if not isinstance(dependencies, list) or not dependencies:
        raise PdfiumDepsError('PDFium dependency list is empty.')
    keys = set()
    for item in dependencies:
        _validate_dependency(item)
        key = (item['origin'], item['path'], item['type'],
               item.get('repository'), item.get('package'),
               item.get('object_name'))
        if key in keys:
            raise PdfiumDepsError('Duplicate PDFium dependency entry.')
        keys.add(key)
    recursive = value.get('recursive_deps')
    if not isinstance(recursive, list) or not recursive:
        raise PdfiumDepsError('PDFium recursive DEPS evidence is missing.')
    recursive_names = set()
    for item in recursive:
        if not isinstance(item, dict):
            raise PdfiumDepsError('Invalid recursive DEPS entry.')
        name = _safe_leaf(str(item.get('evidence_filename', '')),
                          'recursive evidence filename')
        if (name in recursive_names
                or not str(item.get('repository', '')).startswith('https://')
                or not HEX40.fullmatch(str(item.get('commit', '')))
                or not HEX40.fullmatch(str(item.get('tree', '')))
                or not HEX64.fullmatch(str(item.get('deps_sha256', '')))):
            raise PdfiumDepsError('Invalid recursive DEPS pin.')
        recursive_names.add(name)
        expected_count = sum(
            dependency['origin'] == item['path'] + '/DEPS'
            for dependency in dependencies)
        if (not isinstance(item.get('selected_material_count'), int)
                or isinstance(item.get('selected_material_count'), bool)
                or item['selected_material_count'] != expected_count):
            raise PdfiumDepsError(
                f'Recursive DEPS material count changed: {item["path"]}')
    counts = value.get('material_counts')
    calculated = {
        kind: sum(item['type'] == kind for item in dependencies)
        for kind in ('git', 'cipd', 'gcs')}
    calculated['total'] = len(dependencies)
    if counts != calculated:
        raise PdfiumDepsError('PDFium material counts do not match entries.')
    hooks = value.get('selected_hooks')
    if (not isinstance(hooks, list)
            or any(not isinstance(item, dict)
                   or not isinstance(item.get('name'), str)
                   or not isinstance(item.get('action'), list)
                   or any(not isinstance(part, str)
                          for part in item.get('action', []))
                   for item in hooks)):
        raise PdfiumDepsError('PDFium selected hook inventory is invalid.')
    auxiliary = value.get('observed_auxiliary_materials')
    if (not isinstance(auxiliary, list) or not auxiliary
            or value.get('observed_auxiliary_material_count') != len(auxiliary)):
        raise PdfiumDepsError('PDFium auxiliary material inventory is invalid.')
    auxiliary_names = set()
    for item in auxiliary:
        if not isinstance(item, dict):
            raise PdfiumDepsError('Invalid PDFium auxiliary material.')
        name = _validate_artifact_pin(item, 'auxiliary material')
        if name in auxiliary_names:
            raise PdfiumDepsError('Duplicate auxiliary material archive.')
        auxiliary_names.add(name)
    git_inventory = value.get('git_archive_inventory')
    if not isinstance(git_inventory, dict):
        raise PdfiumDepsError('PDFium Git archive inventory pin is missing.')
    _validate_artifact_pin(
        git_inventory | {'archive_filename': git_inventory.get('filename')},
        'Git inventory')
    git_count = sum(item['type'] == 'git' for item in dependencies)
    if (git_inventory.get('archive_count') != git_count
            or isinstance(git_inventory.get('archive_count'), bool)):
        raise PdfiumDepsError('PDFium Git inventory count changed.')
    blockers = value.get('release_blockers')
    if (not isinstance(blockers, list) or not blockers
            or any(not isinstance(item, dict)
                   or item.get('resolved') is not False for item in blockers)):
        raise PdfiumDepsError('PDFium release blockers must remain unresolved.')
    bootstrap = value.get('bootstrap_depot_tools')
    if (not isinstance(bootstrap, dict)
            or bootstrap.get('revision') != 'UNPINNED_HEAD'
            or bootstrap.get('resolved') is not False
            or bootstrap.get('actual_revision_proven') is not False
            or not HEX40.fullmatch(str(
                bootstrap.get('reconstruction_candidate_commit', '')))
            or not HEX40.fullmatch(str(
                bootstrap.get('reconstruction_candidate_tree', '')))
            or not HEX64.fullmatch(str(
                bootstrap.get('reconstruction_archive_sha256', '')))
            or not isinstance(
                bootstrap.get('reconstruction_archive_size'), int)
            or bootstrap['reconstruction_archive_size'] <= 0):
        raise PdfiumDepsError(
            'Mutable bootstrap depot_tools must remain an explicit blocker.')
    _safe_leaf(str(bootstrap.get('reconstruction_archive_filename', '')),
               'bootstrap reconstruction archive filename')
    recipe_files = value.get('build_recipe_files')
    if (not isinstance(recipe_files, dict) or not recipe_files
            or any(not isinstance(name, str) or not name
                   or not HEX64.fullmatch(str(digest))
                   for name, digest in recipe_files.items())):
        raise PdfiumDepsError('Pinned pypdfium2 build recipe files are invalid.')
    return value


def read_root_deps(config: dict, archive: Path) -> bytes:
    if (not archive.is_file() or _is_link_or_reparse_point(archive)
            or archive.name != config['parent_source_filename']
            or archive.stat().st_size != config['parent_source_size']
            or sha256_file(archive) != config['parent_source_sha256']):
        raise PdfiumDepsError(
            'PDFium root archive name, size, or SHA-256 does not match.')
    expected = PurePosixPath(config['root_deps_member'])
    candidates = []
    try:
        with tarfile.open(archive, mode='r:gz') as source:
            for member in source.getmembers():
                member_path = _safe_archive_member(member.name)
                if member.issym() or member.islnk() or member.isdev():
                    raise PdfiumDepsError(
                        f'Unsupported PDFium archive member: {member.name!r}')
                if member_path == expected:
                    if not member.isfile() or member.size > MAX_DEPS_SIZE:
                        raise PdfiumDepsError('PDFium DEPS member is unsafe.')
                    candidates.append(member)
            if len(candidates) != 1:
                raise PdfiumDepsError(
                    'PDFium archive must contain exactly one expected DEPS.')
            stream = source.extractfile(candidates[0])
            if stream is None:
                raise PdfiumDepsError('Cannot read PDFium DEPS member.')
            data = stream.read(MAX_DEPS_SIZE + 1)
    except (OSError, tarfile.TarError) as exc:
        raise PdfiumDepsError('Cannot read PDFium root archive.') from exc
    if (len(data) > MAX_DEPS_SIZE
            or sha256_bytes(data) != config['root_deps_sha256']):
        raise PdfiumDepsError('PDFium DEPS SHA-256 does not match.')
    return data


def verify_root_graph(config: dict, deps_data: bytes) -> tuple[dict, list[dict]]:
    try:
        text = deps_data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise PdfiumDepsError('PDFium DEPS is not UTF-8.') from exc
    scope = parse_deps(
        text, custom_vars=config['build_profile']['custom_vars'],
        filename='pdfium/DEPS')
    selected, variables = selected_dependencies(
        scope, origin='pdfium/DEPS', profile=config['build_profile'])
    expected = [
        _graph_dependency(item) for item in config['dependencies']
        if item['origin'] == 'pdfium/DEPS']
    if selected != expected:
        raise PdfiumDepsError(
            'Selected PDFium root dependencies do not match the manifest.')
    hooks = selected_hooks(scope, variables)
    if hooks != config['selected_hooks']:
        raise PdfiumDepsError('Selected PDFium hooks do not match the manifest.')
    recursedeps = scope.get('recursedeps')
    expected_recursive_paths = [item['path'] for item in config['recursive_deps']]
    if recursedeps != expected_recursive_paths:
        raise PdfiumDepsError('PDFium recursedeps list changed.')
    return variables, selected


def verify_recursive_graph(
        config: dict, evidence_root: Path, parent_vars: dict) -> list[dict]:
    selected: list[dict] = []
    for entry in config['recursive_deps']:
        path = evidence_root / entry['evidence_filename']
        if (not path.is_file() or _is_link_or_reparse_point(path)
                or path.stat().st_size > MAX_DEPS_SIZE):
            raise PdfiumDepsError(
                f'Missing or unsafe recursive DEPS evidence: {path.name}')
        data = path.read_bytes()
        if sha256_bytes(data) != entry['deps_sha256']:
            raise PdfiumDepsError(
                f'Recursive DEPS SHA-256 does not match: {path.name}')
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise PdfiumDepsError(
                f'Recursive DEPS is not UTF-8: {path.name}') from exc
        scope = parse_deps(text, filename=entry['path'] + '/DEPS')
        derived, _variables = selected_dependencies(
            scope, origin=entry['path'] + '/DEPS',
            profile=config['build_profile'], parent_vars=parent_vars)
        expected = [
            _graph_dependency(item) for item in config['dependencies']
            if item['origin'] == entry['path'] + '/DEPS']
        if derived != expected:
            raise PdfiumDepsError(
                f'Selected recursive dependencies changed: {entry["path"]}')
        selected.extend(derived)
    return selected


def verify_main_parent_pin(config: dict, path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PdfiumDepsError('Cannot read main source manifest.') from exc
    git_sources = value.get('git_sources') if isinstance(value, dict) else None
    if not isinstance(git_sources, list):
        raise PdfiumDepsError('Main source manifest has no Git sources.')
    parent = next((item for item in git_sources if isinstance(item, dict)
                   and item.get('id') == config['parent_source_id']), None)
    if (parent is None or parent.get('filename') != config['parent_source_filename']
            or parent.get('sha256') != config['parent_source_sha256']
            or parent.get('commit') != config['parent_commit']
            or parent.get('tree') != config['parent_tree']):
        raise PdfiumDepsError(
            'Main source manifest does not pin the reviewed PDFium root.')
    return value


def verify_main_fail_closed(config: dict, path: Path) -> None:
    value = verify_main_parent_pin(config, path)
    blockers = value.get('release_blockers')
    blocker = next((item for item in blockers or [] if isinstance(item, dict)
                    and item.get('id') ==
                    'pdfium-deps-source-bundle-incomplete'), None)
    if blocker is None or blocker.get('resolved') is not False:
        raise PdfiumDepsError(
            'Main source manifest must keep the PDFium DEPS blocker unresolved.')


def prepare(
        config_path: Path, archive: Path, output: Path, *,
        recursive_deps: Path | None = None,
        main_manifest: Path | None = DEFAULT_MAIN_MANIFEST,
        allow_incomplete: bool = False) -> dict:
    config = load_config(config_path)
    deps_data = read_root_deps(config, archive)
    parent_vars, root_selected = verify_root_graph(config, deps_data)
    if main_manifest is not None:
        verify_main_fail_closed(config, main_manifest)

    requested = output.absolute()
    if (requested.exists() and (_is_link_or_reparse_point(requested)
                                or not requested.is_dir())):
        raise PdfiumDepsError(f'Unsafe output directory: {requested}')
    output = requested.resolve()
    output.mkdir(parents=True, exist_ok=True)
    evidence = output / EVIDENCE_DIR
    if (evidence.exists() and (_is_link_or_reparse_point(evidence)
                              or not evidence.is_dir())):
        raise PdfiumDepsError('Unsafe DEPS evidence directory.')
    evidence.mkdir(exist_ok=True)
    (evidence / 'pdfium.DEPS').write_bytes(deps_data)

    recursive_selected: list[dict] = []
    recursive_verified = False
    if recursive_deps is not None:
        if (not recursive_deps.is_dir()
                or _is_link_or_reparse_point(recursive_deps)):
            raise PdfiumDepsError('Unsafe recursive DEPS input directory.')
        recursive_selected = verify_recursive_graph(
            config, recursive_deps, parent_vars)
        recursive_verified = True
        for entry in config['recursive_deps']:
            source = recursive_deps / entry['evidence_filename']
            shutil.copyfile(source, evidence / source.name)

    generated = json.loads(json.dumps(config))
    generated['verification'] = {
        'root_deps_verified': True,
        'recursive_deps_verified': recursive_verified,
        'selected_root_material_count': len(root_selected),
        'selected_recursive_material_count': len(recursive_selected),
    }
    _atomic_json(output / OUTPUT_MANIFEST, generated)
    if not allow_incomplete:
        ids = ', '.join(item['id'] for item in config['release_blockers'])
        raise PdfiumDepsError(
            f'Incomplete PDFium corresponding-source set: {ids}')
    return generated


def verify_output(config_path: Path, output: Path, *,
                  main_manifest: Path | None = DEFAULT_MAIN_MANIFEST,
                  allow_incomplete: bool = False) -> dict:
    config = load_config(config_path)
    try:
        generated = json.loads((output / OUTPUT_MANIFEST).read_text(
            encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PdfiumDepsError('Cannot read generated PDFium manifest.') from exc
    expected = json.loads(json.dumps(config))
    verification = generated.pop('verification', None)
    if generated != expected or not isinstance(verification, dict):
        raise PdfiumDepsError(
            'Generated PDFium manifest differs from the trusted config.')
    evidence = output / EVIDENCE_DIR
    root = evidence / 'pdfium.DEPS'
    if (not root.is_file() or _is_link_or_reparse_point(root)
            or sha256_file(root) != config['root_deps_sha256']):
        raise PdfiumDepsError('Generated root DEPS evidence is invalid.')
    parent_vars, root_selected = verify_root_graph(config, root.read_bytes())
    recursive_selected: list[dict] = []
    recursive_verified = verification.get('recursive_deps_verified') is True
    expected_evidence = {'pdfium.DEPS'}
    if recursive_verified:
        expected_evidence.update(
            item['evidence_filename'] for item in config['recursive_deps'])
        recursive_selected = verify_recursive_graph(
            config, evidence, parent_vars)
    try:
        actual_evidence = {
            item.name for item in evidence.iterdir()
            if item.is_file() and not _is_link_or_reparse_point(item)}
    except OSError as exc:
        raise PdfiumDepsError('Cannot inspect generated DEPS evidence.') from exc
    if (actual_evidence != expected_evidence
            or any(not item.is_file() or _is_link_or_reparse_point(item)
                   for item in evidence.iterdir())):
        raise PdfiumDepsError(
            'Generated DEPS evidence inventory is not exact.')
    if verification != {
            'root_deps_verified': True,
            'recursive_deps_verified': recursive_verified,
            'selected_root_material_count': len(root_selected),
            'selected_recursive_material_count': len(recursive_selected)}:
        raise PdfiumDepsError('Generated PDFium verification counts changed.')
    if main_manifest is not None:
        verify_main_fail_closed(config, main_manifest)
    generated['verification'] = verification
    if not allow_incomplete:
        raise PdfiumDepsError(
            'PDFium corresponding-source set is explicitly incomplete.')
    return generated


def verify_material_archives(
        config_path: Path, git_archives: Path,
        binary_materials: Path, *,
        binary_audit: Path = DEFAULT_BINARY_AUDIT,
        candidate_sources: Path | None = None,
        main_manifest: Path | None = DEFAULT_MAIN_MANIFEST) -> dict:
    """Verify the materialized archive set while preserving release blockers."""
    config = load_config(config_path)
    if main_manifest is not None:
        verify_main_fail_closed(config, main_manifest)
    audit = load_binary_material_audit(binary_audit, config)
    git_result = verify_git_archive_inventory(config, git_archives)
    binary_result = verify_binary_material_archives(
        config, binary_materials, audit=audit)
    external_evidence_count = verify_external_git_evidence(
        audit, git_archives, git_result)
    result = {
        'schema_version': 1,
        'pdfium_source_id': config['parent_source_id'],
        'git_archive_count': git_result['archive_count'],
        'binary_material_archive_count': binary_result['archive_count'],
        'embedded_evidence_count': binary_result['embedded_evidence_count'],
        'go_build_info_count': binary_result['go_build_info_count'],
        'external_git_evidence_count': external_evidence_count,
        'candidate_source_archive_count': 0,
        'candidate_source_bound_to_binary': False,
        'corresponding_source_complete': False,
        'release_blockers': [item['id'] for item in config['release_blockers']],
    }
    if candidate_sources is not None:
        candidate_result = verify_candidate_source_archives(
            audit, candidate_sources)
        result['candidate_source_archive_count'] = candidate_result[
            'archive_count']
        result['candidate_source_license_material_count'] = candidate_result[
            'license_material_count']
    return result


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Audit the pinned PDFium Windows DEPS graph')
    parser.add_argument('--config', type=Path, default=DEFAULT_CONFIG)
    parser.add_argument('--root-archive', type=Path)
    parser.add_argument('--recursive-deps', type=Path)
    parser.add_argument('--main-manifest', type=Path,
                        default=DEFAULT_MAIN_MANIFEST)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', action='store_true')
    parser.add_argument('--verify-materials', action='store_true')
    parser.add_argument('--git-archives', type=Path)
    parser.add_argument('--binary-materials', type=Path)
    parser.add_argument('--binary-audit', type=Path,
                        default=DEFAULT_BINARY_AUDIT)
    parser.add_argument('--candidate-sources', type=Path)
    parser.add_argument('--generate-git-inventory', action='store_true')
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument(
        '--allow-incomplete', action='store_true',
        help='Developer audit only; never authorizes a public release')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.verify_materials:
            if not args.allow_incomplete:
                raise PdfiumDepsError(
                    '--verify-materials requires --allow-incomplete; the '
                    'corresponding-source set is not release-complete.')
            if args.git_archives is None or args.binary_materials is None:
                raise PdfiumDepsError(
                    '--git-archives and --binary-materials are required.')
            verify_material_archives(
                args.config, args.git_archives, args.binary_materials,
                binary_audit=args.binary_audit,
                candidate_sources=args.candidate_sources,
                main_manifest=args.main_manifest)
        elif args.generate_git_inventory:
            if not args.allow_incomplete:
                raise PdfiumDepsError(
                    '--generate-git-inventory requires --allow-incomplete.')
            if args.output is None:
                raise PdfiumDepsError('--output is required.')
            inventory_git_sources(
                load_config(args.config), args.output,
                jobs=args.jobs)
        elif args.verify_only:
            if args.output is None:
                raise PdfiumDepsError('--output is required.')
            verify_output(
                args.config, args.output, main_manifest=args.main_manifest,
                allow_incomplete=args.allow_incomplete)
        else:
            if args.output is None:
                raise PdfiumDepsError('--output is required.')
            if args.root_archive is None:
                raise PdfiumDepsError('--root-archive is required for prepare.')
            prepare(
                args.config, args.root_archive, args.output,
                recursive_deps=args.recursive_deps,
                main_manifest=args.main_manifest,
                allow_incomplete=args.allow_incomplete)
    except PdfiumDepsError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
