#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Replace NumPy's renamed MSVC runtime with the Store VCLibs framework.

The upstream NumPy wheel is kept byte-for-byte in the hashed wheelhouse.  This
tool operates only on the unsigned PyInstaller output.  It verifies every PE
import that names NumPy's private ``msvcp140-<hash>.dll``, proves the imported
symbols exist in a hash-pinned Microsoft framework package, rewrites only that
import string to ``msvcp140.dll``, and removes the private runtime copy.

The resulting evidence is intentionally required by the Store package gate.
CPython's separate ``vcruntime140*.dll`` files are outside this transform.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree

try:
    from tools import prepare_windows_wheelhouse
except ImportError:  # Direct execution from the tools directory.
    import prepare_windows_wheelhouse  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = PROJECT_ROOT / 'release' / 'windows_numpy_toolchain.json'
DEFAULT_LOCK = PROJECT_ROOT / 'requirements-windows-store.lock'
DEFAULT_WHEELHOUSE = PROJECT_ROOT / '.windows-store-wheelhouse'
DEFAULT_BUNDLE = PROJECT_ROOT / 'dist' / 'EasySort'
EVIDENCE_NAME = 'STORE-VCLIBS-EVIDENCE.json'
CHUNK_SIZE = 1024 * 1024
HEX_SHA256 = re.compile(r'^[0-9a-f]{64}$')
APPX_NAMESPACE = {
    'f': 'http://schemas.microsoft.com/appx/manifest/foundation/windows10',
}


class VCLibsError(RuntimeError):
    """The Store runtime transform is unsafe, incomplete, or changed."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, 'is_junction', None)
    return bool(callable(is_junction) and is_junction())


def _safe_relative(value: str, label: str) -> str:
    path = PurePosixPath(value)
    if (not value or path.is_absolute() or '\\' in value
            or any(part in ('', '.', '..') for part in path.parts)):
        raise VCLibsError(f'Unsafe {label}: {value!r}')
    return path.as_posix()


def _load_json(path: Path, label: str) -> dict:
    if not path.is_file() or _is_link_or_junction(path):
        raise VCLibsError(f'{label} is missing or unsafe: {path}')
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise VCLibsError(f'{label} is invalid: {path}') from exc
    if not isinstance(value, dict) or value.get('schema_version') != 1:
        raise VCLibsError(f'{label} uses an unsupported schema.')
    return value


def load_policy(path: Path = DEFAULT_POLICY) -> dict:
    policy = _load_json(path, 'NumPy Windows toolchain policy')
    numpy = policy.get('numpy_distribution')
    framework = policy.get('store_framework')
    evidence = policy.get('microsoft_redistributable_evidence')
    rtools = policy.get('rtools_build_provenance')
    if not all(isinstance(value, dict) for value in (
            numpy, framework, evidence, rtools)):
        raise VCLibsError('NumPy Windows toolchain policy is incomplete.')
    runtime = numpy.get('bundled_runtime')
    reference = framework.get('reference_appx')
    if not isinstance(runtime, dict) or not isinstance(reference, dict):
        raise VCLibsError('NumPy runtime or Store framework policy is missing.')
    try:
        pattern = re.compile(str(runtime['filename_pattern']))
    except (KeyError, re.error) as exc:
        raise VCLibsError('NumPy runtime filename pattern is invalid.') from exc
    if not pattern.fullmatch(str(runtime.get('filename', ''))):
        raise VCLibsError('Reviewed NumPy runtime filename does not match policy.')
    for entry, label in ((runtime, 'NumPy runtime'),
                         (reference, 'Store framework reference')):
        digest = entry.get('sha256') or entry.get('msvcp140_sha256')
        if not isinstance(digest, str) or not HEX_SHA256.fullmatch(digest):
            raise VCLibsError(f'{label} hash is invalid.')
    exports = framework.get('reviewed_required_exports')
    if (not isinstance(exports, list) or not exports
            or exports != sorted(set(exports))
            or any(not isinstance(item, str) or not item for item in exports)):
        raise VCLibsError('Reviewed VCLibs export inventory is invalid.')
    replacement = framework.get('replacement_import')
    if replacement != 'msvcp140.dll':
        raise VCLibsError('Store framework replacement import is not reviewed.')
    return policy


def _checked_artifact(path: Path, entry: dict, label: str) -> None:
    if not path.is_file() or _is_link_or_junction(path):
        raise VCLibsError(f'{label} is missing or unsafe: {path}')
    size = entry.get('size')
    digest = entry.get('sha256')
    if (not isinstance(size, int) or isinstance(size, bool) or size <= 0
            or not isinstance(digest, str)
            or not HEX_SHA256.fullmatch(digest)
            or path.stat().st_size != size or sha256_file(path) != digest):
        raise VCLibsError(f'{label} size or SHA-256 does not match policy.')


def download_framework(policy: dict, output: Path, timeout: float = 120.0) -> Path:
    entry = policy['store_framework']['reference_appx']
    if output.name != entry['filename']:
        raise VCLibsError(
            f'Framework output filename must be {entry["filename"]}.')
    if output.is_file() and not _is_link_or_junction(output):
        try:
            _checked_artifact(output, entry, 'Cached Microsoft VCLibs framework')
            return output
        except VCLibsError:
            # A partial cache is never trusted. The hash-verified download
            # below atomically replaces it.
            pass
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{output.name}.', suffix='.tmp', dir=output.parent)
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        request = urllib.request.Request(
            entry['url'], headers={'User-Agent': 'EasySort-release-audit/1'})
        with urllib.request.urlopen(request, timeout=timeout) as source, \
                temporary.open('wb') as target:
            while True:
                chunk = source.read(CHUNK_SIZE)
                if not chunk:
                    break
                target.write(chunk)
        _checked_artifact(temporary, entry, 'Microsoft VCLibs framework')
        os.replace(temporary, output)
    except (OSError, urllib.error.URLError) as exc:
        raise VCLibsError(
            f'Could not download the pinned VCLibs framework: {exc}') from exc
    finally:
        temporary.unlink(missing_ok=True)
    return output


def _u16(data: bytes | bytearray, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise VCLibsError('PE structure is truncated.')
    return struct.unpack_from('<H', data, offset)[0]


def _u32(data: bytes | bytearray, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise VCLibsError('PE structure is truncated.')
    return struct.unpack_from('<I', data, offset)[0]


def _u64(data: bytes | bytearray, offset: int) -> int:
    if offset < 0 or offset + 8 > len(data):
        raise VCLibsError('PE structure is truncated.')
    return struct.unpack_from('<Q', data, offset)[0]


def _cstring(data: bytes | bytearray, offset: int, label: str) -> str:
    if offset < 0 or offset >= len(data):
        raise VCLibsError(f'{label} points outside the PE file.')
    end = data.find(b'\0', offset, min(len(data), offset + 65536))
    if end < 0:
        raise VCLibsError(f'{label} is not NUL terminated.')
    try:
        return bytes(data[offset:end]).decode('ascii')
    except UnicodeDecodeError as exc:
        raise VCLibsError(f'{label} is not ASCII.') from exc


def _pe_layout(data: bytes | bytearray) -> dict:
    if len(data) < 64 or data[:2] != b'MZ':
        raise VCLibsError('File is not a PE image.')
    pe = _u32(data, 0x3C)
    if pe < 64 or pe + 24 > len(data) or data[pe:pe + 4] != b'PE\0\0':
        raise VCLibsError('PE header is missing or unsafe.')
    section_count = _u16(data, pe + 6)
    optional_size = _u16(data, pe + 20)
    optional = pe + 24
    if optional + optional_size > len(data):
        raise VCLibsError('PE optional header is truncated.')
    magic = _u16(data, optional)
    if magic == 0x20B:
        directory = optional + 112
        pointer_size = 8
    elif magic == 0x10B:
        directory = optional + 96
        pointer_size = 4
    else:
        raise VCLibsError('Unsupported PE optional-header format.')
    if directory + 16 > optional + optional_size:
        raise VCLibsError('PE data-directory table is truncated.')
    section_offset = optional + optional_size
    sections = []
    for index in range(section_count):
        offset = section_offset + index * 40
        if offset + 40 > len(data):
            raise VCLibsError('PE section table is truncated.')
        sections.append({
            'virtual_size': _u32(data, offset + 8),
            'virtual_address': _u32(data, offset + 12),
            'raw_size': _u32(data, offset + 16),
            'raw_offset': _u32(data, offset + 20),
        })

    def rva_offset(rva: int) -> int:
        for section in sections:
            start = section['virtual_address']
            span = max(section['virtual_size'], section['raw_size'])
            if start <= rva < start + span:
                relative = rva - start
                if relative >= section['raw_size']:
                    break
                result = section['raw_offset'] + relative
                if result >= len(data):
                    break
                return result
        raise VCLibsError(f'PE RVA 0x{rva:x} is outside file-backed sections.')

    return {
        'directory': directory,
        'pointer_size': pointer_size,
        'rva_offset': rva_offset,
    }


def pe_imports(data: bytes | bytearray) -> list[dict]:
    layout = _pe_layout(data)
    rva_offset = layout['rva_offset']
    import_rva = _u32(data, layout['directory'] + 8)
    import_size = _u32(data, layout['directory'] + 12)
    if not import_rva or not import_size:
        return []
    descriptor = rva_offset(import_rva)
    result = []
    for _ in range(import_size // 20 + 1):
        values = struct.unpack_from('<IIIII', data, descriptor)
        if values == (0, 0, 0, 0, 0):
            return result
        original_thunk, _, _, name_rva, first_thunk = values
        name_offset = rva_offset(name_rva)
        name = _cstring(data, name_offset, 'PE import name')
        thunk_rva = original_thunk or first_thunk
        thunk = rva_offset(thunk_rva)
        symbols = []
        pointer_size = layout['pointer_size']
        ordinal_mask = 1 << (pointer_size * 8 - 1)
        for _ in range(100000):
            value = (_u64(data, thunk) if pointer_size == 8
                     else _u32(data, thunk))
            if value == 0:
                break
            if value & ordinal_mask:
                symbols.append(f'#{value & 0xffff}')
            else:
                symbol_offset = rva_offset(value) + 2
                symbols.append(_cstring(data, symbol_offset, 'PE import symbol'))
            thunk += pointer_size
        else:
            raise VCLibsError('PE import thunk table is unreasonably large.')
        result.append({
            'name': name,
            'name_offset': name_offset,
            'symbols': sorted(symbols),
        })
        descriptor += 20
    raise VCLibsError('PE import table has no terminator.')


def pe_exports(data: bytes | bytearray) -> set[str]:
    layout = _pe_layout(data)
    export_rva = _u32(data, layout['directory'])
    export_size = _u32(data, layout['directory'] + 4)
    if not export_rva or not export_size:
        return set()
    offset = layout['rva_offset'](export_rva)
    if offset + 40 > len(data):
        raise VCLibsError('PE export directory is truncated.')
    name_count = _u32(data, offset + 24)
    names_rva = _u32(data, offset + 32)
    if name_count > 1000000:
        raise VCLibsError('PE export-name count is unreasonable.')
    names = layout['rva_offset'](names_rva)
    result = set()
    for index in range(name_count):
        value = _u32(data, names + index * 4)
        result.add(_cstring(
            data, layout['rva_offset'](value), 'PE export name'))
    return result


def is_pe(data: bytes) -> bool:
    try:
        _pe_layout(data)
        return True
    except VCLibsError:
        return False


def verify_framework(path: Path, policy: dict) -> dict:
    entry = policy['store_framework']['reference_appx']
    _checked_artifact(path, entry, 'Microsoft VCLibs framework')
    try:
        with zipfile.ZipFile(path) as archive:
            seen = set()
            for info in archive.infolist():
                member = PurePosixPath(info.filename)
                folded = member.as_posix().casefold()
                if (member.is_absolute() or '\\' in info.filename
                        or any(part in ('', '.', '..') for part in member.parts)
                        or folded in seen or info.flag_bits & 1):
                    raise VCLibsError(
                        f'Unsafe VCLibs framework member: {info.filename!r}')
                seen.add(folded)
            manifest_bytes = archive.read('AppxManifest.xml')
            runtime = archive.read('msvcp140.dll')
    except (OSError, KeyError, RuntimeError, zipfile.BadZipFile) as exc:
        if isinstance(exc, VCLibsError):
            raise
        raise VCLibsError('VCLibs framework package is invalid.') from exc
    try:
        root = ElementTree.fromstring(manifest_bytes.decode('utf-8-sig'))
    except (UnicodeError, ElementTree.ParseError) as exc:
        raise VCLibsError('VCLibs AppxManifest.xml is invalid.') from exc
    identity = root.find('f:Identity', APPX_NAMESPACE)
    framework = policy['store_framework']
    if (identity is None
            or identity.get('Name') != framework['name']
            or identity.get('Publisher') != framework['publisher']
            or identity.get('ProcessorArchitecture') != 'x64'
            or identity.get('Version') != entry['identity_version']):
        raise VCLibsError('VCLibs framework identity does not match policy.')
    if (len(runtime) != entry['msvcp140_size']
            or sha256_bytes(runtime) != entry['msvcp140_sha256']):
        raise VCLibsError('VCLibs msvcp140.dll does not match policy.')
    exports = pe_exports(runtime)
    reviewed = set(framework['reviewed_required_exports'])
    if not reviewed.issubset(exports):
        raise VCLibsError('VCLibs framework lacks reviewed NumPy imports.')
    return {
        'filename': entry['filename'],
        'sha256': entry['sha256'],
        'size': entry['size'],
        'identity': {
            'name': framework['name'],
            'publisher': framework['publisher'],
            'version': entry['identity_version'],
            'architecture': 'x64',
        },
        'msvcp140_sha256': entry['msvcp140_sha256'],
        'msvcp140_size': entry['msvcp140_size'],
        'reviewed_exports': sorted(reviewed),
    }


def _numpy_runtime_from_wheelhouse(
        lock: Path, wheelhouse: Path, policy: dict) -> tuple[bytes, dict]:
    wheels = prepare_windows_wheelhouse.parse_lock(lock)
    lock_digest = prepare_windows_wheelhouse.sha256_file(lock)
    try:
        prepare_windows_wheelhouse.verify_directory(
            wheelhouse, wheels, require_manifest=True,
            lock_digest=lock_digest)
    except prepare_windows_wheelhouse.WheelhouseError as exc:
        raise VCLibsError(f'Store wheelhouse is invalid: {exc}') from exc
    matches = [wheel for wheel in wheels if wheel.name == 'numpy']
    if len(matches) != 1:
        raise VCLibsError('Store lock must contain exactly one NumPy wheel.')
    wheel = matches[0]
    if wheel.version != policy['numpy_distribution']['version']:
        raise VCLibsError('Store NumPy version does not match toolchain policy.')
    archive_path = wheelhouse / wheel.filename
    pattern = re.compile(
        policy['numpy_distribution']['bundled_runtime']['filename_pattern'])
    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = [
                info for info in archive.infolist()
                if not info.is_dir()
                and pattern.fullmatch(PurePosixPath(info.filename).name)]
            if len(members) != 1:
                raise VCLibsError(
                    'NumPy wheel must contain exactly one reviewed MSVCP DLL.')
            data = archive.read(members[0])
            member = PurePosixPath(members[0].filename).as_posix()
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        if isinstance(exc, VCLibsError):
            raise
        raise VCLibsError('Could not inspect the exact NumPy wheel.') from exc
    expected = policy['numpy_distribution']['bundled_runtime']
    if (PurePosixPath(member).name != expected['filename']
            or len(data) != expected['size']
            or sha256_bytes(data) != expected['sha256']):
        raise VCLibsError(
            'NumPy wheel MSVCP runtime changed and requires review.')
    return data, {
        'lock_filename': lock.name,
        'lock_sha256': lock_digest,
        'wheel_filename': wheel.filename,
        'wheel_sha256': wheel.sha256,
        'wheel_member': member,
        'runtime_sha256': expected['sha256'],
        'runtime_size': expected['size'],
    }


def _bundle_files(bundle: Path) -> list[Path]:
    if not bundle.is_dir() or _is_link_or_junction(bundle):
        raise VCLibsError(f'Store bundle is missing or unsafe: {bundle}')
    result = []
    for path in sorted(bundle.rglob('*')):
        if _is_link_or_junction(path):
            raise VCLibsError(f'Store bundle contains indirection: {path}')
        if path.is_file():
            result.append(path)
    return result


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(
                descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write('\n')
        os.replace(temporary_name, path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def patch_bundle(
        bundle: Path, lock: Path, wheelhouse: Path, framework_appx: Path,
        output: Path, policy_path: Path = DEFAULT_POLICY) -> dict:
    policy = load_policy(policy_path)
    framework = verify_framework(framework_appx, policy)
    runtime_data, wheel = _numpy_runtime_from_wheelhouse(
        lock, wheelhouse, policy)
    runtime_policy = policy['numpy_distribution']['bundled_runtime']
    pattern = re.compile(runtime_policy['filename_pattern'], re.IGNORECASE)
    files = _bundle_files(bundle)
    runtime_files = [path for path in files if pattern.fullmatch(path.name)]
    if not runtime_files:
        raise VCLibsError('Store bundle contains no NumPy MSVCP runtime to replace.')
    removed = []
    for path in runtime_files:
        if path.read_bytes() != runtime_data:
            raise VCLibsError(
                f'Bundled NumPy MSVCP runtime does not match the wheel: {path}')
        removed.append({
            'path': path.relative_to(bundle).as_posix(),
            'sha256': runtime_policy['sha256'],
            'size': runtime_policy['size'],
        })

    old_name = runtime_policy['filename']
    new_name = policy['store_framework']['replacement_import']
    if len(new_name.encode('ascii')) >= len(old_name.encode('ascii')):
        raise VCLibsError('Replacement PE import does not fit in-place.')
    patched = []
    imported_symbols = set()
    for path in files:
        if path in runtime_files:
            continue
        data = path.read_bytes()
        if not is_pe(data):
            continue
        value = bytearray(data)
        imports = pe_imports(value)
        targets = [item for item in imports if item['name'] == old_name]
        if not targets:
            continue
        before = sha256_bytes(value)
        for item in targets:
            imported_symbols.update(item['symbols'])
            start = item['name_offset']
            encoded = new_name.encode('ascii') + b'\0'
            old_size = len(old_name.encode('ascii')) + 1
            value[start:start + old_size] = encoded.ljust(old_size, b'\0')
        path.write_bytes(value)
        after = sha256_bytes(value)
        patched.append({
            'path': path.relative_to(bundle).as_posix(),
            'before_sha256': before,
            'after_sha256': after,
            'size': len(value),
            'old_import': old_name,
            'new_import': new_name,
            'replacement_offsets': sorted({
                item['name_offset'] for item in targets}),
            'symbols': sorted({
                symbol for item in targets for symbol in item['symbols']}),
        })
    if not patched:
        raise VCLibsError('No PE file imports NumPy\'s renamed MSVCP runtime.')
    reviewed = set(policy['store_framework']['reviewed_required_exports'])
    if imported_symbols != reviewed:
        raise VCLibsError(
            'NumPy MSVCP import set changed and requires explicit review: '
            f'{sorted(imported_symbols)}')
    for path in runtime_files:
        path.unlink()

    value = {
        'schema_version': 1,
        'transform': 'numpy-msvcp140-to-store-vclibs',
        'policy_filename': policy_path.name,
        'policy_sha256': sha256_file(policy_path),
        'framework_dependency': {
            key: policy['store_framework'][key]
            for key in ('name', 'publisher', 'min_version')
        },
        'framework_reference': framework,
        'source_wheel': wheel,
        'removed_files': removed,
        'patched_files': patched,
        'required_exports': sorted(imported_symbols),
        'vcruntime_scope': (
            'CPython vcruntime140*.dll files are intentionally unchanged.'),
    }
    _atomic_json(output, value)
    verify_bundle(bundle, output, policy_path)
    return value


def verify_bundle(
        bundle: Path, evidence_path: Path,
        policy_path: Path = DEFAULT_POLICY) -> dict:
    policy = load_policy(policy_path)
    evidence = _load_json(evidence_path, 'Store VCLibs evidence')
    expected_evidence_keys = {
        'schema_version', 'transform', 'policy_filename', 'policy_sha256',
        'framework_dependency', 'framework_reference', 'source_wheel',
        'removed_files', 'patched_files', 'required_exports',
        'vcruntime_scope',
    }
    if set(evidence) != expected_evidence_keys:
        raise VCLibsError('Store VCLibs evidence fields changed.')
    if (evidence.get('transform') != 'numpy-msvcp140-to-store-vclibs'
            or evidence.get('policy_filename') != policy_path.name
            or evidence.get('policy_sha256') != sha256_file(policy_path)):
        raise VCLibsError('Store VCLibs evidence is not bound to the policy.')
    expected_dependency = {
        key: policy['store_framework'][key]
        for key in ('name', 'publisher', 'min_version')
    }
    if evidence.get('framework_dependency') != expected_dependency:
        raise VCLibsError('Store VCLibs dependency identity changed.')
    framework_policy = policy['store_framework']
    reference_policy = framework_policy['reference_appx']
    expected_framework_reference = {
        'filename': reference_policy['filename'],
        'sha256': reference_policy['sha256'],
        'size': reference_policy['size'],
        'identity': {
            'name': framework_policy['name'],
            'publisher': framework_policy['publisher'],
            'version': reference_policy['identity_version'],
            'architecture': 'x64',
        },
        'msvcp140_sha256': reference_policy['msvcp140_sha256'],
        'msvcp140_size': reference_policy['msvcp140_size'],
        'reviewed_exports': sorted(framework_policy['reviewed_required_exports']),
    }
    if evidence.get('framework_reference') != expected_framework_reference:
        raise VCLibsError('Store VCLibs reference package changed.')
    required = policy['store_framework']['reviewed_required_exports']
    if evidence.get('required_exports') != required:
        raise VCLibsError('Store VCLibs required exports changed.')
    runtime = policy['numpy_distribution']['bundled_runtime']
    source_wheel = evidence.get('source_wheel')
    if (not isinstance(source_wheel, dict)
            or set(source_wheel) != {
                'lock_filename', 'lock_sha256', 'wheel_filename',
                'wheel_sha256', 'wheel_member', 'runtime_sha256',
                'runtime_size'}
            or not isinstance(source_wheel.get('lock_filename'), str)
            or Path(source_wheel['lock_filename']).name != source_wheel['lock_filename']
            or not isinstance(source_wheel.get('lock_sha256'), str)
            or not HEX_SHA256.fullmatch(source_wheel['lock_sha256'])
            or not isinstance(source_wheel.get('wheel_filename'), str)
            or Path(source_wheel['wheel_filename']).name != source_wheel['wheel_filename']
            or not isinstance(source_wheel.get('wheel_sha256'), str)
            or not HEX_SHA256.fullmatch(source_wheel['wheel_sha256'])
            or PurePosixPath(str(source_wheel.get('wheel_member', ''))).name
            != runtime['filename']
            or source_wheel.get('runtime_sha256') != runtime['sha256']
            or source_wheel.get('runtime_size') != runtime['size']):
        raise VCLibsError('Store VCLibs source wheel evidence is invalid.')
    if evidence.get('vcruntime_scope') != (
            'CPython vcruntime140*.dll files are intentionally unchanged.'):
        raise VCLibsError('Store VCLibs transform scope changed.')
    pattern = re.compile(runtime['filename_pattern'], re.IGNORECASE)
    patched_entries = evidence.get('patched_files')
    removed_entries = evidence.get('removed_files')
    if (not isinstance(patched_entries, list) or not patched_entries
            or not isinstance(removed_entries, list) or not removed_entries):
        raise VCLibsError('Store VCLibs evidence has no transform inventory.')
    expected_patched = {}
    for item in patched_entries:
        relative = _safe_relative(
            str(item.get('path', '')), 'patched VCLibs file path')
        if relative.casefold() in expected_patched:
            raise VCLibsError('Store VCLibs evidence repeats a patched file.')
        offsets = item.get('replacement_offsets')
        if (set(item) != {
                'path', 'before_sha256', 'after_sha256', 'size',
                'old_import', 'new_import', 'replacement_offsets', 'symbols'}
                or not isinstance(item.get('before_sha256'), str)
                or not HEX_SHA256.fullmatch(item['before_sha256'])
                or not isinstance(item.get('after_sha256'), str)
                or not HEX_SHA256.fullmatch(item['after_sha256'])
                or not isinstance(item.get('size'), int)
                or not isinstance(offsets, list) or not offsets
                or offsets != sorted(set(offsets))
                or any(not isinstance(value, int) or isinstance(value, bool)
                       or value < 0 for value in offsets)
                or item.get('old_import') != runtime['filename']
                or item.get('new_import')
                != policy['store_framework']['replacement_import']):
            raise VCLibsError('Store VCLibs patched-file evidence is invalid.')
        expected_patched[relative.casefold()] = item
    removed_paths = set()
    for item in removed_entries:
        relative = _safe_relative(
            str(item.get('path', '')), 'removed VCLibs file path')
        if (set(item) != {'path', 'sha256', 'size'}
                or relative.casefold() in removed_paths
                or item.get('sha256') != runtime['sha256']
                or item.get('size') != runtime['size']):
            raise VCLibsError('Store VCLibs removed-file evidence is invalid.')
        removed_paths.add(relative.casefold())
        if (bundle / Path(relative)).exists():
            raise VCLibsError(f'Removed MSVCP runtime reappeared: {relative}')

    observed_patched = set()
    imported_symbols = set()
    old_name = runtime['filename'].casefold()
    replacement = policy['store_framework']['replacement_import'].casefold()
    for path in _bundle_files(bundle):
        relative = path.relative_to(bundle).as_posix()
        if pattern.fullmatch(path.name):
            raise VCLibsError(f'Store bundle redistributes MSVCP runtime: {relative}')
        data = path.read_bytes()
        if not is_pe(data):
            continue
        imports = pe_imports(data)
        if any(item['name'].casefold() == old_name for item in imports):
            raise VCLibsError(f'Hashed NumPy MSVCP import remains: {relative}')
        entry = expected_patched.get(relative.casefold())
        if entry is None:
            continue
        if (len(data) != entry['size']
                or sha256_bytes(data) != entry['after_sha256']):
            raise VCLibsError(f'Patched PE changed after transform: {relative}')
        matching = [
            item for item in imports if item['name'].casefold() == replacement]
        observed_offsets = sorted({item['name_offset'] for item in matching})
        if observed_offsets != entry['replacement_offsets']:
            raise VCLibsError(f'Patched PE import offsets changed: {relative}')
        symbols = sorted({symbol for item in matching for symbol in item['symbols']})
        if symbols != entry.get('symbols'):
            raise VCLibsError(
                f'Patched PE framework imports changed: {relative}')
        restored = bytearray(data)
        old_encoded = runtime['filename'].encode('ascii') + b'\0'
        new_encoded = (
            policy['store_framework']['replacement_import'].encode('ascii')
            + b'\0').ljust(len(old_encoded), b'\0')
        for offset in entry['replacement_offsets']:
            if (offset + len(old_encoded) > len(restored)
                    or restored[offset:offset + len(old_encoded)] != new_encoded):
                raise VCLibsError(f'Patched PE replacement bytes changed: {relative}')
            restored[offset:offset + len(old_encoded)] = old_encoded
        if sha256_bytes(restored) != entry['before_sha256']:
            raise VCLibsError(
                f'Patched PE cannot reproduce its source-wheel hash: {relative}')
        imported_symbols.update(symbols)
        observed_patched.add(relative.casefold())
    if observed_patched != set(expected_patched):
        raise VCLibsError('One or more patched PE files are missing.')
    if sorted(imported_symbols) != required:
        raise VCLibsError('Final Store VCLibs import set does not match policy.')
    return evidence


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Prepare the EasySort Store VCLibs framework transform')
    subparsers = parser.add_subparsers(dest='command', required=True)
    download = subparsers.add_parser('download-framework')
    download.add_argument('--policy', type=Path, default=DEFAULT_POLICY)
    download.add_argument('--output', type=Path, required=True)
    download.add_argument('--timeout', type=float, default=120.0)
    patch = subparsers.add_parser('patch')
    patch.add_argument('--policy', type=Path, default=DEFAULT_POLICY)
    patch.add_argument('--bundle', type=Path, default=DEFAULT_BUNDLE)
    patch.add_argument('--lock', type=Path, default=DEFAULT_LOCK)
    patch.add_argument('--wheelhouse', type=Path, default=DEFAULT_WHEELHOUSE)
    patch.add_argument('--framework-appx', type=Path, required=True)
    patch.add_argument('--output', type=Path)
    verify = subparsers.add_parser('verify')
    verify.add_argument('--policy', type=Path, default=DEFAULT_POLICY)
    verify.add_argument('--bundle', type=Path, default=DEFAULT_BUNDLE)
    verify.add_argument('--evidence', type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'download-framework':
            policy = load_policy(args.policy)
            path = download_framework(policy, args.output, args.timeout)
            verify_framework(path, policy)
            print(f'Pinned Microsoft VCLibs framework verified: {path}')
        elif args.command == 'patch':
            output = args.output or args.bundle / EVIDENCE_NAME
            value = patch_bundle(
                args.bundle, args.lock, args.wheelhouse,
                args.framework_appx, output, args.policy)
            print(
                f'Store VCLibs transform complete: '
                f'{len(value["patched_files"])} PE files patched; {output}')
        else:
            evidence = args.evidence or args.bundle / EVIDENCE_NAME
            value = verify_bundle(args.bundle, evidence, args.policy)
            print(
                f'Store VCLibs transform verified: '
                f'{len(value["patched_files"])} PE files.')
    except VCLibsError as exc:
        print(f'Store VCLibs preparation failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
