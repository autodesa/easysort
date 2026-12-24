#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Inventory every PE binary in a Windows EasySort bundle.

The audit is deliberately based on file hashes, not only filenames.  Files
copied from wheels must have the same SHA-256 as a PE payload read directly
from the exact lock-bound wheelhouse; Python runtime files must match a pinned
Windows runtime artifact manifest.  The two PyInstaller application executables are handled
separately because PyInstaller appends the application archive to its
bootloader.

An incomplete audit can be written for a development ZIP.  Only a complete
audit may resolve the corresponding public-release blocker in the generated
third-party source manifest.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import platform
import re
import struct
import sys
import tempfile
import zipfile
from collections import defaultdict
from importlib import metadata
from pathlib import Path, PurePosixPath

from packaging.utils import canonicalize_name

try:
    from tools import ffmpeg_relink
    from tools import prepare_pdfium_material_bundle
    from tools import prepare_store_vclibs
    from tools import prepare_windows_wheelhouse
    from tools import rebuild_pdfium_pinned
except ImportError:  # Direct execution as ``python tools/audit_windows_binaries.py``.
    import ffmpeg_relink  # type: ignore[no-redef]
    import prepare_pdfium_material_bundle  # type: ignore[no-redef]
    import prepare_store_vclibs  # type: ignore[no-redef]
    import prepare_windows_wheelhouse  # type: ignore[no-redef]
    import rebuild_pdfium_pinned  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = PROJECT_ROOT / 'release' / 'windows_binary_source_map.json'
DEFAULT_SOURCE_MANIFEST = (
    PROJECT_ROOT / 'dist' / 'EasySort' / 'Third-Party Sources' / 'manifest.json')
DEFAULT_BUNDLE = PROJECT_ROOT / 'dist' / 'EasySort'
DEFAULT_OUTPUT = DEFAULT_BUNDLE / 'WINDOWS-BINARY-INVENTORY.json'
DEFAULT_LOCK = PROJECT_ROOT / 'requirements-windows.lock'
DEFAULT_WHEELHOUSE = PROJECT_ROOT / '.windows-wheelhouse'
DEFAULT_RUNTIME_MANIFEST = (
    PROJECT_ROOT / 'release' / 'windows_python_runtime_manifest.json')
BLOCKER_ID = 'final-pyinstaller-binary-inventory-not-cross-checked'
RUNTIME_BLOCKER_ID = 'cpython-windows-runtime-artifact-not-pinned'
COMPILED_SOURCE_FINALIZER_ID = (
    'all-compiled-python-dependencies-not-source-audited')
PE_SUFFIXES = frozenset({'.dll', '.exe', '.ocx', '.pyd'})
CHUNK_SIZE = 1024 * 1024
RELINK_BINARY_PATH = (
    PurePosixPath('Third-Party Sources')
    / ffmpeg_relink.ATTACHMENT_DIR_NAME
    / ffmpeg_relink.ATTACHMENT_FILENAMES['rebuilt'])
PDFIUM_RUNTIME_PATH = rebuild_pdfium_pinned.BUNDLE_DLL_PATH
PDFIUM_DEPS_PATH = (
    PurePosixPath('Third-Party Sources')
    / prepare_pdfium_material_bundle.ATTACHMENT_DIR)
PDFIUM_ATTACHMENT_PATH = (
    PurePosixPath('Third-Party Sources')
    / rebuild_pdfium_pinned.ARTIFACT_DIR
    / rebuild_pdfium_pinned.BUILT_DLL)
PDFIUM_BUILD_EVIDENCE_PATH = (
    PurePosixPath('Third-Party Sources')
    / rebuild_pdfium_pinned.ARTIFACT_DIR
    / rebuild_pdfium_pinned.BUILD_EVIDENCE)
PDFIUM_SOURCE_IDS = [
    'pypdfium2-5.15.2',
    'pypdfium2-build-a618c900',
    'pdfium-6688c576',
    'pdfium-159.0.8149.0-windows-toolchained-deps',
]
PACKAGED_NUMPY_POLICY = 'windows_numpy_toolchain.json'


class BinaryAuditError(RuntimeError):
    """The binary inventory or its trusted mapping is invalid."""


class _MissingPdfiumBuildTools(BinaryAuditError):
    """Keep verified origins for an incomplete development inventory."""

    def __init__(self, missing: list[str], verified: dict[str, dict]):
        super().__init__(
            'PDFium build-tool binary inventory is incomplete: '
            + ', '.join(sorted(missing)))
        self.verified = verified


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, 'is_junction', None)
    return bool(callable(is_junction) and is_junction())


def _safe_relative(value: str, label: str) -> str:
    path = PurePosixPath(value)
    if (not value or path.is_absolute()
            or any(part in ('', '.', '..') for part in path.parts)
            or '\\' in value):
        raise BinaryAuditError(f'Unsafe {label}: {value!r}')
    return path.as_posix()


def _load_json(path: Path, label: str) -> dict:
    if not path.is_file() or _is_link_or_junction(path):
        raise BinaryAuditError(f'{label} is missing or unsafe: {path}')
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BinaryAuditError(f'{label} is invalid: {path}') from exc
    if not isinstance(value, dict) or value.get('schema_version') != 1:
        raise BinaryAuditError(f'{label} uses an unsupported schema.')
    return value


def load_source_ids(path: Path) -> tuple[dict, set[str]]:
    manifest = _load_json(path, 'Third-party source manifest')
    sources = manifest.get('sources')
    if not isinstance(sources, list):
        raise BinaryAuditError('Third-party source manifest has no sources.')
    result: set[str] = set()
    for item in sources:
        source_id = item.get('id') if isinstance(item, dict) else None
        if not isinstance(source_id, str) or not source_id or source_id in result:
            raise BinaryAuditError(
                'Third-party source manifest has an invalid source id.')
        result.add(source_id)
    # Supplemental source sets may extend either an ordinary archive or an
    # exact Git source (PDFium does the latter).  Register and validate every
    # primary source before checking supplemental parent references.
    git_sources = manifest.get('git_sources', [])
    if not isinstance(git_sources, list):
        raise BinaryAuditError(
            'Third-party source manifest has invalid Git sources.')
    for item in git_sources:
        source_id = item.get('id') if isinstance(item, dict) else None
        filename = item.get('filename') if isinstance(item, dict) else None
        digest = item.get('sha256') if isinstance(item, dict) else None
        if (not isinstance(source_id, str) or not source_id
                or source_id in result
                or not isinstance(filename, str) or Path(filename).name != filename
                or not isinstance(digest, str)
                or not re.fullmatch(r'[0-9a-f]{64}', digest)):
            raise BinaryAuditError(
                'Third-party source manifest has an invalid Git source.')
        result.add(source_id)
    primary_source_ids = frozenset(result)
    supplemental = manifest.get('supplemental_source_sets', [])
    if not isinstance(supplemental, list):
        raise BinaryAuditError(
            'Third-party source manifest has invalid supplemental sources.')
    for item in supplemental:
        if not isinstance(item, dict):
            raise BinaryAuditError(
                'Third-party source manifest has an invalid supplemental set.')
        source_id = item.get('id')
        parent_id = item.get('parent_source_id')
        manifest_name = item.get('manifest')
        if (not isinstance(source_id, str) or not source_id
                or source_id in result or parent_id not in primary_source_ids
                or not isinstance(manifest_name, str)):
            raise BinaryAuditError(
                'Third-party source manifest has an invalid supplemental set.')
        relative = _safe_relative(
            manifest_name, 'supplemental source manifest path')
        supplemental_manifest = _load_json(
            path.parent / Path(relative),
            f'Supplemental source manifest {source_id}')
        if (supplemental_manifest.get('id') != source_id
                or supplemental_manifest.get('parent_source_id') != parent_id):
            raise BinaryAuditError(
                f'Supplemental source manifest does not match {source_id}.')
        result.add(source_id)
    return manifest, result


def pdfium_rebuild_required(manifest: dict) -> bool:
    """Require the rebuilt DLL only after both technical gates resolve."""
    blocker_ids = {
        rebuild_pdfium_pinned.REBUILD_BLOCKER_ID,
        rebuild_pdfium_pinned.LEGACY_TECHNICAL_BLOCKER_ID,
    }
    matches = {
        item.get('id'): item
        for item in manifest.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') in blocker_ids
    }
    if not matches:
        return False
    if set(matches) != blocker_ids:
        raise BinaryAuditError(
            'PDFium technical blocker inventory is incomplete.')
    resolved = {
        blocker_id for blocker_id, item in matches.items()
        if item.get('resolved') is True
    }
    if resolved and resolved != blocker_ids:
        raise BinaryAuditError(
            'PDFium rebuild and dependency blockers must resolve together.')
    return resolved == blocker_ids


def load_policy(path: Path) -> dict:
    policy = _load_json(path, 'Windows binary source map')
    relink_profile = ffmpeg_relink.load_profile()
    relink_source_ids = [item['id'] for item in relink_profile['sources']]
    applications = policy.get('application_executables')
    distributions = policy.get('distributions')
    runtime_rules = policy.get('runtime_rules')
    relink_evidence = policy.get('verified_relink_evidence')
    pdfium_evidence = policy.get('verified_pdfium_rebuild_evidence')
    pdfium_build_tools = policy.get('verified_pdfium_build_tools')
    if (not isinstance(applications, dict)
            or not isinstance(distributions, dict)
            or not isinstance(runtime_rules, list)
            or not isinstance(relink_evidence, dict)
            or not isinstance(pdfium_evidence, dict)
            or not isinstance(pdfium_build_tools, list)
            or not pdfium_build_tools):
        raise BinaryAuditError('Windows binary source map is incomplete.')
    for relative in applications:
        _safe_relative(relative, 'application executable path')
    for raw_name, entry in distributions.items():
        if canonicalize_name(raw_name) != raw_name or not isinstance(entry, dict):
            raise BinaryAuditError(
                f'Invalid distribution source mapping: {raw_name!r}')
        if not str(entry.get('version', '')).strip():
            raise BinaryAuditError(
                f'Distribution source mapping lacks version: {raw_name}')
    for rule in runtime_rules:
        if (not isinstance(rule, dict) or not str(rule.get('id', '')).strip()
                or not isinstance(rule.get('patterns'), list)
                or not rule['patterns']):
            raise BinaryAuditError('Invalid Python runtime binary rule.')
    if (relink_evidence.get('id') != ffmpeg_relink.ATTACHMENT_ID
            or relink_evidence.get('profile_id') != relink_profile['id']
            or relink_evidence.get('path') != RELINK_BINARY_PATH.as_posix()
            or relink_evidence.get('source_ids') != relink_source_ids):
        raise BinaryAuditError(
            'Invalid verified FFmpeg relink-evidence mapping.')
    pdfium_profile = rebuild_pdfium_pinned.load_profile()
    if (pdfium_evidence.get('id') != pdfium_profile['id']
            or pdfium_evidence.get('profile_id') != pdfium_profile['id']
            or pdfium_evidence.get('runtime_path')
            != PDFIUM_RUNTIME_PATH.as_posix()
            or pdfium_evidence.get('attachment_path')
            != PDFIUM_ATTACHMENT_PATH.as_posix()
            or pdfium_evidence.get('source_ids') != PDFIUM_SOURCE_IDS):
        raise BinaryAuditError(
            'Invalid verified PDFium rebuild-evidence mapping.')
    tool_paths: set[str] = set()
    tool_filenames: set[str] = set()
    for entry in pdfium_build_tools:
        if not isinstance(entry, dict):
            raise BinaryAuditError(
                'Invalid verified PDFium build-tool mapping.')
        material_id = entry.get('material_id')
        relative = entry.get('path')
        filename = entry.get('archive_filename')
        digest = entry.get('sha256')
        size = entry.get('size')
        source_ids = entry.get('source_ids')
        if (not isinstance(material_id, str) or not material_id.strip()
                or not isinstance(relative, str)
                or relative != _safe_relative(relative, 'PDFium tool path')
                or not filename or filename != PurePosixPath(relative).name
                or not isinstance(digest, str)
                or not re.fullmatch(r'[0-9a-f]{64}', digest)
                or not isinstance(size, int) or isinstance(size, bool)
                or size <= 0
                or not isinstance(source_ids, list) or not source_ids
                or any(not isinstance(value, str) or not value.strip()
                       for value in source_ids)
                or relative.casefold() in tool_paths
                or filename.casefold() in tool_filenames):
            raise BinaryAuditError(
                'Invalid verified PDFium build-tool mapping.')
        tool_paths.add(relative.casefold())
        tool_filenames.add(filename.casefold())
    pdfium_distribution = distributions.get('pypdfium2')
    if (not isinstance(pdfium_distribution, dict)
            or pdfium_distribution.get('native_binary_origin')
            != 'verified-pdfium-rebuild'
            or pdfium_distribution.get('source_ids') != PDFIUM_SOURCE_IDS
            or 'pending' in pdfium_distribution):
        raise BinaryAuditError(
            'The pypdfium2 policy does not require the verified rebuild.')
    return policy


def verified_relink_evidence_origin(
        bundle: Path, policy: dict, available_sources: set[str]) \
        -> tuple[str, dict] | None:
    """Trust only the exact rebuilt DLL retained by a verified attachment."""
    attachment_root = (
        bundle / 'Third-Party Sources' / ffmpeg_relink.ATTACHMENT_DIR_NAME)
    if not attachment_root.exists() and not attachment_root.is_symlink():
        return None
    try:
        evidence = ffmpeg_relink.verify_main_attachment(
            bundle / 'Third-Party Sources')
    except ffmpeg_relink.RelinkError as exc:
        raise BinaryAuditError(
            f'FFmpeg relink evidence cannot support the binary inventory: '
            f'{exc}') from exc
    mapping = policy.get('verified_relink_evidence')
    if not isinstance(mapping, dict):
        raise BinaryAuditError(
            'Windows binary policy has no FFmpeg relink-evidence mapping.')
    mapped_sources, errors = _source_ids(
        mapping, available_sources, 'verified FFmpeg relink evidence')
    rebuilt_records = [
        item for item in evidence.get('files', [])
        if isinstance(item, dict) and item.get('role') == 'rebuilt'
    ]
    expected_sources = evidence.get('source_ids')
    expected_path = RELINK_BINARY_PATH.as_posix()
    if (errors or evidence.get('id') != mapping.get('id')
            or evidence.get('profile_id') != mapping.get('profile_id')
            or expected_sources != mapped_sources
            or mapping.get('path') != expected_path
            or len(rebuilt_records) != 1):
        details = '; '.join(errors) if errors else 'profile or source map mismatch'
        raise BinaryAuditError(
            f'FFmpeg relink evidence does not match the trusted binary policy: '
            f'{details}')
    rebuilt = rebuilt_records[0]
    binary = bundle.joinpath(*PurePosixPath(expected_path).parts)
    if (rebuilt.get('path') != ffmpeg_relink.ATTACHMENT_FILENAMES['rebuilt']
            or rebuilt.get('sha256') != evidence.get('rebuilt_binary_sha256')
            or not isinstance(rebuilt.get('size'), int)
            or rebuilt['size'] <= 0
            or not binary.is_file() or _is_link_or_junction(binary)
            or binary.stat().st_size != rebuilt['size']
            or sha256_file(binary) != rebuilt['sha256']):
        raise BinaryAuditError(
            'The retained FFmpeg rebuilt DLL does not match its verified '
            'attachment manifest.')
    attachment_manifest = attachment_root / ffmpeg_relink.ATTACHMENT_MANIFEST_NAME
    return expected_path, {
        'type': 'verified-relink-evidence',
        'name': mapping['id'],
        'profile_id': mapping['profile_id'],
        'attachment_manifest': (
            PurePosixPath('Third-Party Sources')
            / ffmpeg_relink.ATTACHMENT_DIR_NAME
            / ffmpeg_relink.ATTACHMENT_MANIFEST_NAME).as_posix(),
        'attachment_manifest_sha256': sha256_file(attachment_manifest),
        'source_ids': mapped_sources,
    }


def verified_pdfium_rebuild_origins(
        bundle: Path, policy: dict,
        available_sources: set[str]) -> dict[str, dict]:
    """Verify and classify the rebuilt DLL in both runtime and evidence paths."""
    source_root = bundle / 'Third-Party Sources'
    artifact = source_root / rebuild_pdfium_pinned.ARTIFACT_DIR
    packaged_profile = source_root / rebuild_pdfium_pinned.PACKAGED_PROFILE_NAME
    if (not artifact.exists() and not artifact.is_symlink()
            and not packaged_profile.exists()
            and not packaged_profile.is_symlink()):
        return {}
    try:
        evidence = rebuild_pdfium_pinned.verify_packaged_rebuild(
            rebuild_pdfium_pinned.deps.DEFAULT_CONFIG,
            rebuild_pdfium_pinned.DEFAULT_PROFILE, bundle)
        prepare_pdfium_material_bundle.verify_attachment(
            rebuild_pdfium_pinned.deps.DEFAULT_CONFIG, source_root)
    except (rebuild_pdfium_pinned.PdfiumRebuildError,
            prepare_pdfium_material_bundle.PdfiumBundleError) as exc:
        raise BinaryAuditError(
            'PDFium rebuild evidence cannot support the binary inventory: '
            f'{exc}') from exc
    mapping = policy.get('verified_pdfium_rebuild_evidence')
    if not isinstance(mapping, dict):
        raise BinaryAuditError(
            'Windows binary policy has no PDFium rebuild-evidence mapping.')
    mapped_sources, errors = _source_ids(
        mapping, available_sources, 'verified PDFium rebuild evidence')
    expected_paths = {
        'runtime': PDFIUM_RUNTIME_PATH.as_posix(),
        'rebuild-evidence': PDFIUM_ATTACHMENT_PATH.as_posix(),
    }
    if (errors or evidence.get('profile_id') != mapping.get('profile_id')
            or mapping.get('id') != mapping.get('profile_id')
            or mapping.get('runtime_path') != expected_paths['runtime']
            or mapping.get('attachment_path')
            != expected_paths['rebuild-evidence']
            or mapped_sources != PDFIUM_SOURCE_IDS):
        details = '; '.join(errors) if errors else 'profile or source map mismatch'
        raise BinaryAuditError(
            'PDFium rebuild evidence does not match the trusted binary policy: '
            f'{details}')
    evidence_path = bundle.joinpath(*PDFIUM_BUILD_EVIDENCE_PATH.parts)
    output = evidence.get('output', {})
    reference = evidence.get('reference', {})
    if (not evidence_path.is_file() or _is_link_or_junction(evidence_path)
            or not isinstance(output, dict)
            or not isinstance(reference, dict)):
        raise BinaryAuditError('PDFium rebuild evidence is missing or unsafe.')
    common = {
        'type': 'verified-pdfium-rebuild-evidence',
        'name': mapping['id'],
        'profile_id': mapping['profile_id'],
        'build_evidence': PDFIUM_BUILD_EVIDENCE_PATH.as_posix(),
        'build_evidence_sha256': sha256_file(evidence_path),
        'binding_sha256': evidence.get('binding_sha256'),
        'profile_sha256': evidence.get('profile_sha256'),
        'dependency_semantic_sha256':
            evidence.get('dependency_semantic_sha256'),
        'rebuilt_dll_sha256': output.get('sha256'),
        'reference_wheel_sha256': reference.get('wheel_sha256'),
        'reference_dll_sha256': reference.get('dll_sha256'),
        'reference_dll_size': reference.get('dll_size'),
        'source_ids': mapped_sources,
    }
    result = {}
    for role, relative in expected_paths.items():
        path = bundle.joinpath(*PurePosixPath(relative).parts)
        if (not path.is_file() or _is_link_or_junction(path)
                or path.stat().st_size != output.get('size')
                or sha256_file(path) != output.get('sha256')):
            raise BinaryAuditError(
                f'PDFium {role} DLL does not match the rebuilt output.')
        result[relative.casefold()] = {**common, 'role': role}
    return result


def pdfium_build_tool_pins() -> list[dict]:
    """Select the standalone PEs from the audited PDFium DEPS materials."""
    deps = rebuild_pdfium_pinned.deps
    try:
        config = deps.load_config(deps.DEFAULT_CONFIG)
        material_audit = deps.load_binary_material_audit(
            deps.DEFAULT_BINARY_AUDIT, config)
        records = dict(deps._binary_material_records(config))
    except deps.PdfiumDepsError as exc:
        raise BinaryAuditError(
            f'Cannot load PDFium build-tool pins: {exc}') from exc
    pins = []
    for material in material_audit['materials']:
        if material['format'] != 'pe':
            continue
        record = records[material['id']]
        pins.append({
            'material_id': material['id'],
            'archive_filename': record['archive_filename'],
            'sha256': record['sha256'],
            'size': record['size'],
            'source_ids': [config['id']],
        })
    return sorted(pins, key=lambda pin: pin['archive_filename'])


def verified_pdfium_build_tool_origins(
        bundle: Path, policy: dict | None,
        available_sources: set[str]) -> dict[str, dict]:
    """Bind retained PDFium build tools to the exact verified attachment."""
    materials = PDFIUM_DEPS_PATH / prepare_pdfium_material_bundle.BINARY_DIR
    expected = {}
    for pin in pdfium_build_tool_pins():
        relative = (materials / pin['archive_filename']).as_posix()
        expected[relative] = {**pin, 'path': relative}
    if policy is not None:
        entries = policy.get('verified_pdfium_build_tools')
        if (not isinstance(entries, list) or len(entries) != len(expected)
                or any(not isinstance(entry, dict)
                       or not isinstance(entry.get('path'), str)
                       or type(entry.get('size')) is not int
                       for entry in entries)
                or {entry['path']: entry for entry in entries} != expected):
            raise BinaryAuditError(
                'Verified PDFium build-tool policy does not match the '
                'pinned binary materials.')

    attachment = bundle / PDFIUM_DEPS_PATH
    if not attachment.exists() and not attachment.is_symlink():
        return {}
    try:
        prepare_pdfium_material_bundle.verify_attachment(
            rebuild_pdfium_pinned.deps.DEFAULT_CONFIG, attachment.parent)
    except prepare_pdfium_material_bundle.PdfiumBundleError as exc:
        raise BinaryAuditError(
            'PDFium build-tool evidence cannot support the binary inventory: '
            f'{exc}') from exc

    result = {}
    missing = []
    for relative, entry in expected.items():
        mapped_sources, errors = _source_ids(
            entry, available_sources, 'verified PDFium build tool')
        if errors:
            raise BinaryAuditError('; '.join(errors))
        path = bundle / relative
        if not path.exists() and not _is_link_or_junction(path):
            missing.append(relative)
            continue
        if (not path.is_file() or _is_link_or_junction(path)
                or path.stat().st_size != entry['size']
                or sha256_file(path) != entry['sha256']):
            raise BinaryAuditError(
                f'PDFium build tool does not match its pin: {relative}')
        result[relative.casefold()] = {
            'type': 'verified-pdfium-build-tool',
            'name': entry['material_id'],
            'material_id': entry['material_id'],
            'archive_filename': entry['archive_filename'],
            'sha256': entry['sha256'],
            'size': entry['size'],
            'source_ids': mapped_sources,
        }
    if missing:
        raise _MissingPdfiumBuildTools(missing, result)
    return result


def verified_vclibs_transform_origins(
        bundle: Path, policy: dict, available_sources: set[str],
        wheel_catalog: dict[str, list[dict]],
        dependency_binding: dict | None = None) -> dict[str, dict]:
    """Bind Store-transformed NumPy PE files to their exact source wheel.

    The Store VCLibs transform deliberately changes an import string in two
    NumPy extension modules, so their final hashes cannot match the immutable
    wheel payloads directly.  The transform evidence records both hashes and
    the fixed NumPy wheel.  Re-validating that evidence here retains the same
    hash-based provenance guarantee without pretending the output is an
    unmodified wheel member.
    """
    evidence_path = bundle / prepare_store_vclibs.EVIDENCE_NAME
    if not evidence_path.exists() and not evidence_path.is_symlink():
        return {}
    if dependency_binding is None:
        raise BinaryAuditError(
            'Store VCLibs evidence requires the exact audited lock binding.')
    policy_path = bundle / PACKAGED_NUMPY_POLICY
    if not policy_path.is_file():
        policy_path = prepare_store_vclibs.DEFAULT_POLICY
    try:
        evidence = prepare_store_vclibs.verify_bundle(
            bundle, evidence_path, policy_path)
    except prepare_store_vclibs.VCLibsError as exc:
        raise BinaryAuditError(
            f'Store VCLibs evidence cannot support the binary inventory: '
            f'{exc}') from exc

    source_wheel = evidence.get('source_wheel')
    framework = evidence.get('framework_dependency')
    patched_files = evidence.get('patched_files')
    if (not isinstance(source_wheel, dict)
            or not isinstance(framework, dict)
            or not isinstance(patched_files, list) or not patched_files):
        raise BinaryAuditError('Store VCLibs transform evidence is incomplete.')
    expected_wheel = source_wheel.get('wheel_filename')
    expected_wheel_hash = source_wheel.get('wheel_sha256')
    if (not isinstance(expected_wheel, str)
            or Path(expected_wheel).name != expected_wheel
            or not isinstance(expected_wheel_hash, str)
            or not re.fullmatch(r'[0-9a-f]{64}', expected_wheel_hash)):
        raise BinaryAuditError(
            'Store VCLibs transform does not name one hash-pinned wheel.')
    if dependency_binding is not None:
        lock_binding = dependency_binding.get('dependency_lock')
        if (not isinstance(lock_binding, dict)
                or source_wheel.get('lock_filename')
                != lock_binding.get('filename')
                or source_wheel.get('lock_sha256')
                != lock_binding.get('sha256')):
            raise BinaryAuditError(
                'Store VCLibs transform is not bound to the audited lock.')

    result: dict[str, dict] = {}
    for entry in patched_files:
        if not isinstance(entry, dict):
            raise BinaryAuditError(
                'Store VCLibs transform has an invalid patched-file entry.')
        relative = _safe_relative(
            str(entry.get('path', '')), 'Store VCLibs patched file path')
        folded = relative.casefold()
        before = entry.get('before_sha256')
        after = entry.get('after_sha256')
        if (folded in result
                or not isinstance(before, str)
                or not re.fullmatch(r'[0-9a-f]{64}', before)
                or not isinstance(after, str)
                or not re.fullmatch(r'[0-9a-f]{64}', after)):
            raise BinaryAuditError(
                'Store VCLibs transform hashes or paths are invalid.')
        matches = wheel_catalog.get(before, [])
        origins = sorted({
            (item.get('name'), item.get('version')) for item in matches
            if isinstance(item.get('name'), str)
            and isinstance(item.get('version'), str)
        })
        if len(origins) != 1:
            raise BinaryAuditError(
                f'{relative}: pre-transform hash is not bound to exactly one '
                'wheel distribution')
        name, version = origins[0]
        mapping = policy['distributions'].get(name)
        if (not isinstance(mapping, dict)
                or str(mapping.get('version', '')) != version):
            raise BinaryAuditError(
                f'{relative}: transformed distribution is absent from the '
                'reviewed binary source map')
        matching = [
            item for item in matches
            if item.get('name') == name and item.get('version') == version
            and item.get('wheel_filename') == expected_wheel
            and item.get('wheel_sha256') == expected_wheel_hash
        ]
        members = sorted({
            item['wheel_member'] for item in matching
            if isinstance(item.get('wheel_member'), str)
        })
        if not matching or not members:
            raise BinaryAuditError(
                f'{relative}: pre-transform payload does not come from the '
                'VCLibs evidence wheel')
        mapped_sources, errors = _source_ids(
            mapping, available_sources,
            f'transformed distribution {name} {version}')
        if errors:
            raise BinaryAuditError('; '.join(errors))
        result[folded] = {
            'type': 'distribution',
            'name': name,
            'version': version,
            'wheel_filename': expected_wheel,
            'wheel_sha256': expected_wheel_hash,
            'wheel_members': members,
            'source_ids': mapped_sources,
            'store_transform': {
                'type': evidence.get('transform'),
                'evidence': prepare_store_vclibs.EVIDENCE_NAME,
                'evidence_sha256': sha256_file(evidence_path),
                'before_sha256': before,
                'after_sha256': after,
                'framework_dependency': framework,
                'framework_reference_sha256':
                    evidence['framework_reference']['sha256'],
                'lock_sha256': source_wheel['lock_sha256'],
                'policy_sha256': evidence['policy_sha256'],
            },
        }
    return result


def verify_build_target(
        policy: dict, *, python_version: str | None = None,
        machine: str | None = None) -> None:
    target = policy.get('target')
    if not isinstance(target, dict):
        raise BinaryAuditError('Windows binary source map has no target.')
    actual_python = python_version or platform.python_version()
    expected_python = str(target.get('python', ''))
    if actual_python != expected_python:
        raise BinaryAuditError(
            f'Build Python {actual_python} does not match policy '
            f'{expected_python}.')
    actual_machine = (machine or platform.machine()).casefold()
    architecture = target.get('architecture')
    if (architecture != 'win_amd64'
            or actual_machine not in ('amd64', 'x86_64')):
        raise BinaryAuditError(
            f'Build architecture {actual_machine} does not match '
            f'policy {architecture}.')


def is_pe_file(path: Path) -> bool:
    """Recognize PE files without accepting a renamed non-binary placeholder."""
    try:
        with path.open('rb') as stream:
            header = stream.read(64)
            if len(header) != 64 or not header.startswith(b'MZ'):
                return False
            pe_offset = struct.unpack_from('<I', header, 0x3C)[0]
            if pe_offset < 64 or pe_offset > 16 * 1024 * 1024:
                return False
            stream.seek(pe_offset)
            return stream.read(4) == b'PE\x00\x00'
    except OSError as exc:
        raise BinaryAuditError(f'Cannot inspect bundle file: {path}') from exc


def is_pe_bytes(data: bytes) -> bool:
    """Recognize a PE member read directly from a hash-pinned wheel."""
    if len(data) < 64 or not data.startswith(b'MZ'):
        return False
    pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
    return (
        64 <= pe_offset <= 16 * 1024 * 1024
        and pe_offset + 4 <= len(data)
        and data[pe_offset:pe_offset + 4] == b'PE\x00\x00'
    )


def scan_bundle(root: Path) -> list[dict]:
    if not root.is_dir() or _is_link_or_junction(root):
        raise BinaryAuditError(f'Windows application bundle is unsafe: {root}')
    result: list[dict] = []
    for path in sorted(root.rglob('*')):
        if _is_link_or_junction(path):
            raise BinaryAuditError(f'Bundle contains filesystem indirection: {path}')
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        suffix_claims_pe = path.suffix.casefold() in PE_SUFFIXES
        detected_pe = is_pe_file(path)
        if suffix_claims_pe and not detected_pe:
            raise BinaryAuditError(
                f'File uses a Windows binary extension but is not PE: {relative}')
        if not detected_pe:
            continue
        result.append({
            'path': relative,
            'filename': path.name,
            'size': path.stat().st_size,
            'sha256': sha256_file(path),
        })
    if not result:
        raise BinaryAuditError('Windows application bundle contains no PE files.')
    return result


def distribution_catalog(distributions=None) -> dict[str, list[dict]]:
    """Index native files installed from wheels by exact content hash."""
    catalog: dict[str, list[dict]] = defaultdict(list)
    packages = metadata.distributions() if distributions is None else distributions
    for package in packages:
        name = canonicalize_name(package.metadata.get('Name') or '')
        version = str(package.version)
        if not name:
            continue
        for entry in package.files or ():
            source = Path(package.locate_file(entry))
            if (source.suffix.casefold() not in PE_SUFFIXES
                    or not source.is_file() or _is_link_or_junction(source)
                    or not is_pe_file(source)):
                continue
            digest = sha256_file(source)
            catalog[digest].append({
                'type': 'distribution',
                'name': name,
                'version': version,
                'installed_path': str(entry).replace('\\', '/'),
            })
    return dict(catalog)


def exact_wheel_catalog(
        lock_path: Path, wheelhouse: Path) -> tuple[dict[str, list[dict]], dict]:
    """Index PE payloads from the exact, hash-verified release wheels.

    Installed ``dist-info`` metadata proves only a name and version.  It cannot
    prove which same-version wheel supplied a binary.  Reading the binary bytes
    from the verified wheelhouse makes every distribution origin traceable to
    the wheel SHA-256 recorded by the release lock.
    """
    lock_path = lock_path.resolve()
    wheels = prepare_windows_wheelhouse.parse_lock(lock_path)
    lock_digest = prepare_windows_wheelhouse.sha256_file(lock_path)
    wheelhouse = wheelhouse.resolve()
    try:
        prepare_windows_wheelhouse.verify_directory(
            wheelhouse, wheels, require_manifest=True,
            lock_digest=lock_digest)
    except prepare_windows_wheelhouse.WheelhouseError as exc:
        raise BinaryAuditError(f'Exact Windows wheelhouse is invalid: {exc}') from exc

    manifest_path = wheelhouse / prepare_windows_wheelhouse.MANIFEST_NAME
    manifest = _load_json(manifest_path, 'Windows wheelhouse manifest')
    catalog: dict[str, list[dict]] = defaultdict(list)
    for wheel in wheels:
        archive_path = wheelhouse / wheel.filename
        try:
            with zipfile.ZipFile(archive_path) as archive:
                seen: set[str] = set()
                for info in archive.infolist():
                    member = PurePosixPath(info.filename)
                    if (member.is_absolute()
                            or any(part in ('', '.', '..') for part in member.parts)
                            or '\\' in info.filename):
                        raise BinaryAuditError(
                            f'Unsafe wheel member in {wheel.filename}: '
                            f'{info.filename!r}')
                    folded = member.as_posix().casefold()
                    if folded in seen:
                        raise BinaryAuditError(
                            f'Case-insensitive duplicate in {wheel.filename}: '
                            f'{info.filename}')
                    seen.add(folded)
                    if info.is_dir():
                        continue
                    if info.flag_bits & 1:
                        raise BinaryAuditError(
                            f'Encrypted wheel member is not allowed: '
                            f'{wheel.filename} / {info.filename}')
                    data = archive.read(info)
                    if not is_pe_bytes(data):
                        continue
                    catalog[hashlib.sha256(data).hexdigest()].append({
                        'type': 'distribution',
                        'name': wheel.name,
                        'version': wheel.version,
                        'wheel_filename': wheel.filename,
                        'wheel_sha256': wheel.sha256,
                        'wheel_member': member.as_posix(),
                    })
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            if isinstance(exc, BinaryAuditError):
                raise
            raise BinaryAuditError(
                f'Cannot inspect exact Windows wheel: {wheel.filename}') from exc
    binding = {
        'dependency_lock': {
            'filename': lock_path.name,
            'sha256': lock_digest,
        },
        'wheelhouse_manifest': {
            'filename': manifest_path.name,
            'sha256': sha256_file(manifest_path),
            'target': manifest.get('target'),
            'wheel_count': len(wheels),
        },
    }
    return dict(catalog), binding


def runtime_catalog(roots: list[Path] | tuple[Path, ...]) -> dict[str, list[dict]]:
    """Index only PE files in CPython's runtime directories.

    Recursively scanning ``sys.prefix`` is unsafe because it also discovers
    arbitrary ``site-packages`` extensions.  CPython's Windows runtime PE
    files are direct children of the installation root or its ``DLLs``
    directory.  Package, Scripts, and nested virtual-environment directories
    are intentionally outside this trust boundary.
    """
    catalog: dict[str, list[dict]] = defaultdict(list)
    seen: set[Path] = set()
    for requested in roots:
        root = requested.resolve()
        if root in seen or not root.is_dir() or _is_link_or_junction(root):
            continue
        seen.add(root)
        for relative_directory in (Path('.'), Path('DLLs')):
            directory = root / relative_directory
            if not directory.is_dir() or _is_link_or_junction(directory):
                continue
            for source in sorted(directory.iterdir()):
                if (source.suffix.casefold() not in PE_SUFFIXES
                        or not source.is_file() or _is_link_or_junction(source)
                        or not is_pe_file(source)):
                    continue
                digest = sha256_file(source)
                catalog[digest].append({
                    'type': 'python-runtime',
                    'runtime_root': str(root),
                    'runtime_path': source.relative_to(root).as_posix(),
                    'runtime_size': source.stat().st_size,
                })
    return dict(catalog)


def load_runtime_provenance(
        path: Path, *, python_version: str = '3.14.10') -> dict:
    """Load the pinned runtime-distribution evidence, or fail closed.

    This manifest must be reviewed and committed from one known CPython
    Windows x64 distribution.  It binds the distribution artifact hash and
    every runtime PE that the binary inventory is allowed to recognize.
    """
    if not path.is_file() or _is_link_or_junction(path):
        return {
            'verified': False,
            'manifest': path.name,
            'reason': (
                'A reviewed CPython Windows runtime artifact manifest is not '
                'available.'),
        }
    manifest = _load_json(path, 'CPython Windows runtime artifact manifest')
    target = manifest.get('target')
    artifact = manifest.get('artifact')
    artifact_license = manifest.get('artifact_license')
    files = manifest.get('files')
    if (not isinstance(target, dict)
            or target.get('python') != python_version
            or target.get('architecture') != 'win_amd64'
            or target.get('gil') != 'enabled'
            or not isinstance(artifact, dict)
            or not isinstance(artifact_license, dict)
            or not isinstance(files, list) or not files):
        raise BinaryAuditError(
            'CPython Windows runtime artifact manifest is incomplete.')
    filename = artifact.get('filename')
    digest = artifact.get('sha256')
    source_url = artifact.get('source_url')
    if (not isinstance(filename, str) or Path(filename).name != filename
            or not isinstance(digest, str)
            or not re.fullmatch(r'[0-9a-f]{64}', digest)
            or not isinstance(source_url, str)
            or not source_url.startswith('https://')
            or not isinstance(artifact.get('size'), int)
            or isinstance(artifact['size'], bool) or artifact['size'] <= 0):
        raise BinaryAuditError(
            'CPython Windows runtime artifact identity is invalid.')
    reviewed_files: dict[str, dict] = {}
    for item in files:
        relative = item.get('path') if isinstance(item, dict) else None
        file_digest = item.get('sha256') if isinstance(item, dict) else None
        size = item.get('size') if isinstance(item, dict) else None
        if (not isinstance(relative, str)
                or _safe_relative(relative, 'runtime artifact member') != relative
                or PurePosixPath(relative).parent.as_posix() not in ('.', 'DLLs')
                or PurePosixPath(relative).suffix.casefold() not in PE_SUFFIXES
                or relative.casefold() in reviewed_files
                or not isinstance(file_digest, str)
                or not re.fullmatch(r'[0-9a-f]{64}', file_digest)
                or not isinstance(size, int) or isinstance(size, bool) or size <= 0):
            raise BinaryAuditError(
                'CPython Windows runtime artifact has an invalid file entry.')
        reviewed_files[relative.casefold()] = {
            'path': relative,
            'sha256': file_digest,
            'size': size,
        }
    return {
        'verified': True,
        'manifest': path.name,
        'manifest_sha256': sha256_file(path),
        'target': target,
        'artifact': {
            'filename': filename,
            'size': artifact['size'],
            'sha256': digest,
            'source_url': source_url,
        },
        'artifact_license': artifact_license,
        'bundled_components': manifest.get('bundled_components'),
        'files': list(reviewed_files.values()),
    }


def verified_runtime_catalog(
        roots: list[Path] | tuple[Path, ...], manifest_path: Path,
        *, python_version: str = '3.14.10',
        ) -> tuple[dict[str, list[dict]], dict]:
    """Bind accepted runtime PE hashes to a reviewed distribution manifest."""
    provenance = load_runtime_provenance(
        manifest_path, python_version=python_version)
    discovered = runtime_catalog(roots)
    if not provenance['verified']:
        return discovered, provenance

    expected_by_path = {
        item['path'].casefold(): item for item in provenance['files']
    }
    roots_by_name = {
        match['runtime_root']
        for matches in discovered.values() for match in matches
    }
    matching_roots: list[str] = []
    for root in roots_by_name:
        actual = {
            match['runtime_path'].casefold(): (digest, match)
            for digest, matches in discovered.items() for match in matches
            if match['runtime_root'] == root
        }
        if set(actual) != set(expected_by_path):
            continue
        if all(
                actual[path][0] == expected['sha256']
                and actual[path][1]['runtime_size'] == expected['size']
                for path, expected in expected_by_path.items()):
            matching_roots.append(root)
    if len(matching_roots) != 1:
        raise BinaryAuditError(
            'Build interpreter does not exactly match one reviewed CPython '
            'runtime PE inventory.')
    selected_root = matching_roots[0]
    catalog: dict[str, list[dict]] = {}
    for item in provenance['files']:
        digest = item['sha256']
        matches = [
            match for match in discovered.get(digest, [])
            if (match['runtime_path'].casefold() == item['path'].casefold()
                and match['runtime_size'] == item['size']
                and match['runtime_root'] == selected_root)
        ]
        catalog[digest] = [
            {
                **match,
                'runtime_artifact_sha256': provenance['artifact']['sha256'],
                'runtime_manifest_sha256': provenance['manifest_sha256'],
            }
            for match in matches
        ]
    return catalog, provenance


def _source_ids(entry: dict, available: set[str], label: str) -> tuple[list[str], list[str]]:
    values = entry.get('source_ids')
    if not isinstance(values, list) or not values:
        return [], [f'{label} has no reviewed corresponding-source mapping']
    invalid = [value for value in values if not isinstance(value, str) or not value]
    if invalid:
        return [], [f'{label} contains an invalid source id']
    missing = sorted(set(values).difference(available))
    if missing:
        return list(values), [
            f'{label} references unavailable source archives: {", ".join(missing)}']
    return list(values), []


def _matches(value: str, patterns: list[str]) -> bool:
    folded = value.casefold()
    return any(fnmatch.fnmatchcase(folded, pattern.casefold()) for pattern in patterns)


def _classify_runtime(
        item: dict, matches: list[dict], rules: list[dict],
        available_sources: set[str]) -> tuple[dict, list[str]]:
    candidates = []
    for rule in rules:
        patterns = rule['patterns']
        if (_matches(item['path'], patterns)
                or _matches(item['filename'], patterns)):
            candidates.append(rule)
    if len(candidates) != 1:
        return {}, [
            f'{item["path"]}: expected one runtime rule, found {len(candidates)}']
    rule = candidates[0]
    if 'source_not_required_reason' in rule:
        reason = str(rule.get('source_not_required_reason', '')).strip()
        if not reason:
            return {}, [f'{item["path"]}: empty source exemption reason']
        source_ids: list[str] = []
        errors: list[str] = []
    else:
        source_ids, errors = _source_ids(
            rule, available_sources, f'runtime rule {rule["id"]}')
    origin = {
        'type': 'python-runtime',
        'name': rule['id'],
        'matched_runtime_paths': sorted({
            match['runtime_path'] for match in matches}),
        'source_ids': source_ids,
    }
    if 'source_not_required_reason' in rule:
        origin['source_not_required_reason'] = reason
    return origin, errors


def audit(
        bundle: Path, policy: dict, source_ids: set[str],
        wheel_catalog: dict[str, list[dict]],
        python_runtime_catalog: dict[str, list[dict]],
        runtime_provenance: dict | None = None,
        dependency_binding: dict | None = None, *,
        require_pdfium_rebuild: bool = False) -> dict:
    binaries = scan_bundle(bundle)
    errors: list[str] = []
    application_entries = policy['application_executables']
    distribution_entries = policy['distributions']
    runtime_rules = policy['runtime_rules']
    relink_evidence = verified_relink_evidence_origin(
        bundle, policy, source_ids)
    pdfium_origins = verified_pdfium_rebuild_origins(
        bundle, policy, source_ids)
    observed_pdfium_origins: set[str] = set()
    try:
        build_tool_origins = verified_pdfium_build_tool_origins(
            bundle, policy, source_ids)
    except _MissingPdfiumBuildTools as exc:
        errors.append(str(exc))
        build_tool_origins = exc.verified
    observed_build_tools: set[str] = set()
    vclibs_origins = verified_vclibs_transform_origins(
        bundle, policy, source_ids, wheel_catalog, dependency_binding)
    runtime_used = False
    provenance = runtime_provenance or {
        'verified': False,
        'reason': 'No reviewed CPython Windows runtime provenance was supplied.',
    }
    for item in binaries:
        relative = item['path']
        app_entry = application_entries.get(relative)
        if app_entry is not None:
            if not isinstance(app_entry, dict):
                item['origin'] = {}
                errors.append(f'{relative}: invalid application executable mapping')
                continue
            mapped_sources, problems = _source_ids(
                app_entry, source_ids, f'application executable {relative}')
            item['origin'] = {
                'type': 'pyinstaller-application',
                'name': relative,
                'source_ids': mapped_sources,
            }
            errors.extend(problems)
            continue

        if relink_evidence is not None and relative == relink_evidence[0]:
            item['origin'] = dict(relink_evidence[1])
            continue

        pdfium_origin = pdfium_origins.get(relative.casefold())
        if pdfium_origin is not None:
            item['origin'] = dict(pdfium_origin)
            observed_pdfium_origins.add(relative.casefold())
            continue

        build_tool_origin = build_tool_origins.get(relative.casefold())
        if build_tool_origin is not None:
            if (item['sha256'] != build_tool_origin['sha256']
                    or item['size'] != build_tool_origin['size']):
                raise BinaryAuditError(
                    f'PDFium build tool changed during the audit: {relative}')
            item['origin'] = dict(build_tool_origin)
            observed_build_tools.add(relative.casefold())
            continue

        vclibs_origin = vclibs_origins.get(relative.casefold())
        if vclibs_origin is not None:
            if item['sha256'] != vclibs_origin['store_transform']['after_sha256']:
                item['origin'] = {}
                errors.append(
                    f'{relative}: final Store VCLibs transform hash changed')
            else:
                item['origin'] = dict(vclibs_origin)
            continue

        wheel_matches = wheel_catalog.get(item['sha256'], [])
        wheel_origins = sorted({
            (match['name'], match['version']) for match in wheel_matches})
        if wheel_origins:
            if len(wheel_origins) != 1:
                item['origin'] = {}
                errors.append(
                    f'{relative}: hash matches multiple distributions: '
                    + ', '.join(f'{name} {version}' for name, version in wheel_origins))
                continue
            name, version = wheel_origins[0]
            mapping = distribution_entries.get(name)
            if not isinstance(mapping, dict):
                item['origin'] = {}
                errors.append(
                    f'{relative}: no source mapping for distribution {name} {version}')
                continue
            if (mapping.get('native_binary_origin')
                    == 'verified-pdfium-rebuild'
                    and require_pdfium_rebuild
                    and relative.casefold()
                    == PDFIUM_RUNTIME_PATH.as_posix().casefold()):
                item['origin'] = {}
                errors.append(
                    f'{relative}: locked wheel PDFium DLL was not replaced by '
                    'the verified immutable rebuild')
                continue
            expected_version = str(mapping.get('version', ''))
            if version != expected_version:
                errors.append(
                    f'{relative}: distribution version {version} does not match '
                    f'policy {expected_version}')
            mapped_sources, problems = _source_ids(
                mapping, source_ids, f'distribution {name} {version}')
            wheel_files = sorted({
                match.get('wheel_filename') for match in wheel_matches
                if match['name'] == name and match['version'] == version
                and isinstance(match.get('wheel_filename'), str)
            })
            wheel_hashes = sorted({
                match.get('wheel_sha256') for match in wheel_matches
                if match['name'] == name and match['version'] == version
                and isinstance(match.get('wheel_sha256'), str)
            })
            if len(wheel_files) != 1 or len(wheel_hashes) != 1:
                errors.append(
                    f'{relative}: distribution origin is not bound to exactly '
                    'one hash-verified wheel')
            item['origin'] = {
                'type': 'distribution',
                'name': name,
                'version': version,
                'wheel_filename': wheel_files[0] if len(wheel_files) == 1 else None,
                'wheel_sha256': wheel_hashes[0] if len(wheel_hashes) == 1 else None,
                'wheel_members': sorted({
                    value
                    for match in wheel_matches
                    if match['name'] == name and match['version'] == version
                    for value in (
                        match.get('wheel_member'), match.get('installed_path'))
                    if isinstance(value, str)
                }),
                'source_ids': mapped_sources,
            }
            errors.extend(problems)
            continue

        runtime_matches = python_runtime_catalog.get(item['sha256'], [])
        if runtime_matches:
            runtime_used = True
            origin, problems = _classify_runtime(
                item, runtime_matches, runtime_rules, source_ids)
            if provenance.get('verified'):
                expected_artifact = (
                    provenance.get('artifact', {}).get('sha256')
                    if isinstance(provenance.get('artifact'), dict) else None)
                expected_manifest = provenance.get('manifest_sha256')
                artifact_hashes = {
                    match.get('runtime_artifact_sha256')
                    for match in runtime_matches
                }
                manifest_hashes = {
                    match.get('runtime_manifest_sha256')
                    for match in runtime_matches
                }
                if (not isinstance(expected_artifact, str)
                        or not re.fullmatch(r'[0-9a-f]{64}', expected_artifact)
                        or not isinstance(expected_manifest, str)
                        or not re.fullmatch(r'[0-9a-f]{64}', expected_manifest)
                        or artifact_hashes != {expected_artifact}
                        or manifest_hashes != {expected_manifest}):
                    problems.append(
                        f'{relative}: Python runtime origin is not bound to '
                        'the reviewed artifact manifest')
                else:
                    origin['runtime_artifact_sha256'] = expected_artifact
                    origin['runtime_manifest_sha256'] = expected_manifest
            item['origin'] = origin
            errors.extend(problems)
            continue

        item['origin'] = {}
        errors.append(
            f'{relative}: PE binary hash has no installed-wheel, Python-runtime, '
            'verified relink-evidence origin, verified PDFium rebuild origin, '
            'or verified PDFium build-tool origin')

    expected_applications = set(application_entries)
    present_applications = {item['path'] for item in binaries} & expected_applications
    for missing in sorted(expected_applications - present_applications):
        errors.append(f'Required application executable is missing: {missing}')

    if pdfium_origins and observed_pdfium_origins != set(pdfium_origins):
        missing = sorted(set(pdfium_origins) - observed_pdfium_origins)
        errors.append(
            'PDFium rebuilt binary inventory is incomplete: '
            + ', '.join(missing))
    if build_tool_origins and observed_build_tools != set(build_tool_origins):
        missing = sorted(set(build_tool_origins) - observed_build_tools)
        errors.append(
            'PDFium build-tool binary inventory is incomplete: '
            + ', '.join(missing))
    if require_pdfium_rebuild and not pdfium_origins:
        errors.append(
            'The resolved PDFium source blockers require the immutable '
            'rebuilt runtime and retained evidence DLLs')

    if runtime_used and not provenance.get('verified'):
        errors.append(
            'Python runtime binaries are not bound to a reviewed CPython '
            'Windows x64 distribution artifact and PE manifest')

    return {
        'schema_version': 1,
        'application': 'EasySort',
        'target': policy.get('target', {}),
        'complete': not errors,
        'binary_count': len(binaries),
        'binaries': binaries,
        'python_runtime_provenance': provenance,
        'errors': sorted(set(errors)),
    }


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write('\n')
        os.replace(temporary_name, path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def resolve_blocker(path: Path, manifest: dict, inventory: dict) -> None:
    if not inventory.get('complete'):
        raise BinaryAuditError(
            'An incomplete binary inventory cannot resolve a release blocker.')
    blockers = manifest.get('release_blockers')
    if not isinstance(blockers, list):
        raise BinaryAuditError('Source manifest has no release blockers.')
    matches = [
        item for item in blockers
        if isinstance(item, dict) and item.get('id') == BLOCKER_ID]
    if len(matches) != 1:
        raise BinaryAuditError(
            f'Source manifest must contain exactly one {BLOCKER_ID} blocker.')
    blocker = matches[0]
    blocker['resolved'] = True
    evidence = (
        f' Automatically verified {inventory["binary_count"]} PE files; '
        'see WINDOWS-BINARY-INVENTORY.json.')
    description = str(blocker.get('description', '')).rstrip()
    if evidence.strip() not in description:
        blocker['description'] = description + evidence
    provenance = inventory.get('python_runtime_provenance')
    runtime_origins = [
        item for item in inventory.get('binaries', [])
        if isinstance(item, dict)
        and isinstance(item.get('origin'), dict)
        and item['origin'].get('type') == 'python-runtime'
    ]
    runtime_matches = [
        item for item in blockers
        if isinstance(item, dict) and item.get('id') == RUNTIME_BLOCKER_ID]
    if (len(runtime_matches) != 1 or not runtime_origins
            or not isinstance(provenance, dict)
            or provenance.get('verified') is not True
            or provenance.get('target') != inventory.get('target')
            or len(provenance.get('files', [])) != 37
            or not isinstance(provenance.get('artifact_license'), dict)):
        raise BinaryAuditError(
            'Verified runtime provenance cannot resolve the CPython artifact '
            'blocker.')
    runtime_blocker = runtime_matches[0]
    runtime_blocker['resolved'] = True
    runtime_evidence = (
        ' Automatically verified the fixed python.org artifact, official '
        'metadata, 37 runtime PE files, and Windows LICENSE.txt; see '
        'WINDOWS-PYTHON-RUNTIME-MANIFEST.json and '
        'WINDOWS-BINARY-INVENTORY.json.')
    runtime_description = str(runtime_blocker.get('description', '')).rstrip()
    if runtime_evidence.strip() not in runtime_description:
        runtime_blocker['description'] = runtime_description + runtime_evidence
    _atomic_json(path, manifest)


def default_runtime_roots() -> list[Path]:
    roots = [Path(sys.base_prefix), Path(sys.prefix)]
    executable_parent = Path(sys.executable).resolve().parent
    roots.append(executable_parent)
    return roots


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Audit every PE binary in a Windows EasySort bundle')
    parser.add_argument('--bundle', type=Path, default=DEFAULT_BUNDLE)
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--policy', type=Path, default=DEFAULT_POLICY)
    parser.add_argument('--lock', type=Path, default=DEFAULT_LOCK)
    parser.add_argument('--wheelhouse', type=Path, default=DEFAULT_WHEELHOUSE)
    parser.add_argument(
        '--runtime-manifest', type=Path, default=DEFAULT_RUNTIME_MANIFEST)
    parser.add_argument(
        '--source-manifest', type=Path, default=DEFAULT_SOURCE_MANIFEST)
    parser.add_argument(
        '--allow-incomplete', action='store_true',
        help='Developer-only: write evidence without failing on unresolved origins')
    parser.add_argument(
        '--resolve-source-blocker', action='store_true',
        help='Mark the generated binary-inventory blocker resolved when complete')
    parser.add_argument(
        '--allow-non-windows', action='store_true',
        help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if sys.platform != 'win32' and not args.allow_non_windows:
            raise BinaryAuditError(
                'The official binary audit must run in the Windows build environment.')
        policy = load_policy(args.policy)
        verify_build_target(policy)
        source_manifest, source_ids = load_source_ids(args.source_manifest)
        wheel_catalog, dependency_binding = exact_wheel_catalog(
            args.lock, args.wheelhouse)
        python_runtime_catalog, runtime_provenance = verified_runtime_catalog(
            default_runtime_roots(), args.runtime_manifest,
            python_version=str(policy['target']['python']))
        inventory = audit(
            args.bundle, policy, source_ids,
            wheel_catalog, python_runtime_catalog, runtime_provenance,
            dependency_binding,
            require_pdfium_rebuild=pdfium_rebuild_required(source_manifest))
        inventory.update(dependency_binding)
        inventory['policy_sha256'] = sha256_file(args.policy)
        _atomic_json(args.output, inventory)
        if inventory['complete'] and args.resolve_source_blocker:
            resolve_blocker(args.source_manifest, source_manifest, inventory)
        elif args.resolve_source_blocker and not inventory['complete']:
            # Development reports may continue, but never mutate the source gate.
            if not args.allow_incomplete:
                raise BinaryAuditError(
                    'Binary inventory is incomplete: '
                    + '; '.join(inventory['errors']))
        if not inventory['complete'] and not args.allow_incomplete:
            raise BinaryAuditError(
                'Binary inventory is incomplete: '
                + '; '.join(inventory['errors']))
    except BinaryAuditError as exc:
        print(f'Windows binary audit failed: {exc}', file=sys.stderr)
        return 1
    state = 'complete' if inventory['complete'] else 'development/incomplete'
    print(
        f'Windows binary inventory: {inventory["binary_count"]} PE files; '
        f'{state}; {args.output}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
