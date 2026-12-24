#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and offline-verify the deterministic EasySort Store SPDX SBOM.

The SBOM is intentionally derived only from already reviewed release inputs:
the exact Store lock, its wheelhouse manifest, the generated corresponding-
source manifest, the repository-trusted source manifest, BUILD-INFO, and the
complete Windows PE inventory.  It never guesses a dependency license from a
package name or from current PyPI metadata.

The source manifest contains some deliberately human-readable license fields
that are not necessarily valid SPDX expressions (for example, ``third-party
terms``).  Those reviewed strings are retained verbatim in annotations while
the formal SPDX ``licenseDeclared`` field remains ``NOASSERTION``.  This avoids
turning an audit note into a stronger legal assertion.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from urllib.parse import quote

try:
    from tools import (
        audit_windows_binaries,
        ffmpeg_relink,
        prepare_third_party_sources,
        prepare_windows_wheelhouse,
        release_integrity,
        source_repository,
    )
except ImportError:  # Direct execution as ``python tools/build_spdx_sbom.py``.
    import audit_windows_binaries  # type: ignore[no-redef]
    import ffmpeg_relink  # type: ignore[no-redef]
    import prepare_third_party_sources  # type: ignore[no-redef]
    import prepare_windows_wheelhouse  # type: ignore[no-redef]
    import release_integrity  # type: ignore[no-redef]
    import source_repository  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUNDLE = PROJECT_ROOT / 'dist' / 'EasySort'
DEFAULT_TRUSTED_SOURCE_MANIFEST = (
    PROJECT_ROOT / 'release' / 'third_party_sources.json')
DEFAULT_OUTPUT_NAME = 'EASYSORT-SPDX-SBOM.spdx.json'
STORE_PROFILE = 'store-no-heif'
STORE_LOCK_NAME = 'requirements-windows-store.lock'
STORE_WHEELHOUSE_MANIFEST_NAME = 'WINDOWS-STORE-WHEELHOUSE-MANIFEST.json'
SOURCE_MANIFEST_RELATIVE = Path('Third-Party Sources') / 'manifest.json'
BINARY_INVENTORY_NAME = 'WINDOWS-BINARY-INVENTORY.json'
HEX_SHA256 = re.compile(r'^[0-9a-f]{64}$')
HEX_COMMIT = re.compile(r'^[0-9a-f]{40}(?:[0-9a-f]{24})?$')
SPDX_ID_TEXT = re.compile(r'[^A-Za-z0-9.-]+')
ANNOTATOR = 'Tool: EasySort build_spdx_sbom.py'


class SbomError(RuntimeError):
    """The supplied release evidence cannot produce a trusted Store SBOM."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, 'is_junction', None)
    return bool(callable(is_junction) and is_junction())


def _regular_file(path: Path, label: str) -> Path:
    if not path.is_file() or _is_link_or_junction(path):
        raise SbomError(f'{label} is missing or unsafe: {path}')
    return path


def _read_json(path: Path, label: str) -> dict:
    _regular_file(path, label)
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SbomError(f'{label} is not valid UTF-8 JSON: {path}') from exc
    if not isinstance(value, dict):
        raise SbomError(f'{label} must be a JSON object: {path}')
    return value


def _safe_relative(value: str, label: str) -> str:
    path = PurePosixPath(value)
    if (not value or path.is_absolute() or '\\' in value
            or any(part in ('', '.', '..') for part in path.parts)):
        raise SbomError(f'Unsafe {label}: {value!r}')
    return path.as_posix()


def _canonical_json(value: object) -> bytes:
    return (json.dumps(
        value, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode(
            'utf-8')


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
        os.replace(temporary_name, path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def _spdx_fragment(kind: str, value: str, digest: str = '') -> str:
    readable = SPDX_ID_TEXT.sub('-', value).strip('-.') or kind
    suffix = digest[:12] if digest else hashlib.sha256(
        value.encode('utf-8')).hexdigest()[:12]
    return f'SPDXRef-{kind}-{readable[:80]}-{suffix}'


def _file_checksums(path: Path, digest: str) -> list[dict[str, str]]:
    if not isinstance(digest, str) or not HEX_SHA256.fullmatch(digest):
        raise SbomError(f'Invalid SHA-256 in release evidence: {digest!r}')
    # SPDX 2.3 requires a SHA-1 checksum for every File.  It is included only
    # for schema interoperability; SHA-256 remains the security/integrity
    # value verified by the release inventory.
    sha1 = hashlib.sha1(usedforsecurity=False)
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            sha1.update(chunk)
    return [
        {'algorithm': 'SHA1', 'checksumValue': sha1.hexdigest()},
        {'algorithm': 'SHA256', 'checksumValue': digest},
    ]


def _annotation(created: str, value: dict) -> list[dict[str, str]]:
    return [{
        'annotationDate': created,
        'annotationType': 'OTHER',
        'annotator': ANNOTATOR,
        'comment': json.dumps(
            value, ensure_ascii=False, sort_keys=True,
            separators=(',', ':')),
    }]


def _run_git(project_root: Path, arguments: list[str]) -> str:
    try:
        completed = subprocess.run(
            ['git', '-C', str(project_root), *arguments],
            check=False, shell=False, capture_output=True, text=True,
            encoding='utf-8', errors='replace')
    except OSError as exc:
        raise SbomError(f'Could not start Git: {exc}') from exc
    if completed.returncode:
        raise SbomError(
            'Git could not verify SBOM source revision: '
            + completed.stderr.strip()[:500])
    return completed.stdout.strip()


def _commit_created(project_root: Path, commit: str) -> str:
    """Use SOURCE_DATE_EPOCH semantics based on the reviewed Git commit."""
    if not HEX_COMMIT.fullmatch(commit):
        raise SbomError('BUILD-INFO Source-Commit is not a full lowercase id.')
    resolved = _run_git(
        project_root, ['rev-parse', '--verify', f'{commit}^{{commit}}'])
    if resolved.casefold() != commit:
        raise SbomError('BUILD-INFO Source-Commit does not resolve exactly.')
    timestamp = _run_git(project_root, [
        'show', '-s', '--format=%cI', commit,
    ])
    try:
        parsed = dt.datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    except ValueError as exc:
        raise SbomError('Git returned an invalid commit timestamp.') from exc
    if parsed.tzinfo is None:
        raise SbomError('Git commit timestamp lacks a timezone.')
    return (parsed.astimezone(dt.timezone.utc).replace(microsecond=0)
            .isoformat().replace('+00:00', 'Z'))


def _validate_build_info(
        bundle: Path, lock_path: Path, wheelhouse_manifest_path: Path,
        project_root: Path) -> tuple[str, str, str]:
    try:
        info = release_integrity.read_build_info(bundle / 'BUILD-INFO.txt')
    except release_integrity.ReleaseIntegrityError as exc:
        raise SbomError(f'BUILD-INFO is invalid: {exc}') from exc
    required = {
        'License': 'GPL-3.0-or-later',
        'Build-Profile': STORE_PROFILE,
        'Dependency-Lock': lock_path.name,
        'Dependency-Wheelhouse-Manifest': wheelhouse_manifest_path.name,
    }
    for name, expected in required.items():
        if info.get(name) != expected:
            raise SbomError(
                f'BUILD-INFO {name} must be exactly {expected!r}.')
    if info.get('Dependency-Lock-SHA256', '').casefold() != sha256_file(lock_path):
        raise SbomError('BUILD-INFO dependency lock digest does not match.')
    try:
        repository_path = source_repository.github_repository_path(
            info.get('Source-Repository', ''))
    except ValueError as exc:
        raise SbomError(
            f'Invalid BUILD-INFO Source-Repository: {exc}') from exc
    commit = info.get('Source-Commit', '').casefold()
    created = _commit_created(project_root, commit)
    return repository_path, commit, created


def _validate_wheels(
        lock_path: Path, wheelhouse_manifest_path: Path,
        inventory: dict) -> tuple[tuple, dict]:
    try:
        wheels = prepare_windows_wheelhouse.parse_lock(lock_path)
    except prepare_windows_wheelhouse.WheelhouseError as exc:
        raise SbomError(f'Store dependency lock is invalid: {exc}') from exc
    wheelhouse = _read_json(
        wheelhouse_manifest_path, 'Store wheelhouse manifest')
    expected = prepare_windows_wheelhouse.render_manifest(
        wheels, sha256_file(lock_path))
    if wheelhouse != expected:
        raise SbomError(
            'Store wheelhouse manifest does not exactly match the Store lock.')
    dependency = inventory.get('dependency_lock')
    wheelhouse_binding = inventory.get('wheelhouse_manifest')
    if (not isinstance(dependency, dict)
            or dependency.get('filename') != lock_path.name
            or dependency.get('sha256') != sha256_file(lock_path)):
        raise SbomError('Binary inventory is not bound to the Store lock.')
    if (not isinstance(wheelhouse_binding, dict)
            or wheelhouse_binding.get('sha256')
            != sha256_file(wheelhouse_manifest_path)
            or wheelhouse_binding.get('target') != wheelhouse.get('target')
            or wheelhouse_binding.get('wheel_count') != len(wheels)):
        raise SbomError(
            'Binary inventory is not bound to the Store wheelhouse manifest.')
    return wheels, wheelhouse


def _entries_by_id(value: object, label: str) -> dict[str, dict]:
    if not isinstance(value, list):
        raise SbomError(f'{label} is not a list.')
    result: dict[str, dict] = {}
    for item in value:
        source_id = item.get('id') if isinstance(item, dict) else None
        if (not isinstance(source_id, str) or not source_id
                or source_id in result):
            raise SbomError(f'{label} has an invalid or duplicate source id.')
        result[source_id] = item
    return result


def _verify_generated_entry(
        actual: dict, expected: dict, allowed_generated: set[str],
        label: str) -> None:
    for key, value in expected.items():
        if actual.get(key) != value:
            raise SbomError(f'{label} differs from trusted field {key}.')
    unexpected = set(actual).difference(expected, allowed_generated)
    if unexpected:
        raise SbomError(
            f'{label} has unreviewed fields: {", ".join(sorted(unexpected))}')


def _validate_sources(
        source_manifest_path: Path, trusted_manifest_path: Path,
        lock_path: Path, wheels: tuple) -> tuple[dict, dict[str, dict]]:
    try:
        generated = prepare_third_party_sources.load_manifest(
            source_manifest_path)
        trusted = prepare_third_party_sources.load_manifest(
            trusted_manifest_path)
    except prepare_third_party_sources.SourceMaterialError as exc:
        raise SbomError(f'Third-party source manifest is invalid: {exc}') from exc

    expected_target = prepare_third_party_sources.target_for_profile(
        trusted.get('target', {}), STORE_PROFILE)
    if generated.get('target') != expected_target:
        raise SbomError('Generated source target is not the Store target.')
    if (generated.get('build_profile') != STORE_PROFILE
            or generated.get('dependency_lock_filename') != lock_path.name
            or generated.get('dependency_lock_sha256') != sha256_file(lock_path)
            or generated.get('locked_package_count') != len(wheels)):
        raise SbomError(
            'Generated source manifest is not bound to the Store lock.')
    try:
        prepare_third_party_sources.verify_target_lock(
            generated, lock_path, build_profile=STORE_PROFILE)
    except prepare_third_party_sources.SourceMaterialError as exc:
        raise SbomError(f'Source target and Store lock disagree: {exc}') from exc

    locked_names = {wheel.name for wheel in wheels}
    trusted_map = trusted.get('package_source_map')
    generated_map = generated.get('package_source_map')
    if not isinstance(trusted_map, dict) or not isinstance(generated_map, dict):
        raise SbomError('Package/source mapping is invalid.')
    expected_map = {
        name: source_ids for name, source_ids in trusted_map.items()
        if name in locked_names
    }
    if generated_map != expected_map or set(generated_map) != locked_names:
        raise SbomError(
            'Generated package/source mapping does not match the Store lock.')

    trusted_sources = _entries_by_id(
        trusted.get('sources'), 'Trusted source inventory')
    generated_sources = _entries_by_id(
        generated.get('sources'), 'Generated source inventory')
    if generated_sources.keys() != trusted_sources.keys():
        raise SbomError('Generated source inventory differs from trusted input.')
    source_records: dict[str, dict] = {}
    archive_root = source_manifest_path.parent / 'archives'
    for source_id, expected in trusted_sources.items():
        actual = generated_sources[source_id]
        _verify_generated_entry(
            actual, expected, {'size', 'license_files'},
            f'Generated source {source_id}')
        archive = _regular_file(
            archive_root / expected['filename'],
            f'Source archive {source_id}')
        if sha256_file(archive) != expected['sha256']:
            raise SbomError(f'Source archive hash mismatch: {source_id}')
        if (not isinstance(actual.get('size'), int)
                or isinstance(actual.get('size'), bool)
                or actual['size'] != archive.stat().st_size):
            raise SbomError(f'Source archive size mismatch: {source_id}')
        source_records[source_id] = {
            **expected,
            'size': actual['size'],
            'kind': 'archive',
        }

    trusted_git = _entries_by_id(
        trusted.get('git_sources', []), 'Trusted Git source inventory')
    generated_git = _entries_by_id(
        generated.get('git_sources', []), 'Generated Git source inventory')
    if generated_git.keys() != trusted_git.keys():
        raise SbomError('Generated Git inventory differs from trusted input.')
    for source_id, expected in trusted_git.items():
        actual = generated_git[source_id]
        _verify_generated_entry(
            actual, expected, {'license_files'},
            f'Generated Git source {source_id}')
        archive = _regular_file(
            archive_root / expected['filename'],
            f'Git source archive {source_id}')
        if (sha256_file(archive) != expected['sha256']
                or archive.stat().st_size != expected['size']):
            raise SbomError(f'Git source archive mismatch: {source_id}')
        source_records[source_id] = {**expected, 'kind': 'git'}

    trusted_supplemental = _entries_by_id(
        trusted.get('supplemental_source_sets', []),
        'Trusted supplemental source inventory')
    generated_supplemental = _entries_by_id(
        generated.get('supplemental_source_sets', []),
        'Generated supplemental source inventory')
    if generated_supplemental != trusted_supplemental:
        raise SbomError(
            'Generated supplemental source inventory differs from trusted input.')
    for source_id, entry in trusted_supplemental.items():
        name = entry.get('manifest')
        if not isinstance(name, str) or Path(name).name != name:
            raise SbomError(f'Invalid supplemental manifest: {source_id}')
        trusted_config = _regular_file(
            trusted_manifest_path.parent / name,
            f'Trusted supplemental manifest {source_id}')
        packaged_config = _regular_file(
            source_manifest_path.parent / name,
            f'Packaged supplemental manifest {source_id}')
        if packaged_config.read_bytes() != trusted_config.read_bytes():
            raise SbomError(
                f'Packaged supplemental manifest changed: {source_id}')
        source_records[source_id] = {
            **entry,
            'filename': name,
            'sha256': sha256_file(packaged_config),
            'size': packaged_config.stat().st_size,
            'kind': 'supplemental',
        }
    return generated, source_records


def _validate_binary_inventory(
        bundle: Path, path: Path, wheels: tuple,
        source_records: dict[str, dict], *,
        require_pdfium_rebuild: bool = False) -> dict:
    inventory = _read_json(path, 'Windows binary inventory')
    if (inventory.get('schema_version') != 1
            or inventory.get('application') != 'EasySort'
            or inventory.get('complete') is not True
            or inventory.get('errors') != []):
        raise SbomError('Windows binary inventory is not complete and clean.')
    entries = inventory.get('binaries')
    if (not isinstance(entries, list) or not entries
            or inventory.get('binary_count') != len(entries)):
        raise SbomError('Windows binary inventory has an invalid count.')
    actual = audit_windows_binaries.scan_bundle(bundle)
    expected_files: list[dict] = []
    wheel_by_name = {wheel.name: wheel for wheel in wheels}
    seen: set[str] = set()
    known_sources = set(source_records)
    verified_relink: dict | None = None
    verified_pdfium: dict | None = None
    observed_pdfium_roles: set[str] = set()
    verified_build_tools: dict[str, dict] = {}
    observed_build_tools: set[str] = set()
    if (bundle / audit_windows_binaries.PDFIUM_DEPS_PATH).exists():
        try:
            verified_build_tools = (
                audit_windows_binaries.verified_pdfium_build_tool_origins(
                    bundle, None, known_sources))
        except audit_windows_binaries.BinaryAuditError as exc:
            raise SbomError(str(exc)) from exc
    transformed_records = [
        item for item in entries
        if isinstance(item, dict)
        and isinstance(item.get('origin'), dict)
        and item['origin'].get('store_transform') is not None
    ]
    vclibs_evidence: dict | None = None
    vclibs_by_path: dict[str, dict] = {}
    vclibs_evidence_path = (
        bundle / audit_windows_binaries.prepare_store_vclibs.EVIDENCE_NAME)
    if transformed_records:
        numpy_policy = bundle / audit_windows_binaries.PACKAGED_NUMPY_POLICY
        try:
            vclibs_evidence = (
                audit_windows_binaries.prepare_store_vclibs.verify_bundle(
                    bundle, vclibs_evidence_path, numpy_policy))
        except audit_windows_binaries.prepare_store_vclibs.VCLibsError as exc:
            raise SbomError(
                f'Store VCLibs transform evidence is invalid: {exc}') from exc
        vclibs_by_path = {
            item['path'].casefold(): item
            for item in vclibs_evidence['patched_files']
        }
    observed_vclibs: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            raise SbomError('Windows binary inventory has an invalid entry.')
        relative = _safe_relative(str(item.get('path', '')), 'binary path')
        folded = relative.casefold()
        digest = item.get('sha256')
        size = item.get('size')
        if (folded in seen or item.get('filename') != PurePosixPath(relative).name
                or not isinstance(digest, str)
                or not HEX_SHA256.fullmatch(digest)
                or not isinstance(size, int) or isinstance(size, bool)
                or size <= 0):
            raise SbomError(f'Invalid binary inventory entry: {relative}')
        seen.add(folded)
        expected_files.append({
            'path': relative,
            'filename': item['filename'],
            'size': size,
            'sha256': digest,
        })
        origin = item.get('origin')
        if not isinstance(origin, dict):
            raise SbomError(f'Binary origin is invalid: {relative}')
        origin_type = origin.get('type')
        if origin_type not in {
                'distribution', 'python-runtime', 'pyinstaller-application',
                'verified-relink-evidence',
                'verified-pdfium-rebuild-evidence',
                'verified-pdfium-build-tool'}:
            raise SbomError(f'Binary origin type is invalid: {relative}')
        if (folded
                == audit_windows_binaries.PDFIUM_RUNTIME_PATH.as_posix().casefold()
                and require_pdfium_rebuild
                and origin_type != 'verified-pdfium-rebuild-evidence'):
            raise SbomError(
                'The runtime PDFium DLL is not classified as the verified '
                f'immutable rebuild: {relative}')
        source_ids = origin.get('source_ids')
        if not isinstance(source_ids, list) or any(
                not isinstance(value, str) for value in source_ids):
            raise SbomError(f'Binary source mapping is invalid: {relative}')
        if len(source_ids) != len(set(source_ids)):
            raise SbomError(f'Binary source mapping repeats an id: {relative}')
        unknown = set(source_ids).difference(known_sources)
        if unknown:
            raise SbomError(
                f'Binary references unknown sources: {relative}: '
                + ', '.join(sorted(unknown)))
        if not source_ids and not str(
                origin.get('source_not_required_reason', '')).strip():
            raise SbomError(f'Binary has no source mapping: {relative}')
        if origin_type == 'distribution':
            name = origin.get('name')
            wheel = wheel_by_name.get(name)
            if (wheel is None or origin.get('version') != wheel.version
                    or origin.get('wheel_filename') != wheel.filename
                    or origin.get('wheel_sha256') != wheel.sha256):
                raise SbomError(
                    f'Binary distribution does not match Store lock: {relative}')
            transform = origin.get('store_transform')
            transformed = vclibs_by_path.get(folded)
            if transformed is not None and vclibs_evidence is not None:
                expected_transform = {
                    'type': vclibs_evidence['transform'],
                    'evidence': vclibs_evidence_path.name,
                    'evidence_sha256': sha256_file(vclibs_evidence_path),
                    'before_sha256': transformed['before_sha256'],
                    'after_sha256': transformed['after_sha256'],
                    'framework_dependency':
                        vclibs_evidence['framework_dependency'],
                    'framework_reference_sha256':
                        vclibs_evidence['framework_reference']['sha256'],
                    'lock_sha256':
                        vclibs_evidence['source_wheel']['lock_sha256'],
                    'policy_sha256': vclibs_evidence['policy_sha256'],
                }
                if (transform != expected_transform
                        or digest != transformed['after_sha256']
                        or origin.get('wheel_filename')
                        != vclibs_evidence['source_wheel']['wheel_filename']
                        or origin.get('wheel_sha256')
                        != vclibs_evidence['source_wheel']['wheel_sha256']):
                    raise SbomError(
                        f'Store VCLibs transform origin changed: {relative}')
                observed_vclibs.add(folded)
            elif transform is not None:
                raise SbomError(
                    f'Unexpected Store VCLibs transform origin: {relative}')
        elif origin_type == 'verified-relink-evidence':
            if verified_relink is None:
                try:
                    verified_relink = ffmpeg_relink.verify_main_attachment(
                        bundle / 'Third-Party Sources')
                except ffmpeg_relink.RelinkError as exc:
                    raise SbomError(
                        f'FFmpeg relink attachment is invalid: {exc}') from exc
            manifest_relative = (
                PurePosixPath('Third-Party Sources')
                / ffmpeg_relink.ATTACHMENT_DIR_NAME
                / ffmpeg_relink.ATTACHMENT_MANIFEST_NAME).as_posix()
            manifest_path = bundle.joinpath(
                *PurePosixPath(manifest_relative).parts)
            rebuilt = [
                record for record in verified_relink.get('files', [])
                if isinstance(record, dict)
                and record.get('role') == 'rebuilt'
            ]
            rebuilt_record = rebuilt[0] if len(rebuilt) == 1 else {}
            if (relative != audit_windows_binaries.RELINK_BINARY_PATH.as_posix()
                    or origin.get('name') != verified_relink.get('id')
                    or origin.get('profile_id')
                    != verified_relink.get('profile_id')
                    or origin.get('attachment_manifest') != manifest_relative
                    or origin.get('attachment_manifest_sha256')
                    != sha256_file(manifest_path)
                    or source_ids != verified_relink.get('source_ids')
                    or rebuilt_record.get('sha256') != digest
                    or rebuilt_record.get('size') != size):
                raise SbomError(
                    'Verified FFmpeg relink origin does not match its nested '
                    f'evidence: {relative}')
        elif origin_type == 'verified-pdfium-rebuild-evidence':
            rebuild = audit_windows_binaries.rebuild_pdfium_pinned
            if verified_pdfium is None:
                try:
                    verified_pdfium = rebuild.verify_packaged_rebuild(
                        rebuild.deps.DEFAULT_CONFIG,
                        rebuild.DEFAULT_PROFILE, bundle)
                    audit_windows_binaries.prepare_pdfium_material_bundle \
                        .verify_attachment(
                            rebuild.deps.DEFAULT_CONFIG,
                            bundle / 'Third-Party Sources')
                except (rebuild.PdfiumRebuildError,
                        audit_windows_binaries.prepare_pdfium_material_bundle
                        .PdfiumBundleError) as exc:
                    raise SbomError(
                        f'PDFium rebuild attachment is invalid: {exc}') from exc
            expected_by_path = {
                audit_windows_binaries.PDFIUM_RUNTIME_PATH.as_posix():
                    'runtime',
                audit_windows_binaries.PDFIUM_ATTACHMENT_PATH.as_posix():
                    'rebuild-evidence',
            }
            expected_role = expected_by_path.get(relative)
            build_evidence_relative = (
                audit_windows_binaries.PDFIUM_BUILD_EVIDENCE_PATH.as_posix())
            build_evidence_path = bundle.joinpath(
                *PurePosixPath(build_evidence_relative).parts)
            output = verified_pdfium.get('output', {})
            reference = verified_pdfium.get('reference', {})
            if (expected_role is None
                    or expected_role in observed_pdfium_roles
                    or origin.get('role') != expected_role
                    or origin.get('name')
                    != verified_pdfium.get('profile_id')
                    or origin.get('profile_id')
                    != verified_pdfium.get('profile_id')
                    or origin.get('build_evidence')
                    != build_evidence_relative
                    or origin.get('build_evidence_sha256')
                    != sha256_file(build_evidence_path)
                    or origin.get('binding_sha256')
                    != verified_pdfium.get('binding_sha256')
                    or origin.get('profile_sha256')
                    != verified_pdfium.get('profile_sha256')
                    or origin.get('dependency_semantic_sha256')
                    != verified_pdfium.get('dependency_semantic_sha256')
                    or origin.get('rebuilt_dll_sha256')
                    != output.get('sha256')
                    or origin.get('reference_wheel_sha256')
                    != reference.get('wheel_sha256')
                    or origin.get('reference_dll_sha256')
                    != reference.get('dll_sha256')
                    or origin.get('reference_dll_size')
                    != reference.get('dll_size')
                    or source_ids != audit_windows_binaries.PDFIUM_SOURCE_IDS
                    or digest != output.get('sha256')
                    or size != output.get('size')):
                raise SbomError(
                    'Verified PDFium rebuild origin does not match its nested '
                    f'evidence: {relative}')
            observed_pdfium_roles.add(expected_role)
        elif origin_type == 'verified-pdfium-build-tool':
            if (origin != verified_build_tools.get(folded)
                    or digest != origin.get('sha256')
                    or size != origin.get('size')):
                raise SbomError(
                    'Verified PDFium build-tool origin does not match its '
                    f'nested evidence: {relative}')
            observed_build_tools.add(folded)
    if (verified_build_tools
            and observed_build_tools != set(verified_build_tools)):
        raise SbomError(
            'Binary inventory omits one or more verified PDFium build tools.')
    if sorted(actual, key=lambda value: value['path'].casefold()) != sorted(
            expected_files, key=lambda value: value['path'].casefold()):
        raise SbomError(
            'Windows binary inventory does not match the actual bundle PE set.')
    if observed_vclibs != set(vclibs_by_path):
        raise SbomError(
            'Binary inventory omits one or more Store VCLibs transforms.')
    if verified_pdfium is not None and observed_pdfium_roles != {
            'runtime', 'rebuild-evidence'}:
        raise SbomError(
            'Binary inventory omits the runtime or retained PDFium rebuild DLL.')
    runtime_entries = [
        item for item in entries
        if item.get('origin', {}).get('type') == 'python-runtime'
    ]
    if runtime_entries:
        provenance = inventory.get('python_runtime_provenance')
        artifact = provenance.get('artifact') if isinstance(
            provenance, dict) else None
        manifest_digest = provenance.get('manifest_sha256') if isinstance(
            provenance, dict) else None
        target = provenance.get('target') if isinstance(provenance, dict) else None
        reviewed_files = provenance.get('files') if isinstance(
            provenance, dict) else None
        if (not isinstance(provenance, dict)
                or provenance.get('verified') is not True
                or not isinstance(artifact, dict)
                or not isinstance(artifact.get('filename'), str)
                or Path(artifact['filename']).name != artifact['filename']
                or not isinstance(artifact.get('sha256'), str)
                or not HEX_SHA256.fullmatch(artifact['sha256'])
                or not isinstance(artifact.get('source_url'), str)
                or not artifact['source_url'].startswith('https://')
                or not isinstance(manifest_digest, str)
                or not HEX_SHA256.fullmatch(manifest_digest)
                or not isinstance(target, dict)
                or not str(target.get('python', '')).strip()
                or not isinstance(reviewed_files, list)
                or not reviewed_files):
            raise SbomError(
                'Python runtime binaries lack verified runtime provenance.')
        reviewed_by_path: dict[str, dict] = {}
        for record in reviewed_files:
            path_value = record.get('path') if isinstance(record, dict) else None
            if (not isinstance(path_value, str)
                    or path_value.casefold() in reviewed_by_path
                    or not isinstance(record.get('sha256'), str)
                    or not HEX_SHA256.fullmatch(record['sha256'])
                    or not isinstance(record.get('size'), int)
                    or isinstance(record.get('size'), bool)
                    or record['size'] <= 0):
                raise SbomError('Python runtime PE provenance is invalid.')
            reviewed_by_path[path_value.casefold()] = record
        for item in runtime_entries:
            origin = item['origin']
            matched_paths = origin.get('matched_runtime_paths')
            if (origin.get('runtime_artifact_sha256') != artifact['sha256']
                    or origin.get('runtime_manifest_sha256') != manifest_digest
                    or not isinstance(matched_paths, list) or not matched_paths
                    or any(
                        not isinstance(path_value, str)
                        or path_value.casefold() not in reviewed_by_path
                        or reviewed_by_path[path_value.casefold()]['sha256']
                        != item['sha256']
                        or reviewed_by_path[path_value.casefold()]['size']
                        != item['size']
                        for path_value in matched_paths)):
                raise SbomError(
                    f'Python runtime origin does not match provenance: '
                    f'{item["path"]}')
    return inventory


def _source_download(record: dict) -> tuple[str, list[str]]:
    kind = record['kind']
    if kind == 'archive':
        urls = record.get('urls')
        if not isinstance(urls, list) or not urls or any(
                not isinstance(url, str) or not url.startswith('https://')
                for url in urls):
            raise SbomError(f'Invalid source URLs: {record.get("id")}')
        return urls[0], urls
    if kind == 'git':
        repository = record.get('repository')
        commit = record.get('commit')
        if (not isinstance(repository, str)
                or not repository.startswith('https://')
                or not isinstance(commit, str) or not commit):
            raise SbomError(f'Invalid Git source location: {record.get("id")}')
        return f'git+{repository}@{commit}', [repository]
    return 'NOASSERTION', []


def render_sbom(
        bundle: Path, project_root: Path,
        trusted_source_manifest_path: Path) -> dict:
    bundle = bundle.resolve()
    if not bundle.is_dir() or _is_link_or_junction(bundle):
        raise SbomError(f'EasySort bundle is missing or unsafe: {bundle}')
    lock_path = _regular_file(
        bundle / STORE_LOCK_NAME, 'Packaged Store lock')
    wheelhouse_manifest_path = _regular_file(
        bundle / STORE_WHEELHOUSE_MANIFEST_NAME,
        'Packaged Store wheelhouse manifest')
    binary_inventory_path = _regular_file(
        bundle / BINARY_INVENTORY_NAME, 'Windows binary inventory')
    source_manifest_path = _regular_file(
        bundle / SOURCE_MANIFEST_RELATIVE,
        'Packaged third-party source manifest')
    trusted_source_manifest_path = _regular_file(
        trusted_source_manifest_path, 'Trusted third-party source manifest')

    inventory = _read_json(binary_inventory_path, 'Windows binary inventory')
    wheels, _wheelhouse = _validate_wheels(
        lock_path, wheelhouse_manifest_path, inventory)
    generated_sources, source_records = _validate_sources(
        source_manifest_path, trusted_source_manifest_path,
        lock_path, wheels)
    try:
        require_pdfium_rebuild = (
            audit_windows_binaries.pdfium_rebuild_required(
                generated_sources))
    except audit_windows_binaries.BinaryAuditError as exc:
        raise SbomError(f'PDFium blocker state is invalid: {exc}') from exc
    inventory = _validate_binary_inventory(
        bundle, binary_inventory_path, wheels, source_records,
        require_pdfium_rebuild=require_pdfium_rebuild)
    repository_path, commit, created = _validate_build_info(
        bundle, lock_path, wheelhouse_manifest_path, project_root.resolve())
    vclibs_origins = [
        item['origin'] for item in inventory['binaries']
        if item['origin'].get('store_transform') is not None
    ]
    vclibs_evidence: dict | None = None
    vclibs_evidence_path = (
        bundle / audit_windows_binaries.prepare_store_vclibs.EVIDENCE_NAME)
    numpy_policy_path = bundle / audit_windows_binaries.PACKAGED_NUMPY_POLICY
    if vclibs_origins:
        try:
            vclibs_evidence = (
                audit_windows_binaries.prepare_store_vclibs.verify_bundle(
                    bundle, vclibs_evidence_path, numpy_policy_path))
        except audit_windows_binaries.prepare_store_vclibs.VCLibsError as exc:
            raise SbomError(
                f'Store VCLibs transform evidence is invalid: {exc}') from exc

    input_binding = {
        'binaryInventorySha256': sha256_file(binary_inventory_path),
        'buildInfoSha256': sha256_file(bundle / 'BUILD-INFO.txt'),
        'buildProfile': STORE_PROFILE,
        'sourceCommit': commit,
        'sourceManifestSha256': sha256_file(source_manifest_path),
        'storeLockSha256': sha256_file(lock_path),
        'trustedSourceManifestSha256': sha256_file(
            trusted_source_manifest_path),
        'wheelhouseManifestSha256': sha256_file(wheelhouse_manifest_path),
    }
    if vclibs_evidence is not None:
        input_binding.update({
            'numpyToolchainPolicySha256': sha256_file(numpy_policy_path),
            'storeVclibsEvidenceSha256': sha256_file(vclibs_evidence_path),
        })
    namespace_digest = hashlib.sha256(_canonical_json(input_binding)).hexdigest()
    root_id = 'SPDXRef-Package-EasySort'
    packages: list[dict] = [{
        'SPDXID': root_id,
        'name': 'EasySort',
        'versionInfo': commit,
        'downloadLocation': (
            f'git+https://github.com/{repository_path}.git@{commit}'),
        'filesAnalyzed': False,
        'licenseConcluded': 'NOASSERTION',
        'licenseDeclared': 'GPL-3.0-or-later',
        'copyrightText': 'Copyright (C) 2026 autodesa',
        'annotations': _annotation(created, input_binding),
        'externalRefs': [{
            'referenceCategory': 'PACKAGE-MANAGER',
            'referenceType': 'purl',
            'referenceLocator': (
                f'pkg:github/{repository_path.lower()}@{commit}'),
        }],
    }]
    relationships: list[dict[str, str]] = [{
        'spdxElementId': 'SPDXRef-DOCUMENT',
        'relationshipType': 'DESCRIBES',
        'relatedSpdxElement': root_id,
    }]
    wheel_ids: dict[str, str] = {}
    package_map = generated_sources['package_source_map']
    for wheel in sorted(wheels, key=lambda value: value.name):
        source_ids = package_map[wheel.name]
        wheel_id = _spdx_fragment('Wheel', wheel.name, wheel.sha256)
        wheel_ids[wheel.name] = wheel_id
        packages.append({
            'SPDXID': wheel_id,
            'name': wheel.name,
            'versionInfo': wheel.version,
            'packageFileName': wheel.filename,
            'downloadLocation': 'NOASSERTION',
            'filesAnalyzed': False,
            'licenseConcluded': 'NOASSERTION',
            'licenseDeclared': 'NOASSERTION',
            'copyrightText': 'NOASSERTION',
            'annotations': _annotation(created, {
                'easysortCorrespondingSourceIds': source_ids,
                'easysortWheelSha256': wheel.sha256,
            }),
            'externalRefs': [{
                'referenceCategory': 'PACKAGE-MANAGER',
                'referenceType': 'purl',
                'referenceLocator': (
                    f'pkg:pypi/{quote(wheel.name, safe="-._~")}@'
                    f'{quote(wheel.version, safe="-._~+")}'),
            }],
        })
        relationships.append({
            'spdxElementId': root_id,
            'relationshipType': 'DEPENDS_ON',
            'relatedSpdxElement': wheel_id,
        })

    vclibs_package_id: str | None = None
    if vclibs_evidence is not None:
        reference = vclibs_evidence['framework_reference']
        identity = reference['identity']
        dependency = vclibs_evidence['framework_dependency']
        vclibs_package_id = _spdx_fragment(
            'Framework', dependency['name'], reference['sha256'])
        packages.append({
            'SPDXID': vclibs_package_id,
            'name': dependency['name'],
            'versionInfo': identity['version'],
            'packageFileName': reference['filename'],
            'downloadLocation': 'NOASSERTION',
            'filesAnalyzed': False,
            'licenseConcluded': 'NOASSERTION',
            'licenseDeclared': 'NOASSERTION',
            'copyrightText': 'Copyright Microsoft Corporation',
            'annotations': _annotation(created, {
                'frameworkAppxSha256': reference['sha256'],
                'frameworkPublisher': dependency['publisher'],
                'minimumDependencyVersion': dependency['min_version'],
                'msvcp140Sha256': reference['msvcp140_sha256'],
                'storeVclibsEvidenceSha256': sha256_file(
                    vclibs_evidence_path),
            }),
            'comment': (
                'External Microsoft Store framework dependency declared by '
                'the EasySort MSIX; the reference Appx is build evidence and '
                'is not redistributed inside EasySort.'),
        })
        relationships.append({
            'spdxElementId': root_id,
            'relationshipType': 'DEPENDS_ON',
            'relatedSpdxElement': vclibs_package_id,
        })

    referenced_sources = {
        source_id for source_ids in package_map.values()
        for source_id in source_ids
    }
    for item in inventory['binaries']:
        referenced_sources.update(item['origin'].get('source_ids', []))
    source_ids_to_spdx: dict[str, str] = {}
    for source_id in sorted(referenced_sources):
        record = source_records.get(source_id)
        if record is None:
            raise SbomError(f'Referenced source id is unavailable: {source_id}')
        digest = record['sha256']
        source_spdx_id = _spdx_fragment('Source', source_id, digest)
        source_ids_to_spdx[source_id] = source_spdx_id
        download, all_urls = _source_download(record)
        annotation_value = {
            'easysortSourceId': source_id,
            'reviewedLicenseExpression': record.get('license_expression'),
            'sourceArchiveSha256': digest,
            'sourceLocations': all_urls,
        }
        packages.append({
            'SPDXID': source_spdx_id,
            'name': source_id,
            'packageFileName': record['filename'],
            'downloadLocation': download,
            'filesAnalyzed': False,
            # The reviewed source field can contain non-SPDX prose.  Keep the
            # formal expression conservative and retain the exact field above.
            'licenseConcluded': 'NOASSERTION',
            'licenseDeclared': 'NOASSERTION',
            'copyrightText': 'NOASSERTION',
            'annotations': _annotation(created, annotation_value),
            'comment': str(record.get('notes', '')).strip()
                       or 'Reviewed corresponding-source material.',
        })
    for wheel in wheels:
        for source_id in package_map[wheel.name]:
            relationships.append({
                'spdxElementId': wheel_ids[wheel.name],
                'relationshipType': 'GENERATED_FROM',
                'relatedSpdxElement': source_ids_to_spdx[source_id],
                'comment': f'EasySort reviewed source mapping: {source_id}',
            })
    for source_id in sorted(referenced_sources):
        record = source_records[source_id]
        parent = record.get('parent_source_id')
        if (record['kind'] == 'supplemental' and parent in source_ids_to_spdx):
            relationships.append({
                'spdxElementId': source_ids_to_spdx[source_id],
                'relationshipType': 'GENERATED_FROM',
                'relatedSpdxElement': source_ids_to_spdx[parent],
            })

    runtime_package_id: str | None = None
    runtime_entries = [
        item for item in inventory['binaries']
        if item['origin']['type'] == 'python-runtime'
    ]
    if runtime_entries:
        provenance = inventory['python_runtime_provenance']
        artifact = provenance['artifact']
        runtime_digest = artifact['sha256']
        runtime_version = str(provenance['target']['python'])
        runtime_package_id = _spdx_fragment(
            'Runtime', f'CPython-{runtime_version}', runtime_digest)
        runtime_source_ids = sorted({
            source_id for item in runtime_entries
            for source_id in item['origin']['source_ids']
        })
        packages.append({
            'SPDXID': runtime_package_id,
            'name': 'CPython Windows runtime',
            'versionInfo': runtime_version,
            'packageFileName': artifact['filename'],
            'downloadLocation': artifact['source_url'],
            'filesAnalyzed': False,
            'licenseConcluded': 'NOASSERTION',
            'licenseDeclared': 'NOASSERTION',
            'copyrightText': 'NOASSERTION',
            'annotations': _annotation(created, {
                'easysortCorrespondingSourceIds': runtime_source_ids,
                'runtimeArtifactSha256': runtime_digest,
                'runtimeManifestSha256': provenance['manifest_sha256'],
                'target': provenance['target'],
            }),
        })
        relationships.append({
            'spdxElementId': root_id,
            'relationshipType': 'DEPENDS_ON',
            'relatedSpdxElement': runtime_package_id,
        })
        for source_id in runtime_source_ids:
            relationships.append({
                'spdxElementId': runtime_package_id,
                'relationshipType': 'GENERATED_FROM',
                'relatedSpdxElement': source_ids_to_spdx[source_id],
                'comment': f'EasySort reviewed runtime source mapping: {source_id}',
            })

    files: list[dict] = []
    for binary in sorted(
            inventory['binaries'], key=lambda value: value['path'].casefold()):
        relative = binary['path']
        file_id = _spdx_fragment('File', relative, binary['sha256'])
        origin = binary['origin']
        files.append({
            'SPDXID': file_id,
            'fileName': './' + relative,
            'checksums': _file_checksums(
                bundle.joinpath(*PurePosixPath(relative).parts),
                binary['sha256']),
            'licenseConcluded': 'NOASSERTION',
            'copyrightText': 'NOASSERTION',
            'comment': json.dumps(
                {'origin': origin, 'size': binary['size']},
                ensure_ascii=False, sort_keys=True, separators=(',', ':')),
        })
        relationships.append({
            'spdxElementId': root_id,
            # ``filesAnalyzed`` remains false because this SBOM inventories
            # every PE, not every non-binary file in the application package.
            # SPDX therefore forbids claiming a formal CONTAINS relationship.
            'relationshipType': 'OTHER',
            'relatedSpdxElement': file_id,
            'comment': 'Recorded by the complete EasySort PE binary inventory.',
        })
        if origin['type'] == 'distribution':
            relationships.append({
                'spdxElementId': file_id,
                'relationshipType': 'GENERATED_FROM',
                'relatedSpdxElement': wheel_ids[origin['name']],
            })
            if origin.get('store_transform') is not None:
                if vclibs_package_id is None:
                    raise SbomError(
                        'Transformed binary has no VCLibs framework package.')
                relationships.append({
                    'spdxElementId': file_id,
                    'relationshipType': 'DEPENDS_ON',
                    'relatedSpdxElement': vclibs_package_id,
                })
        elif origin['type'] == 'python-runtime':
            if runtime_package_id is None:
                raise SbomError('Python runtime package was not constructed.')
            relationships.append({
                'spdxElementId': file_id,
                'relationshipType': 'GENERATED_FROM',
                'relatedSpdxElement': runtime_package_id,
            })
        else:
            for source_id in origin.get('source_ids', []):
                relationships.append({
                    'spdxElementId': file_id,
                    'relationshipType': 'GENERATED_FROM',
                    'relatedSpdxElement': source_ids_to_spdx[source_id],
                })

    relationship_keys: set[tuple] = set()
    unique_relationships: list[dict] = []
    for relationship in relationships:
        key = (
            relationship['spdxElementId'],
            relationship['relationshipType'],
            relationship['relatedSpdxElement'],
            relationship.get('comment', ''),
        )
        if key in relationship_keys:
            continue
        relationship_keys.add(key)
        unique_relationships.append(relationship)
    unique_relationships.sort(key=lambda value: (
        value['spdxElementId'], value['relationshipType'],
        value['relatedSpdxElement'], value.get('comment', '')))
    packages.sort(key=lambda value: value['SPDXID'])
    return {
        'spdxVersion': 'SPDX-2.3',
        'dataLicense': 'CC0-1.0',
        'SPDXID': 'SPDXRef-DOCUMENT',
        'name': f'EasySort Store SBOM {commit}',
        'documentNamespace': (
            'https://spdx.org/spdxdocs/easysort-store-'
            f'{commit}-{namespace_digest}'),
        'creationInfo': {
            'created': created,
            'creators': [ANNOTATOR, 'Organization: autodesa'],
            'comment': (
                'The reproducible creation timestamp is the Source-Commit '
                'committer timestamp (SOURCE_DATE_EPOCH semantics).'),
        },
        'documentDescribes': [root_id],
        'packages': packages,
        'files': files,
        'relationships': unique_relationships,
        'comment': json.dumps(
            input_binding, ensure_ascii=False, sort_keys=True,
            separators=(',', ':')),
    }


def prepare(
        bundle: Path, output: Path, project_root: Path,
        trusted_source_manifest_path: Path, *, verify_only: bool = False) -> int:
    expected = render_sbom(
        bundle, project_root, trusted_source_manifest_path)
    data = _canonical_json(expected)
    if verify_only:
        existing = _regular_file(output, 'SPDX SBOM')
        if existing.read_bytes() != data:
            raise SbomError('SPDX SBOM does not match its release inputs.')
    else:
        if output.exists() and _is_link_or_junction(output):
            raise SbomError(f'Refusing unsafe SPDX SBOM output: {output}')
        _atomic_write(output, data)
        if output.read_bytes() != data:
            raise SbomError('SPDX SBOM changed immediately after writing.')
    return len(expected['packages'])


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Build or offline-verify the EasySort Store SPDX 2.3 SBOM')
    parser.add_argument('--bundle', type=Path, default=DEFAULT_BUNDLE)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--project-root', type=Path, default=PROJECT_ROOT)
    parser.add_argument(
        '--trusted-source-manifest', type=Path,
        default=DEFAULT_TRUSTED_SOURCE_MANIFEST)
    parser.add_argument('--verify-only', action='store_true')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    output = args.output or (args.bundle / DEFAULT_OUTPUT_NAME)
    try:
        count = prepare(
            args.bundle, output, args.project_root,
            args.trusted_source_manifest,
            verify_only=args.verify_only)
    except SbomError as exc:
        print(f'SPDX SBOM failed: {exc}', file=sys.stderr)
        return 1
    action = 'Verified' if args.verify_only else 'Built and verified'
    print(f'{action} SPDX SBOM with {count} packages: {output}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
