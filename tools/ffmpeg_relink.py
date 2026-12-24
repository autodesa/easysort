#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare and verify a practical LGPL relink of OpenCV's FFmpeg plugin.

This tool never marks the repository release blocker as resolved by itself.
It produces machine-readable evidence only after an independently rebuilt
Windows DLL passes structural checks, and finalizes that evidence only after a
Windows process has loaded the replacement DLL and completed a video roundtrip.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROFILE = PROJECT_ROOT / 'release' / 'ffmpeg_relink_profile.json'
DEFAULT_SOURCE_MANIFEST = PROJECT_ROOT / 'release' / 'third_party_sources.json'
DEFAULT_RELINK_DOCUMENT = PROJECT_ROOT / 'docs' / 'FFMPEG_RELINKING.md'
HEX_SHA256 = re.compile(r'^[0-9a-f]{64}$')
CHUNK_SIZE = 1024 * 1024
ATTACHMENT_DIR_NAME = 'ffmpeg-relink'
ATTACHMENT_MANIFEST_NAME = 'manifest.json'
ATTACHMENT_ID = 'opencv-ffmpeg-x64-relink-evidence'
RELINK_BLOCKER_ID = 'ffmpeg-lgpl-relink-build-not-reproduced'
TOOLCHAIN_ARCHIVE_BLOCKER_ID = \
    'ffmpeg-build-toolchain-archives-not-retained'
TOOLCHAIN_ARCHIVE_DIR_NAME = 'ubuntu-toolchain-archive'
SMOKE_TEST_ID = 'OpenCV CAP_FFMPEG MJPG write/read roundtrip on Windows'
ATTACHMENT_FILENAMES = {
    'final': 'ffmpeg-relink-evidence.json',
    'build': 'ffmpeg-relink-build-evidence.json',
    'inputs': 'ffmpeg-relink-inputs.json',
    'smoke': 'ffmpeg-relink-smoke.json',
    'rebuilt': 'opencv_videoio_ffmpeg_64.dll',
    'profile': 'ffmpeg_relink_profile.json',
    'documentation': 'FFMPEG_RELINKING.md',
}
TOOLCHAIN_REPORT_HEADER = 'EASYSORT_FFMPEG_TOOLCHAIN_REPORT_V1'


class RelinkError(RuntimeError):
    """The relink input, build output, or evidence is not trustworthy."""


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


def _directory_chain_is_safe(path: Path) -> bool:
    """Check every lexical ancestor without rejecting Windows 8.3 aliases."""
    current = Path(os.path.abspath(os.fspath(path)))
    while True:
        try:
            if (not current.is_dir()
                    or _is_link_or_reparse_point(current)):
                return False
        except OSError:
            return False
        parent = current.parent
        if parent == current:
            return True
        current = parent


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _load_json(path: Path, label: str) -> dict:
    if _is_link_or_reparse_point(path) or not path.is_file():
        raise RelinkError(f'{label} is missing or unsafe: {path}')
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RelinkError(f'{label} is not valid JSON: {path}') from exc
    if not isinstance(value, dict):
        raise RelinkError(f'{label} must contain a JSON object.')
    return value


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2,
                      sort_keys=True)
            stream.write('\n')
        os.replace(temporary_name, path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def _repository_file(relative: PurePosixPath, label: str) -> Path:
    path = PROJECT_ROOT.joinpath(*relative.parts)
    try:
        resolved = path.resolve(strict=True)
        root = PROJECT_ROOT.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise RelinkError(f'{label} is missing or unsafe: {relative}') from exc
    if (not resolved.is_relative_to(root)
            or not _directory_chain_is_safe(path.parent)
            or _is_link_or_reparse_point(path)
            or not path.is_file()):
        raise RelinkError(f'{label} is missing or unsafe: {relative}')
    return path


def _read_ca_bundle(snapshot: dict) -> bytes:
    """Verify the exact bytes used to bootstrap apt's HTTPS trust store."""
    bundle = snapshot.get('ca_bundle')
    if (not isinstance(bundle, dict)
            or set(bundle) != {
                'package', 'version', 'deb_filename', 'deb_sha256',
                'deb_size', 'path', 'sha256', 'size'}
            or bundle['package'] != 'ca-certificates'
            or bundle['version'] != '20240203'
            or bundle['deb_filename'] != (
                'pool/main/c/ca-certificates/ca-certificates_20240203_all.deb')
            or any(not isinstance(bundle[key], str)
                   or not HEX_SHA256.fullmatch(bundle[key])
                   for key in ('deb_sha256', 'sha256'))
            or any(type(bundle[key]) is not int or bundle[key] <= 0
                   for key in ('deb_size', 'size'))
            or not isinstance(bundle['path'], str)):
        raise RelinkError('FFmpeg Ubuntu snapshot CA bundle pin is invalid.')
    relative = PurePosixPath(bundle['path'])
    if (len(relative.parts) < 2 or relative.parts[0] != 'release'
            or relative.as_posix() != bundle['path']
            or '..' in relative.parts
            or any(part.endswith(' ') for part in relative.parts)
            or any(char in bundle['path'] for char in ('\\', ':', '\0'))):
        raise RelinkError('FFmpeg Ubuntu snapshot CA bundle path is unsafe.')
    path = _repository_file(relative, 'FFmpeg Ubuntu snapshot CA bundle')
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise RelinkError(
            'Cannot read FFmpeg Ubuntu snapshot CA bundle.') from exc
    if (len(data) != bundle['size']
            or hashlib.sha256(data).hexdigest() != bundle['sha256']):
        raise RelinkError(
            'FFmpeg Ubuntu snapshot CA bundle size or SHA-256 does not '
            'match the profile.')
    return data


def load_profile(path: Path = DEFAULT_PROFILE) -> dict:
    profile = _load_json(path, 'FFmpeg relink profile')
    if profile.get('schema_version') != 1:
        raise RelinkError('Unsupported FFmpeg relink profile schema.')
    if profile.get('id') != 'opencv-ffmpeg-x64-relink':
        raise RelinkError('Unexpected FFmpeg relink profile id.')
    target = profile.get('target')
    sources = profile.get('sources')
    recipe = profile.get('recipe')
    environment = profile.get('build_environment')
    if not isinstance(target, dict) or not isinstance(recipe, dict):
        raise RelinkError('FFmpeg relink profile target or recipe is invalid.')
    if not isinstance(environment, dict):
        raise RelinkError('FFmpeg relink build environment is invalid.')
    if not isinstance(sources, list) or not sources:
        raise RelinkError('FFmpeg relink profile has no sources.')
    for field in ('wheel_sha256', 'distributed_binary_sha256'):
        if not HEX_SHA256.fullmatch(str(target.get(field, ''))):
            raise RelinkError(f'Invalid target {field}.')
    if target.get('pe_machine') != 0x8664:
        raise RelinkError('The relink target must be Windows x86-64 PE.')
    exports = target.get('required_exports')
    if (not isinstance(exports, list) or not exports
            or any(not isinstance(item, str) or not item for item in exports)):
        raise RelinkError('Required FFmpeg plugin exports are invalid.')
    source_ids: set[str] = set()
    paths: set[str] = set()
    for item in sources:
        if not isinstance(item, dict):
            raise RelinkError('FFmpeg relink source entry is invalid.')
        source_id = item.get('id')
        filename = item.get('filename')
        digest = item.get('sha256')
        workspace_path = item.get('workspace_path')
        if (not isinstance(source_id, str) or not source_id
                or source_id in source_ids):
            raise RelinkError('Duplicate or invalid FFmpeg relink source id.')
        if (not isinstance(filename, str) or Path(filename).name != filename
                or not filename.endswith('.tar.gz')):
            raise RelinkError(f'Unsafe source filename: {filename!r}')
        if not isinstance(digest, str) or not HEX_SHA256.fullmatch(digest):
            raise RelinkError(f'Invalid source digest: {source_id}')
        relative = PurePosixPath(str(workspace_path))
        if (relative.is_absolute()
                or any(part in ('', '.', '..') for part in relative.parts)
                or str(relative) in paths):
            raise RelinkError(f'Unsafe source workspace path: {workspace_path!r}')
        source_ids.add(source_id)
        paths.add(str(relative))
    if recipe.get('source_id') not in source_ids:
        raise RelinkError('Recipe source id is not present in the profile.')
    base_image = environment.get('base_image')
    reviewed_packages = environment.get('reviewed_packages')
    reviewed_tools = environment.get('reviewed_tools')
    inventory_file = PurePosixPath(str(
        environment.get('package_inventory_file', '')))
    inventory_count = environment.get('package_inventory_count')
    inventory_digest = environment.get('package_inventory_sha256')
    snapshot = environment.get('apt_snapshot')
    archive_policy = environment.get('package_archive_policy')
    network_policy = environment.get('network_policy')
    if (environment.get('platform') != 'linux/amd64'
            or environment.get('dpkg_architecture') != 'amd64'
            or environment.get('kernel_machine') != 'x86_64'
            or not isinstance(base_image, dict)
            or not isinstance(reviewed_packages, dict)
            or not reviewed_packages
            or not isinstance(reviewed_tools, dict)
            or not reviewed_tools
            or inventory_file.is_absolute()
            or not inventory_file.parts
            or any(part in ('', '.', '..') for part in inventory_file.parts)
            or not isinstance(inventory_count, int)
            or inventory_count < len(reviewed_packages)
            or not HEX_SHA256.fullmatch(str(inventory_digest))
            or not isinstance(snapshot, dict)
            or not isinstance(archive_policy, dict)
            or network_policy != {
                'toolchain_report': 'none',
                'compile': 'none',
                'archive_collection': 'immutable-snapshot-only',
            }):
        raise RelinkError('FFmpeg relink build-environment policy is incomplete.')
    reference = base_image.get('reference')
    platform_digest = base_image.get('platform_digest')
    index_digest = base_image.get('index_digest')
    if (not isinstance(reference, str)
            or not reference.startswith('docker.io/library/ubuntu:24.04@sha256:')
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', str(platform_digest))
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', str(index_digest))
            or not reference.endswith(str(platform_digest))):
        raise RelinkError('FFmpeg relink base-image digest is invalid.')
    for label, values in (
            ('package', reviewed_packages), ('tool', reviewed_tools)):
        for name, version in values.items():
            if (not isinstance(name, str) or not name
                    or not re.fullmatch(r'[A-Za-z0-9_.+:-]+', name)
                    or not isinstance(version, str) or not version.strip()
                    or any(character in version for character in '\r\n\t')):
                raise RelinkError(
                    f'Invalid reviewed FFmpeg {label} version entry.')
    snapshot_id = snapshot.get('id')
    snapshot_uri = snapshot.get('uri')
    suites = snapshot.get('suites')
    components = snapshot.get('components')
    architectures = snapshot.get('architectures')
    signing_fingerprints = snapshot.get('accepted_signing_fingerprints')
    inrelease = snapshot.get('inrelease')
    if (not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z', str(snapshot_id))
            or snapshot_uri
            != f'https://snapshot.ubuntu.com/ubuntu/{snapshot_id}/'
            or suites != [
                'noble', 'noble-updates', 'noble-backports',
                'noble-security']
            or components != [
                'main', 'universe', 'restricted', 'multiverse']
            or architectures != ['amd64', 'all']
            or snapshot.get('signed_by')
            != '/usr/share/keyrings/ubuntu-archive-keyring.gpg'
            or not HEX_SHA256.fullmatch(
                str(snapshot.get('keyring_sha256', '')))
            or not isinstance(signing_fingerprints, list)
            or not signing_fingerprints
            or any(not re.fullmatch(r'[0-9A-F]{40}', str(value))
                   for value in signing_fingerprints)
            or not isinstance(inrelease, list)
            or len(inrelease) != len(suites)):
        raise RelinkError('FFmpeg immutable Ubuntu snapshot policy is invalid.')
    inrelease_suites: set[str] = set()
    for item in inrelease:
        if (not isinstance(item, dict)
                or item.get('suite') not in suites
                or item.get('suite') in inrelease_suites
                or item.get('filename') != f'{item.get("suite")}_InRelease'
                or not isinstance(item.get('size'), int)
                or item['size'] <= 0
                or not HEX_SHA256.fullmatch(str(item.get('sha256', '')))):
            raise RelinkError(
                'FFmpeg Ubuntu InRelease trust anchor is invalid.')
        inrelease_suites.add(item['suite'])
    expected_archive_policy = {
        'scope': 'all-installed-dpkg-packages',
        'retain_exact_debs': True,
        'retain_exact_source_packages': True,
        'retain_package_copyright_files': True,
        'retain_signed_repository_indexes': True,
        'offline_verification_required': True,
    }
    if (environment.get('inventory_scope')
            != 'all-installed-dpkg-packages'
            or {key: value for key, value in archive_policy.items()
                if key != 'expected_source_package_count'}
            != expected_archive_policy
            or not isinstance(
                archive_policy.get('expected_source_package_count'), int)
            or isinstance(
                archive_policy.get('expected_source_package_count'), bool)
            or archive_policy['expected_source_package_count'] <= 0):
        raise RelinkError(
            'FFmpeg package-archive retention policy is incomplete.')
    inventory_path = _repository_file(inventory_file, 'FFmpeg package inventory')
    try:
        inventory_bytes = inventory_path.read_bytes()
        inventory_text = inventory_bytes.decode('utf-8')
    except (OSError, UnicodeError) as exc:
        raise RelinkError(
            'FFmpeg package inventory is not canonical UTF-8 text.') from exc
    inventory_lines = inventory_text.splitlines()
    if (not inventory_text.endswith('\n') or '\r' in inventory_text
            or inventory_text != ''.join(
                f'{line}\n' for line in sorted(inventory_lines))
            or len(inventory_lines) != inventory_count * 2
            or hashlib.sha256(inventory_bytes).hexdigest()
            != inventory_digest):
        raise RelinkError(
            'FFmpeg package inventory count, order, or SHA-256 does not '
            'match the profile.')
    inventory_packages: dict[str, str] = {}
    inventory_metadata: dict[str, tuple[str, str, str]] = {}
    for line in inventory_lines:
        if line.startswith('package-meta:'):
            name_value = line.removeprefix('package-meta:')
            name, separator, value = name_value.partition('=')
            parts = value.split('|')
            if (not separator or len(parts) != 3
                    or name in inventory_metadata
                    or not re.fullmatch(r'[a-z0-9][a-z0-9+.:_-]*', name)
                    or parts[0] not in ('amd64', 'all')
                    or not re.fullmatch(
                        r'[a-z0-9][a-z0-9+.-]*', parts[1])
                    or not parts[2]
                    or any(character in parts[2] for character in '\r\n\t|')):
                raise RelinkError(
                    'FFmpeg package metadata inventory is invalid.')
            inventory_metadata[name] = (parts[0], parts[1], parts[2])
        elif line.startswith('package:'):
            name_value = line.removeprefix('package:')
            name, separator, version = name_value.partition('=')
            if (not separator or name in inventory_packages
                    or not re.fullmatch(r'[a-z0-9][a-z0-9+.:_-]*', name)
                    or not version
                    or any(character in version for character in '\r\n\t')):
                raise RelinkError('FFmpeg package inventory entry is invalid.')
            inventory_packages[name] = version
        else:
            raise RelinkError('FFmpeg package inventory prefix is invalid.')
    if (len(inventory_packages) != inventory_count
            or len(inventory_metadata) != inventory_count
            or set(inventory_packages) != set(inventory_metadata)):
        raise RelinkError(
            'FFmpeg package/version and architecture/source inventories do '
            'not cover the same exact package set.')
    _read_ca_bundle(snapshot)
    replacements = recipe.get('replacements', [])
    if not isinstance(replacements, list):
        raise RelinkError('Recipe replacements must be a list.')
    replacement_paths: set[str] = set()
    for replacement in replacements:
        if not isinstance(replacement, dict):
            raise RelinkError('Recipe replacement is invalid.')
        relative = PurePosixPath(str(replacement.get('path', '')))
        old = replacement.get('old')
        new = replacement.get('new')
        expected_count = replacement.get('expected_count')
        reason = replacement.get('reason')
        if (relative.is_absolute()
                or any(part in ('', '.', '..') for part in relative.parts)
                or str(relative) in replacement_paths):
            raise RelinkError('Recipe replacement path is unsafe or duplicated.')
        if (not isinstance(old, str) or not old
                or not isinstance(new, str) or not new or old == new
                or not isinstance(expected_count, int) or expected_count <= 0
                or not isinstance(reason, str) or not reason.strip()):
            raise RelinkError(
                f'Recipe replacement is incomplete: {relative}')
        replacement_paths.add(str(relative))
    base_replacements = [
        item for item in replacements
        if item.get('path') == 'docker/Dockerfile'
        and str(item.get('new', '')).startswith(f'FROM {reference}\n')
        and snapshot_uri in str(item.get('new', ''))
        and 'APT::Update::Error-Mode' in str(item.get('new', ''))
        and item.get('expected_count') == 1
    ]
    if len(base_replacements) != 1:
        raise RelinkError(
            'Dockerfile must be rewritten to the reviewed base-image digest.')
    return profile


def verify_toolchain_report(report_text: str, profile: dict) -> dict:
    """Validate the exact package inventory and tools observed in the image.

    The report intentionally contains the complete ``dpkg-query`` result, not
    merely the compiler banner.  Both the complete normalized inventory and
    selected build-critical tool banners are checked fail-closed.  The exact
    package bytes and sources are checked separately by the offline Ubuntu
    toolchain-archive verifier.
    """
    if not isinstance(report_text, str) or not report_text.strip():
        raise RelinkError('FFmpeg build toolchain report is empty.')
    lines = report_text.splitlines()
    if not lines or lines[0] != TOOLCHAIN_REPORT_HEADER:
        raise RelinkError('FFmpeg build toolchain report header is invalid.')
    values: dict[str, str] = {}
    for line in lines[1:]:
        if not line or '=' not in line:
            raise RelinkError('FFmpeg build toolchain report line is invalid.')
        key, value = line.split('=', 1)
        if (not key or key in values or not value
                or any(character in key + value for character in '\r\n\t')):
            raise RelinkError(
                'FFmpeg build toolchain report contains invalid entries.')
        values[key] = value
    environment = profile['build_environment']
    required = {
        'platform': environment['platform'],
        'dpkg_architecture': environment['dpkg_architecture'],
        'kernel_machine': environment['kernel_machine'],
        'base_image_reference': environment['base_image']['reference'],
        'inventory_scope': environment['inventory_scope'],
        'network_mode': environment['network_policy']['toolchain_report'],
        **{
            f'package:{name}': version
            for name, version in environment['reviewed_packages'].items()
        },
        **{
            f'tool:{name}': version
            for name, version in environment['reviewed_tools'].items()
        },
    }
    mismatches = [
        key for key, expected in required.items()
        if values.get(key) != expected
    ]
    package_entries = {
        key.removeprefix('package:'): value
        for key, value in values.items() if key.startswith('package:')
    }
    package_metadata = {
        key.removeprefix('package-meta:'): value
        for key, value in values.items() if key.startswith('package-meta:')
    }
    container_image_id = values.get('container_image_id', '')
    normalized_inventory = ''.join(sorted(
        [
            f'package:{name}={version}\n'
            for name, version in package_entries.items()
        ] + [
            f'package-meta:{name}={metadata}\n'
            for name, metadata in package_metadata.items()
        ]))
    inventory_digest = hashlib.sha256(
        normalized_inventory.encode('utf-8')).hexdigest()
    if mismatches:
        raise RelinkError(
            'FFmpeg build toolchain does not match reviewed versions: '
            + ', '.join(sorted(mismatches)))
    if (len(package_entries) != environment['package_inventory_count']
            or len(package_metadata) != environment['package_inventory_count']
            or set(package_metadata) != set(package_entries)
            or inventory_digest != environment['package_inventory_sha256']):
        raise RelinkError(
            'FFmpeg complete package inventory does not match the reviewed '
            'count and SHA-256.')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', container_image_id):
        raise RelinkError('FFmpeg toolchain report container image id is invalid.')
    return {
        'platform': values['platform'],
        'dpkg_architecture': values['dpkg_architecture'],
        'kernel_machine': values['kernel_machine'],
        'base_image_reference': values['base_image_reference'],
        'container_image_id': container_image_id,
        'network_policy': profile['build_environment']['network_policy'],
        'reviewed_package_count': len(environment['reviewed_packages']),
        'installed_package_count': len(package_entries),
        'package_metadata_count': len(package_metadata),
        'package_inventory_sha256': inventory_digest,
        'reviewed_tool_count': len(environment['reviewed_tools']),
        'package_archive_policy':
            environment['package_archive_policy']['scope'],
    }


def apply_recipe_replacements(app: Path, recipe: dict) -> list[dict]:
    """Apply only profile-declared, exactly counted upstream compatibility fixes."""
    applied: list[dict] = []
    for replacement in recipe.get('replacements', []):
        relative = PurePosixPath(replacement['path'])
        path = app.joinpath(*relative.parts)
        if not path.is_file() or path.is_symlink():
            raise RelinkError(
                f'Recipe replacement target is missing or unsafe: {relative}')
        try:
            original = path.read_text(encoding='utf-8')
        except (OSError, UnicodeError) as exc:
            raise RelinkError(
                f'Recipe replacement target is not UTF-8 text: {relative}') from exc
        actual_count = original.count(replacement['old'])
        if actual_count != replacement['expected_count']:
            raise RelinkError(
                f'Recipe replacement count changed for {relative}: '
                f'expected {replacement["expected_count"]}, found {actual_count}.')
        changed = original.replace(replacement['old'], replacement['new'])
        path.write_text(changed, encoding='utf-8', newline='\n')
        applied.append({
            'path': relative.as_posix(),
            'before_sha256': hashlib.sha256(
                original.encode('utf-8')).hexdigest(),
            'after_sha256': sha256_file(path),
            'replacement_count': actual_count,
            'reason': replacement['reason'],
        })
    return applied


def _trusted_sources_by_id(source_manifest_path: Path) -> dict[str, dict]:
    manifest = _load_json(source_manifest_path, 'Trusted source manifest')
    if manifest.get('schema_version') != 1:
        raise RelinkError('Unsupported trusted source manifest schema.')
    entries = manifest.get('sources')
    if not isinstance(entries, list):
        raise RelinkError('Trusted source manifest has no sources.')
    trusted: dict[str, dict] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get('id'), str):
            raise RelinkError('Trusted source manifest has an invalid entry.')
        if entry['id'] in trusted:
            raise RelinkError('Trusted source manifest has duplicate ids.')
        trusted[entry['id']] = entry
    return trusted


def verify_profile_against_manifest(
        profile: dict, source_manifest_path: Path) -> None:
    trusted = _trusted_sources_by_id(source_manifest_path)
    for required in profile['sources']:
        actual = trusted.get(required['id'])
        if actual is None:
            raise RelinkError(
                f'Relink source is absent from trusted manifest: {required["id"]}')
        for field in ('filename', 'sha256'):
            if actual.get(field) != required[field]:
                raise RelinkError(
                    f'Relink source differs from trusted manifest: '
                    f'{required["id"]} / {field}')
        if not actual.get('required_for_release', False):
            raise RelinkError(
                f'Relink source is not required for release: {required["id"]}')


def source_selection_sha256(
        profile: dict, source_manifest_path: Path) -> str:
    """Hash only the reviewed source entries used by this relink build.

    The main corresponding-source manifest grows as other dependencies are
    audited.  Such unrelated additions must not invalidate an already
    reproduced FFmpeg DLL, while any change to one of this profile's exact
    source archives must invalidate it.  The profile order is retained and the
    selected manifest fields are canonicalized before hashing.
    """
    verify_profile_against_manifest(profile, source_manifest_path)
    trusted = _trusted_sources_by_id(source_manifest_path)
    selected = [
        {
            'id': required['id'],
            'filename': trusted[required['id']]['filename'],
            'sha256': trusted[required['id']]['sha256'],
            'required_for_release': True,
        }
        for required in profile['sources']
    ]
    encoded = json.dumps(
        selected, ensure_ascii=False, sort_keys=True,
        separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def verify_prepared_workspace(
        workspace: Path, inputs: dict, profile: dict,
        profile_path: Path) -> None:
    """Recheck the prepared recipe immediately before recording a build.

    Build outputs are allowed only at the exact filenames that the reviewed
    recipe removed before compilation.  Every original recipe file must still
    match the digest captured during preparation.
    """
    if (inputs.get('schema_version') != 1
            or inputs.get('status') != 'prepared'
            or inputs.get('profile_id') != profile['id']
            or inputs.get('profile_sha256') != sha256_file(profile_path)):
        raise RelinkError('Relink input evidence does not match the profile.')

    recorded_sources = inputs.get('sources')
    if not isinstance(recorded_sources, list):
        raise RelinkError('Relink input evidence has no source inventory.')
    if len(recorded_sources) != len(profile['sources']):
        raise RelinkError('Relink input source inventory is incomplete.')
    for actual, expected in zip(recorded_sources, profile['sources']):
        if (not isinstance(actual, dict)
                or any(actual.get(field) != expected[field]
                       for field in ('id', 'filename', 'sha256'))
                or not isinstance(actual.get('size'), int)
                or actual['size'] <= 0):
            raise RelinkError('Relink input source inventory was changed.')

    replacements = inputs.get('recipe_replacements')
    expected_replacements = profile['recipe'].get('replacements', [])
    if (not isinstance(replacements, list)
            or len(replacements) != len(expected_replacements)):
        raise RelinkError('Relink recipe replacement evidence is incomplete.')
    for actual, expected in zip(replacements, expected_replacements):
        if (not isinstance(actual, dict)
                or actual.get('path') != expected['path']
                or actual.get('replacement_count') != expected['expected_count']
                or actual.get('reason') != expected['reason']
                or not HEX_SHA256.fullmatch(
                    str(actual.get('before_sha256', '')))
                or not HEX_SHA256.fullmatch(
                    str(actual.get('after_sha256', '')))):
            raise RelinkError('Relink recipe replacement evidence was changed.')

    app = workspace / 'app'
    for path in app.rglob('*'):
        if path.is_symlink():
            raise RelinkError(
                f'Unexpected symlink in prepared recipe: {path}')
    recorded_files = inputs.get('recipe_files')
    if not isinstance(recorded_files, list) or not recorded_files:
        raise RelinkError('Relink input evidence has no recipe inventory.')
    expected_paths: set[str] = set()
    for item in recorded_files:
        relative_text = item.get('path') if isinstance(item, dict) else None
        relative = PurePosixPath(str(relative_text))
        if (not isinstance(relative_text, str) or relative.is_absolute()
                or any(part in ('', '.', '..') for part in relative.parts)
                or relative_text in expected_paths
                or not HEX_SHA256.fullmatch(str(item.get('sha256', '')))
                or not isinstance(item.get('size'), int)
                or item['size'] < 0):
            raise RelinkError('Relink recipe inventory is invalid.')
        path = app.joinpath(*relative.parts)
        if (not path.is_file() or path.is_symlink()
                or path.stat().st_size != item['size']
                or sha256_file(path) != item['sha256']):
            raise RelinkError(
                f'Prepared relink recipe changed before evidence: '
                f'{relative_text}')
        expected_paths.add(relative_text)

    missing_required = sorted(
        set(profile['recipe'].get('required_files', []))
        .difference(expected_paths))
    if missing_required:
        raise RelinkError(
            'Relink recipe inventory omits required files: '
            + ', '.join(missing_required))

    actual_paths = {
        path.relative_to(app).as_posix()
        for path in app.rglob('*') if path.is_file()
    }
    allowed_outputs = set(profile['recipe'].get('remove_prebuilt_files', []))
    unexpected = sorted(actual_paths.difference(expected_paths, allowed_outputs))
    if unexpected:
        raise RelinkError(
            'Unexpected files appeared in the relink recipe: '
            + ', '.join(unexpected))


def _safe_tar_members(archive: tarfile.TarFile) -> tuple[list[tarfile.TarInfo], str | None]:
    members = archive.getmembers()
    if not members:
        raise RelinkError('Source archive is empty.')
    paths: list[PurePosixPath] = []
    for member in members:
        path = PurePosixPath(member.name)
        if (path.is_absolute()
                or any(part in ('', '.', '..') for part in path.parts)):
            raise RelinkError(f'Unsafe source archive member: {member.name!r}')
        if not (member.isdir() or member.isfile()):
            raise RelinkError(
                f'Unsupported source archive member type: {member.name!r}')
        paths.append(path)
    first_parts = {path.parts[0] for path in paths}
    strip = None
    # GitHub/codeload archives normally include an explicit top-level
    # directory entry followed by its contents.  Strip that common directory,
    # but do not strip a rootless archive merely because it contains one file.
    if len(first_parts) == 1 and any(len(path.parts) >= 2 for path in paths):
        strip = next(iter(first_parts))
    return members, strip


def extract_source_archive(archive_path: Path, destination: Path) -> None:
    if destination.exists():
        raise RelinkError(f'Refusing existing extraction directory: {destination}')
    destination.mkdir(parents=True)
    try:
        with tarfile.open(archive_path, mode='r:gz') as archive:
            members, strip = _safe_tar_members(archive)
            for member in members:
                path = PurePosixPath(member.name)
                parts = path.parts[1:] if strip else path.parts
                if not parts:
                    continue
                output = destination.joinpath(*parts)
                if member.isdir():
                    output.mkdir(parents=True, exist_ok=True)
                    continue
                output.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise RelinkError(
                        f'Could not read source member: {member.name}')
                with source, output.open('xb') as stream:
                    shutil.copyfileobj(source, stream, CHUNK_SIZE)
                output.chmod(member.mode & 0o777)
    except (OSError, tarfile.TarError) as exc:
        raise RelinkError(
            f'Could not extract source archive: {archive_path}') from exc


def _tree_manifest(root: Path) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise RelinkError(f'Unexpected symlink in prepared recipe: {path}')
        if path.is_file():
            result.append({
                'path': path.relative_to(root).as_posix(),
                'sha256': sha256_file(path),
                'size': path.stat().st_size,
            })
    return result


def prepare_workspace(
        source_bundle: Path, workspace: Path, *, profile_path: Path,
        source_manifest_path: Path) -> dict:
    profile = load_profile(profile_path)
    verify_profile_against_manifest(profile, source_manifest_path)
    requested_source_bundle = source_bundle.absolute()
    if (not requested_source_bundle.is_dir()
            or requested_source_bundle.is_symlink()):
        raise RelinkError(
            f'Source bundle is missing or unsafe: {requested_source_bundle}')
    source_bundle = requested_source_bundle.resolve()
    generated_manifest = _load_json(
        source_bundle / 'manifest.json', 'Generated source manifest')
    generated_by_id: dict[str, dict] = {}
    for item in generated_manifest.get('sources', []):
        source_id = item.get('id') if isinstance(item, dict) else None
        if not isinstance(source_id, str) or source_id in generated_by_id:
            raise RelinkError(
                'Generated source manifest has an invalid or duplicate id.')
        generated_by_id[source_id] = item
    workspace = workspace.absolute()
    if workspace.exists():
        raise RelinkError(
            f'Relink workspace must not already exist: {workspace}')
    workspace.mkdir(parents=True)
    archive_evidence: list[dict[str, object]] = []
    source_paths: dict[str, Path] = {}
    try:
        for item in profile['sources']:
            generated = generated_by_id.get(item['id'])
            if (not isinstance(generated, dict)
                    or generated.get('filename') != item['filename']
                    or generated.get('sha256') != item['sha256']):
                raise RelinkError(
                    f'Generated source manifest mismatch: {item["id"]}')
            archive = source_bundle / 'archives' / item['filename']
            if (not archive.is_file() or archive.is_symlink()
                    or sha256_file(archive) != item['sha256']):
                raise RelinkError(
                    f'Relink source archive is missing or changed: '
                    f'{item["filename"]}')
            destination = workspace.joinpath(
                *PurePosixPath(item['workspace_path']).parts)
            extract_source_archive(archive, destination)
            source_paths[item['id']] = destination
            archive_evidence.append({
                'id': item['id'],
                'filename': item['filename'],
                'sha256': item['sha256'],
                'size': archive.stat().st_size,
            })

        recipe = profile['recipe']
        recipe_source = source_paths[recipe['source_id']] / recipe['subdirectory']
        if not recipe_source.is_dir() or recipe_source.is_symlink():
            raise RelinkError('Pinned FFmpeg relink recipe directory is missing.')
        app = workspace / 'app'
        shutil.copytree(recipe_source, app)
        applied_replacements = apply_recipe_replacements(app, recipe)
        ca_bundle = _read_ca_bundle(profile['build_environment']['apt_snapshot'])
        (app / 'docker' / 'ca-certificates.crt').write_bytes(ca_bundle)
        for relative_text in recipe.get('required_files', []):
            relative = PurePosixPath(relative_text)
            path = app.joinpath(*relative.parts)
            if not path.is_file() or path.is_symlink():
                raise RelinkError(f'Required relink recipe file is missing: {relative}')
        for filename in recipe.get('remove_prebuilt_files', []):
            path = app / filename
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise RelinkError(f'Unsafe prebuilt recipe file: {filename}')
            path.unlink(missing_ok=True)
        env_file = workspace / 'build' / 'env.sh'
        env_file.parent.mkdir(parents=True, exist_ok=True)
        env_file.write_text(
            "export BUILD_SKIP_DOWNLOAD_SOURCES=1\n",
            encoding='utf-8', newline='\n')
        evidence = {
            'schema_version': 1,
            'status': 'prepared',
            'profile_id': profile['id'],
            'profile_sha256': sha256_file(profile_path),
            'trusted_source_manifest_sha256': sha256_file(source_manifest_path),
            'trusted_source_selection_sha256': source_selection_sha256(
                profile, source_manifest_path),
            'sources': archive_evidence,
            'recipe_replacements': applied_replacements,
            'recipe_files': _tree_manifest(app),
        }
        _atomic_json(workspace / 'relink-inputs.json', evidence)
        return evidence
    except Exception:
        shutil.rmtree(workspace, ignore_errors=True)
        raise


def inspect_pe_plugin(path: Path, profile: dict) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise RelinkError(f'FFmpeg plugin is missing or unsafe: {path}')
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b'MZ':
        raise RelinkError(f'FFmpeg plugin is not a PE file: {path}')
    pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
    if pe_offset + 6 > len(data) or data[pe_offset:pe_offset + 4] != b'PE\0\0':
        raise RelinkError(f'FFmpeg plugin has an invalid PE header: {path}')
    machine = struct.unpack_from('<H', data, pe_offset + 4)[0]
    expected_machine = profile['target']['pe_machine']
    if machine != expected_machine:
        raise RelinkError(
            f'FFmpeg plugin machine is {machine:#x}, expected '
            f'{expected_machine:#x}.')
    missing = [
        name for name in profile['target']['required_exports']
        if name.encode('ascii') not in data
    ]
    if missing:
        raise RelinkError(
            'FFmpeg plugin lacks required exports: ' + ', '.join(missing))
    return {
        'sha256': hashlib.sha256(data).hexdigest(),
        'size': len(data),
        'pe_machine': machine,
        'required_exports': list(profile['target']['required_exports']),
    }


def extract_distributed_binary(
        wheel: Path, output: Path, profile_path: Path) -> dict[str, object]:
    profile = load_profile(profile_path)
    target = profile['target']
    if (not wheel.is_file() or wheel.is_symlink()
            or wheel.name != target['wheel_filename']
            or sha256_file(wheel) != target['wheel_sha256']):
        raise RelinkError('OpenCV wheel filename or SHA-256 does not match.')
    if output.exists() or output.is_symlink():
        raise RelinkError(f'Refusing to overwrite extracted binary: {output}')
    try:
        with zipfile.ZipFile(wheel) as archive:
            info = archive.getinfo(target['wheel_member'])
            data = archive.read(info)
    except (OSError, KeyError, zipfile.BadZipFile) as exc:
        raise RelinkError('Could not extract the pinned OpenCV FFmpeg DLL.') from exc
    if hashlib.sha256(data).hexdigest() != target['distributed_binary_sha256']:
        raise RelinkError('Distributed OpenCV FFmpeg DLL hash mismatch.')
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)
    return inspect_pe_plugin(output, profile)


def record_build(
        workspace: Path, rebuilt: Path, distributed: Path, output: Path, *,
        profile_path: Path, source_manifest_path: Path,
        container_image_id: str, toolchain_report: Path,
        toolchain_archive: Path) -> dict:
    profile = load_profile(profile_path)
    verify_profile_against_manifest(profile, source_manifest_path)
    inputs = _load_json(workspace / 'relink-inputs.json', 'Relink input evidence')
    verify_prepared_workspace(workspace, inputs, profile, profile_path)
    selected_sources_digest = source_selection_sha256(
        profile, source_manifest_path)
    recorded_selection = inputs.get('trusted_source_selection_sha256')
    if (recorded_selection is not None
            and recorded_selection != selected_sources_digest):
        raise RelinkError(
            'The selected trusted FFmpeg sources changed after preparation.')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', container_image_id):
        raise RelinkError('Container image id must be a sha256 digest.')
    distributed_info = inspect_pe_plugin(distributed, profile)
    if (distributed_info['sha256']
            != profile['target']['distributed_binary_sha256']):
        raise RelinkError('Distributed FFmpeg plugin is not the pinned binary.')
    rebuilt_info = inspect_pe_plugin(rebuilt, profile)
    if not toolchain_report.is_file() or toolchain_report.is_symlink():
        raise RelinkError('Toolchain report is missing or unsafe.')
    if toolchain_report.stat().st_size > 64 * 1024:
        raise RelinkError('Toolchain report is unexpectedly large.')
    report_text = toolchain_report.read_text(encoding='utf-8')
    toolchain_summary = verify_toolchain_report(report_text, profile)
    if toolchain_summary['container_image_id'] != container_image_id:
        raise RelinkError(
            'Toolchain report was not collected from the recorded container image.')
    try:
        from tools import ffmpeg_toolchain_archive
    except ModuleNotFoundError:
        try:
            import ffmpeg_toolchain_archive  # type: ignore[no-redef]
        except ModuleNotFoundError as exc:
            raise RelinkError(
                'FFmpeg toolchain archive verifier is unavailable.') from exc
    try:
        archive_manifest = ffmpeg_toolchain_archive.verify_archive(
            toolchain_archive, profile_path=profile_path,
            expected_container_image_id=container_image_id)
    except ffmpeg_toolchain_archive.ToolchainArchiveError as exc:
        raise RelinkError(
            f'FFmpeg Ubuntu toolchain archive is invalid: {exc}') from exc
    archive_manifest_path = toolchain_archive / \
        ffmpeg_toolchain_archive.MANIFEST_NAME
    evidence = {
        'schema_version': 1,
        'status': 'structurally_verified',
        'profile_id': profile['id'],
        'profile_sha256': sha256_file(profile_path),
        'trusted_source_manifest_sha256': sha256_file(source_manifest_path),
        'trusted_source_selection_sha256': selected_sources_digest,
        'input_evidence_sha256': sha256_file(workspace / 'relink-inputs.json'),
        'container_image_id': container_image_id,
        'network_policy': profile['build_environment']['network_policy'],
        'toolchain_report': {
            'sha256': sha256_file(toolchain_report),
            'text': report_text,
            'summary': toolchain_summary,
        },
        'toolchain_archive': {
            'id': archive_manifest['id'],
            'status': archive_manifest['status'],
            'manifest_sha256': sha256_file(archive_manifest_path),
            'payload_tree_sha256':
                archive_manifest['payload_tree_sha256'],
            'container_image_id': archive_manifest['container_image_id'],
            'snapshot_id': archive_manifest['snapshot']['id'],
            'binary_package_count': len(
                archive_manifest['binary_packages']),
            'source_package_count': len(
                archive_manifest['source_packages']),
        },
        'distributed_binary': distributed_info,
        'rebuilt_binary': rebuilt_info,
    }
    _atomic_json(output, evidence)
    return evidence


def _verify_structural_build_record(
        build: dict, profile: dict, profile_path: Path,
        selected_sources_digest: str, *,
        input_evidence_path: Path | None = None) -> tuple[dict, dict]:
    if (build.get('schema_version') != 1
            or build.get('status') != 'structurally_verified'
            or build.get('profile_id') != profile['id']
            or build.get('profile_sha256') != sha256_file(profile_path)
            or build.get('trusted_source_selection_sha256')
            != selected_sources_digest
            or not HEX_SHA256.fullmatch(
                str(build.get('trusted_source_manifest_sha256', '')))
            or not re.fullmatch(
                r'sha256:[0-9a-f]{64}',
                str(build.get('container_image_id', '')))
            or build.get('network_policy')
            != profile['build_environment']['network_policy']
            or not HEX_SHA256.fullmatch(
                str(build.get('input_evidence_sha256', '')))):
        raise RelinkError('FFmpeg build evidence is not valid for this profile.')
    toolchain = build.get('toolchain_report')
    if (not isinstance(toolchain, dict)
            or not isinstance(toolchain.get('text'), str)
            or not toolchain['text'].strip()
            or len(toolchain['text'].encode('utf-8')) > 64 * 1024
            or hashlib.sha256(toolchain['text'].encode('utf-8')).hexdigest()
            != toolchain.get('sha256')):
        raise RelinkError('FFmpeg build toolchain evidence is invalid.')
    expected_toolchain_summary = verify_toolchain_report(
        toolchain['text'], profile)
    if toolchain.get('summary') != expected_toolchain_summary:
        raise RelinkError('FFmpeg build toolchain summary is stale or invalid.')
    if expected_toolchain_summary['container_image_id'] \
            != build['container_image_id']:
        raise RelinkError(
            'FFmpeg toolchain evidence names a different container image.')
    archive = build.get('toolchain_archive')
    environment = profile['build_environment']
    if (not isinstance(archive, dict)
            or archive.get('id')
            != 'ffmpeg-ubuntu-toolchain-offline-archive'
            or archive.get('status') != 'complete-and-offline-verifiable'
            or not HEX_SHA256.fullmatch(
                str(archive.get('manifest_sha256', '')))
            or not HEX_SHA256.fullmatch(
                str(archive.get('payload_tree_sha256', '')))
            or archive.get('container_image_id')
            != build['container_image_id']
            or archive.get('snapshot_id')
            != environment['apt_snapshot']['id']
            or archive.get('binary_package_count')
            != environment['package_inventory_count']
            or archive.get('source_package_count')
            != environment['package_archive_policy'][
                'expected_source_package_count']):
        raise RelinkError(
            'FFmpeg offline Ubuntu toolchain evidence is invalid.')

    rebuilt = build.get('rebuilt_binary')
    distributed = build.get('distributed_binary')
    expected_binary_fields = {
        'pe_machine': profile['target']['pe_machine'],
        'required_exports': list(profile['target']['required_exports']),
    }
    for label, value in (
            ('rebuilt', rebuilt), ('distributed', distributed)):
        if (not isinstance(value, dict)
                or not HEX_SHA256.fullmatch(str(value.get('sha256', '')))
                or not isinstance(value.get('size'), int)
                or value['size'] <= 0
                or any(value.get(key) != expected
                       for key, expected in expected_binary_fields.items())):
            raise RelinkError(
                f'FFmpeg build evidence has an invalid {label} binary record.')
    if (distributed['sha256']
            != profile['target']['distributed_binary_sha256']):
        raise RelinkError('Distributed FFmpeg plugin evidence is not pinned.')

    if input_evidence_path is not None:
        input_evidence_path = _regular_file(
            input_evidence_path, 'FFmpeg relink input evidence')
        if sha256_file(input_evidence_path) != build['input_evidence_sha256']:
            raise RelinkError(
                'FFmpeg relink input evidence does not match the build record.')
        inputs = _load_json(
            input_evidence_path, 'FFmpeg relink input evidence')
        sources = inputs.get('sources')
        if (inputs.get('schema_version') != 1
                or inputs.get('status') != 'prepared'
                or inputs.get('profile_id') != profile['id']
                or inputs.get('profile_sha256') != sha256_file(profile_path)
                or inputs.get('trusted_source_manifest_sha256')
                != build['trusted_source_manifest_sha256']
                or inputs.get('trusted_source_selection_sha256')
                != selected_sources_digest
                or not isinstance(sources, list)
                or len(sources) != len(profile['sources'])):
            raise RelinkError('FFmpeg relink input evidence is stale or invalid.')
        for actual, expected in zip(sources, profile['sources']):
            if (not isinstance(actual, dict)
                    or any(actual.get(field) != expected[field]
                           for field in ('id', 'filename', 'sha256'))
                    or not isinstance(actual.get('size'), int)
                    or actual['size'] <= 0):
                raise RelinkError(
                    'FFmpeg relink input source inventory was changed.')
        recipe_files = inputs.get('recipe_files')
        replacements = inputs.get('recipe_replacements')
        if (not isinstance(recipe_files, list) or not recipe_files
                or not isinstance(replacements, list)
                or len(replacements)
                != len(profile['recipe'].get('replacements', []))):
            raise RelinkError(
                'FFmpeg relink input recipe inventory is incomplete.')
        seen_recipe_paths: set[str] = set()
        for item in recipe_files:
            relative = PurePosixPath(
                str(item.get('path', '')) if isinstance(item, dict) else '')
            folded = str(relative).casefold()
            if (not isinstance(item, dict)
                    or relative.is_absolute()
                    or any(part in ('', '.', '..') for part in relative.parts)
                    or '\\' in str(item.get('path', ''))
                    or folded in seen_recipe_paths
                    or not HEX_SHA256.fullmatch(str(item.get('sha256', '')))
                    or not isinstance(item.get('size'), int)
                    or isinstance(item.get('size'), bool)
                    or item['size'] <= 0):
                raise RelinkError(
                    'FFmpeg relink input recipe file inventory is invalid.')
            seen_recipe_paths.add(folded)
        for actual, expected in zip(
                replacements, profile['recipe'].get('replacements', [])):
            if (not isinstance(actual, dict)
                    or actual.get('path') != expected['path']
                    or actual.get('replacement_count')
                    != expected['expected_count']
                    or actual.get('reason') != expected['reason']
                    or not HEX_SHA256.fullmatch(
                        str(actual.get('before_sha256', '')))
                    or not HEX_SHA256.fullmatch(
                        str(actual.get('after_sha256', '')))):
                raise RelinkError(
                    'FFmpeg relink input recipe replacement inventory was '
                    'changed.')
    return rebuilt, distributed


def finalize_evidence(
        build_evidence_path: Path, smoke_report_path: Path, output: Path,
        profile_path: Path,
        source_manifest_path: Path = DEFAULT_SOURCE_MANIFEST, *,
        input_evidence_path: Path) -> dict:
    profile = load_profile(profile_path)
    verify_profile_against_manifest(profile, source_manifest_path)
    selected_sources_digest = source_selection_sha256(
        profile, source_manifest_path)
    build = _load_json(build_evidence_path, 'FFmpeg relink build evidence')
    smoke = _load_json(smoke_report_path, 'FFmpeg relink smoke report')
    rebuilt, distributed = _verify_structural_build_record(
        build, profile, profile_path, selected_sources_digest,
        input_evidence_path=input_evidence_path)
    if (smoke.get('schema_version') != 1
            or smoke.get('status') != 'passed'
            or smoke.get('profile_id') != profile['id']
            or smoke.get('test') != SMOKE_TEST_ID
            or smoke.get('rebuilt_binary_sha256') != rebuilt.get('sha256')
            or smoke.get('distributed_binary_sha256')
            != distributed.get('sha256')
            or distributed.get('sha256')
            != profile['target']['distributed_binary_sha256']):
        raise RelinkError('Windows smoke report does not match the rebuilt DLL.')
    evidence = {
        'schema_version': 1,
        'status': 'reproduced-and-windows-smoke-tested',
        'profile_id': profile['id'],
        'profile_sha256': sha256_file(profile_path),
        'trusted_source_manifest_sha256':
            build['trusted_source_manifest_sha256'],
        'trusted_source_selection_sha256': selected_sources_digest,
        'input_evidence_sha256': build['input_evidence_sha256'],
        'build_evidence_sha256': sha256_file(build_evidence_path),
        'smoke_report_sha256': sha256_file(smoke_report_path),
        'rebuilt_binary_sha256': rebuilt['sha256'],
        'distributed_binary_sha256': distributed['sha256'],
    }
    _atomic_json(output, evidence)
    return evidence


def verify_final_evidence(
        final_path: Path, build_path: Path, smoke_path: Path,
        rebuilt_path: Path, *, profile_path: Path,
        source_manifest_path: Path,
        input_evidence_path: Path) -> dict:
    """Verify a complete evidence set before a protected release consumes it."""
    profile = load_profile(profile_path)
    verify_profile_against_manifest(profile, source_manifest_path)
    selected_sources_digest = source_selection_sha256(
        profile, source_manifest_path)
    final = _load_json(final_path, 'Final FFmpeg relink evidence')
    build = _load_json(build_path, 'FFmpeg relink build evidence')
    smoke = _load_json(smoke_path, 'FFmpeg relink smoke report')
    build_rebuilt, build_distributed = _verify_structural_build_record(
        build, profile, profile_path, selected_sources_digest,
        input_evidence_path=input_evidence_path)
    if (final.get('schema_version') != 1
            or final.get('status') != 'reproduced-and-windows-smoke-tested'
            or final.get('profile_id') != profile['id']
            or final.get('profile_sha256') != sha256_file(profile_path)
            or final.get('trusted_source_selection_sha256')
            != selected_sources_digest
            or final.get('trusted_source_manifest_sha256')
            != build.get('trusted_source_manifest_sha256')
            or final.get('input_evidence_sha256')
            != build.get('input_evidence_sha256')
            or final.get('build_evidence_sha256') != sha256_file(build_path)
            or final.get('smoke_report_sha256') != sha256_file(smoke_path)):
        raise RelinkError('Final FFmpeg relink evidence is incomplete or stale.')
    if (smoke.get('status') != 'passed'
            or smoke.get('profile_id') != profile['id']
            or smoke.get('test') != SMOKE_TEST_ID):
        raise RelinkError('Supporting FFmpeg relink evidence is invalid or stale.')
    rebuilt = inspect_pe_plugin(rebuilt_path, profile)
    if (rebuilt['sha256'] != build_rebuilt.get('sha256')
            or rebuilt['sha256'] != smoke.get('rebuilt_binary_sha256')
            or rebuilt['sha256'] != final.get('rebuilt_binary_sha256')):
        raise RelinkError('Rebuilt FFmpeg plugin does not match the evidence.')
    expected_distributed = profile['target']['distributed_binary_sha256']
    if (build_distributed.get('sha256') != expected_distributed
            or smoke.get('distributed_binary_sha256') != expected_distributed
            or final.get('distributed_binary_sha256') != expected_distributed):
        raise RelinkError('Distributed FFmpeg plugin evidence is not pinned.')
    return final


def _main_source_records(manifest: dict) -> dict[str, dict]:
    result: dict[str, dict] = {}
    for field in ('sources', 'git_sources'):
        values = manifest.get(field, [])
        if not isinstance(values, list):
            raise RelinkError(
                f'Main source manifest has an invalid {field} inventory.')
        for item in values:
            source_id = item.get('id') if isinstance(item, dict) else None
            if (not isinstance(source_id, str) or not source_id
                    or source_id in result):
                raise RelinkError(
                    'Main source manifest has an invalid or duplicate source id.')
            result[source_id] = item
    return result


def _verify_relink_sources_in_main_bundle(
        main_source_bundle: Path, profile: dict) -> dict:
    requested = main_source_bundle.absolute()
    if (not requested.is_dir()
            or _is_link_or_reparse_point(requested)):
        raise RelinkError(
            f'Main source bundle is missing or unsafe: {requested}')
    main_source_bundle = requested.resolve()
    manifest = _load_json(
        main_source_bundle / 'manifest.json', 'Main source manifest')
    if manifest.get('schema_version') != 1:
        raise RelinkError('Main source manifest uses an unsupported schema.')
    records = _main_source_records(manifest)
    archive_root = main_source_bundle / 'archives'
    if (not archive_root.is_dir()
            or _is_link_or_reparse_point(archive_root)):
        raise RelinkError('Main source archive directory is missing or unsafe.')
    for required in profile['sources']:
        actual = records.get(required['id'])
        if (not isinstance(actual, dict)
                or actual.get('filename') != required['filename']
                or actual.get('sha256') != required['sha256']
                or actual.get('required_for_release') is not True):
            raise RelinkError(
                f'Main source manifest does not contain the reviewed relink '
                f'source: {required["id"]}')
        archive = archive_root / required['filename']
        if (not archive.is_file() or _is_link_or_reparse_point(archive)
                or sha256_file(archive) != required['sha256']):
            raise RelinkError(
                f'Main source bundle lacks the exact relink archive: '
                f'{required["filename"]}')
    return manifest


def _blocker(manifest: dict, blocker_id: str = RELINK_BLOCKER_ID) -> dict:
    blockers = manifest.get('release_blockers')
    if not isinstance(blockers, list):
        raise RelinkError('Main source manifest has no release blocker inventory.')
    matching = [
        item for item in blockers
        if isinstance(item, dict) and item.get('id') == blocker_id
    ]
    if len(matching) != 1:
        raise RelinkError(
            f'Main source manifest must contain exactly one '
            f'{blocker_id} blocker.')
    if not isinstance(matching[0].get('resolved'), bool):
        raise RelinkError('FFmpeg relink blocker has an invalid state.')
    if not str(matching[0].get('description', '')).strip():
        raise RelinkError('FFmpeg relink blocker has no description.')
    return matching[0]


def _regular_file(path: Path, label: str) -> Path:
    if not path.is_file() or _is_link_or_reparse_point(path):
        raise RelinkError(f'{label} is missing or unsafe: {path}')
    return path


def _attachment_file_records(root: Path) -> list[dict[str, object]]:
    roles_by_name = {value: key for key, value in ATTACHMENT_FILENAMES.items()}
    records: list[dict[str, object]] = []
    for name in sorted(roles_by_name):
        path = _regular_file(root / name, f'FFmpeg attachment {name}')
        records.append({
            'role': roles_by_name[name],
            'path': name,
            'sha256': sha256_file(path),
            'size': path.stat().st_size,
        })
    return records


def _verify_attachment_toolchain_archive(
        root: Path, profile_path: Path, build: dict) -> dict:
    try:
        from tools import ffmpeg_toolchain_archive
    except ModuleNotFoundError:
        try:
            import ffmpeg_toolchain_archive  # type: ignore[no-redef]
        except ModuleNotFoundError as exc:
            raise RelinkError(
                'FFmpeg toolchain archive verifier is unavailable.') from exc
    try:
        manifest = ffmpeg_toolchain_archive.verify_archive(
            root, profile_path=profile_path,
            expected_container_image_id=build['container_image_id'])
    except (KeyError, ffmpeg_toolchain_archive.ToolchainArchiveError) as exc:
        raise RelinkError(
            f'Attached FFmpeg Ubuntu toolchain archive is invalid: {exc}') \
            from exc
    build_archive = build.get('toolchain_archive')
    if (not isinstance(build_archive, dict)
            or build_archive.get('manifest_sha256')
            != sha256_file(root / ffmpeg_toolchain_archive.MANIFEST_NAME)
            or build_archive.get('payload_tree_sha256')
            != manifest.get('payload_tree_sha256')
            or build_archive.get('binary_package_count')
            != len(manifest['binary_packages'])
            or build_archive.get('source_package_count')
            != len(manifest['source_packages'])):
        raise RelinkError(
            'Attached Ubuntu toolchain archive does not match build evidence.')
    return manifest


def _render_attachment_manifest(
        root: Path, profile: dict, final: dict,
        toolchain_manifest: dict) -> dict:
    return {
        'schema_version': 1,
        'id': ATTACHMENT_ID,
        'status': 'reproduced-and-windows-smoke-tested',
        'profile_id': profile['id'],
        'profile_sha256': sha256_file(root / ATTACHMENT_FILENAMES['profile']),
        'trusted_source_selection_sha256':
            final['trusted_source_selection_sha256'],
        'source_ids': [item['id'] for item in profile['sources']],
        'rebuilt_binary_sha256': final['rebuilt_binary_sha256'],
        'toolchain_archive': {
            'path': TOOLCHAIN_ARCHIVE_DIR_NAME,
            'manifest_sha256': sha256_file(
                root / TOOLCHAIN_ARCHIVE_DIR_NAME /
                ATTACHMENT_MANIFEST_NAME),
            'container_image_id':
                toolchain_manifest['container_image_id'],
            'payload_tree_sha256':
                toolchain_manifest['payload_tree_sha256'],
            'snapshot_id': toolchain_manifest['snapshot']['id'],
            'binary_package_count': len(
                toolchain_manifest['binary_packages']),
            'source_package_count': len(
                toolchain_manifest['source_packages']),
        },
        'files': _attachment_file_records(root),
    }


def verify_main_attachment(
        main_source_bundle: Path, *,
        trusted_profile_path: Path = DEFAULT_PROFILE,
        trusted_document_path: Path = DEFAULT_RELINK_DOCUMENT) -> dict:
    """Offline-verify the final relink evidence nested in a source bundle."""
    trusted_profile = load_profile(trusted_profile_path)
    main_manifest = _verify_relink_sources_in_main_bundle(
        main_source_bundle, trusted_profile)
    attachment = main_source_bundle.resolve() / ATTACHMENT_DIR_NAME
    if (not attachment.is_dir()
            or _is_link_or_reparse_point(attachment)):
        raise RelinkError('FFmpeg relink attachment is missing or unsafe.')
    expected_names = {
        *ATTACHMENT_FILENAMES.values(), ATTACHMENT_MANIFEST_NAME,
        TOOLCHAIN_ARCHIVE_DIR_NAME,
    }
    actual_names: set[str] = set()
    for path in attachment.iterdir():
        if _is_link_or_reparse_point(path):
            raise RelinkError(
                f'Unexpected FFmpeg relink attachment entry: {path.name}')
        if path.name == TOOLCHAIN_ARCHIVE_DIR_NAME:
            if not path.is_dir():
                raise RelinkError(
                    'FFmpeg Ubuntu toolchain attachment is not a directory.')
        elif not path.is_file():
            raise RelinkError(
                f'Unexpected FFmpeg relink attachment entry: {path.name}')
        folded = path.name.casefold()
        if folded in {name.casefold() for name in actual_names}:
            raise RelinkError(
                f'Case-insensitive duplicate in FFmpeg attachment: {path.name}')
        actual_names.add(path.name)
    if actual_names != expected_names:
        raise RelinkError(
            'FFmpeg relink attachment entries do not match the required set.')

    packaged_profile = _regular_file(
        attachment / ATTACHMENT_FILENAMES['profile'],
        'Packaged FFmpeg relink profile')
    trusted_profile_path = _regular_file(
        trusted_profile_path, 'Trusted FFmpeg relink profile')
    packaged_document = _regular_file(
        attachment / ATTACHMENT_FILENAMES['documentation'],
        'Packaged FFmpeg relinking documentation')
    trusted_document_path = _regular_file(
        trusted_document_path, 'Trusted FFmpeg relinking documentation')
    if (packaged_profile.read_bytes() != trusted_profile_path.read_bytes()
            or packaged_document.read_bytes()
            != trusted_document_path.read_bytes()):
        raise RelinkError(
            'Packaged FFmpeg profile or relinking documentation is stale.')

    final_path = attachment / ATTACHMENT_FILENAMES['final']
    build_path = attachment / ATTACHMENT_FILENAMES['build']
    smoke_path = attachment / ATTACHMENT_FILENAMES['smoke']
    rebuilt_path = attachment / ATTACHMENT_FILENAMES['rebuilt']
    final = verify_final_evidence(
        final_path, build_path, smoke_path, rebuilt_path,
        profile_path=packaged_profile,
        source_manifest_path=main_source_bundle.resolve() / 'manifest.json',
        input_evidence_path=(
            attachment / ATTACHMENT_FILENAMES['inputs']))
    build = _load_json(build_path, 'FFmpeg relink build evidence')
    toolchain_manifest = _verify_attachment_toolchain_archive(
        attachment / TOOLCHAIN_ARCHIVE_DIR_NAME,
        packaged_profile, build)
    recorded = _load_json(
        attachment / ATTACHMENT_MANIFEST_NAME,
        'FFmpeg relink attachment manifest')
    expected = _render_attachment_manifest(
        attachment, trusted_profile, final, toolchain_manifest)
    if recorded != expected:
        raise RelinkError(
            'FFmpeg relink attachment manifest does not match its files.')

    attachment_digest = sha256_file(
        attachment / ATTACHMENT_MANIFEST_NAME)
    blocker = _blocker(main_manifest)
    description = str(blocker.get('description', ''))
    if (blocker.get('resolved') is not True
            or f'nested manifest SHA-256 {attachment_digest}.'
            not in description
            or f'Rebuilt DLL SHA-256 {final["rebuilt_binary_sha256"]}.'
            not in description):
        raise RelinkError(
            'Main source manifest does not record the verified FFmpeg '
            'relink attachment.')
    archive_blocker = _blocker(
        main_manifest, TOOLCHAIN_ARCHIVE_BLOCKER_ID)
    archive_description = str(archive_blocker.get('description', ''))
    archive_digest = expected['toolchain_archive']['manifest_sha256']
    if (archive_blocker.get('resolved') is not True
            or f'offline archive manifest SHA-256 {archive_digest}.'
            not in archive_description
            or f'{len(toolchain_manifest["binary_packages"])} exact .deb files'
            not in archive_description):
        raise RelinkError(
            'Main source manifest does not record the verified offline '
            'Ubuntu toolchain archive.')
    return recorded


def attach_to_main_bundle(
        main_source_bundle: Path, final_path: Path, build_path: Path,
        input_evidence_path: Path, smoke_path: Path, rebuilt_path: Path,
        toolchain_archive_path: Path, *,
        profile_path: Path = DEFAULT_PROFILE,
        trusted_source_manifest_path: Path = DEFAULT_SOURCE_MANIFEST,
        document_path: Path = DEFAULT_RELINK_DOCUMENT) -> dict:
    """Attach verified final evidence and resolve only the generated blocker."""
    profile = load_profile(profile_path)
    verify_profile_against_manifest(profile, trusted_source_manifest_path)
    final = verify_final_evidence(
        final_path, build_path, smoke_path, rebuilt_path,
        profile_path=profile_path,
        source_manifest_path=trusted_source_manifest_path,
        input_evidence_path=input_evidence_path)
    main_manifest = _verify_relink_sources_in_main_bundle(
        main_source_bundle, profile)
    blocker = _blocker(main_manifest)
    archive_blocker = _blocker(
        main_manifest, TOOLCHAIN_ARCHIVE_BLOCKER_ID)
    if blocker.get('resolved') is not False:
        raise RelinkError(
            'FFmpeg relink blocker is already resolved; refusing replacement.')
    if archive_blocker.get('resolved') is not False:
        raise RelinkError(
            'FFmpeg toolchain archive blocker is already resolved; refusing '
            'replacement.')
    build = _load_json(build_path, 'FFmpeg relink build evidence')
    source_toolchain_manifest = _verify_attachment_toolchain_archive(
        toolchain_archive_path, profile_path, build)
    main_source_bundle = main_source_bundle.resolve()
    output = main_source_bundle / ATTACHMENT_DIR_NAME
    if output.exists() or output.is_symlink():
        raise RelinkError(
            f'FFmpeg relink attachment already exists: {output}')

    inputs = {
        ATTACHMENT_FILENAMES['final']:
            _regular_file(final_path, 'Final FFmpeg relink evidence'),
        ATTACHMENT_FILENAMES['build']:
            _regular_file(build_path, 'FFmpeg relink build evidence'),
        ATTACHMENT_FILENAMES['inputs']:
            _regular_file(input_evidence_path, 'FFmpeg relink input evidence'),
        ATTACHMENT_FILENAMES['smoke']:
            _regular_file(smoke_path, 'FFmpeg Windows smoke report'),
        ATTACHMENT_FILENAMES['rebuilt']:
            _regular_file(rebuilt_path, 'Rebuilt FFmpeg DLL'),
        ATTACHMENT_FILENAMES['profile']:
            _regular_file(profile_path, 'Trusted FFmpeg relink profile'),
        ATTACHMENT_FILENAMES['documentation']:
            _regular_file(document_path, 'FFmpeg relinking documentation'),
    }
    temporary = Path(tempfile.mkdtemp(
        prefix=f'.{ATTACHMENT_DIR_NAME}.', dir=main_source_bundle))
    published = False
    original_manifest = json.loads(json.dumps(main_manifest))
    try:
        for name, source in inputs.items():
            shutil.copyfile(source, temporary / name)
        shutil.copytree(
            toolchain_archive_path,
            temporary / TOOLCHAIN_ARCHIVE_DIR_NAME,
            symlinks=True)
        # Re-run the full evidence verifier on the retained copies before the
        # attachment becomes visible in the generated source bundle.
        copied_final = verify_final_evidence(
            temporary / ATTACHMENT_FILENAMES['final'],
            temporary / ATTACHMENT_FILENAMES['build'],
            temporary / ATTACHMENT_FILENAMES['smoke'],
            temporary / ATTACHMENT_FILENAMES['rebuilt'],
            profile_path=temporary / ATTACHMENT_FILENAMES['profile'],
            source_manifest_path=main_source_bundle / 'manifest.json',
            input_evidence_path=(
                temporary / ATTACHMENT_FILENAMES['inputs']))
        copied_build = _load_json(
            temporary / ATTACHMENT_FILENAMES['build'],
            'Copied FFmpeg relink build evidence')
        copied_toolchain = _verify_attachment_toolchain_archive(
            temporary / TOOLCHAIN_ARCHIVE_DIR_NAME,
            temporary / ATTACHMENT_FILENAMES['profile'], copied_build)
        if copied_toolchain != source_toolchain_manifest:
            raise RelinkError(
                'Copied Ubuntu toolchain archive manifest changed.')
        attachment_manifest = _render_attachment_manifest(
            temporary, profile, copied_final, copied_toolchain)
        _atomic_json(
            temporary / ATTACHMENT_MANIFEST_NAME, attachment_manifest)
        os.replace(temporary, output)
        published = True

        attachment_digest = sha256_file(
            output / ATTACHMENT_MANIFEST_NAME)
        description = str(blocker['description']).split(
            ' Attached and verified ', 1)[0]
        blocker.update({
            'resolved': True,
            'description': (
                description
                + ' Attached and verified the final Windows replacement '
                f'smoke evidence; nested manifest SHA-256 '
                f'{attachment_digest}. Rebuilt DLL SHA-256 '
                f'{final["rebuilt_binary_sha256"]}.'),
        })
        archive_digest = attachment_manifest[
            'toolchain_archive']['manifest_sha256']
        archive_description = str(archive_blocker['description']).split(
            ' Attached and verified ', 1)[0]
        archive_blocker.update({
            'resolved': True,
            'description': (
                archive_description
                + ' Attached and verified the snapshot-authenticated, '
                'offline-checkable Ubuntu toolchain; offline archive '
                f'manifest SHA-256 {archive_digest}. '
                f'{len(copied_toolchain["binary_packages"])} exact .deb files '
                f'and {len(copied_toolchain["source_packages"])} exact '
                'source packages are retained with per-package copyright '
                'files and signed repository indexes.'),
        })
        _atomic_json(main_source_bundle / 'manifest.json', main_manifest)
        verified = verify_main_attachment(
            main_source_bundle,
            trusted_profile_path=profile_path,
            trusted_document_path=document_path)
        return verified
    except Exception:
        if published:
            shutil.rmtree(output, ignore_errors=True)
            _atomic_json(
                main_source_bundle / 'manifest.json', original_manifest)
        raise
    finally:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Prepare and verify the OpenCV FFmpeg LGPL relink')
    parser.add_argument('--profile', type=Path, default=DEFAULT_PROFILE)
    parser.add_argument(
        '--source-manifest', type=Path, default=DEFAULT_SOURCE_MANIFEST)
    subparsers = parser.add_subparsers(dest='command', required=True)

    prepare_parser = subparsers.add_parser('prepare')
    prepare_parser.add_argument('--source-bundle', type=Path, required=True)
    prepare_parser.add_argument('--workspace', type=Path, required=True)

    extract_parser = subparsers.add_parser('extract-distributed')
    extract_parser.add_argument('--wheel', type=Path, required=True)
    extract_parser.add_argument('--output', type=Path, required=True)

    toolchain_parser = subparsers.add_parser('verify-toolchain')
    toolchain_parser.add_argument('--report', type=Path, required=True)

    record_parser = subparsers.add_parser('record-build')
    record_parser.add_argument('--workspace', type=Path, required=True)
    record_parser.add_argument('--rebuilt', type=Path, required=True)
    record_parser.add_argument('--distributed', type=Path, required=True)
    record_parser.add_argument('--container-image-id', required=True)
    record_parser.add_argument('--toolchain-report', type=Path, required=True)
    record_parser.add_argument('--toolchain-archive', type=Path, required=True)
    record_parser.add_argument('--output', type=Path, required=True)

    finalize_parser = subparsers.add_parser('finalize')
    finalize_parser.add_argument('--build-evidence', type=Path, required=True)
    finalize_parser.add_argument(
        '--input-evidence', type=Path, required=True)
    finalize_parser.add_argument('--smoke-report', type=Path, required=True)
    finalize_parser.add_argument('--output', type=Path, required=True)

    verify_parser = subparsers.add_parser('verify-final')
    verify_parser.add_argument('--final-evidence', type=Path, required=True)
    verify_parser.add_argument('--build-evidence', type=Path, required=True)
    verify_parser.add_argument(
        '--input-evidence', type=Path, required=True)
    verify_parser.add_argument('--smoke-report', type=Path, required=True)
    verify_parser.add_argument('--rebuilt', type=Path, required=True)

    attach_parser = subparsers.add_parser('attach')
    attach_parser.add_argument(
        '--main-source-bundle', type=Path, required=True)
    attach_parser.add_argument(
        '--final-evidence', type=Path, required=True)
    attach_parser.add_argument(
        '--build-evidence', type=Path, required=True)
    attach_parser.add_argument(
        '--input-evidence', type=Path, required=True)
    attach_parser.add_argument(
        '--smoke-report', type=Path, required=True)
    attach_parser.add_argument('--rebuilt', type=Path, required=True)
    attach_parser.add_argument(
        '--toolchain-archive', type=Path, required=True)
    attach_parser.add_argument(
        '--document', type=Path, default=DEFAULT_RELINK_DOCUMENT)

    attachment_parser = subparsers.add_parser('verify-attachment')
    attachment_parser.add_argument(
        '--main-source-bundle', type=Path, required=True)
    attachment_parser.add_argument(
        '--document', type=Path, default=DEFAULT_RELINK_DOCUMENT)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'prepare':
            prepare_workspace(
                args.source_bundle, args.workspace,
                profile_path=args.profile,
                source_manifest_path=args.source_manifest)
            print(f'FFmpeg relink workspace prepared: {args.workspace}')
        elif args.command == 'extract-distributed':
            extract_distributed_binary(args.wheel, args.output, args.profile)
            print(f'Pinned OpenCV FFmpeg DLL extracted: {args.output}')
        elif args.command == 'verify-toolchain':
            report = _regular_file(
                args.report, 'FFmpeg build toolchain report')
            if report.stat().st_size > 64 * 1024:
                raise RelinkError('Toolchain report is unexpectedly large.')
            summary = verify_toolchain_report(
                report.read_text(encoding='utf-8'), load_profile(args.profile))
            print(json.dumps(summary, sort_keys=True))
        elif args.command == 'record-build':
            record_build(
                args.workspace, args.rebuilt, args.distributed, args.output,
                profile_path=args.profile,
                source_manifest_path=args.source_manifest,
                container_image_id=args.container_image_id,
                toolchain_report=args.toolchain_report,
                toolchain_archive=args.toolchain_archive)
            print(f'FFmpeg relink build evidence created: {args.output}')
        elif args.command == 'finalize':
            finalize_evidence(
                args.build_evidence, args.smoke_report, args.output,
                args.profile, args.source_manifest,
                input_evidence_path=args.input_evidence)
            print(f'FFmpeg relink evidence finalized: {args.output}')
        elif args.command == 'verify-final':
            verify_final_evidence(
                args.final_evidence, args.build_evidence,
                args.smoke_report, args.rebuilt,
                profile_path=args.profile,
                source_manifest_path=args.source_manifest,
                input_evidence_path=args.input_evidence)
            print(f'FFmpeg relink evidence verified: {args.final_evidence}')
        elif args.command == 'attach':
            attach_to_main_bundle(
                args.main_source_bundle,
                args.final_evidence, args.build_evidence,
                args.input_evidence, args.smoke_report, args.rebuilt,
                args.toolchain_archive,
                profile_path=args.profile,
                trusted_source_manifest_path=args.source_manifest,
                document_path=args.document)
            print(
                'FFmpeg relink evidence attached and verified: '
                f'{args.main_source_bundle / ATTACHMENT_DIR_NAME}')
        else:
            verify_main_attachment(
                args.main_source_bundle,
                trusted_profile_path=args.profile,
                trusted_document_path=args.document)
            print(
                'FFmpeg relink attachment verified: '
                f'{args.main_source_bundle / ATTACHMENT_DIR_NAME}')
    except RelinkError as exc:
        print(f'FFmpeg relink verification failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
