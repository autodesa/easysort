#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage and package an unsigned Windows x64 MSIX for EasySort.

The script does not accept signing secrets. Sign the resulting package in a
separate trusted Windows release job after its contents have been reviewed.
"""

from __future__ import annotations

import argparse
import binascii
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree
from xml.sax.saxutils import escape

try:
    from tools import audit_windows_binaries
    from tools import audit_local_network_policy
    from tools import build_compliance
    from tools import build_spdx_sbom
    from tools import ffmpeg_relink
    from tools import prepare_pdfium_material_bundle
    from tools import prepare_pydantic_cargo_sources
    from tools import prepare_store_vclibs
    from tools import prepare_third_party_sources
    from tools import prepare_windows_wheelhouse
    from tools import rebuild_pdfium_pinned
    from tools import release_integrity
except ImportError:  # Direct execution from the tools directory.
    import audit_windows_binaries  # type: ignore[no-redef]
    import audit_local_network_policy  # type: ignore[no-redef]
    import build_compliance  # type: ignore[no-redef]
    import build_spdx_sbom  # type: ignore[no-redef]
    import ffmpeg_relink  # type: ignore[no-redef]
    import prepare_pdfium_material_bundle  # type: ignore[no-redef]
    import prepare_pydantic_cargo_sources  # type: ignore[no-redef]
    import prepare_store_vclibs  # type: ignore[no-redef]
    import prepare_third_party_sources  # type: ignore[no-redef]
    import prepare_windows_wheelhouse  # type: ignore[no-redef]
    import rebuild_pdfium_pinned  # type: ignore[no-redef]
    import release_integrity  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE = PROJECT_ROOT / 'packaging' / 'msix' / 'AppxManifest.template.xml'
DEFAULT_TRUSTED_SOURCE_MANIFEST = (
    PROJECT_ROOT / 'release' / 'third_party_sources.json')
DEFAULT_TRUSTED_BINARY_POLICY = (
    PROJECT_ROOT / 'release' / 'windows_binary_source_map.json')
DEFAULT_TRUSTED_CARGO_CONFIG = (
    PROJECT_ROOT / 'release' / 'pydantic_core_cargo_sources.json')
DEFAULT_TRUSTED_PDFIUM_CONFIG = (
    PROJECT_ROOT / 'release' / 'pdfium_deps_sources.json')
DEFAULT_TRUSTED_NETWORK_POLICY = (
    PROJECT_ROOT / 'release' / 'local_only_network_policy.json')
DEFAULT_TRUSTED_RUNTIME_MANIFEST = (
    PROJECT_ROOT / 'release' / 'windows_python_runtime_manifest.json')
DEFAULT_TRUSTED_NUMPY_POLICY = (
    PROJECT_ROOT / 'release' / 'windows_numpy_toolchain.json')
DEFAULT_TRUSTED_STORE_LOCK = PROJECT_ROOT / 'requirements-windows-store.lock'
OFFICIAL_REPOSITORY_URL = 'https://github.com/autodesa/easysort'

STORE_BUILD_PROFILE = 'store-no-heif'
STORE_DEPENDENCY_LOCK = Path('requirements-windows-store.lock')
STORE_WHEELHOUSE_MANIFEST = Path('WINDOWS-STORE-WHEELHOUSE-MANIFEST.json')
STANDARD_DEPENDENCY_LOCK = Path('requirements-windows.lock')
STANDARD_WHEELHOUSE_MANIFEST = Path('WINDOWS-WHEELHOUSE-MANIFEST.json')
PYDANTIC_CARGO_CONFIG = (
    Path('Third-Party Sources') / 'pydantic_core_cargo_sources.json')
PYDANTIC_CARGO_ROOT = (
    Path('Third-Party Sources') / 'pydantic-core-cargo')
PDFIUM_CONFIG = (
    Path('Third-Party Sources') / prepare_pdfium_material_bundle.CONFIG_NAME)
PDFIUM_BINARY_AUDIT = (
    Path('Third-Party Sources')
    / prepare_pdfium_material_bundle.BINARY_AUDIT_NAME)
PDFIUM_ROOT = (
    Path('Third-Party Sources') / prepare_pdfium_material_bundle.ATTACHMENT_DIR)
PDFIUM_REBUILD_PROFILE = (
    Path('Third-Party Sources')
    / rebuild_pdfium_pinned.PACKAGED_PROFILE_NAME)
PDFIUM_REBUILD_ROOT = (
    Path('Third-Party Sources') / rebuild_pdfium_pinned.ARTIFACT_DIR)
FFMPEG_RELINK_BINARY = (
    Path('Third-Party Sources') / ffmpeg_relink.ATTACHMENT_DIR_NAME
    / ffmpeg_relink.ATTACHMENT_FILENAMES['rebuilt'])
FFMPEG_RELINK_MANIFEST = (
    Path('Third-Party Sources') / ffmpeg_relink.ATTACHMENT_DIR_NAME
    / ffmpeg_relink.ATTACHMENT_MANIFEST_NAME)
LOCAL_NETWORK_POLICY = Path('LOCAL-NETWORK-POLICY.json')
LOCAL_NETWORK_AUDIT = Path('LOCAL-NETWORK-AUDIT.json')
SPDX_SBOM = Path(build_spdx_sbom.DEFAULT_OUTPUT_NAME)
PYTHON_RUNTIME_MANIFEST = Path(
    build_compliance.PACKAGED_RUNTIME_MANIFEST_NAME)
PYTHON_RUNTIME_LICENSE = Path('PYTHON-RUNTIME-LICENSE.txt')
NUMPY_TOOLCHAIN_POLICY = Path('windows_numpy_toolchain.json')
STORE_VCLIBS_EVIDENCE = Path(prepare_store_vclibs.EVIDENCE_NAME)
THIRD_PARTY_LICENSE_MANIFEST = Path('Third-Party Licenses') / 'manifest.json'
THIRD_PARTY_NOTICE = Path('THIRD_PARTY_NOTICES.md')
THIRD_PARTY_SOURCE_MANIFEST = build_spdx_sbom.SOURCE_MANIFEST_RELATIVE
REPOSITORY_BOUND_FILES = {
    Path('LICENSE'): PurePosixPath('LICENSE'),
    Path('LICENSE.md'): PurePosixPath('LICENSE.md'),
    Path('SOURCE_CODE.md'): PurePosixPath('SOURCE_CODE.md'),
    Path('STORE_EULA.md'): PurePosixPath('STORE_EULA.md'),
    Path('PRIVACY.md'): PurePosixPath('PRIVACY.md'),
    LOCAL_NETWORK_POLICY:
        PurePosixPath('release/local_only_network_policy.json'),
    PYTHON_RUNTIME_MANIFEST:
        PurePosixPath('release/windows_python_runtime_manifest.json'),
    NUMPY_TOOLCHAIN_POLICY:
        PurePosixPath('release/windows_numpy_toolchain.json'),
    Path('STORE_RELEASE_CHECKLIST.md'):
        PurePosixPath('STORE_RELEASE_CHECKLIST.md'),
    STORE_DEPENDENCY_LOCK: PurePosixPath(STORE_DEPENDENCY_LOCK.as_posix()),
    Path('Third-Party Sources') / 'README.md':
        PurePosixPath('release/README.md'),
    PYDANTIC_CARGO_CONFIG:
        PurePosixPath('release/pydantic_core_cargo_sources.json'),
    Path('USER_GUIDE.md'): PurePosixPath('USER_GUIDE.md'),
    Path('USER_GUIDE.ja.md'): PurePosixPath('USER_GUIDE.ja.md'),
    Path('USER_GUIDE.zh-CN.md'): PurePosixPath('USER_GUIDE.zh-CN.md'),
}

REQUIRED_APPLICATION_PATHS = (
    Path('EasySort.exe'),
    Path('EasySortWorker.exe'),
)
REQUIRED_COMPLIANCE_PATHS = (
    Path('LICENSE'),
    Path('LICENSE.md'),
    Path('SOURCE_CODE.md'),
    Path('STORE_EULA.md'),
    Path('PRIVACY.md'),
    LOCAL_NETWORK_POLICY,
    LOCAL_NETWORK_AUDIT,
    PYTHON_RUNTIME_MANIFEST,
    PYTHON_RUNTIME_LICENSE,
    NUMPY_TOOLCHAIN_POLICY,
    STORE_VCLIBS_EVIDENCE,
    STORE_DEPENDENCY_LOCK,
    STORE_WHEELHOUSE_MANIFEST,
    Path('STORE_RELEASE_CHECKLIST.md'),
    Path('BUILD-INFO.txt'),
    Path('WINDOWS-BINARY-INVENTORY.json'),
    SPDX_SBOM,
    Path('EasySort-Source.zip'),
    THIRD_PARTY_NOTICE,
    THIRD_PARTY_LICENSE_MANIFEST,
    THIRD_PARTY_SOURCE_MANIFEST,
    Path('Third-Party Sources') / 'README.md',
    PYDANTIC_CARGO_CONFIG,
    PYDANTIC_CARGO_ROOT / 'manifest.json',
    PYDANTIC_CARGO_ROOT / 'THIRD_PARTY_NOTICES.md',
    Path('USER_GUIDE.md'),
    Path('USER_GUIDE.ja.md'),
    Path('USER_GUIDE.zh-CN.md'),
)
THIRD_PARTY_SOURCE_ARCHIVES = Path('Third-Party Sources') / 'archives'
AUTOMATIC_SOURCE_BLOCKERS = frozenset({
    'final-windows-lock-not-cross-checked',
    'final-pyinstaller-binary-inventory-not-cross-checked',
    'cpython-windows-runtime-artifact-not-pinned',
    ffmpeg_relink.RELINK_BLOCKER_ID,
    ffmpeg_relink.TOOLCHAIN_ARCHIVE_BLOCKER_ID,
    'pydantic-cargo-vendor-bundle-not-attached',
    'numpy-toolchain-runtime-review-incomplete',
    prepare_pdfium_material_bundle.ATTACHMENT_BLOCKER_ID,
    rebuild_pdfium_pinned.REBUILD_BLOCKER_ID,
    rebuild_pdfium_pinned.LEGACY_TECHNICAL_BLOCKER_ID,
    'all-compiled-python-dependencies-not-source-audited',
})
PE_SUFFIXES = frozenset({'.dll', '.exe', '.ocx', '.pyd'})

ASSET_SIZES = {
    'StoreLogo.png': (50, 50),
    'Square44x44Logo.png': (44, 44),
    'Square150x150Logo.png': (150, 150),
    'Wide310x150Logo.png': (310, 150),
    'Square310x310Logo.png': (310, 310),
}
PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'


class MsixBuildError(RuntimeError):
    """The requested package would be invalid or incomplete."""


def is_link_or_junction(path: Path) -> bool:
    """Reject filesystem indirection that could copy files from outside."""
    return path.is_symlink() or (
        hasattr(path, 'is_junction') and path.is_junction())


def validate_identity_name(value: str) -> str:
    if not re.fullmatch(r'[A-Za-z0-9.-]{3,50}', value):
        raise MsixBuildError(
            'Package identity name must contain 3-50 ASCII letters, digits, '
            'periods, or hyphens and must exactly match Partner Center.')
    return value


def validate_version(value: str) -> str:
    parts = value.split('.')
    if len(parts) != 4 or any(not part.isdecimal() for part in parts):
        raise MsixBuildError('MSIX version must contain four numeric fields.')
    numbers = [int(part) for part in parts]
    if any(number < 0 or number > 65535 for number in numbers):
        raise MsixBuildError('Each MSIX version field must be between 0 and 65535.')
    if numbers == [0, 0, 0, 0]:
        raise MsixBuildError('MSIX version 0.0.0.0 is not a release version.')
    if numbers[3] != 0:
        raise MsixBuildError(
            'The fourth MSIX version field must be 0 for Microsoft Store '
            'submission.')
    return '.'.join(str(number) for number in numbers)


def validate_publisher(value: str) -> str:
    if not value.strip() or '=' not in value:
        raise MsixBuildError(
            'Publisher must be the exact certificate/Partner Center subject, '
            'for example CN=Example.')
    if any(character in value for character in ('\r', '\n', '\x00')):
        raise MsixBuildError('Publisher contains a forbidden control character.')
    return value.strip()


def _png_chunk(kind: bytes, payload: bytes) -> bytes:
    checksum = binascii.crc32(kind + payload) & 0xFFFFFFFF
    return (
        struct.pack('>I', len(payload)) + kind + payload
        + struct.pack('>I', checksum)
    )


def write_placeholder_png(path: Path, width: int, height: int) -> None:
    """Write a deterministic solid RGBA PNG without third-party packages."""
    if width <= 0 or height <= 0:
        raise MsixBuildError('PNG dimensions must be positive.')
    # A conspicuous development-only blue prevents an accidental claim that
    # these generated assets are final Store branding.
    pixel = bytes((0x1F, 0x6F, 0xB2, 0xFF))
    rows = b''.join(b'\x00' + pixel * width for _ in range(height))
    header = struct.pack('>IIBBBBB', width, height, 8, 6, 0, 0, 0)
    data = (
        PNG_SIGNATURE
        + _png_chunk(b'IHDR', header)
        + _png_chunk(b'IDAT', zlib.compress(rows, level=9))
        + _png_chunk(b'IEND', b'')
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def png_dimensions(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    if (
            len(data) < 24
            or not data.startswith(PNG_SIGNATURE)
            or data[12:16] != b'IHDR'):
        raise MsixBuildError(
            f'Asset is not a valid PNG with an IHDR header: {path}')
    return struct.unpack('>II', data[16:24])


def copy_or_generate_assets(
        target: Path, assets_dir: Path | None, *,
        allow_placeholders: bool) -> None:
    target.mkdir(parents=True, exist_ok=True)
    if assets_dir is None:
        if not allow_placeholders:
            raise MsixBuildError(
                'Store assets are required. Pass --assets-dir, or use '
                '--allow-placeholder-assets only for a development package.')
        for name, dimensions in ASSET_SIZES.items():
            write_placeholder_png(target / name, *dimensions)
        return

    assets_dir = assets_dir.resolve()
    if not assets_dir.is_dir() or is_link_or_junction(assets_dir):
        raise MsixBuildError(
            f'Assets directory is missing or unsafe: {assets_dir}')
    for name, expected in ASSET_SIZES.items():
        source = assets_dir / name
        if not source.is_file() or is_link_or_junction(source):
            raise MsixBuildError(
                f'Required Store asset is missing or unsafe: {source}')
        dimensions = png_dimensions(source)
        if dimensions != expected:
            raise MsixBuildError(
                f'{name} must be {expected[0]}x{expected[1]} pixels; '
                f'found {dimensions[0]}x{dimensions[1]}.')
        shutil.copyfile(source, target / name)


def render_manifest(
        template: Path, *, identity_name: str, publisher: str, version: str,
        display_name: str, publisher_display_name: str,
        description: str) -> str:
    values = {
        'IDENTITY_NAME': validate_identity_name(identity_name),
        'PUBLISHER': validate_publisher(publisher),
        'VERSION': validate_version(version),
        'DISPLAY_NAME': display_name.strip(),
        'PUBLISHER_DISPLAY_NAME': publisher_display_name.strip(),
        'DESCRIPTION': description.strip(),
    }
    for key in ('DISPLAY_NAME', 'PUBLISHER_DISPLAY_NAME', 'DESCRIPTION'):
        if not values[key]:
            raise MsixBuildError(f'{key.lower()} must not be empty.')
        if any(character in values[key] for character in ('\r', '\n', '\x00')):
            raise MsixBuildError(
                f'{key.lower()} contains a forbidden control character.')
    try:
        rendered = template.read_text(encoding='utf-8')
    except OSError as exc:
        raise MsixBuildError(
            f'Cannot read the manifest template: {template}') from exc
    for key, value in values.items():
        rendered = rendered.replace(
            f'@@{key}@@', escape(value, {'"': '&quot;'}))
    remaining = sorted(set(re.findall(r'@@[A-Z_]+@@', rendered)))
    if remaining:
        raise MsixBuildError(
            'Manifest template contains unresolved values: '
            + ', '.join(remaining))
    try:
        ElementTree.fromstring(rendered)
    except ElementTree.ParseError as exc:
        raise MsixBuildError(
            'Rendered AppxManifest.xml is invalid XML.') from exc
    return rendered


def _build_info_field(lines: list[str], name: str) -> str:
    values: list[str] = []
    pattern = re.compile(
        rf'\s*{re.escape(name)}:\s*(.*?)\s*$', flags=re.IGNORECASE)
    for line in lines:
        match = pattern.fullmatch(line)
        if match:
            values.append(match.group(1))
    if len(values) != 1:
        raise MsixBuildError(
            f'BUILD-INFO.txt must contain exactly one {name} field.')
    return values[0]


def verify_build_info(
        input_dir: Path, *, require_automated_release: bool = True) -> None:
    """Require explicit, unambiguous automation and authorization states."""
    path = input_dir / 'BUILD-INFO.txt'
    try:
        lines = path.read_text(encoding='utf-8-sig').splitlines()
    except (OSError, UnicodeError) as exc:
        raise MsixBuildError('BUILD-INFO.txt cannot be read.') from exc
    release_ready = _build_info_field(
        lines, 'Public-Release-Ready').split(maxsplit=1)[0].casefold()
    if release_ready != 'false':
        raise MsixBuildError(
            'BUILD-INFO.txt must keep Public-Release-Ready: false; public '
            'submission authorization is an external manual gate.')
    automated = _build_info_field(
        lines, 'Automated-Release-Content-Verified').split(
            maxsplit=1)[0].casefold()
    expected_automated = 'true' if require_automated_release else 'false'
    if automated != expected_automated:
        label = 'strict release input' if require_automated_release else (
            'development candidate')
        raise MsixBuildError(
            f'A {label} must be explicitly marked '
            'Automated-Release-Content-Verified: '
            f'{expected_automated}.')
    expected = {
        'Build-Profile': STORE_BUILD_PROFILE,
        'Dependency-Lock': STORE_DEPENDENCY_LOCK.as_posix(),
        'Dependency-Wheelhouse-Manifest':
            STORE_WHEELHOUSE_MANIFEST.as_posix(),
        'Local-Network-Policy': LOCAL_NETWORK_POLICY.as_posix(),
        'Local-Network-Audit': LOCAL_NETWORK_AUDIT.as_posix(),
        'Python-Runtime-Manifest': PYTHON_RUNTIME_MANIFEST.as_posix(),
        'Python-Runtime-License': PYTHON_RUNTIME_LICENSE.as_posix(),
        'NumPy-Toolchain-Policy': NUMPY_TOOLCHAIN_POLICY.as_posix(),
        'Store-VCLibs-Evidence': STORE_VCLIBS_EVIDENCE.as_posix(),
        'Third-Party-License-Manifest':
            THIRD_PARTY_LICENSE_MANIFEST.as_posix(),
        'Third-Party-Notices': THIRD_PARTY_NOTICE.as_posix(),
    }
    for name, value in expected.items():
        if _build_info_field(lines, name) != value:
            raise MsixBuildError(
                f'BUILD-INFO.txt {name} must be exactly {value}.')
    lock_path = input_dir / STORE_DEPENDENCY_LOCK
    try:
        lock_digest = sha256_file(lock_path)
    except OSError as exc:
        raise MsixBuildError(
            f'Store dependency lock cannot be read: {lock_path}') from exc
    if _build_info_field(
            lines, 'Dependency-Lock-SHA256').casefold() != lock_digest:
        raise MsixBuildError(
            'BUILD-INFO.txt dependency lock hash does not match the packaged '
            'Store lock.')
    for field, relative in (
            ('Third-Party-License-Manifest', THIRD_PARTY_LICENSE_MANIFEST),
            ('Third-Party-Notices', THIRD_PARTY_NOTICE)):
        digest = sha256_file(input_dir / relative)
        if _build_info_field(
                lines, f'{field}-SHA256').casefold() != digest:
            raise MsixBuildError(
                f'BUILD-INFO.txt {field} hash does not match the package.')


def verify_store_dependency_evidence(input_dir: Path) -> None:
    """Bind Store MSIX inputs to the reviewed reduced lock and manifest."""
    forbidden = (
        STANDARD_DEPENDENCY_LOCK,
        STANDARD_WHEELHOUSE_MANIFEST,
    )
    present = [
        path.as_posix() for path in forbidden if (input_dir / path).exists()]
    if present:
        raise MsixBuildError(
            'Store package contains standard-profile dependency evidence: '
            + ', '.join(present))
    lock_path = input_dir / STORE_DEPENDENCY_LOCK
    manifest_path = input_dir / STORE_WHEELHOUSE_MANIFEST
    try:
        if sha256_file(lock_path) != sha256_file(DEFAULT_TRUSTED_STORE_LOCK):
            raise MsixBuildError(
                'Packaged Store dependency lock does not match the reviewed '
                'repository lock.')
        wheels = prepare_windows_wheelhouse.parse_lock(lock_path)
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    except prepare_windows_wheelhouse.WheelhouseError as exc:
        raise MsixBuildError(
            f'Packaged Store dependency lock is invalid: {exc}') from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MsixBuildError(
            'Packaged Store wheelhouse manifest is invalid.') from exc
    expected = prepare_windows_wheelhouse.render_manifest(
        wheels, sha256_file(lock_path))
    if manifest != expected:
        raise MsixBuildError(
            'Packaged Store wheelhouse manifest does not match the Store lock.')
    if any(wheel.name == 'pillow-heif' for wheel in wheels):
        raise MsixBuildError(
            'Packaged Store dependency evidence contains pillow-heif.')


def verify_repository_release_binding(
        input_dir: Path, project_root: Path = PROJECT_ROOT, *,
        development_candidate: bool = False) -> dict:
    """Bind docs, source ZIP, Store lock, and wheel evidence to Source-Commit."""
    try:
        return release_integrity.verify_release_binding(
            input_dir, project_root,
            repository_files=REPOSITORY_BOUND_FILES,
            lock_relative=STORE_DEPENDENCY_LOCK,
            wheelhouse_manifest_relative=STORE_WHEELHOUSE_MANIFEST,
            expected_repository_url=(
                None if development_candidate else OFFICIAL_REPOSITORY_URL),
            require_source_locations=not development_candidate)
    except release_integrity.ReleaseIntegrityError as exc:
        raise MsixBuildError(
            f'Repository release binding is invalid: {exc}') from exc


def verify_local_network_evidence(
        input_dir: Path,
        trusted_policy: Path = DEFAULT_TRUSTED_NETWORK_POLICY) -> dict:
    """Recreate the scoped local-only audit from packaged release inputs."""
    packaged_policy = input_dir / LOCAL_NETWORK_POLICY
    evidence = input_dir / LOCAL_NETWORK_AUDIT
    source_archive = input_dir / 'EasySort-Source.zip'
    lock = input_dir / STORE_DEPENDENCY_LOCK
    try:
        if sha256_file(packaged_policy) != sha256_file(trusted_policy):
            raise MsixBuildError(
                'Packaged local-network policy does not match the reviewed '
                'repository policy.')
        lines = (input_dir / 'BUILD-INFO.txt').read_text(
            encoding='utf-8-sig').splitlines()
        source_commit = _build_info_field(lines, 'Source-Commit')
        return audit_local_network_policy.verify_evidence(
            evidence,
            policy_path=packaged_policy,
            lock_path=lock,
            source_commit=source_commit,
            source_archive=source_archive)
    except audit_local_network_policy.LocalNetworkAuditError as exc:
        raise MsixBuildError(
            f'Local-only first-party network evidence is invalid: {exc}') from exc
    except (OSError, UnicodeError) as exc:
        raise MsixBuildError(
            'Local-only first-party network evidence cannot be read.') from exc


def verify_python_runtime_evidence(
        input_dir: Path,
        trusted_manifest: Path = DEFAULT_TRUSTED_RUNTIME_MANIFEST) -> dict:
    """Bind the runtime notice and PE inventory to one python.org ZIP."""
    packaged_manifest = input_dir / PYTHON_RUNTIME_MANIFEST
    packaged_license = input_dir / PYTHON_RUNTIME_LICENSE
    inventory_path = input_dir / 'WINDOWS-BINARY-INVENTORY.json'
    try:
        if sha256_file(packaged_manifest) != sha256_file(trusted_manifest):
            raise MsixBuildError(
                'Packaged Python runtime manifest does not match the reviewed '
                'repository manifest.')
        manifest = json.loads(packaged_manifest.read_text(encoding='utf-8'))
        inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MsixBuildError(
            'Packaged Python runtime evidence cannot be read.') from exc
    target = manifest.get('target') if isinstance(manifest, dict) else None
    artifact = manifest.get('artifact') if isinstance(manifest, dict) else None
    artifact_license = (
        manifest.get('artifact_license') if isinstance(manifest, dict) else None)
    components = (
        manifest.get('bundled_components') if isinstance(manifest, dict) else None)
    files = manifest.get('files') if isinstance(manifest, dict) else None
    if (manifest.get('schema_version') != 1
            or target != {
                'python': '3.14.10',
                'architecture': 'win_amd64',
                'gil': 'enabled',
            }
            or not isinstance(artifact, dict)
            or not isinstance(artifact_license, dict)
            or not isinstance(components, dict)
            or not isinstance(files, list) or len(files) != 37):
        raise MsixBuildError(
            'Packaged Python runtime manifest is incomplete or has the wrong '
            'target.')
    expected_artifact = {
        name: artifact.get(name)
        for name in ('filename', 'size', 'sha256', 'source_url')
    }
    if (not isinstance(expected_artifact['filename'], str)
            or Path(expected_artifact['filename']).name
            != expected_artifact['filename']
            or not isinstance(expected_artifact['size'], int)
            or isinstance(expected_artifact['size'], bool)
            or expected_artifact['size'] <= 0
            or not re.fullmatch(
                r'[0-9a-f]{64}', str(expected_artifact['sha256']))
            or not isinstance(expected_artifact['source_url'], str)
            or not expected_artifact['source_url'].startswith(
                'https://www.python.org/')):
        raise MsixBuildError('Packaged Python runtime artifact is invalid.')
    if (artifact_license.get('path') != 'LICENSE.txt'
            or not isinstance(artifact_license.get('size'), int)
            or isinstance(artifact_license['size'], bool)
            or artifact_license['size'] <= 0
            or not re.fullmatch(
                r'[0-9a-f]{64}', str(artifact_license.get('sha256', '')))
            or packaged_license.stat().st_size != artifact_license['size']
            or sha256_file(packaged_license) != artifact_license['sha256']):
        raise MsixBuildError(
            'Packaged Python runtime license does not match the reviewed '
            'python.org runtime.')
    expected_files: list[dict] = []
    seen: set[str] = set()
    for item in files:
        relative = item.get('path') if isinstance(item, dict) else None
        digest = item.get('sha256') if isinstance(item, dict) else None
        size = item.get('size') if isinstance(item, dict) else None
        relative_path = (
            PurePosixPath(relative) if isinstance(relative, str) else None)
        if (relative_path is None
                or relative.casefold() in seen
                or relative_path.is_absolute()
                or any(part in ('', '.', '..') for part in relative_path.parts)
                or relative_path.parent.as_posix() not in ('.', 'DLLs')
                or not re.fullmatch(r'[0-9a-f]{64}', str(digest))
                or not isinstance(size, int) or isinstance(size, bool)
                or size <= 0):
            raise MsixBuildError(
                'Packaged Python runtime manifest contains an invalid PE entry.')
        seen.add(relative.casefold())
        expected_files.append({
            'path': relative,
            'sha256': digest,
            'size': size,
        })
    provenance = (
        inventory.get('python_runtime_provenance')
        if isinstance(inventory, dict) else None)
    expected_provenance = {
        'verified': True,
        'manifest': trusted_manifest.name,
        'manifest_sha256': sha256_file(packaged_manifest),
        'target': target,
        'artifact': expected_artifact,
        'artifact_license': artifact_license,
        'bundled_components': components,
        'files': expected_files,
    }
    if provenance != expected_provenance:
        raise MsixBuildError(
            'Windows binary inventory is not bound to the packaged Python '
            'runtime manifest and license.')
    return expected_provenance


def verify_store_vclibs_evidence(input_dir: Path) -> dict:
    """Reproduce the NumPy import transform from packaged policy/evidence."""
    policy = input_dir / NUMPY_TOOLCHAIN_POLICY
    evidence = input_dir / STORE_VCLIBS_EVIDENCE
    try:
        if sha256_file(policy) != sha256_file(DEFAULT_TRUSTED_NUMPY_POLICY):
            raise MsixBuildError(
                'Packaged NumPy toolchain policy does not match the reviewed '
                'repository policy.')
        return prepare_store_vclibs.verify_bundle(
            input_dir, evidence, policy)
    except prepare_store_vclibs.VCLibsError as exc:
        raise MsixBuildError(
            f'Packaged Store VCLibs transform is invalid: {exc}') from exc


def verify_compliance_evidence(input_dir: Path) -> dict:
    """Reproduce the exact Store license tree and notice from its manifest."""
    try:
        return build_compliance.verify_compliance_bundle(
            input_dir,
            input_dir / STORE_DEPENDENCY_LOCK,
            input_dir / PYTHON_RUNTIME_MANIFEST)
    except build_compliance.ComplianceError as exc:
        raise MsixBuildError(
            f'Packaged third-party compliance evidence is invalid: {exc}') \
            from exc


def verify_input_tree(
        input_dir: Path, additional_required: tuple[Path, ...], *,
        trusted_source_manifest: Path | None = None,
        trusted_binary_policy: Path | None = None,
        trusted_project_root: Path = PROJECT_ROOT,
        development_candidate: bool = False) -> None:
    if not input_dir.is_dir() or is_link_or_junction(input_dir):
        raise MsixBuildError(
            f'Application directory is missing or unsafe: {input_dir}')
    for path in input_dir.rglob('*'):
        if is_link_or_junction(path):
            raise MsixBuildError(
                f'Application package must not contain symlinks: {path}')
    for relative in (
            *REQUIRED_APPLICATION_PATHS,
            *REQUIRED_COMPLIANCE_PATHS,
            *additional_required):
        path = input_dir / relative
        if not path.is_file() or is_link_or_junction(path):
            raise MsixBuildError(
                f'Required package file is missing: {relative}')
    verify_store_dependency_evidence(input_dir)
    verify_build_info(
        input_dir, require_automated_release=not development_candidate)
    verify_repository_release_binding(
        input_dir, trusted_project_root,
        development_candidate=development_candidate)
    verify_local_network_evidence(input_dir)
    verify_python_runtime_evidence(input_dir)
    verify_store_vclibs_evidence(input_dir)
    verify_compliance_evidence(input_dir)
    verify_binary_inventory(
        input_dir,
        trusted_binary_policy or DEFAULT_TRUSTED_BINARY_POLICY)
    verify_third_party_sources(
        input_dir,
        trusted_source_manifest or DEFAULT_TRUSTED_SOURCE_MANIFEST,
        allow_release_blockers=development_candidate)
    verify_spdx_sbom(
        input_dir,
        trusted_source_manifest or DEFAULT_TRUSTED_SOURCE_MANIFEST,
        trusted_project_root)


def verify_spdx_sbom(
        input_dir: Path, trusted_source_manifest: Path,
        trusted_project_root: Path = PROJECT_ROOT) -> int:
    """Reproduce the packaged SPDX document from all trusted release inputs."""
    try:
        return build_spdx_sbom.prepare(
            input_dir,
            input_dir / SPDX_SBOM,
            trusted_project_root,
            trusted_source_manifest,
            verify_only=True)
    except build_spdx_sbom.SbomError as exc:
        raise MsixBuildError(f'Packaged SPDX SBOM is invalid: {exc}') from exc


def _looks_like_pe(path: Path) -> bool:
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
        raise MsixBuildError(f'Cannot inspect packaged binary: {path}') from exc


def verify_binary_inventory(input_dir: Path, trusted_policy_path: Path) -> None:
    """Recheck the hash-complete PE inventory before MSIX staging."""
    vclibs_evidence = verify_store_vclibs_evidence(input_dir)
    vclibs_by_path = {
        item['path'].casefold(): item
        for item in vclibs_evidence['patched_files']
    }
    observed_vclibs_paths: set[str] = set()
    vclibs_evidence_sha256 = sha256_file(input_dir / STORE_VCLIBS_EVIDENCE)
    inventory_path = input_dir / 'WINDOWS-BINARY-INVENTORY.json'
    try:
        inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MsixBuildError('Windows binary inventory is invalid.') from exc
    if (not isinstance(inventory, dict)
            or inventory.get('schema_version') != 1
            or inventory.get('complete') is not True
            or inventory.get('errors') != []):
        raise MsixBuildError(
            'Windows binary inventory is incomplete or untrusted.')
    try:
        policy = json.loads(trusted_policy_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MsixBuildError('Trusted Windows binary policy is invalid.') from exc
    if (not isinstance(policy, dict) or policy.get('schema_version') != 1
            or inventory.get('policy_sha256') != sha256_file(trusted_policy_path)):
        raise MsixBuildError(
            'Windows binary inventory does not match the trusted policy.')
    if inventory.get('target') != policy.get('target'):
        raise MsixBuildError(
            'Windows binary inventory target does not match the trusted policy.')
    lock_path = input_dir / STORE_DEPENDENCY_LOCK
    wheelhouse_manifest_path = input_dir / STORE_WHEELHOUSE_MANIFEST
    try:
        wheelhouse_manifest = json.loads(
            wheelhouse_manifest_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MsixBuildError(
            'Store wheelhouse manifest cannot support the binary audit.') from exc
    expected_lock_binding = {
        'filename': STORE_DEPENDENCY_LOCK.name,
        'sha256': sha256_file(lock_path),
    }
    expected_wheelhouse_binding = {
        'filename': prepare_windows_wheelhouse.MANIFEST_NAME,
        'sha256': sha256_file(wheelhouse_manifest_path),
        'target': wheelhouse_manifest.get('target'),
        'wheel_count': len(wheelhouse_manifest.get('wheels', [])),
    }
    if inventory.get('dependency_lock') != expected_lock_binding:
        raise MsixBuildError(
            'Windows binary inventory is not bound to the packaged Store lock.')
    if inventory.get('wheelhouse_manifest') != expected_wheelhouse_binding:
        raise MsixBuildError(
            'Windows binary inventory is not bound to the packaged Store '
            'wheelhouse manifest.')
    wheel_records = wheelhouse_manifest.get('wheels')
    if not isinstance(wheel_records, list):
        raise MsixBuildError(
            'Store wheelhouse manifest has no reviewed wheel records.')
    wheels_by_filename: dict[str, dict] = {}
    for record in wheel_records:
        filename = record.get('filename') if isinstance(record, dict) else None
        if (not isinstance(filename, str) or Path(filename).name != filename
                or filename.casefold() in wheels_by_filename):
            raise MsixBuildError(
                'Store wheelhouse manifest has an invalid wheel filename.')
        wheels_by_filename[filename.casefold()] = record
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
            or not pdfium_build_tools
            or relink_evidence.get('id') != ffmpeg_relink.ATTACHMENT_ID
            or relink_evidence.get('profile_id')
            != 'opencv-ffmpeg-x64-relink'
            or relink_evidence.get('path')
            != FFMPEG_RELINK_BINARY.as_posix()
            or pdfium_evidence.get('id')
            != pdfium_evidence.get('profile_id')
            or pdfium_evidence.get('runtime_path')
            != audit_windows_binaries.PDFIUM_RUNTIME_PATH.as_posix()
            or pdfium_evidence.get('attachment_path')
            != audit_windows_binaries.PDFIUM_ATTACHMENT_PATH.as_posix()
            or not isinstance(pdfium_evidence.get('source_ids'), list)
            or not pdfium_evidence['source_ids']):
        raise MsixBuildError('Trusted Windows binary policy is incomplete.')
    try:
        source_manifest = json.loads(
            (input_dir / THIRD_PARTY_SOURCE_MANIFEST).read_text(
                encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MsixBuildError(
            'Third-party source manifest cannot support the binary audit.') from exc
    source_entries = (
        source_manifest.get('sources')
        if isinstance(source_manifest, dict) else None)
    if not isinstance(source_entries, list):
        raise MsixBuildError(
            'Third-party source manifest cannot support the binary audit.')
    available_source_ids = {
        item.get('id') for item in source_entries if isinstance(item, dict)
    }
    supplemental_entries = source_manifest.get('supplemental_source_sets', [])
    if not isinstance(supplemental_entries, list):
        raise MsixBuildError(
            'Third-party source manifest has invalid supplemental sources.')
    available_source_ids.update(
        item.get('id') for item in supplemental_entries
        if isinstance(item, dict) and isinstance(item.get('id'), str))
    git_entries = source_manifest.get('git_sources', [])
    if not isinstance(git_entries, list):
        raise MsixBuildError(
            'Third-party source manifest has invalid Git sources.')
    available_source_ids.update(
        item.get('id') for item in git_entries
        if isinstance(item, dict) and isinstance(item.get('id'), str))
    try:
        pdfium_origins = (
            audit_windows_binaries.verified_pdfium_rebuild_origins(
                input_dir, policy, available_source_ids))
    except audit_windows_binaries.BinaryAuditError as exc:
        raise MsixBuildError(
            f'PDFium rebuild cannot support the binary inventory: {exc}') \
            from exc
    try:
        pdfium_build_tool_origins = (
            audit_windows_binaries.verified_pdfium_build_tool_origins(
                input_dir, policy, available_source_ids))
    except audit_windows_binaries.BinaryAuditError as exc:
        raise MsixBuildError(str(exc)) from exc
    pdfium_build_tools_by_path = {
        item['path']: item for item in pdfium_build_tools
    }
    runtime_by_id = {
        item.get('id'): item for item in runtime_rules if isinstance(item, dict)
    }
    entries = inventory.get('binaries')
    if not isinstance(entries, list) or not entries:
        raise MsixBuildError('Windows binary inventory contains no binaries.')
    runtime_provenance = inventory.get('python_runtime_provenance')
    runtime_entries_present = any(
        isinstance(item, dict)
        and isinstance(item.get('origin'), dict)
        and item['origin'].get('type') == 'python-runtime'
        for item in entries)
    if runtime_entries_present:
        artifact = (
            runtime_provenance.get('artifact')
            if isinstance(runtime_provenance, dict) else None)
        if (not isinstance(runtime_provenance, dict)
                or runtime_provenance.get('verified') is not True
                or runtime_provenance.get('target') != policy.get('target')
                or not isinstance(artifact, dict)
                or not re.fullmatch(
                    r'[0-9a-f]{64}', str(artifact.get('sha256', '')))
                or not re.fullmatch(
                    r'[0-9a-f]{64}',
                    str(runtime_provenance.get('manifest_sha256', '')))):
            raise MsixBuildError(
                'Windows binary inventory has no trusted CPython runtime '
                'artifact provenance.')

    declared: dict[str, dict] = {}
    verified_relink: dict | None = None
    observed_pdfium_paths: set[str] = set()
    observed_pdfium_build_tool_paths: set[str] = set()
    for entry in entries:
        relative_text = entry.get('path') if isinstance(entry, dict) else None
        digest = entry.get('sha256') if isinstance(entry, dict) else None
        if not isinstance(relative_text, str):
            raise MsixBuildError('Windows binary inventory path is invalid.')
        relative = PurePosixPath(relative_text)
        if (relative.is_absolute()
                or any(part in ('', '.', '..') for part in relative.parts)):
            raise MsixBuildError(
                f'Windows binary inventory path is unsafe: {relative_text}')
        if relative.as_posix() in declared:
            raise MsixBuildError(
                f'Windows binary inventory path is duplicated: {relative_text}')
        if (not isinstance(digest, str)
                or not re.fullmatch(r'[0-9a-f]{64}', digest)):
            raise MsixBuildError(
                f'Windows binary inventory hash is invalid: {relative_text}')
        origin = entry.get('origin')
        if not isinstance(origin, dict) or not origin.get('type'):
            raise MsixBuildError(
                f'Windows binary inventory origin is missing: {relative_text}')
        origin_type = origin['type']
        if origin_type == 'pyinstaller-application':
            expected = applications.get(relative.as_posix())
        elif origin_type == 'distribution':
            expected = distributions.get(origin.get('name'))
            if (isinstance(expected, dict)
                    and origin.get('version') != expected.get('version')):
                expected = None
            wheel_filename = origin.get('wheel_filename')
            wheel_record = (
                wheels_by_filename.get(wheel_filename.casefold())
                if isinstance(wheel_filename, str) else None)
            wheel_members = origin.get('wheel_members')
            if (not isinstance(wheel_record, dict)
                    or wheel_record.get('name') != origin.get('name')
                    or wheel_record.get('version') != origin.get('version')
                    or wheel_record.get('sha256') != origin.get('wheel_sha256')
                    or not isinstance(wheel_members, list) or not wheel_members
                    or any(not isinstance(member, str) or not member
                           for member in wheel_members)):
                expected = None
            transform = origin.get('store_transform')
            transformed = vclibs_by_path.get(relative.as_posix().casefold())
            if transformed is not None:
                expected_transform = {
                    'type': vclibs_evidence['transform'],
                    'evidence': STORE_VCLIBS_EVIDENCE.name,
                    'evidence_sha256': vclibs_evidence_sha256,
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
                source_wheel = vclibs_evidence['source_wheel']
                if (transform != expected_transform
                        or digest != transformed['after_sha256']
                        or origin.get('wheel_filename')
                        != source_wheel['wheel_filename']
                        or origin.get('wheel_sha256')
                        != source_wheel['wheel_sha256']):
                    expected = None
                observed_vclibs_paths.add(relative.as_posix().casefold())
            elif transform is not None:
                expected = None
        elif origin_type == 'python-runtime':
            expected = runtime_by_id.get(origin.get('name'))
            if (not isinstance(runtime_provenance, dict)
                    or not isinstance(runtime_provenance.get('artifact'), dict)
                    or origin.get('runtime_artifact_sha256')
                    != runtime_provenance['artifact'].get('sha256')
                    or origin.get('runtime_manifest_sha256')
                    != runtime_provenance.get('manifest_sha256')):
                expected = None
        elif origin_type == 'verified-relink-evidence':
            expected = (
                relink_evidence
                if relative.as_posix() == FFMPEG_RELINK_BINARY.as_posix()
                else None)
            if verified_relink is None:
                verified_relink = verify_ffmpeg_relink_sources(input_dir)
            rebuilt_records = [
                item for item in verified_relink.get('files', [])
                if isinstance(item, dict) and item.get('role') == 'rebuilt'
            ]
            rebuilt = rebuilt_records[0] if len(rebuilt_records) == 1 else {}
            if (not isinstance(expected, dict)
                    or origin.get('name') != expected.get('id')
                    or origin.get('profile_id') != expected.get('profile_id')
                    or origin.get('attachment_manifest')
                    != FFMPEG_RELINK_MANIFEST.as_posix()
                    or origin.get('attachment_manifest_sha256')
                    != sha256_file(input_dir / FFMPEG_RELINK_MANIFEST)
                    or verified_relink.get('id') != expected.get('id')
                    or verified_relink.get('profile_id')
                    != expected.get('profile_id')
                    or verified_relink.get('source_ids')
                    != expected.get('source_ids')
                    or rebuilt.get('path')
                    != ffmpeg_relink.ATTACHMENT_FILENAMES['rebuilt']
                    or rebuilt.get('sha256') != digest
                    or rebuilt.get('size') != entry.get('size')):
                expected = None
        elif origin_type == 'verified-pdfium-rebuild-evidence':
            folded_relative = relative.as_posix().casefold()
            verified_origin = pdfium_origins.get(folded_relative)
            expected = pdfium_evidence
            binary_path = input_dir.joinpath(*relative.parts)
            if (origin != verified_origin
                    or digest != origin.get('rebuilt_dll_sha256')
                    or not binary_path.is_file()
                    or is_link_or_junction(binary_path)
                    or entry.get('size') != binary_path.stat().st_size):
                expected = None
            else:
                observed_pdfium_paths.add(folded_relative)
        elif origin_type == 'verified-pdfium-build-tool':
            folded_relative = relative.as_posix().casefold()
            verified_origin = pdfium_build_tool_origins.get(folded_relative)
            expected = pdfium_build_tools_by_path.get(relative_text)
            binary_path = input_dir.joinpath(*relative.parts)
            if (origin != verified_origin
                    or digest != origin.get('sha256')
                    or not binary_path.is_file()
                    or is_link_or_junction(binary_path)
                    or entry.get('size') != origin.get('size')):
                expected = None
            else:
                observed_pdfium_build_tool_paths.add(folded_relative)
        else:
            expected = None
        if not isinstance(expected, dict):
            raise MsixBuildError(
                f'Windows binary origin is not trusted: {relative_text}')
        expected_sources = expected.get('source_ids')
        if isinstance(expected_sources, list) and expected_sources:
            if origin.get('source_ids') != expected_sources:
                raise MsixBuildError(
                    f'Windows binary source mapping changed: {relative_text}')
            missing_sources = sorted(
                set(expected_sources).difference(available_source_ids))
            if missing_sources:
                raise MsixBuildError(
                    f'Windows binary source archives are missing: '
                    f'{relative_text} / {", ".join(missing_sources)}')
        else:
            expected_reason = expected.get('source_not_required_reason')
            if (not isinstance(expected_reason, str) or not expected_reason
                    or origin.get('source_not_required_reason') != expected_reason):
                raise MsixBuildError(
                    f'Windows binary has no reviewed source mapping: '
                    f'{relative_text}')
        declared[relative.as_posix()] = entry

    actual: dict[str, Path] = {}
    for path in input_dir.rglob('*'):
        if not path.is_file():
            continue
        looks_pe = _looks_like_pe(path)
        if path.suffix.casefold() in PE_SUFFIXES and not looks_pe:
            raise MsixBuildError(
                f'Packaged Windows binary is not a PE file: '
                f'{path.relative_to(input_dir).as_posix()}')
        if looks_pe:
            actual[path.relative_to(input_dir).as_posix()] = path
    if set(actual) != set(declared):
        missing = sorted(set(actual).difference(declared))
        stale = sorted(set(declared).difference(actual))
        details = []
        if missing:
            details.append('unlisted: ' + ', '.join(missing))
        if stale:
            details.append('not present: ' + ', '.join(stale))
        raise MsixBuildError(
            'Windows binary inventory does not match the package: '
            + '; '.join(details))
    for relative, path in actual.items():
        entry = declared[relative]
        if sha256_file(path) != entry['sha256']:
            raise MsixBuildError(
                f'Packaged Windows binary hash changed: {relative}')
    if inventory.get('binary_count') != len(actual):
        raise MsixBuildError('Windows binary inventory count is incorrect.')
    if observed_vclibs_paths != set(vclibs_by_path):
        raise MsixBuildError(
            'Windows binary inventory does not retain every Store VCLibs '
            'transform origin.')
    if observed_pdfium_paths != set(pdfium_origins):
        raise MsixBuildError(
            'Windows binary inventory does not retain both verified PDFium '
            'rebuild origins.')
    if observed_pdfium_build_tool_paths != set(pdfium_build_tool_origins):
        raise MsixBuildError(
            'Windows binary inventory does not retain every verified PDFium '
            'build-tool origin.')


def _read_source_manifest(path: Path, label: str) -> dict:
    if is_link_or_junction(path):
        raise MsixBuildError(f'{label} is unsafe.')
    try:
        manifest = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MsixBuildError(f'{label} cannot be read or is invalid.') from exc
    if not isinstance(manifest, dict) or manifest.get('schema_version') != 1:
        raise MsixBuildError(f'Unsupported {label.lower()} schema.')
    return manifest


def _source_entries_by_id(manifest: dict, label: str) -> dict[str, dict]:
    entries = manifest.get('sources')
    if not isinstance(entries, list) or not entries:
        raise MsixBuildError(f'{label} has no source entries.')
    result: dict[str, dict] = {}
    for item in entries:
        source_id = item.get('id') if isinstance(item, dict) else None
        if (not isinstance(source_id, str) or not source_id
                or source_id in result):
            raise MsixBuildError(
                f'{label} contains an invalid or duplicate source id.')
        result[source_id] = item
    return result


def _optional_entries_by_id(
        manifest: dict, field: str, label: str) -> dict[str, dict]:
    entries = manifest.get(field)
    if not isinstance(entries, list):
        raise MsixBuildError(f'{label} is not a list.')
    result: dict[str, dict] = {}
    for item in entries:
        source_id = item.get('id') if isinstance(item, dict) else None
        if (not isinstance(source_id, str) or not source_id
                or source_id in result):
            raise MsixBuildError(
                f'{label} contains an invalid or duplicate source id.')
        result[source_id] = item
    return result


def _blockers_by_id(manifest: dict, label: str) -> dict[str, dict]:
    blockers = manifest.get('release_blockers')
    if not isinstance(blockers, list):
        raise MsixBuildError(f'{label} has no release blocker inventory.')
    result: dict[str, dict] = {}
    for item in blockers:
        blocker_id = item.get('id') if isinstance(item, dict) else None
        if (not isinstance(blocker_id, str) or not blocker_id
                or blocker_id in result):
            raise MsixBuildError(
                f'{label} contains an invalid or duplicate release blocker.')
        result[blocker_id] = item
    return result


def verify_manifest_matches_trusted(
        generated: dict, trusted: dict) -> None:
    """Bind staged sources to the repository's reviewed source inventory."""
    expected_target = prepare_third_party_sources.target_for_profile(
        trusted.get('target', {}), STORE_BUILD_PROFILE)
    if generated.get('target') != expected_target:
        raise MsixBuildError(
            'Third-party source target does not match the trusted manifest.')
    expected_lock_hash = sha256_file(DEFAULT_TRUSTED_STORE_LOCK)
    expected_lock_count = len(
        prepare_third_party_sources.parse_release_lock(
            DEFAULT_TRUSTED_STORE_LOCK))
    if (generated.get('build_profile') != STORE_BUILD_PROFILE
            or generated.get('dependency_lock_filename')
            != STORE_DEPENDENCY_LOCK.name
            or generated.get('dependency_lock_sha256') != expected_lock_hash
            or generated.get('locked_package_count') != expected_lock_count):
        raise MsixBuildError(
            'Third-party source manifest is not bound to the reviewed Store '
            'dependency profile and lock.')
    if generated.get('supplemental_source_sets') != trusted.get(
            'supplemental_source_sets'):
        raise MsixBuildError(
            'Supplemental source inventory does not match the trusted manifest.')
    expected_packages = {
        prepare_third_party_sources._canonical_name(wheel['package'])
        for key, wheel in expected_target.items()
        if key.endswith('_wheel') and isinstance(wheel, dict)
    }
    trusted_package_map = trusted.get('package_source_map')
    if not isinstance(trusted_package_map, dict):
        raise MsixBuildError(
            'Trusted package/source mapping is invalid.')
    expected_package_map = {
        package: source_ids
        for package, source_ids in trusted_package_map.items()
        if package in expected_packages
    }
    if generated.get('package_source_map') != expected_package_map:
        raise MsixBuildError(
            'Package/source mapping does not match the trusted Store profile.')
    generated_sources = _source_entries_by_id(
        generated, 'Generated third-party source manifest')
    trusted_sources = _source_entries_by_id(
        trusted, 'Trusted third-party source manifest')
    if generated_sources.keys() != trusted_sources.keys():
        raise MsixBuildError(
            'Third-party source inventory does not match the trusted manifest.')
    generated_only_fields = {'size', 'license_files'}
    for source_id, expected in trusted_sources.items():
        actual = generated_sources[source_id]
        for key, value in expected.items():
            if actual.get(key) != value:
                raise MsixBuildError(
                    'Third-party source entry does not match the trusted '
                    f'manifest: {source_id} / {key}')
        unexpected = set(actual).difference(expected, generated_only_fields)
        if unexpected:
            raise MsixBuildError(
                'Third-party source entry contains unreviewed fields: '
                f'{source_id} / {", ".join(sorted(unexpected))}')

    generated_git_sources = _optional_entries_by_id(
        generated, 'git_sources', 'Generated Git source inventory')
    trusted_git_sources = _optional_entries_by_id(
        trusted, 'git_sources', 'Trusted Git source inventory')
    if generated_git_sources.keys() != trusted_git_sources.keys():
        raise MsixBuildError(
            'Git source inventory does not match the trusted manifest.')
    for source_id, expected in trusted_git_sources.items():
        actual = generated_git_sources[source_id]
        for key, value in expected.items():
            if actual.get(key) != value:
                raise MsixBuildError(
                    'Git source entry does not match the trusted manifest: '
                    f'{source_id} / {key}')
        unexpected = set(actual).difference(expected, {'license_files'})
        if unexpected:
            raise MsixBuildError(
                'Git source entry contains unreviewed fields: '
                f'{source_id} / {", ".join(sorted(unexpected))}')

    generated_metadata = {
        'build_profile', 'dependency_lock_filename',
        'dependency_lock_sha256', 'locked_package_count',
    }
    unexpected_top_level = set(generated).difference(
        set(trusted), generated_metadata)
    if unexpected_top_level:
        raise MsixBuildError(
            'Third-party source manifest contains unreviewed top-level fields: '
            + ', '.join(sorted(unexpected_top_level)))

    generated_blockers = _blockers_by_id(
        generated, 'Generated third-party source manifest')
    trusted_blockers = _blockers_by_id(
        trusted, 'Trusted third-party source manifest')
    if generated_blockers.keys() != trusted_blockers.keys():
        raise MsixBuildError(
            'Release blocker inventory does not match the trusted manifest.')
    for blocker_id, expected in trusted_blockers.items():
        actual = generated_blockers[blocker_id]
        if blocker_id in AUTOMATIC_SOURCE_BLOCKERS:
            if (set(actual) != set(expected)
                    or actual.get('id') != expected.get('id')
                    or not isinstance(actual.get('resolved'), bool)
                    or not isinstance(actual.get('description'), str)
                    or not actual['description'].startswith(
                        str(expected.get('description', '')))):
                raise MsixBuildError(
                    'Automatically verified release blocker does not match '
                    f'the trusted manifest: {blocker_id}')
        elif actual != expected:
            raise MsixBuildError(
                'Release blocker state does not match the trusted manifest: '
                f'{blocker_id}')


def verify_pydantic_cargo_sources(
        input_dir: Path,
        trusted_config: Path = DEFAULT_TRUSTED_CARGO_CONFIG) -> None:
    """Offline-verify the nested Cargo sources and their main attachment."""
    main_bundle = input_dir / 'Third-Party Sources'
    cargo_output = input_dir / PYDANTIC_CARGO_ROOT
    try:
        parent_archive = (
            prepare_pydantic_cargo_sources.parent_archive_from_main_bundle(
                trusted_config, main_bundle))
        with prepare_pydantic_cargo_sources.cargo_lock_input(
                trusted_config, None, parent_archive) as cargo_lock:
            value = prepare_pydantic_cargo_sources.verify_output(
                trusted_config, cargo_lock, cargo_output)
        prepare_pydantic_cargo_sources.verify_main_attachment(
            trusted_config, main_bundle, cargo_output, value)
    except prepare_pydantic_cargo_sources.CargoSourceError as exc:
        raise MsixBuildError(
            f'Pydantic-core Cargo source bundle is invalid: {exc}') from exc


def verify_ffmpeg_relink_sources(input_dir: Path) -> dict:
    """Offline-verify the final FFmpeg relink attachment in the source set."""
    try:
        return ffmpeg_relink.verify_main_attachment(
            input_dir / 'Third-Party Sources')
    except ffmpeg_relink.RelinkError as exc:
        raise MsixBuildError(
            f'FFmpeg relink source attachment is invalid: {exc}') from exc


def verify_pdfium_material_sources(
        input_dir: Path,
        trusted_config: Path = DEFAULT_TRUSTED_PDFIUM_CONFIG) -> dict:
    """Offline-verify every exact file in the PDFium input attachment."""
    try:
        return prepare_pdfium_material_bundle.verify_attachment(
            trusted_config, input_dir / 'Third-Party Sources')
    except prepare_pdfium_material_bundle.PdfiumBundleError as exc:
        raise MsixBuildError(
            f'PDFium material source attachment is invalid: {exc}') from exc


def verify_pdfium_rebuild_sources(input_dir: Path) -> dict:
    """Verify the rebuilt PDFium evidence and the DLL used by the app."""
    try:
        evidence = rebuild_pdfium_pinned.verify_packaged_rebuild(
            DEFAULT_TRUSTED_PDFIUM_CONFIG,
            rebuild_pdfium_pinned.DEFAULT_PROFILE, input_dir)
        prepare_pdfium_material_bundle.verify_attachment(
            DEFAULT_TRUSTED_PDFIUM_CONFIG,
            input_dir / 'Third-Party Sources')
        return evidence
    except (rebuild_pdfium_pinned.PdfiumRebuildError,
            prepare_pdfium_material_bundle.PdfiumBundleError) as exc:
        raise MsixBuildError(
            f'PDFium rebuilt runtime evidence is invalid: {exc}') from exc


def _verify_source_payload(
        item: dict, archives: Path, source_root: Path) -> None:
    source_id = item.get('id')
    filename = item.get('filename')
    digest = item.get('sha256')
    size = item.get('size')
    if (not isinstance(source_id, str) or not source_id
            or Path(source_id).name != source_id
            or not isinstance(filename, str) or not filename
            or Path(filename).name != filename):
        raise MsixBuildError(
            'Third-party source manifest contains an unsafe identity or filename.')
    if (not isinstance(digest, str)
            or not re.fullmatch(r'[0-9a-f]{64}', digest)):
        raise MsixBuildError(
            f'Third-party source hash is invalid: {filename}')
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise MsixBuildError(
            f'Third-party source size is invalid: {filename}')
    archive = archives / filename
    if not archive.is_file() or is_link_or_junction(archive):
        raise MsixBuildError(
            f'Required third-party source archive is missing: {filename}')
    if archive.stat().st_size != size:
        raise MsixBuildError(
            f'Third-party source archive size mismatch: {filename}')
    if sha256_file(archive) != digest:
        raise MsixBuildError(
            f'Third-party source archive hash mismatch: {filename}')

    declared_materials = item.get('materials', [])
    license_files = item.get('license_files')
    if (not isinstance(declared_materials, list)
            or not isinstance(license_files, list)
            or len(license_files) != len(declared_materials)):
        raise MsixBuildError(
            f'Third-party license material inventory is incomplete: {filename}')
    seen_paths: set[str] = set()
    for declared, material in zip(declared_materials, license_files):
        if not isinstance(declared, dict) or not isinstance(material, dict):
            raise MsixBuildError(
                f'Third-party license material is invalid: {filename}')
        relative_text = material.get('path')
        material_digest = material.get('sha256')
        output = declared.get('output')
        if not isinstance(relative_text, str) or not isinstance(output, str):
            raise MsixBuildError(
                f'Third-party license material path is invalid: {filename}')
        expected_path = (
            PurePosixPath('licenses') / source_id / PurePosixPath(output))
        if (relative_text != expected_path.as_posix()
                or material.get('source_member') != declared.get('member')):
            raise MsixBuildError(
                'Third-party license material does not match the trusted '
                f'inventory: {filename}')
        relative = PurePosixPath(relative_text)
        folded = relative_text.casefold()
        if (relative.is_absolute()
                or any(part in ('', '.', '..') for part in relative.parts)
                or '\\' in relative_text or folded in seen_paths):
            raise MsixBuildError(
                f'Third-party license material path is unsafe: {relative_text}')
        seen_paths.add(folded)
        if (not isinstance(material_digest, str)
                or not re.fullmatch(r'[0-9a-f]{64}', material_digest)):
            raise MsixBuildError(
                f'Third-party license material hash is invalid: {relative_text}')
        material_path = source_root.joinpath(*relative.parts)
        if (not material_path.is_file()
                or is_link_or_junction(material_path)
                or sha256_file(material_path) != material_digest):
            raise MsixBuildError(
                f'Third-party license material is missing or changed: '
                f'{relative_text}')


def verify_third_party_sources(
        input_dir: Path, trusted_manifest_path: Path, *,
        allow_release_blockers: bool = False) -> None:
    manifest_path = input_dir / THIRD_PARTY_SOURCE_MANIFEST
    manifest = _read_source_manifest(
        manifest_path, 'Third-party source manifest')
    trusted = _read_source_manifest(
        trusted_manifest_path, 'Trusted third-party source manifest')
    verify_manifest_matches_trusted(manifest, trusted)
    unresolved = [
        item.get('id', 'unknown')
        for item in manifest.get('release_blockers', [])
        if not item.get('resolved', False)
    ]
    if unresolved and not allow_release_blockers:
        raise MsixBuildError(
            'Third-party source release blockers remain unresolved: '
            + ', '.join(unresolved))
    source_entries = manifest.get('sources')
    git_entries = manifest.get('git_sources')
    if not isinstance(source_entries, list) or not isinstance(git_entries, list):
        raise MsixBuildError(
            'Third-party source manifest has an invalid source inventory.')
    packaged_sources = [*source_entries, *git_entries]
    if not any(
            item.get('required_for_release', False)
            for item in packaged_sources if isinstance(item, dict)):
        raise MsixBuildError(
            'Third-party source manifest has no required release sources.')
    archives = input_dir / THIRD_PARTY_SOURCE_ARCHIVES
    source_root = input_dir / 'Third-Party Sources'
    if not archives.is_dir() or is_link_or_junction(archives):
        raise MsixBuildError(
            'Third-Party Sources/archives is missing or unsafe.')
    expected_archives: set[str] = set()
    for item in packaged_sources:
        if not isinstance(item, dict):
            raise MsixBuildError(
                'Third-party source manifest contains an invalid source entry.')
        filename = item.get('filename')
        folded = filename.casefold() if isinstance(filename, str) else ''
        if not folded or folded in expected_archives:
            raise MsixBuildError(
                'Third-party source archive inventory has a duplicate filename.')
        expected_archives.add(folded)
        _verify_source_payload(item, archives, source_root)
    actual_archives: set[str] = set()
    for archive in archives.iterdir():
        if (not archive.is_file() or is_link_or_junction(archive)
                or archive.name.casefold() in actual_archives):
            raise MsixBuildError(
                'Third-party source archives contain an unsafe or duplicate entry.')
        actual_archives.add(archive.name.casefold())
    if actual_archives != expected_archives:
        raise MsixBuildError(
            'Third-party source archive directory does not exactly match the '
            'trusted manifest.')
    supplemental_ids = {
        item.get('id') for item in trusted.get('supplemental_source_sets', [])
        if isinstance(item, dict)
    }
    if 'pydantic-core-2.50.4-cargo-vendor' in supplemental_ids:
        verify_pydantic_cargo_sources(input_dir)
    pdfium_attachment_blockers = [
        item for item in manifest.get('release_blockers', [])
        if isinstance(item, dict)
        and item.get('id')
        == prepare_pdfium_material_bundle.ATTACHMENT_BLOCKER_ID
    ]
    trusted_pdfium_attachment_blockers = [
        item for item in trusted.get('release_blockers', [])
        if isinstance(item, dict)
        and item.get('id')
        == prepare_pdfium_material_bundle.ATTACHMENT_BLOCKER_ID
    ]
    if trusted_pdfium_attachment_blockers and (
            len(trusted_pdfium_attachment_blockers) != 1
            or len(pdfium_attachment_blockers) != 1):
        raise MsixBuildError(
            'Third-party source manifest lacks the PDFium material '
            'attachment blocker.')
    if (pdfium_attachment_blockers
            and pdfium_attachment_blockers[0].get('resolved') is True):
        if ('pdfium-159.0.8149.0-windows-toolchained-deps'
                not in supplemental_ids):
            raise MsixBuildError(
                'Resolved PDFium materials lack their supplemental source set.')
        verify_pdfium_material_sources(input_dir)
    pdfium_blocker_ids = {
        rebuild_pdfium_pinned.REBUILD_BLOCKER_ID,
        rebuild_pdfium_pinned.LEGACY_TECHNICAL_BLOCKER_ID,
    }
    trusted_pdfium_blockers = {
        item.get('id'): item
        for item in trusted.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') in pdfium_blocker_ids
    }
    pdfium_blockers = {
        item.get('id'): item
        for item in manifest.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') in pdfium_blocker_ids
    }
    if trusted_pdfium_blockers and (
            set(trusted_pdfium_blockers) != pdfium_blocker_ids
            or set(pdfium_blockers) != pdfium_blocker_ids):
        raise MsixBuildError(
            'Third-party source manifest lacks the exact PDFium technical '
            'blocker inventory.')
    resolved_pdfium = {
        blocker_id for blocker_id, item in pdfium_blockers.items()
        if item.get('resolved') is True
    }
    if resolved_pdfium and resolved_pdfium != pdfium_blocker_ids:
        raise MsixBuildError(
            'PDFium material and rebuilt-runtime blockers must resolve '
            'together from the same verified bundle.')
    if resolved_pdfium:
        verify_pdfium_rebuild_sources(input_dir)
    finalizer_id = 'all-compiled-python-dependencies-not-source-audited'
    trusted_finalizer = [
        item for item in trusted.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') == finalizer_id
    ]
    finalizer = [
        item for item in manifest.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') == finalizer_id
    ]
    if trusted_finalizer and (
            len(trusted_finalizer) != 1 or len(finalizer) != 1):
        raise MsixBuildError(
            'Third-party source manifest lacks the compiled-source finalizer.')
    if finalizer and finalizer[0].get('resolved') is True:
        unresolved_preconditions = [
            str(item.get('id', 'unknown'))
            for item in manifest.get('release_blockers', [])
            if isinstance(item, dict) and item.get('id') != finalizer_id
            and item.get('resolved') is not True
        ]
        if unresolved_preconditions:
            raise MsixBuildError(
                'The compiled-source finalizer resolved before its technical '
                'preconditions: ' + ', '.join(unresolved_preconditions))
    ffmpeg_blocker_ids = {
        ffmpeg_relink.RELINK_BLOCKER_ID,
        ffmpeg_relink.TOOLCHAIN_ARCHIVE_BLOCKER_ID,
    }
    ffmpeg_blockers = {
        item.get('id'): item
        for item in manifest.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') in ffmpeg_blocker_ids
    }
    if set(ffmpeg_blockers) != ffmpeg_blocker_ids:
        raise MsixBuildError(
            'Third-party source manifest must contain the exact FFmpeg '
            'relink and Ubuntu toolchain archive blockers.')
    ffmpeg_states = {
        item.get('resolved') for item in ffmpeg_blockers.values()}
    if ffmpeg_states not in ({False}, {True}):
        raise MsixBuildError(
            'FFmpeg relink and Ubuntu toolchain archive blockers must be '
            'resolved together by the verified attachment flow.')
    if ffmpeg_states == {True}:
        verify_ffmpeg_relink_sources(input_dir)
    vclibs_blocker_id = 'numpy-toolchain-runtime-review-incomplete'
    trusted_vclibs_blockers = [
        item for item in trusted.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') == vclibs_blocker_id
    ]
    vclibs_blockers = [
        item for item in manifest.get('release_blockers', [])
        if isinstance(item, dict)
        and item.get('id') == vclibs_blocker_id
    ]
    if len(trusted_vclibs_blockers) not in (0, 1):
        raise MsixBuildError(
            'Trusted source manifest has an invalid installed VCLibs smoke '
            'blocker inventory.')
    if trusted_vclibs_blockers and len(vclibs_blockers) != 1:
        raise MsixBuildError(
            'Third-party source manifest must contain exactly one installed '
            'VCLibs smoke blocker.')
    if vclibs_blockers and vclibs_blockers[0].get('resolved') is True:
        try:
            from tools import store_vclibs_installed_smoke
        except ImportError:
            import store_vclibs_installed_smoke  # type: ignore[no-redef]
        try:
            store_vclibs_installed_smoke.verify_attachment(input_dir)
        except store_vclibs_installed_smoke.InstalledSmokeError as exc:
            raise MsixBuildError(
                f'Installed-MSIX VCLibs smoke attachment is invalid: {exc}') \
                from exc


def safe_replace_staging(staging: Path, input_dir: Path) -> None:
    staging = staging.resolve()
    input_dir = input_dir.resolve()
    if (
            staging == input_dir
            or input_dir in staging.parents
            or staging in input_dir.parents):
        raise MsixBuildError(
            'Staging and application input directories must not contain one '
            'another.')
    protected = {
        PROJECT_ROOT.resolve(),
        Path.cwd().resolve(),
        Path.home().resolve(),
    }
    if staging.parent == staging or staging in protected:
        raise MsixBuildError(f'Refusing unsafe staging directory: {staging}')
    if staging.exists():
        if is_link_or_junction(staging) or not staging.is_dir():
            raise MsixBuildError(f'Staging path is unsafe: {staging}')
        managed_root = (PROJECT_ROOT / 'build' / 'msix').resolve()
        if staging != managed_root and managed_root not in staging.parents:
            raise MsixBuildError(
                'Refusing to replace an existing custom staging directory. '
                'Choose a new empty path or use build/msix below the project.')
        shutil.rmtree(staging)


def stage_package(
        input_dir: Path, staging: Path, template: Path, *,
        identity_name: str, publisher: str, version: str,
        display_name: str, publisher_display_name: str, description: str,
        assets_dir: Path | None, allow_placeholder_assets: bool,
        additional_required: tuple[Path, ...] = (),
        trusted_source_manifest: Path | None = None,
        trusted_binary_policy: Path | None = None,
        trusted_project_root: Path = PROJECT_ROOT,
        development_candidate: bool = False) -> Path:
    input_dir = input_dir.resolve()
    staging = staging.resolve()
    verify_input_tree(
        input_dir, additional_required,
        trusted_source_manifest=trusted_source_manifest,
        trusted_binary_policy=trusted_binary_policy,
        trusted_project_root=trusted_project_root,
        development_candidate=development_candidate)
    safe_replace_staging(staging, input_dir)
    shutil.copytree(input_dir, staging)
    copy_or_generate_assets(
        staging / 'Assets', assets_dir,
        allow_placeholders=allow_placeholder_assets)
    manifest = render_manifest(
        template,
        identity_name=identity_name,
        publisher=publisher,
        version=version,
        display_name=display_name,
        publisher_display_name=publisher_display_name,
        description=description)
    (staging / 'AppxManifest.xml').write_text(
        manifest, encoding='utf-8', newline='\n')
    verify_input_tree(
        staging, additional_required,
        trusted_source_manifest=trusted_source_manifest,
        trusted_binary_policy=trusted_binary_policy,
        trusted_project_root=trusted_project_root,
        development_candidate=development_candidate)
    return staging


def find_makeappx(explicit: Path | None) -> Path:
    if explicit is not None:
        candidate = explicit.resolve()
        if not candidate.is_file():
            raise MsixBuildError(
                f'MakeAppx.exe was not found: {candidate}')
        return candidate
    discovered = (
        shutil.which('MakeAppx.exe') or shutil.which('makeappx.exe'))
    if discovered:
        return Path(discovered).resolve()
    roots = [
        os.environ.get('ProgramFiles(x86)'),
        os.environ.get('ProgramFiles'),
    ]
    candidates: list[Path] = []
    for value in roots:
        if not value:
            continue
        base = Path(value) / 'Windows Kits' / '10' / 'bin'
        if base.is_dir():
            candidates.extend(base.glob('*/x64/MakeAppx.exe'))
    if not candidates:
        raise MsixBuildError(
            'MakeAppx.exe was not found. Install the Windows 10/11 SDK or '
            'pass --makeappx with its full path.')
    return sorted(
        candidates, key=lambda path: path.parent.parent.name)[-1].resolve()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def build_msix(staging: Path, output: Path, makeappx: Path) -> Path:
    output = output.resolve()
    if output.suffix.casefold() != '.msix':
        raise MsixBuildError('Output filename must use the .msix extension.')
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        str(makeappx), 'pack', '/d', str(staging),
        '/p', str(output), '/o',
    ]
    try:
        completed = subprocess.run(
            command, check=False, shell=False)
    except OSError as exc:
        raise MsixBuildError(
            f'Could not start MakeAppx.exe: {exc}') from exc
    if completed.returncode != 0 or not output.is_file():
        raise MsixBuildError(
            f'MakeAppx.exe failed with exit code {completed.returncode}.')
    digest = sha256_file(output)
    output.with_suffix(output.suffix + '.sha256').write_text(
        f'{digest}  {output.name}\n', encoding='ascii', newline='\n')
    return output


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Build an unsigned Windows x64 EasySort MSIX package')
    parser.add_argument(
        '--input', type=Path,
        default=PROJECT_ROOT / 'dist' / 'EasySort')
    parser.add_argument(
        '--output', type=Path,
        default=PROJECT_ROOT / 'artifacts' / 'EasySort-unsigned.msix')
    parser.add_argument(
        '--staging', type=Path,
        default=PROJECT_ROOT / 'build' / 'msix' / 'staging')
    parser.add_argument(
        '--template', type=Path, default=DEFAULT_TEMPLATE)
    parser.add_argument('--identity-name', required=True)
    parser.add_argument('--publisher', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--display-name', default='EasySort')
    parser.add_argument('--publisher-display-name', default='autodesa')
    parser.add_argument(
        '--description',
        default='Organize photos, videos, and PDFs locally with AI.')
    parser.add_argument('--assets-dir', type=Path)
    parser.add_argument('--allow-placeholder-assets', action='store_true')
    parser.add_argument('--makeappx', type=Path)
    parser.add_argument(
        '--require', type=Path, action='append', default=[],
        metavar='RELATIVE_PATH',
        help='Require an additional file in the input and final package')
    parser.add_argument(
        '--stage-only', action='store_true',
        help='Create and validate staging contents without invoking MakeAppx')
    parser.add_argument(
        '--development-candidate', action='store_true',
        help=(
            'Stage an explicitly non-release Store candidate while retaining '
            'all cryptographic, profile, source, and binary checks; only '
            'unresolved source release blockers and '
            'Automated-Release-Content-Verified: false are accepted'))
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if (args.development_candidate and not args.stage_only
            and 'development' not in args.output.name.casefold()):
        print(
            'MSIX build failed: a development candidate output filename must '
            'contain "development".', file=sys.stderr)
        return 1
    additional_required: list[Path] = []
    for value in args.require:
        if value.is_absolute() or '..' in value.parts:
            print(
                f'MSIX build failed: unsafe required path: {value}',
                file=sys.stderr)
            return 1
        additional_required.append(value)
    try:
        staging = stage_package(
            args.input, args.staging, args.template,
            identity_name=args.identity_name,
            publisher=args.publisher,
            version=args.version,
            display_name=args.display_name,
            publisher_display_name=args.publisher_display_name,
            description=args.description,
            assets_dir=args.assets_dir,
            allow_placeholder_assets=args.allow_placeholder_assets,
            additional_required=tuple(additional_required),
            development_candidate=args.development_candidate)
        if args.stage_only:
            print(f'MSIX staging directory created: {staging}')
            return 0
        output = build_msix(
            staging, args.output, find_makeappx(args.makeappx))
    except MsixBuildError as exc:
        print(f'MSIX build failed: {exc}', file=sys.stderr)
        return 1
    print(f'Unsigned MSIX created: {output}')
    print(
        f'SHA-256: {output.with_suffix(output.suffix + ".sha256")}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
