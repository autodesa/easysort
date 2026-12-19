#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pack, unpack, and independently verify an unsigned EasySort MSIX."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree

try:
    from tools import build_msix
except ImportError:  # Direct execution as ``python tools/...``.
    import build_msix  # type: ignore[no-redef]


GENERATED_PACKAGE_FILES = frozenset({
    '[content_types].xml',
    'appxblockmap.xml',
})
SIGNATURE_FILE = 'appxsignature.p7x'
CODE_INTEGRITY_CATALOG_FILE = 'appxmetadata/codeintegrity.cat'
FOUNDATION_NAMESPACE = (
    'http://schemas.microsoft.com/appx/manifest/foundation/windows10')


class MsixRoundtripError(RuntimeError):
    """The SDK roundtrip or unpacked package verification failed."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_relative(path: Path) -> str:
    value = PurePosixPath(*path.parts).as_posix()
    if (not value or value.startswith('/')
            or any(part in ('', '.', '..') for part in PurePosixPath(value).parts)):
        raise MsixRoundtripError(f'Unsafe package path: {path}')
    return value


def file_inventory(root: Path) -> dict[str, dict[str, object]]:
    if (not root.is_dir() or build_msix.is_link_or_junction(root)):
        raise MsixRoundtripError(f'Package directory is missing or unsafe: {root}')
    inventory: dict[str, dict[str, object]] = {}
    folded_paths: dict[str, str] = {}
    for path in sorted(root.rglob('*')):
        if build_msix.is_link_or_junction(path):
            raise MsixRoundtripError(
                f'Package directory contains filesystem indirection: {path}')
        if path.is_dir():
            continue
        if not path.is_file():
            raise MsixRoundtripError(f'Unsupported package entry: {path}')
        relative = normalize_relative(path.relative_to(root))
        folded = relative.casefold()
        previous = folded_paths.get(folded)
        if previous is not None:
            raise MsixRoundtripError(
                'Package contains a case-insensitive path collision: '
                f'{previous}, {relative}')
        folded_paths[folded] = relative
        inventory[relative] = {
            'size': path.stat().st_size,
            'sha256': sha256_file(path),
        }
    return inventory


def parse_identity(manifest_path: Path) -> dict[str, str]:
    try:
        root = ElementTree.parse(manifest_path).getroot()
    except (OSError, ElementTree.ParseError) as exc:
        raise MsixRoundtripError(
            f'Cannot parse AppxManifest.xml: {manifest_path}') from exc
    identity = root.find(f'{{{FOUNDATION_NAMESPACE}}}Identity')
    if identity is None:
        raise MsixRoundtripError('AppxManifest.xml has no package Identity.')
    required = ('Name', 'Publisher', 'Version', 'ProcessorArchitecture')
    values: dict[str, str] = {}
    for name in required:
        value = identity.attrib.get(name)
        if not value:
            raise MsixRoundtripError(
                f'AppxManifest.xml Identity has no {name}.')
        values[name] = value
    return values


def verify_identity(
        manifest_path: Path, *, identity_name: str, publisher: str,
        version: str, architecture: str = 'x64') -> dict[str, str]:
    actual = parse_identity(manifest_path)
    expected = {
        'Name': build_msix.validate_identity_name(identity_name),
        'Publisher': build_msix.validate_publisher(publisher),
        'Version': build_msix.validate_version(version),
        'ProcessorArchitecture': architecture,
    }
    if actual != expected:
        raise MsixRoundtripError(
            f'Unpacked package identity mismatch: expected {expected}, '
            f'found {actual}')
    return actual


def verify_required(root: Path, required: tuple[Path, ...]) -> None:
    for relative in required:
        if (relative.is_absolute() or '..' in relative.parts
                or not relative.parts):
            raise MsixRoundtripError(f'Unsafe required path: {relative}')
        path = root / relative
        if not path.is_file() or build_msix.is_link_or_junction(path):
            raise MsixRoundtripError(
                f'Required package file is missing: {relative}')


def compare_staging_and_unpacked(
        staging: Path, unpacked: Path) -> tuple[dict[str, dict[str, object]], set[str]]:
    staged = file_inventory(staging)
    result = file_inventory(unpacked)
    by_folded = {name.casefold(): name for name in result}
    signature = by_folded.get(SIGNATURE_FILE)
    if signature is not None:
        raise MsixRoundtripError(
            'Unsigned package unexpectedly contains AppxSignature.p7x.')
    catalog = by_folded.get(CODE_INTEGRITY_CATALOG_FILE)
    if catalog is not None:
        raise MsixRoundtripError(
            'Unsigned package unexpectedly contains '
            'AppxMetadata/CodeIntegrity.cat.')
    for name, metadata in staged.items():
        unpacked_name = by_folded.get(name.casefold())
        if unpacked_name is None:
            raise MsixRoundtripError(
                f'MakeAppx roundtrip dropped staged file: {name}')
        if unpacked_name != name:
            raise MsixRoundtripError(
                'MakeAppx roundtrip changed path casing: '
                f'{name} -> {unpacked_name}')
        if result[unpacked_name] != metadata:
            raise MsixRoundtripError(
                f'MakeAppx roundtrip changed staged file: {name}')
    extras = set(result).difference(staged)
    unexpected = sorted(
        name for name in extras
        if name.casefold() not in GENERATED_PACKAGE_FILES)
    if unexpected:
        raise MsixRoundtripError(
            'Unpacked MSIX contains unexpected generated files: '
            + ', '.join(unexpected))
    return result, extras


def run_makeappx(command: list[str], operation: str) -> None:
    try:
        completed = subprocess.run(command, check=False, shell=False)
    except OSError as exc:
        raise MsixRoundtripError(
            f'Could not start MakeAppx.exe for {operation}: {exc}') from exc
    if completed.returncode:
        raise MsixRoundtripError(
            f'MakeAppx.exe {operation} failed with exit code '
            f'{completed.returncode}.')


def validate_output_paths(
        staging: Path, output: Path, unpacked: Path) -> tuple[Path, Path, Path]:
    staging = staging.resolve()
    output = output.absolute()
    unpacked = unpacked.absolute()
    if output.suffix.casefold() != '.msix':
        raise MsixRoundtripError('MSIX output must use the .msix extension.')
    if output.exists() or output.is_symlink():
        raise MsixRoundtripError(f'Refusing to overwrite MSIX output: {output}')
    sidecars = (
        output.with_suffix(output.suffix + '.sha256'),
        output.with_suffix(output.suffix + '.roundtrip.json'),
    )
    for sidecar in sidecars:
        if sidecar.exists() or sidecar.is_symlink():
            raise MsixRoundtripError(
                f'Refusing to overwrite MSIX evidence: {sidecar}')
    if unpacked.exists() or unpacked.is_symlink():
        raise MsixRoundtripError(
            f'Refusing to overwrite unpack directory: {unpacked}')
    output_target = output.resolve(strict=False)
    unpacked_target = unpacked.resolve(strict=False)
    output_parent = output_target.parent
    unpacked_parent = unpacked_target.parent
    if staging == output_target or staging in output_target.parents:
        raise MsixRoundtripError(
            'MSIX output must not be created inside staging.')
    if (staging == unpacked_target or staging in unpacked_target.parents
            or unpacked_target in staging.parents):
        raise MsixRoundtripError(
            'Unpack directory and staging must not contain one another.')
    output_parent.mkdir(parents=True, exist_ok=True)
    unpacked_parent.mkdir(parents=True, exist_ok=True)
    return staging, output, unpacked


def roundtrip(
        staging: Path, output: Path, unpacked: Path, makeappx: Path, *,
        identity_name: str, publisher: str, version: str,
        required: tuple[Path, ...] = (), strict_release: bool = False,
        trusted_source_manifest: Path | None = None) -> dict:
    staging, output, unpacked = validate_output_paths(
        staging, output, unpacked)
    if (not staging.is_dir() or build_msix.is_link_or_junction(staging)):
        raise MsixRoundtripError(f'Staging directory is unsafe: {staging}')
    verify_required(staging, required)
    verify_identity(
        staging / 'AppxManifest.xml', identity_name=identity_name,
        publisher=publisher, version=version)
    if strict_release:
        build_msix.verify_input_tree(
            staging, (), trusted_source_manifest=trusted_source_manifest)
    staged_inventory = file_inventory(staging)

    run_makeappx([
        str(makeappx), 'pack', '/d', str(staging), '/p', str(output),
    ], 'pack')
    if not output.is_file() or build_msix.is_link_or_junction(output):
        raise MsixRoundtripError('MakeAppx.exe did not create a safe MSIX file.')
    digest = sha256_file(output)
    run_makeappx([
        str(makeappx), 'unpack', '/p', str(output), '/d', str(unpacked),
    ], 'unpack')
    verify_required(unpacked, required)
    identity = verify_identity(
        unpacked / 'AppxManifest.xml', identity_name=identity_name,
        publisher=publisher, version=version)
    if strict_release:
        build_msix.verify_input_tree(
            unpacked, (), trusted_source_manifest=trusted_source_manifest)
    unpacked_inventory, generated = compare_staging_and_unpacked(
        staging, unpacked)

    evidence = {
        'schema_version': 1,
        'unsigned': True,
        'msix': output.name,
        'msix_sha256': digest,
        'msix_size': output.stat().st_size,
        'identity': identity,
        'staged_file_count': len(staged_inventory),
        'unpacked_file_count': len(unpacked_inventory),
        'makeappx_generated_files': sorted(generated),
        'strict_release_gates': strict_release,
    }
    evidence_path = output.with_suffix(output.suffix + '.roundtrip.json')
    checksum_path = output.with_suffix(output.suffix + '.sha256')
    try:
        checksum_path.write_text(
            f'{digest}  {output.name}\n', encoding='ascii', newline='\n')
        evidence_path.write_text(
            json.dumps(evidence, indent=2, sort_keys=True) + '\n',
            encoding='utf-8', newline='\n')
    except OSError as exc:
        checksum_path.unlink(missing_ok=True)
        evidence_path.unlink(missing_ok=True)
        raise MsixRoundtripError(
            f'Could not record MSIX roundtrip evidence: {exc}') from exc
    return evidence


def create_smoke_staging(root: Path) -> Path:
    if root.exists() or root.is_symlink():
        raise MsixRoundtripError(
            f'Refusing to overwrite smoke-test directory: {root}')
    staging = root / 'staging'
    staging.mkdir(parents=True)
    (staging / 'EasySort.exe').write_bytes(b'MZ EasySort MSIX SDK smoke fixture\r\n')
    assets = staging / 'Assets'
    for name, dimensions in build_msix.ASSET_SIZES.items():
        build_msix.write_placeholder_png(assets / name, *dimensions)
    manifest = build_msix.render_manifest(
        build_msix.DEFAULT_TEMPLATE,
        identity_name='EasySort.ToolchainTest',
        publisher='CN=EasySort Toolchain Test',
        version='1.0.0.0',
        display_name='EasySort Toolchain Test',
        publisher_display_name='autodesa',
        description='Development-only MakeAppx roundtrip fixture')
    (staging / 'AppxManifest.xml').write_text(
        manifest, encoding='utf-8', newline='\n')
    return staging


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Pack, unpack, and verify an unsigned EasySort MSIX')
    subparsers = parser.add_subparsers(dest='command', required=True)

    package = subparsers.add_parser('package')
    package.add_argument('--staging', type=Path, required=True)
    package.add_argument('--output', type=Path, required=True)
    package.add_argument('--unpack-dir', type=Path, required=True)
    package.add_argument('--makeappx', type=Path)
    package.add_argument('--identity-name', required=True)
    package.add_argument('--publisher', required=True)
    package.add_argument('--version', required=True)
    package.add_argument('--require', type=Path, action='append', default=[])
    package.add_argument('--strict-release', action='store_true')

    smoke = subparsers.add_parser('smoke')
    smoke.add_argument('--work-dir', type=Path, required=True)
    smoke.add_argument('--makeappx', type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        makeappx = build_msix.find_makeappx(args.makeappx)
        if args.command == 'smoke':
            root = args.work_dir.absolute()
            staging = create_smoke_staging(root)
            output = root / 'EasySort-toolchain-smoke-unsigned.msix'
            unpacked = root / 'unpacked'
            evidence = roundtrip(
                staging, output, unpacked, makeappx,
                identity_name='EasySort.ToolchainTest',
                publisher='CN=EasySort Toolchain Test',
                version='1.0.0.0',
                required=(Path('EasySort.exe'), Path('AppxManifest.xml')))
        else:
            required = tuple(args.require)
            for value in required:
                if value.is_absolute() or '..' in value.parts:
                    raise MsixRoundtripError(
                        f'Unsafe required path: {value}')
            evidence = roundtrip(
                args.staging, args.output, args.unpack_dir, makeappx,
                identity_name=args.identity_name,
                publisher=args.publisher,
                version=args.version,
                required=required,
                strict_release=args.strict_release)
    except (MsixRoundtripError, build_msix.MsixBuildError) as exc:
        print(f'MSIX roundtrip failed: {exc}', file=sys.stderr)
        return 1
    print(
        f'MakeAppx roundtrip verified {evidence["staged_file_count"]} '
        f'staged files; SHA-256 {evidence["msix_sha256"]}.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
