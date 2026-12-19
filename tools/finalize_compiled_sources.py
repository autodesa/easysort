#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolve the aggregate compiled-source gate from reverified bundle evidence.

This is intentionally the last source-manifest mutation.  It does not trust
the individual ``resolved`` booleans alone: every dedicated offline verifier
is run again against the final bundle before the aggregate gate is changed.
The SPDX document is generated after this step so it binds the final manifest.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

try:
    from tools import audit_windows_binaries
    from tools import build_msix
except ImportError:  # direct ``python tools/...`` invocation
    import audit_windows_binaries  # type: ignore[no-redef]
    import build_msix  # type: ignore[no-redef]


FINALIZER_ID = audit_windows_binaries.COMPILED_SOURCE_FINALIZER_ID
DEFAULT_BUNDLE = build_msix.PROJECT_ROOT / 'dist' / 'EasySort'


class CompiledSourceFinalizerError(RuntimeError):
    """The final bundle cannot resolve the aggregate source gate."""


def _read_json(path: Path, label: str) -> dict:
    try:
        if not path.is_file() or build_msix.is_link_or_junction(path):
            raise CompiledSourceFinalizerError(
                f'{label} is missing or unsafe: {path}')
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CompiledSourceFinalizerError(
            f'{label} is invalid: {path}') from exc
    if not isinstance(value, dict) or value.get('schema_version') != 1:
        raise CompiledSourceFinalizerError(
            f'{label} uses an unsupported schema: {path}')
    return value


def _atomic_json(path: Path, value: dict) -> None:
    _atomic_bytes(path, (json.dumps(
        value, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode(
            'utf-8'))


def _atomic_bytes(path: Path, data: bytes) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
        os.replace(temporary_name, path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def _reverify_evidence(
        bundle: Path, trusted_manifest: Path,
        binary_policy: Path) -> None:
    """Run each release verifier that feeds the aggregate source decision."""
    build_msix.verify_store_dependency_evidence(bundle)
    build_msix.verify_python_runtime_evidence(bundle)
    build_msix.verify_store_vclibs_evidence(bundle)
    build_msix.verify_binary_inventory(bundle, binary_policy)
    ffmpeg = build_msix.verify_ffmpeg_relink_sources(bundle)
    toolchain = ffmpeg.get('toolchain_archive') \
        if isinstance(ffmpeg, dict) else None
    if (not isinstance(toolchain, dict)
            or not isinstance(toolchain.get('manifest_sha256'), str)
            or not toolchain['manifest_sha256']):
        raise CompiledSourceFinalizerError(
            'FFmpeg evidence lacks its offline toolchain archive binding.')
    # This dispatches the dedicated Cargo, PDFium material/rebuild, FFmpeg
    # relink/toolchain, and installed-VCLibs attachment verifiers for every
    # corresponding resolved blocker in the trusted manifest.
    build_msix.verify_third_party_sources(
        bundle, trusted_manifest, allow_release_blockers=True)


def finalize(
        bundle: Path,
        trusted_manifest: Path = build_msix.DEFAULT_TRUSTED_SOURCE_MANIFEST,
        binary_policy: Path = build_msix.DEFAULT_TRUSTED_BINARY_POLICY) -> dict:
    bundle = bundle.resolve()
    manifest_path = bundle / 'Third-Party Sources' / 'manifest.json'
    try:
        _reverify_evidence(bundle, trusted_manifest, binary_policy)
    except Exception as exc:
        raise CompiledSourceFinalizerError(
            f'Compiled-source evidence did not reverify: {exc}') from exc
    manifest = _read_json(manifest_path, 'Generated third-party manifest')
    original_manifest = manifest_path.read_bytes()
    blockers = manifest.get('release_blockers')
    if not isinstance(blockers, list):
        raise CompiledSourceFinalizerError(
            'Generated third-party manifest has no release blockers.')
    finalizers = [
        item for item in blockers
        if isinstance(item, dict) and item.get('id') == FINALIZER_ID
    ]
    if len(finalizers) != 1:
        raise CompiledSourceFinalizerError(
            f'Expected exactly one {FINALIZER_ID} blocker.')
    finalizer = finalizers[0]
    if finalizer.get('resolved') is not False:
        raise CompiledSourceFinalizerError(
            'The compiled-source finalizer is not in its expected unresolved '
            'state.')
    unresolved = [
        str(item.get('id', 'unknown'))
        for item in blockers
        if isinstance(item, dict) and item is not finalizer
        and item.get('resolved') is not True
    ]
    if unresolved:
        raise CompiledSourceFinalizerError(
            'Compiled-source preconditions remain unresolved: '
            + ', '.join(unresolved))
    finalizer['resolved'] = True
    note = (
        ' Automatically finalized only after re-running the exact lock, '
        'CPython runtime, Store VCLibs, final PE inventory, Cargo, PDFium, '
        'and FFmpeg attachment verifiers against this final bundle.')
    description = str(finalizer.get('description', '')).rstrip()
    if note.strip() not in description:
        finalizer['description'] = description + note
    _atomic_json(manifest_path, manifest)
    try:
        build_msix.verify_third_party_sources(
            bundle, trusted_manifest, allow_release_blockers=False)
    except Exception as exc:
        try:
            _atomic_bytes(manifest_path, original_manifest)
            if manifest_path.read_bytes() != original_manifest:
                raise OSError('rollback bytes differ from original manifest')
        except Exception as rollback_exc:
            raise CompiledSourceFinalizerError(
                'Final manifest verification failed and atomic rollback '
                f'could not be confirmed: {exc}; rollback: {rollback_exc}') \
                from rollback_exc
        raise CompiledSourceFinalizerError(
            'Final manifest did not reverify after atomic update; the '
            f'original bytes were restored: {exc}') \
            from exc
    return manifest


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Reverify and resolve the aggregate compiled-source gate')
    parser.add_argument('--bundle', type=Path, default=DEFAULT_BUNDLE)
    parser.add_argument(
        '--trusted-manifest', type=Path,
        default=build_msix.DEFAULT_TRUSTED_SOURCE_MANIFEST)
    parser.add_argument(
        '--binary-policy', type=Path,
        default=build_msix.DEFAULT_TRUSTED_BINARY_POLICY)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        finalize(args.bundle, args.trusted_manifest, args.binary_policy)
    except CompiledSourceFinalizerError as exc:
        print(f'Compiled-source finalization failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
