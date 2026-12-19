#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Mark a fully verified Store bundle at the protected automation boundary.

This tool does not approve any legal, privacy, patent, commercial, or Store
decision.  Its narrow job is to change the generated bundle's single
``Automated-Release-Content-Verified`` field from ``false`` to ``true``, rebuild
the deterministic SPDX document that hashes that field, and then run the
complete strict MSIX input verification.  ``Public-Release-Ready`` deliberately
remains ``false`` because the exact signed artifact still needs external human
authorization before submission.

The committed source manifest remains a false-by-default template.  Every
generated source blocker must already have been resolved by its dedicated,
evidence-verifying tool before this command will modify ``BUILD-INFO.txt``.
"""

from __future__ import annotations

import argparse
import codecs
import os
import re
import sys
import tempfile
from pathlib import Path

try:
    from tools import build_msix
    from tools import build_spdx_sbom
except ImportError:  # Direct execution as ``python tools/...``.
    import build_msix  # type: ignore[no-redef]
    import build_spdx_sbom  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUNDLE = PROJECT_ROOT / 'dist' / 'EasySort'
DEFAULT_SOURCE_MANIFEST = PROJECT_ROOT / 'release' / 'third_party_sources.json'
DEFAULT_BINARY_POLICY = PROJECT_ROOT / 'release' / 'windows_binary_source_map.json'
BUILD_INFO = Path('BUILD-INFO.txt')
SPDX_SBOM = build_msix.SPDX_SBOM
PUBLIC_READY_FIELD = re.compile(
    r'^Public-Release-Ready:\s*(.*?)\s*$', re.IGNORECASE)
AUTOMATED_FIELD = re.compile(
    r'^Automated-Release-Content-Verified:\s*(.*?)\s*$', re.IGNORECASE)


class PromotionError(RuntimeError):
    """The bundle is not eligible for the protected promotion boundary."""


def _is_indirection(path: Path) -> bool:
    return path.is_symlink() or (
        hasattr(path, 'is_junction') and path.is_junction())


def _regular(path: Path, label: str) -> Path:
    path = path.absolute()
    if not path.is_file() or _is_indirection(path):
        raise PromotionError(f'{label} is missing or unsafe: {path}')
    return path


def _promoted_build_info(data: bytes) -> bytes:
    """Return the canonical promoted bytes, rejecting ambiguous input."""
    had_bom = data.startswith(codecs.BOM_UTF8)
    try:
        text = data.decode('utf-8-sig')
    except UnicodeError as exc:
        raise PromotionError('BUILD-INFO.txt is not valid UTF-8.') from exc
    lines = text.splitlines(keepends=True)
    public_matches: list[int] = []
    automated_matches: list[int] = []
    for index, line in enumerate(lines):
        content = line.rstrip('\r\n')
        if PUBLIC_READY_FIELD.fullmatch(content):
            public_matches.append(index)
        if AUTOMATED_FIELD.fullmatch(content):
            automated_matches.append(index)
    if len(public_matches) != 1:
        raise PromotionError(
            'BUILD-INFO.txt must contain exactly one Public-Release-Ready field.')
    if len(automated_matches) != 1:
        raise PromotionError(
            'BUILD-INFO.txt must contain exactly one '
            'Automated-Release-Content-Verified field.')
    public_content = lines[public_matches[0]].rstrip('\r\n')
    public_value = PUBLIC_READY_FIELD.fullmatch(public_content).group(1)  # type: ignore[union-attr]
    if (not public_value
            or public_value.split(maxsplit=1)[0].casefold() != 'false'):
        raise PromotionError(
            'Protected automation requires Public-Release-Ready: false.')
    index = automated_matches[0]
    content = lines[index].rstrip('\r\n')
    value = AUTOMATED_FIELD.fullmatch(content).group(1)  # type: ignore[union-attr]
    if not value or value.split(maxsplit=1)[0].casefold() != 'false':
        raise PromotionError(
            'Protected automation requires '
            'Automated-Release-Content-Verified: false input.')
    newline = lines[index][len(content):]
    lines[index] = 'Automated-Release-Content-Verified: true' + newline
    promoted = ''.join(lines).encode('utf-8')
    if had_bom:
        promoted = codecs.BOM_UTF8 + promoted
    return promoted


def _atomic_replace(path: Path, data: bytes) -> None:
    path = _regular(path, path.name)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def verify_promoted_bundle(
        bundle: Path, *, project_root: Path = PROJECT_ROOT,
        trusted_source_manifest: Path = DEFAULT_SOURCE_MANIFEST,
        binary_policy: Path = DEFAULT_BINARY_POLICY) -> None:
    """Run the complete strict pre-sign MSIX tree verification."""
    try:
        build_msix.verify_input_tree(
            bundle.resolve(), (),
            trusted_source_manifest=trusted_source_manifest.resolve(),
            trusted_binary_policy=binary_policy.resolve(),
            trusted_project_root=project_root.resolve(),
            development_candidate=False)
    except build_msix.MsixBuildError as exc:
        raise PromotionError(
            f'Strict promoted-bundle verification failed: {exc}') from exc


def promote_bundle(
        bundle: Path, *, project_root: Path = PROJECT_ROOT,
        trusted_source_manifest: Path = DEFAULT_SOURCE_MANIFEST,
        binary_policy: Path = DEFAULT_BINARY_POLICY) -> None:
    """Validate, atomically promote, rebuild SPDX, and strictly revalidate."""
    bundle = bundle.resolve()
    project_root = project_root.resolve()
    trusted_source_manifest = trusted_source_manifest.resolve()
    binary_policy = binary_policy.resolve()
    build_info = _regular(bundle / BUILD_INFO, 'BUILD-INFO.txt')
    sbom = _regular(bundle / SPDX_SBOM, 'SPDX SBOM')
    original_build_info = build_info.read_bytes()
    original_sbom = sbom.read_bytes()
    promoted = _promoted_build_info(original_build_info)

    # First require every development-tree check and, separately, reject all
    # unresolved source blockers.  Development mode is used only because the
    # input is deliberately still marked automation-unverified at this point.
    try:
        build_msix.verify_input_tree(
            bundle, (),
            trusted_source_manifest=trusted_source_manifest,
            trusted_binary_policy=binary_policy,
            trusted_project_root=project_root,
            development_candidate=True)
        build_msix.verify_third_party_sources(
            bundle, trusted_source_manifest,
            allow_release_blockers=False)
    except build_msix.MsixBuildError as exc:
        raise PromotionError(
            f'Pre-promotion bundle verification failed: {exc}') from exc

    try:
        _atomic_replace(build_info, promoted)
        build_spdx_sbom.prepare(
            bundle, sbom, project_root, trusted_source_manifest,
            verify_only=False)
        verify_promoted_bundle(
            bundle, project_root=project_root,
            trusted_source_manifest=trusted_source_manifest,
            binary_policy=binary_policy)
    except Exception as exc:
        # The promotion is transactional for the only two files it owns.
        _atomic_replace(build_info, original_build_info)
        _atomic_replace(sbom, original_sbom)
        if isinstance(exc, PromotionError):
            raise
        if isinstance(exc, (build_spdx_sbom.SbomError, build_msix.MsixBuildError)):
            raise PromotionError(str(exc)) from exc
        raise


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description=(
            'Mark an evidence-complete Store bundle at a protected CI '
            'automation boundary; this command does not approve manual '
            'release gates'))
    parser.add_argument(
        'command', choices=('promote', 'verify'),
        help='Promote a false bundle transactionally, or verify an existing one')
    parser.add_argument('--bundle', type=Path, default=DEFAULT_BUNDLE)
    parser.add_argument('--project-root', type=Path, default=PROJECT_ROOT)
    parser.add_argument(
        '--trusted-source-manifest', type=Path,
        default=DEFAULT_SOURCE_MANIFEST)
    parser.add_argument(
        '--binary-policy', type=Path, default=DEFAULT_BINARY_POLICY)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'promote':
            promote_bundle(
                args.bundle, project_root=args.project_root,
                trusted_source_manifest=args.trusted_source_manifest,
                binary_policy=args.binary_policy)
            action = 'promoted and strictly verified'
        else:
            verify_promoted_bundle(
                args.bundle, project_root=args.project_root,
                trusted_source_manifest=args.trusted_source_manifest,
                binary_policy=args.binary_policy)
            action = 'strictly verified'
    except (PromotionError, OSError) as exc:
        print(f'Store bundle promotion failed: {exc}', file=sys.stderr)
        return 1
    print(
        f'Store bundle {action}: {args.bundle}. Manual release gates remain '
        'outside this command.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
