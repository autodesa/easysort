#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Attach the exact, still-incomplete PDFium build-input set.

This tool deliberately separates *preservation* from *release readiness*.
It copies and re-verifies every reviewed PDFium Git archive and binary build
material, but it never resolves the corresponding-source or reproducibility
blockers recorded by :mod:`tools.prepare_pdfium_deps_sources`.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

try:
    from tools import prepare_pdfium_deps_sources as pdfium
except ModuleNotFoundError:  # direct ``python tools/...`` invocation
    import prepare_pdfium_deps_sources as pdfium  # type: ignore[no-redef]


CONFIG_NAME = 'pdfium_deps_sources.json'
BINARY_AUDIT_NAME = 'pdfium_binary_materials_audit.json'
ATTACHMENT_DIR = 'pdfium-deps'
GIT_DIR = 'git-archives'
BINARY_DIR = 'binary-materials'
MATERIAL_VERIFICATION = 'material-verification.json'
ATTACHMENT_BLOCKER_ID = 'pdfium-material-bundle-not-attached'
# Mirrors tools.rebuild_pdfium_pinned.REBUILD_BLOCKER_ID. Use a literal to
# avoid a circular import because rebuild_pdfium_pinned imports this module.
REBUILD_BLOCKER_ID = 'pdfium-rebuilt-binary-not-integrated'


class PdfiumBundleError(RuntimeError):
    """The PDFium material attachment is changed, unsafe, or incomplete."""


def _read_json(path: Path, label: str) -> dict:
    try:
        if not path.is_file() or pdfium._is_link_or_reparse_point(path):
            raise PdfiumBundleError(f'{label} is missing or unsafe: {path}')
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PdfiumBundleError(f'{label} is invalid: {path}') from exc
    if not isinstance(value, dict):
        raise PdfiumBundleError(f'{label} must be a JSON object: {path}')
    return value


def _attachment_entry(config: dict, main_manifest: Path) -> dict:
    main = _read_json(main_manifest, 'Main source manifest')
    matches = [
        item for item in main.get('supplemental_source_sets', [])
        if isinstance(item, dict) and item.get('id') == config['id']
    ]
    expected_evidence = 1 + len(config['recursive_deps'])
    if (len(matches) != 1
            or matches[0].get('parent_source_id')
            != config['parent_source_id']
            or matches[0].get('manifest') != CONFIG_NAME
            or matches[0].get('binary_material_audit') != BINARY_AUDIT_NAME
            or matches[0].get('attachment') != ATTACHMENT_DIR
            or matches[0].get('git_archive_count')
            != config['material_counts']['git']
            or matches[0].get('binary_material_archive_count')
            != (config['material_counts']['cipd']
                + config['material_counts']['gcs']
                + config['observed_auxiliary_material_count'])
            or matches[0].get('deps_evidence_count') != expected_evidence):
        raise PdfiumBundleError(
            'Main source manifest does not trust this PDFium attachment.')
    return matches[0]


def _attachment_blocker(main_manifest: Path, *, resolved: bool) -> dict:
    main = _read_json(main_manifest, 'Main source manifest')
    matches = [
        item for item in main.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') == ATTACHMENT_BLOCKER_ID
    ]
    if (len(matches) != 1
            or matches[0].get('resolved') is not resolved
            or not str(matches[0].get('description', '')).strip()):
        state = 'resolved' if resolved else 'unresolved'
        raise PdfiumBundleError(
            f'Main source manifest must keep exactly one {state} '
            f'{ATTACHMENT_BLOCKER_ID} blocker.')
    return matches[0]


def _verify_bundle_manifest(config: dict, main_manifest: Path) -> None:
    """Require the bundle's DEPS and rebuild blockers to resolve together."""
    try:
        main = pdfium.verify_main_parent_pin(config, main_manifest)
    except pdfium.PdfiumDepsError as exc:
        raise PdfiumBundleError(str(exc)) from exc
    blockers = main.get('release_blockers')
    if not isinstance(blockers, list):
        raise PdfiumBundleError('Bundle manifest must list release blockers.')
    deps_id = 'pdfium-deps-source-bundle-incomplete'
    deps = [
        item for item in blockers
        if isinstance(item, dict) and item.get('id') == deps_id
    ]
    if len(deps) != 1 or not isinstance(deps[0].get('resolved'), bool):
        raise PdfiumBundleError(
            f'Bundle manifest must have exactly one {deps_id} blocker '
            'with a boolean resolved field.')
    deps_resolved = deps[0]['resolved']
    rebuild = [
        item for item in blockers
        if isinstance(item, dict) and item.get('id') == REBUILD_BLOCKER_ID
    ]
    if not rebuild and not deps_resolved:
        return
    if len(rebuild) != 1 or rebuild[0].get('resolved') is not deps_resolved:
        raise PdfiumBundleError(
            f'Bundle manifest must have exactly one {REBUILD_BLOCKER_ID} '
            f'blocker with a boolean resolved field matching {deps_id}.')


def _exact_children(root: Path, expected: set[str], label: str) -> None:
    if not root.is_dir() or pdfium._is_link_or_reparse_point(root):
        raise PdfiumBundleError(f'{label} is missing or unsafe: {root}')
    try:
        children = list(root.iterdir())
    except OSError as exc:
        raise PdfiumBundleError(f'Cannot inspect {label}: {root}') from exc
    if ({child.name for child in children} != expected
            or any(pdfium._is_link_or_reparse_point(child)
                   for child in children)):
        raise PdfiumBundleError(f'{label} inventory is not exact.')


def _copy_exact_files(source: Path, destination: Path) -> None:
    if not source.is_dir() or pdfium._is_link_or_reparse_point(source):
        raise PdfiumBundleError(f'Unsafe material source directory: {source}')
    destination.mkdir()
    for item in source.iterdir():
        if not item.is_file() or pdfium._is_link_or_reparse_point(item):
            raise PdfiumBundleError(
                f'Material source contains a non-regular file: {item}')
        shutil.copyfile(item, destination / item.name)


def _material_verification(config_path: Path, config: dict,
                           git_archives: Path, binary_materials: Path,
                           binary_audit: Path) -> dict:
    result = pdfium.verify_material_archives(
        config_path, git_archives, binary_materials,
        binary_audit=binary_audit, main_manifest=None)
    audit = pdfium.load_binary_material_audit(binary_audit, config)
    result.update({
        'id': config['id'],
        'config_filename': CONFIG_NAME,
        'config_sha256': pdfium.sha256_file(config_path),
        'binary_material_audit_filename': BINARY_AUDIT_NAME,
        'binary_material_audit_sha256': pdfium.sha256_file(binary_audit),
        'source_mapping_complete': audit['source_mapping_complete'],
        'license_mapping_complete': audit['license_mapping_complete'],
    })
    return result


def _verify_material_verification(path: Path, expected: dict) -> None:
    actual = _read_json(path, 'PDFium material verification')
    if actual != expected:
        raise PdfiumBundleError(
            'PDFium material-verification record differs from exact inputs.')


def _copy_config(config_path: Path, destination: Path) -> None:
    if destination.exists() or destination.is_symlink():
        if (not destination.is_file()
                or pdfium._is_link_or_reparse_point(destination)
                or destination.read_bytes() != config_path.read_bytes()):
            raise PdfiumBundleError(
                'Bundled PDFium dependency config is unsafe or changed.')
        return
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{destination.name}.', suffix='.tmp', dir=destination.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(config_path.read_bytes())
        os.replace(temporary_name, destination)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def _verify_attachment(config_path: Path, main_source_bundle: Path,
                       output: Path | None, *, binary_audit: Path,
                       blocker_resolved: bool) -> dict:
    """Verify a packaged attachment entirely offline.

    A successful return proves preservation of the reviewed material bytes;
    it does not assert that their corresponding-source mappings are complete.
    """
    try:
        config = pdfium.load_config(config_path)
    except pdfium.PdfiumDepsError as exc:
        raise PdfiumBundleError(str(exc)) from exc
    if (not main_source_bundle.is_dir()
            or pdfium._is_link_or_reparse_point(main_source_bundle)):
        raise PdfiumBundleError(
            f'Main source bundle is missing or unsafe: {main_source_bundle}')
    main_source_bundle = main_source_bundle.resolve()
    main_manifest = main_source_bundle / pdfium.OUTPUT_MANIFEST
    entry = _attachment_entry(config, main_manifest)
    _verify_bundle_manifest(config, main_manifest)
    _attachment_blocker(main_manifest, resolved=blocker_resolved)
    attachment = (output or (main_source_bundle / entry['attachment'])).resolve()
    if attachment.parent != main_source_bundle or attachment.name != ATTACHMENT_DIR:
        raise PdfiumBundleError(
            'PDFium attachment must be directly inside the main source bundle.')
    packaged_config = main_source_bundle / CONFIG_NAME
    if (not packaged_config.is_file()
            or pdfium._is_link_or_reparse_point(packaged_config)
            or packaged_config.read_bytes() != config_path.read_bytes()):
        raise PdfiumBundleError(
            'Packaged PDFium dependency config is missing or changed.')
    packaged_audit = main_source_bundle / BINARY_AUDIT_NAME
    if (not packaged_audit.is_file()
            or pdfium._is_link_or_reparse_point(packaged_audit)
            or packaged_audit.read_bytes() != binary_audit.read_bytes()):
        raise PdfiumBundleError(
            'Packaged PDFium binary-material audit is missing or changed.')
    try:
        pdfium.verify_output(
            config_path, attachment, main_manifest=None,
            allow_incomplete=True)
        expected = _material_verification(
            config_path, config, attachment / GIT_DIR,
            attachment / BINARY_DIR, binary_audit)
    except pdfium.PdfiumDepsError as exc:
        raise PdfiumBundleError(str(exc)) from exc
    _verify_material_verification(
        attachment / MATERIAL_VERIFICATION, expected)
    _exact_children(attachment, {
        pdfium.OUTPUT_MANIFEST,
        pdfium.EVIDENCE_DIR,
        GIT_DIR,
        BINARY_DIR,
        MATERIAL_VERIFICATION,
    }, 'PDFium attachment')
    return expected


def verify_attachment(config_path: Path, main_source_bundle: Path,
                      output: Path | None = None, *,
                      binary_audit: Path = pdfium.DEFAULT_BINARY_AUDIT) -> dict:
    return _verify_attachment(
        config_path, main_source_bundle, output,
        binary_audit=binary_audit, blocker_resolved=True)


def resolve_attachment(config_path: Path, main_source_bundle: Path,
                       output: Path | None = None, *,
                       binary_audit: Path = pdfium.DEFAULT_BINARY_AUDIT) -> dict:
    """Resolve only the generated attachment blocker after full verification."""
    value = _verify_attachment(
        config_path, main_source_bundle, output,
        binary_audit=binary_audit, blocker_resolved=False)
    manifest_path = main_source_bundle.resolve() / pdfium.OUTPUT_MANIFEST
    main = _read_json(manifest_path, 'Main source manifest')
    blocker = next(
        item for item in main['release_blockers']
        if item.get('id') == ATTACHMENT_BLOCKER_ID)
    original = str(blocker['description']).split(
        ' Attached and verified ', 1)[0]
    blocker.update({
        'resolved': True,
        'description': (
            original + ' Attached and verified '
            f'{value["git_archive_count"]} Git archives, '
            f'{value["binary_material_archive_count"]} binary materials, '
            f'and {value["embedded_evidence_count"]} embedded evidence '
            'records; corresponding-source/rebuild blockers remain.'),
    })
    pdfium._atomic_json(manifest_path, main)
    return verify_attachment(
        config_path, main_source_bundle, output,
        binary_audit=binary_audit)


def prepare_attachment(config_path: Path, main_source_bundle: Path,
                       recursive_deps: Path, git_archives: Path,
                       binary_materials: Path, *,
                       root_archive: Path | None = None,
                       output: Path | None = None,
                       binary_audit: Path = pdfium.DEFAULT_BINARY_AUDIT) -> dict:
    """Copy all exact PDFium materials into a self-verifying attachment."""
    try:
        config = pdfium.load_config(config_path)
    except pdfium.PdfiumDepsError as exc:
        raise PdfiumBundleError(str(exc)) from exc
    if (not main_source_bundle.is_dir()
            or pdfium._is_link_or_reparse_point(main_source_bundle)):
        raise PdfiumBundleError(
            f'Main source bundle is missing or unsafe: {main_source_bundle}')
    main_source_bundle = main_source_bundle.resolve()
    main_manifest = main_source_bundle / pdfium.OUTPUT_MANIFEST
    entry = _attachment_entry(config, main_manifest)
    _attachment_blocker(main_manifest, resolved=False)
    target = (output or (main_source_bundle / entry['attachment'])).absolute()
    if target.exists() or target.is_symlink():
        raise PdfiumBundleError(
            f'Refusing to merge into an existing PDFium attachment: {target}')
    if target.parent.resolve() != main_source_bundle or target.name != ATTACHMENT_DIR:
        raise PdfiumBundleError(
            'PDFium attachment must be directly inside the main source bundle.')
    archive = root_archive or (
        main_source_bundle / 'archives' / config['parent_source_filename'])
    expected_verification = _material_verification(
        config_path, config, git_archives, binary_materials, binary_audit)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
            prefix='.pdfium-deps.', dir=target.parent) as temporary_name:
        staging = Path(temporary_name) / ATTACHMENT_DIR
        try:
            pdfium.prepare(
                config_path, archive, staging,
                recursive_deps=recursive_deps,
                main_manifest=main_manifest,
                allow_incomplete=True)
        except pdfium.PdfiumDepsError as exc:
            raise PdfiumBundleError(str(exc)) from exc
        _copy_exact_files(git_archives, staging / GIT_DIR)
        _copy_exact_files(binary_materials, staging / BINARY_DIR)
        pdfium._atomic_json(
            staging / MATERIAL_VERIFICATION, expected_verification)
        # Verify the complete staged tree before making it visible.
        try:
            pdfium.verify_output(
                config_path, staging, main_manifest=main_manifest,
                allow_incomplete=True)
            pdfium.verify_git_archive_inventory(config, staging / GIT_DIR)
            pdfium.verify_binary_material_archives(
                config, staging / BINARY_DIR)
        except pdfium.PdfiumDepsError as exc:
            raise PdfiumBundleError(str(exc)) from exc
        _verify_material_verification(
            staging / MATERIAL_VERIFICATION, expected_verification)
        _exact_children(staging, {
            pdfium.OUTPUT_MANIFEST,
            pdfium.EVIDENCE_DIR,
            GIT_DIR,
            BINARY_DIR,
            MATERIAL_VERIFICATION,
        }, 'Staged PDFium attachment')
        _copy_config(config_path, main_source_bundle / CONFIG_NAME)
        _copy_config(binary_audit, main_source_bundle / BINARY_AUDIT_NAME)
        os.replace(staging, target)
    return resolve_attachment(
        config_path, main_source_bundle, target,
        binary_audit=binary_audit)


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Attach exact PDFium inputs without claiming release readiness')
    subparsers = parser.add_subparsers(dest='command', required=True)
    prepare_parser = subparsers.add_parser('prepare')
    verify_parser = subparsers.add_parser('verify')
    resolve_parser = subparsers.add_parser('resolve-attachment')
    for action in (prepare_parser, verify_parser, resolve_parser):
        action.add_argument('--config', type=Path,
                            default=pdfium.DEFAULT_CONFIG)
        action.add_argument('--main-source-bundle', type=Path, required=True)
        action.add_argument('--output', type=Path)
        action.add_argument('--binary-audit', type=Path,
                            default=pdfium.DEFAULT_BINARY_AUDIT)
    prepare_parser.add_argument('--root-archive', type=Path)
    prepare_parser.add_argument('--recursive-deps', type=Path, required=True)
    prepare_parser.add_argument('--git-archives', type=Path, required=True)
    prepare_parser.add_argument('--binary-materials', type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'prepare':
            result = prepare_attachment(
                args.config, args.main_source_bundle, args.recursive_deps,
                args.git_archives, args.binary_materials,
                root_archive=args.root_archive, output=args.output,
                binary_audit=args.binary_audit)
        elif args.command == 'verify':
            result = verify_attachment(
                args.config, args.main_source_bundle, args.output,
                binary_audit=args.binary_audit)
        else:
            result = resolve_attachment(
                args.config, args.main_source_bundle, args.output,
                binary_audit=args.binary_audit)
    except PdfiumBundleError as exc:
        print(f'PDFium material attachment failed: {exc}', file=sys.stderr)
        return 1
    print(
        f'Verified {result["git_archive_count"]} Git archives and '
        f'{result["binary_material_archive_count"]} binary materials; '
        'release blockers remain unresolved.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
