#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind the FFmpeg evidence artifact to one GitHub Actions workflow run.

The Store candidate consumes a large corresponding-source bundle produced by
the preceding Linux/Windows FFmpeg jobs.  ``actions/download-artifact`` is
already scoped to the current run when no run id is supplied, but this file
adds a content inventory and explicit repository/commit/run binding that is
recomputed by the receiving job.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path

try:
    from tools import ffmpeg_relink
except ImportError:  # Direct execution from the tools directory.
    import ffmpeg_relink  # type: ignore[no-redef]


SCHEMA_VERSION = 1
BUILD_PROFILE = 'store-no-heif'
LOCK_FILENAME = 'requirements-windows-store.lock'
ARTIFACT_NAME = 'ffmpeg-relink-evidence'
SOURCE_DIRECTORY = 'Third-Party Sources'
OUTPUT_FILENAME = 'STORE-CANDIDATE-HANDOFF.json'
HEX_COMMIT = re.compile(r'^(?:[0-9a-f]{40}|[0-9a-f]{64})$')
REPOSITORY = re.compile(
    r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')
POSITIVE_INTEGER = re.compile(r'^[1-9][0-9]*$')
CHUNK_SIZE = 1024 * 1024


class HandoffError(RuntimeError):
    """The artifact is stale, incomplete, changed, or unsafe."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _is_link_or_reparse(path: Path) -> bool:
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


def _regular_file(path: Path, label: str) -> Path:
    if not path.is_file() or _is_link_or_reparse(path):
        raise HandoffError(f'{label} is missing or unsafe: {path}')
    return path


def _identity(
        repository: str, source_commit: str, run_id: str,
        run_attempt: str) -> dict[str, str]:
    if not REPOSITORY.fullmatch(repository):
        raise HandoffError('Repository must be an owner/name identifier.')
    if not HEX_COMMIT.fullmatch(source_commit):
        raise HandoffError('Source commit must be a full lowercase Git hash.')
    if not POSITIVE_INTEGER.fullmatch(run_id):
        raise HandoffError('Workflow run id must be a positive integer.')
    if not POSITIVE_INTEGER.fullmatch(run_attempt):
        raise HandoffError('Workflow run attempt must be a positive integer.')
    return {
        'repository': repository,
        'source_commit': source_commit,
        'workflow_run_id': run_id,
        'workflow_run_attempt': run_attempt,
    }


def _read_json(path: Path, label: str) -> dict:
    _regular_file(path, label)
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise HandoffError(f'{label} is not valid JSON: {path}') from exc
    if not isinstance(value, dict):
        raise HandoffError(f'{label} must contain a JSON object.')
    return value


def _inventory(root: Path) -> list[dict[str, object]]:
    if not root.is_dir() or _is_link_or_reparse(root):
        raise HandoffError(f'Artifact root is missing or unsafe: {root}')
    resolved_root = root.resolve()
    records: list[dict[str, object]] = []
    folded_paths: set[str] = set()
    for current, directories, filenames in os.walk(root, topdown=True):
        current_path = Path(current)
        if _is_link_or_reparse(current_path):
            raise HandoffError(
                f'Artifact contains a linked directory: {current_path}')
        directories.sort(key=str.casefold)
        filenames.sort(key=str.casefold)
        for name in directories:
            directory = current_path / name
            if _is_link_or_reparse(directory):
                raise HandoffError(
                    f'Artifact contains a linked directory: {directory}')
        for name in filenames:
            path = current_path / name
            if not path.is_file() or _is_link_or_reparse(path):
                raise HandoffError(
                    f'Artifact contains a non-regular file: {path}')
            resolved = path.resolve()
            if resolved_root not in resolved.parents:
                raise HandoffError(
                    f'Artifact file escapes its root: {path}')
            relative = path.relative_to(root).as_posix()
            # The evidence inventories every other artifact byte.  Excluding
            # its one fixed top-level filename avoids a self-referential hash.
            if relative == OUTPUT_FILENAME:
                continue
            folded = relative.casefold()
            if folded in folded_paths:
                raise HandoffError(
                    f'Artifact has a case-insensitive path collision: {relative}')
            folded_paths.add(folded)
            records.append({
                'path': relative,
                'size': path.stat().st_size,
                'sha256': sha256_file(path),
            })
    if not records:
        raise HandoffError('Artifact contains no files.')
    return sorted(records, key=lambda item: str(item['path']).casefold())


def create_evidence(
        artifact_root: Path, *, repository: str, source_commit: str,
        run_id: str, run_attempt: str) -> dict:
    """Re-verify the resolved FFmpeg bundle and inventory every artifact byte."""
    identity = _identity(repository, source_commit, run_id, run_attempt)
    artifact_root = artifact_root.resolve()
    if not artifact_root.is_dir() or _is_link_or_reparse(artifact_root):
        raise HandoffError(
            f'Artifact root is missing or unsafe: {artifact_root}')
    required_top_level = {
        SOURCE_DIRECTORY,
        OUTPUT_FILENAME,
        *ffmpeg_relink.ATTACHMENT_FILENAMES.values(),
    }
    # The upload layout carries the five canonical evidence inputs.  Profile
    # and documentation live only inside the nested attachment, not at root.
    required_top_level.discard(
        ffmpeg_relink.ATTACHMENT_FILENAMES['profile'])
    required_top_level.discard(
        ffmpeg_relink.ATTACHMENT_FILENAMES['documentation'])
    actual_top_level = {path.name for path in artifact_root.iterdir()}
    # Creation happens immediately before OUTPUT_FILENAME exists; verification
    # happens after it is present.
    if actual_top_level not in (
            required_top_level, required_top_level - {OUTPUT_FILENAME}):
        raise HandoffError(
            'FFmpeg evidence artifact top-level entries do not match the '
            'reviewed contract.')
    source_root = artifact_root / SOURCE_DIRECTORY
    source_manifest_path = source_root / 'manifest.json'
    source_manifest = _read_json(
        source_manifest_path, 'Store corresponding-source manifest')
    if (source_manifest.get('build_profile') != BUILD_PROFILE
            or source_manifest.get('dependency_lock_filename')
            != LOCK_FILENAME):
        raise HandoffError(
            'FFmpeg source artifact is not bound to the Store profile and lock.')
    try:
        attachment = ffmpeg_relink.verify_main_attachment(source_root)
    except ffmpeg_relink.RelinkError as exc:
        raise HandoffError(
            f'FFmpeg source attachment is invalid: {exc}') from exc
    attachment_manifest = _regular_file(
        source_root / ffmpeg_relink.ATTACHMENT_DIR_NAME
        / ffmpeg_relink.ATTACHMENT_MANIFEST_NAME,
        'FFmpeg attachment manifest')
    final_evidence = _regular_file(
        artifact_root / ffmpeg_relink.ATTACHMENT_FILENAMES['final'],
        'Final FFmpeg evidence')
    build_evidence = _regular_file(
        artifact_root / ffmpeg_relink.ATTACHMENT_FILENAMES['build'],
        'FFmpeg build evidence')
    input_evidence = _regular_file(
        artifact_root / ffmpeg_relink.ATTACHMENT_FILENAMES['inputs'],
        'FFmpeg input evidence')
    smoke_evidence = _regular_file(
        artifact_root / ffmpeg_relink.ATTACHMENT_FILENAMES['smoke'],
        'FFmpeg smoke evidence')
    rebuilt_binary = _regular_file(
        artifact_root / ffmpeg_relink.ATTACHMENT_FILENAMES['rebuilt'],
        'Rebuilt FFmpeg binary')
    try:
        final_value = ffmpeg_relink.verify_final_evidence(
            final_evidence, build_evidence, smoke_evidence, rebuilt_binary,
            profile_path=(source_root / ffmpeg_relink.ATTACHMENT_DIR_NAME
                          / ffmpeg_relink.ATTACHMENT_FILENAMES['profile']),
            source_manifest_path=source_manifest_path,
            input_evidence_path=input_evidence)
    except ffmpeg_relink.RelinkError as exc:
        raise HandoffError(f'Final FFmpeg evidence is invalid: {exc}') from exc
    if (final_value.get('rebuilt_binary_sha256')
            != attachment.get('rebuilt_binary_sha256')):
        raise HandoffError(
            'Top-level FFmpeg evidence and nested attachment disagree.')
    files = _inventory(artifact_root)
    return {
        'schema_version': SCHEMA_VERSION,
        'artifact_name': ARTIFACT_NAME,
        'build_profile': BUILD_PROFILE,
        'dependency_lock_filename': LOCK_FILENAME,
        **identity,
        'source_manifest_sha256': sha256_file(source_manifest_path),
        'ffmpeg_attachment_manifest_sha256': sha256_file(attachment_manifest),
        'ffmpeg_final_evidence_sha256': sha256_file(final_evidence),
        'rebuilt_binary_sha256': attachment.get('rebuilt_binary_sha256'),
        'file_count': len(files),
        'files': files,
    }


def _atomic_json(path: Path, value: dict) -> None:
    if path.exists() or path.is_symlink():
        raise HandoffError(f'Refusing to overwrite handoff evidence: {path}')
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(
                descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2,
                      sort_keys=True)
            stream.write('\n')
        if path.exists() or path.is_symlink():
            raise HandoffError(
                f'Refusing to overwrite handoff evidence: {path}')
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _fixed_evidence_path(artifact_root: Path, candidate: Path) -> Path:
    """Return the fixed evidence path while accepting harmless path aliases.

    Windows may spell the same directory with an 8.3 short name even after
    ``artifact_root.resolve()`` has expanded it.  Compare the parent directory
    by filesystem identity instead of by string, but reject a symlink,
    junction, or other reparse point before doing so.  The returned path uses
    the already verified artifact-root spelling, avoiding later operations
    through the caller's alias.
    """
    candidate = Path(os.path.abspath(os.fspath(candidate)))
    parent = candidate.parent
    if candidate.name != OUTPUT_FILENAME:
        raise HandoffError(
            f'Handoff evidence must use the fixed artifact path: '
            f'{OUTPUT_FILENAME}')
    try:
        same_parent = (
            parent.is_dir()
            and not _is_link_or_reparse(parent)
            and os.path.samefile(parent, artifact_root))
    except OSError:
        same_parent = False
    if not same_parent:
        raise HandoffError(
            f'Handoff evidence must use the fixed artifact path: '
            f'{OUTPUT_FILENAME}')
    return artifact_root / OUTPUT_FILENAME


def write_evidence(
        artifact_root: Path, output: Path, *, repository: str,
        source_commit: str, run_id: str, run_attempt: str) -> dict:
    artifact_root = artifact_root.resolve()
    output_absolute = _fixed_evidence_path(artifact_root, output)
    value = create_evidence(
        artifact_root, repository=repository, source_commit=source_commit,
        run_id=run_id, run_attempt=run_attempt)
    _atomic_json(output_absolute, value)
    return value


def verify_evidence(
        artifact_root: Path, evidence_path: Path, *, repository: str,
        source_commit: str, run_id: str, run_attempt: str) -> dict:
    artifact_root = artifact_root.resolve()
    evidence_path = _fixed_evidence_path(artifact_root, evidence_path)
    recorded = _read_json(evidence_path, 'Store candidate handoff evidence')
    expected = create_evidence(
        artifact_root, repository=repository, source_commit=source_commit,
        run_id=run_id, run_attempt=run_attempt)
    if recorded != expected:
        raise HandoffError(
            'Store candidate handoff evidence is stale or does not match.')
    return expected


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Create or verify the same-run Store evidence handoff')
    subparsers = parser.add_subparsers(dest='command', required=True)
    for name in ('create', 'verify'):
        command = subparsers.add_parser(name)
        command.add_argument('--artifact-root', type=Path, required=True)
        command.add_argument('--repository', required=True)
        command.add_argument('--source-commit', required=True)
        command.add_argument('--run-id', required=True)
        command.add_argument('--run-attempt', required=True)
        if name == 'create':
            command.add_argument('--output', type=Path, required=True)
        else:
            command.add_argument('--evidence', type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'create':
            value = write_evidence(
                args.artifact_root, args.output,
                repository=args.repository,
                source_commit=args.source_commit,
                run_id=args.run_id, run_attempt=args.run_attempt)
            print(
                f'Created Store handoff for {value["file_count"]} files: '
                f'{args.output}')
        else:
            value = verify_evidence(
                args.artifact_root, args.evidence,
                repository=args.repository,
                source_commit=args.source_commit,
                run_id=args.run_id, run_attempt=args.run_attempt)
            print(
                f'Verified same-run Store handoff for '
                f'{value["file_count"]} files.')
    except HandoffError as exc:
        print(f'Store candidate handoff failed: {exc}', file=os.sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
