#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Download and verify every exact wheel named by the Windows release lock."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOCK = PROJECT_ROOT / 'requirements-windows.lock'
DEFAULT_OUTPUT = PROJECT_ROOT / 'artifacts' / 'windows-wheelhouse'
TARGET = 'CPython 3.14 / Windows x86-64 (win_amd64)'
MANIFEST_NAME = 'wheelhouse-manifest.json'
WHEEL_COMMENT = re.compile(r'^# Wheel: (?P<filename>[^/\\]+\.whl)$')
LOCK_LINE = re.compile(
    r'^(?P<name>[A-Za-z0-9_.-]+)==(?P<version>[^\s]+) '
    r'--hash=sha256:(?P<digest>[0-9a-f]{64})$')


class WheelhouseError(RuntimeError):
    """The locked wheel set cannot be prepared or verified safely."""


@dataclass(frozen=True)
class LockedWheel:
    name: str
    version: str
    filename: str
    sha256: str


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def is_link_or_reparse_point(path: Path) -> bool:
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


def parse_lock(path: Path) -> tuple[LockedWheel, ...]:
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except OSError as exc:
        raise WheelhouseError(f'Cannot read Windows lock: {path}') from exc
    if f'# Target: {TARGET}' not in lines:
        raise WheelhouseError(f'Windows lock target must be exactly: {TARGET}')

    pending_filename: str | None = None
    wheels: list[LockedWheel] = []
    seen_names: set[str] = set()
    seen_files: set[str] = set()
    for number, original in enumerate(lines, 1):
        line = original.strip()
        comment = WHEEL_COMMENT.fullmatch(line)
        if comment:
            if pending_filename is not None:
                raise WheelhouseError(
                    f'Wheel comment at line {number - 1} has no lock entry.')
            pending_filename = comment.group('filename')
            continue
        if not line or line.startswith('#'):
            continue
        match = LOCK_LINE.fullmatch(line)
        if match is None or pending_filename is None:
            raise WheelhouseError(
                f'Invalid or unpaired Windows lock line {number}: {original}')
        canonical_name = canonicalize_name(match.group('name'))
        version = Version(match.group('version'))
        try:
            wheel_name, wheel_version, _build, _tags = parse_wheel_filename(
                pending_filename)
        except (TypeError, ValueError) as exc:
            raise WheelhouseError(
                f'Invalid wheel filename: {pending_filename}') from exc
        if canonicalize_name(wheel_name) != canonical_name:
            raise WheelhouseError(
                f'Wheel filename and lock name disagree: {pending_filename}')
        if wheel_version != version:
            raise WheelhouseError(
                f'Wheel filename and lock version disagree: {pending_filename}')
        folded_filename = pending_filename.casefold()
        if canonical_name in seen_names or folded_filename in seen_files:
            raise WheelhouseError(
                f'Duplicate package or wheel in lock: {pending_filename}')
        seen_names.add(canonical_name)
        seen_files.add(folded_filename)
        wheels.append(LockedWheel(
            name=canonical_name,
            version=str(version),
            filename=pending_filename,
            sha256=match.group('digest'),
        ))
        pending_filename = None
    if pending_filename is not None:
        raise WheelhouseError('Final wheel comment has no lock entry.')
    if not wheels:
        raise WheelhouseError('Windows lock contains no wheels.')
    return tuple(wheels)


def verify_directory(
        output: Path, wheels: tuple[LockedWheel, ...], *,
        require_manifest: bool, lock_digest: str) -> None:
    if (not output.is_dir() or is_link_or_reparse_point(output)):
        raise WheelhouseError(f'Wheelhouse is missing or unsafe: {output}')
    expected = {wheel.filename.casefold(): wheel for wheel in wheels}
    # A previous, atomically generated manifest may be present while wheels
    # are being refreshed. It is validated after the new download succeeds.
    allowed = {*expected, MANIFEST_NAME.casefold()}
    actual: dict[str, Path] = {}
    for path in output.iterdir():
        folded = path.name.casefold()
        if folded in actual:
            raise WheelhouseError(
                f'Case-insensitive duplicate in wheelhouse: {path.name}')
        if (not path.is_file() or is_link_or_reparse_point(path)
                or folded not in allowed):
            raise WheelhouseError(f'Unexpected wheelhouse entry: {path.name}')
        actual[folded] = path
    missing = [
        wheel.filename for key, wheel in expected.items() if key not in actual]
    if missing:
        raise WheelhouseError(
            'Wheelhouse is incomplete: ' + ', '.join(sorted(missing)))
    for key, wheel in expected.items():
        if sha256_file(actual[key]) != wheel.sha256:
            raise WheelhouseError(
                f'Locked wheel hash mismatch: {wheel.filename}')

    if require_manifest:
        manifest_path = actual.get(MANIFEST_NAME.casefold())
        if manifest_path is None:
            raise WheelhouseError('Wheelhouse manifest is missing.')
        try:
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise WheelhouseError('Wheelhouse manifest is invalid.') from exc
        expected_manifest = render_manifest(wheels, lock_digest)
        if manifest != expected_manifest:
            raise WheelhouseError(
                'Wheelhouse manifest does not match the lock and wheel set.')


def render_manifest(
        wheels: tuple[LockedWheel, ...], lock_digest: str) -> dict:
    return {
        'schema_version': 1,
        'target': TARGET,
        'lock_sha256': lock_digest,
        'wheels': [asdict(wheel) for wheel in wheels],
    }


def write_manifest(
        output: Path, wheels: tuple[LockedWheel, ...], lock_digest: str) -> None:
    value = render_manifest(wheels, lock_digest)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f'.{MANIFEST_NAME}.', suffix='.tmp', dir=output)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write('\n')
        os.replace(temporary_name, output / MANIFEST_NAME)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def prepare(lock: Path, output: Path, *, verify_only: bool = False) -> int:
    lock = lock.resolve()
    wheels = parse_lock(lock)
    lock_digest = sha256_file(lock)
    requested_output = output.absolute()
    if (requested_output.exists()
            and (not requested_output.is_dir()
                 or is_link_or_reparse_point(requested_output))):
        raise WheelhouseError(
            f'Wheelhouse output is not a safe directory: {requested_output}')
    output = requested_output.resolve()

    if verify_only:
        verify_directory(
            output, wheels, require_manifest=True, lock_digest=lock_digest)
        return len(wheels)

    output.mkdir(parents=True, exist_ok=True)
    existing = {path.name.casefold(): path for path in output.iterdir()}
    allowed_existing = {
        *(wheel.filename.casefold() for wheel in wheels),
        MANIFEST_NAME.casefold(),
    }
    unexpected = sorted(
        path.name for folded, path in existing.items()
        if folded not in allowed_existing)
    if unexpected:
        raise WheelhouseError(
            'Refusing wheelhouse with unexpected entries: '
            + ', '.join(unexpected))
    expected_by_name = {wheel.filename.casefold(): wheel for wheel in wheels}
    for folded, path in existing.items():
        wheel = expected_by_name.get(folded)
        if wheel is None:
            continue
        if (not path.is_file() or is_link_or_reparse_point(path)
                or sha256_file(path) != wheel.sha256):
            raise WheelhouseError(
                f'Refusing invalid cached wheel: {path.name}')

    command = [
        sys.executable, '-m', 'pip', 'download',
        '--disable-pip-version-check',
        '--dest', str(output),
        '--only-binary=:all:',
        '--platform', 'win_amd64',
        '--python-version', '3.14',
        '--implementation', 'cp',
        '--abi', 'cp314',
        '--no-deps',
        '--require-hashes',
        '-r', str(lock),
    ]
    try:
        completed = subprocess.run(command, check=False, shell=False)
    except OSError as exc:
        raise WheelhouseError(f'Could not start pip download: {exc}') from exc
    if completed.returncode:
        raise WheelhouseError(
            f'pip download failed with exit code {completed.returncode}.')
    # Reject a resolver choosing another compatible file even if a package
    # index changes after the lock was created.
    verify_directory(
        output, wheels, require_manifest=False, lock_digest=lock_digest)
    write_manifest(output, wheels, lock_digest)
    verify_directory(
        output, wheels, require_manifest=True, lock_digest=lock_digest)
    return len(wheels)


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Prepare the exact EasySort Windows release wheelhouse')
    parser.add_argument('--lock', type=Path, default=DEFAULT_LOCK)
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--verify-only', action='store_true')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        count = prepare(
            args.lock, args.output, verify_only=args.verify_only)
    except WheelhouseError as exc:
        print(f'Windows wheelhouse failed: {exc}', file=sys.stderr)
        return 1
    action = 'Verified' if args.verify_only else 'Prepared and verified'
    print(f'{action} {count} exact Windows wheels in {args.output}.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
