#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail early when a Store build cannot safely hold its planned copies.

The Store evidence tree intentionally contains large corresponding-source
archives.  This helper measures exact on-disk inputs and compares a
conservative copy budget with the free space on the workspace volume.  It does
not delete, compress, download, or otherwise modify any measured input.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path


GIB = 1024 ** 3


class DiskBudgetError(RuntimeError):
    """The requested measurement is unsafe or has insufficient headroom."""


def _is_indirection(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, 'is_junction', None)
    return bool(callable(is_junction) and is_junction())


def _inside(path: Path, workspace: Path) -> Path:
    requested = (
        Path(os.path.abspath(os.fspath(path)))
        if path.is_absolute()
        else workspace / path)
    try:
        relative = requested.relative_to(workspace)
    except ValueError:
        relative = None
        # Windows can expose ``workspace`` through an 8.3 short spelling.
        # Match only a real, non-reparse ancestor and keep every descendant
        # component lexical so a child symlink or junction remains visible to
        # ``tree_size`` instead of being resolved away.
        for ancestor in (requested, *requested.parents):
            try:
                if (ancestor.is_dir()
                        and not _is_indirection(ancestor)
                        and os.path.samefile(ancestor, workspace)):
                    relative = requested.relative_to(ancestor)
                    break
            except OSError:
                continue
    if (relative is None
            or any(part in {'', '.', '..'} for part in relative.parts)):
        raise DiskBudgetError(
            f'Measured path escapes the workspace: {requested}')
    current = workspace
    for component in relative.parts:
        current /= component
        try:
            current.lstat()
        except FileNotFoundError:
            # ``tree_size`` reports the missing requested path.  With ``..``
            # rejected above, no later lexical component can already exist.
            break
        except OSError as exc:
            raise DiskBudgetError(
                f'Measured path cannot be verified safely: {current}') from exc
        if _is_indirection(current):
            raise DiskBudgetError(
                f'Measured path contains an unsafe link or reparse point: '
                f'{current}')
    return workspace / relative


def tree_size(path: Path, workspace: Path) -> tuple[int, int]:
    """Return byte/file counts without following links or junctions."""
    path = _inside(path, workspace)
    if not path.exists() or _is_indirection(path):
        raise DiskBudgetError(f'Measured path is missing or unsafe: {path}')
    if path.is_file():
        return path.stat().st_size, 1
    if not path.is_dir():
        raise DiskBudgetError(f'Measured path is not a file or directory: {path}')
    size = 0
    count = 0
    for root, directories, filenames in os.walk(path, followlinks=False):
        root_path = Path(root)
        for name in directories:
            child = root_path / name
            if _is_indirection(child):
                raise DiskBudgetError(
                    f'Measured tree contains an unsafe directory link: {child}')
        for name in filenames:
            child = root_path / name
            if _is_indirection(child) or not child.is_file():
                raise DiskBudgetError(
                    f'Measured tree contains an unsafe file: {child}')
            size += child.stat().st_size
            count += 1
    return size, count


def evaluate(
        workspace: Path, planned: list[tuple[Path, int]], measured: list[Path],
        reserve_bytes: int, *, free_bytes: int | None = None) -> dict:
    workspace = workspace.resolve()
    if not workspace.is_dir() or _is_indirection(workspace):
        raise DiskBudgetError(f'Workspace is missing or unsafe: {workspace}')
    if reserve_bytes < 0:
        raise DiskBudgetError('Reserve bytes must not be negative.')
    if not planned:
        raise DiskBudgetError('At least one planned copy is required.')

    measurement_cache: dict[Path, tuple[int, int]] = {}

    def measure(path: Path) -> tuple[Path, int, int]:
        absolute = _inside(path, workspace)
        if absolute not in measurement_cache:
            measurement_cache[absolute] = tree_size(absolute, workspace)
        size, count = measurement_cache[absolute]
        return absolute, size, count

    planned_records = []
    planned_bytes = 0
    for path, copies in planned:
        if copies <= 0 or copies > 32:
            raise DiskBudgetError(
                f'Planned copy count must be between 1 and 32: {copies}')
        absolute, size, count = measure(path)
        contribution = size * copies
        planned_bytes += contribution
        planned_records.append({
            'path': absolute.relative_to(workspace).as_posix(),
            'bytes': size,
            'files': count,
            'planned_copies': copies,
            'planned_additional_bytes': contribution,
        })

    measured_records = []
    for path in measured:
        absolute, size, count = measure(path)
        measured_records.append({
            'path': absolute.relative_to(workspace).as_posix(),
            'bytes': size,
            'files': count,
        })

    usage = shutil.disk_usage(workspace)
    available = usage.free if free_bytes is None else free_bytes
    required = planned_bytes + reserve_bytes
    return {
        'schema_version': 1,
        'status': 'sufficient' if available >= required else 'insufficient',
        'workspace': str(workspace),
        'volume': {
            'total_bytes': usage.total,
            'used_bytes': usage.used,
            'free_bytes': available,
        },
        'planned': planned_records,
        'measured': measured_records,
        'planned_additional_bytes': planned_bytes,
        'reserve_bytes': reserve_bytes,
        'required_free_bytes': required,
        'shortfall_bytes': max(0, required - available),
    }


def _atomic_json(path: Path, value: dict) -> None:
    path = path.absolute()
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _planned(value: list[str]) -> tuple[Path, int]:
    path, copies = value
    try:
        count = int(copies)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f'Invalid planned copy count: {copies}') from exc
    return Path(path), count


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Measure Store build inputs and require safe disk headroom')
    parser.add_argument('--workspace', type=Path, default=Path.cwd())
    parser.add_argument(
        '--planned-copy', nargs=2, action='append', default=[],
        metavar=('PATH', 'COPIES'),
        help='Count PATH size this many times as additional peak usage')
    parser.add_argument(
        '--measure', type=Path, action='append', default=[],
        help='Record PATH size without adding it to the copy budget')
    parser.add_argument('--reserve-gib', type=float, default=2.0)
    parser.add_argument('--output', type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if not (0 <= args.reserve_gib <= 1024):
            raise DiskBudgetError('Reserve GiB must be between 0 and 1024.')
        planned = [_planned(value) for value in args.planned_copy]
        report = evaluate(
            args.workspace, planned, args.measure,
            int(args.reserve_gib * GIB))
        _atomic_json(args.output, report)
    except (DiskBudgetError, OSError, ValueError) as exc:
        print(f'Store disk budget check failed: {exc}', file=sys.stderr)
        return 1
    required = report['required_free_bytes']
    free = report['volume']['free_bytes']
    print(
        f'Store disk budget: {report["status"]}; '
        f'{free / GIB:.2f} GiB free, {required / GIB:.2f} GiB required.')
    if report['status'] != 'sufficient':
        print(
            'Store disk budget check failed: increase the runner disk or '
            f'free at least {report["shortfall_bytes"] / GIB:.2f} GiB. '
            'Required corresponding-source material was not omitted.',
            file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
