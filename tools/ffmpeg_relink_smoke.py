#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Load a rebuilt OpenCV FFmpeg plugin in a separate Windows process."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ffmpeg_relink import (
    DEFAULT_PROFILE, SMOKE_TEST_ID, RelinkError, _atomic_json,
    inspect_pe_plugin, load_profile,
)


def _child_smoke(video_path: Path) -> int:
    import cv2  # type: ignore[import-not-found]
    import numpy  # type: ignore[import-not-found]

    size = (64, 48)
    writer = cv2.VideoWriter(
        str(video_path), cv2.CAP_FFMPEG,
        cv2.VideoWriter_fourcc(*'MJPG'), 5.0, size)
    if not writer.isOpened():
        raise RuntimeError('Rebuilt FFmpeg plugin could not open VideoWriter.')
    try:
        for value in (0, 32, 96, 160, 224):
            writer.write(numpy.full((size[1], size[0], 3), value, dtype=numpy.uint8))
    finally:
        writer.release()
    capture = cv2.VideoCapture(str(video_path), cv2.CAP_FFMPEG)
    if not capture.isOpened():
        raise RuntimeError('Rebuilt FFmpeg plugin could not open VideoCapture.')
    try:
        ok, frame = capture.read()
        if not ok or frame is None or tuple(frame.shape[:2]) != (size[1], size[0]):
            raise RuntimeError('Rebuilt FFmpeg plugin did not decode the test frame.')
    finally:
        capture.release()
    return 0


def _find_installed_plugin(member: str) -> Path:
    spec = importlib.util.find_spec('cv2')
    if spec is None or spec.origin is None:
        raise RelinkError('The pinned opencv-python package is not installed.')
    package_root = Path(spec.origin).resolve().parent
    expected_name = PurePathCompat(member).name
    matches = [path for path in package_root.rglob(expected_name)
               if path.is_file() and not path.is_symlink()]
    if len(matches) != 1:
        raise RelinkError(
            f'Expected exactly one installed FFmpeg plugin; found {len(matches)}.')
    return matches[0]


class PurePathCompat:
    """Treat the wheel member as POSIX even while this script runs on Windows."""

    def __init__(self, value: str):
        self.name = value.replace('\\', '/').rsplit('/', 1)[-1]


def run_smoke(plugin: Path, report: Path, profile_path: Path) -> dict:
    if os.name != 'nt':
        raise RelinkError('The FFmpeg replacement smoke test must run on Windows.')
    profile = load_profile(profile_path)
    rebuilt = inspect_pe_plugin(plugin, profile)
    installed = _find_installed_plugin(profile['target']['wheel_member'])
    original = inspect_pe_plugin(installed, profile)
    expected = profile['target']['distributed_binary_sha256']
    if original['sha256'] != expected:
        raise RelinkError('Installed OpenCV FFmpeg plugin hash is not pinned.')

    backup = installed.with_name(installed.name + '.easysort-backup')
    if backup.exists() or backup.is_symlink():
        raise RelinkError(
            f'Refusing to overwrite an existing plugin backup: {backup}')
    with tempfile.TemporaryDirectory(prefix='easysort-ffmpeg-smoke-') as temp:
        video = Path(temp) / 'roundtrip.avi'
        shutil.copy2(installed, backup)
        child_returncode: int | None = None
        try:
            shutil.copyfile(plugin, installed)
            completed = subprocess.run(
                [sys.executable, os.fspath(Path(__file__).resolve()),
                 '--_child', os.fspath(video)],
                check=False, shell=False)
            child_returncode = completed.returncode
        finally:
            try:
                os.replace(backup, installed)
            except OSError as exc:
                raise RelinkError(
                    'Could not restore the original OpenCV plugin. The '
                    f'backup remains at: {backup}') from exc
        if child_returncode != 0:
            raise RelinkError(
                f'Rebuilt FFmpeg plugin smoke process failed with exit code '
                f'{child_returncode}.')

    value = {
        'schema_version': 1,
        'status': 'passed',
        'profile_id': profile['id'],
        'rebuilt_binary_sha256': rebuilt['sha256'],
        'distributed_binary_sha256': original['sha256'],
        'test': SMOKE_TEST_ID,
    }
    _atomic_json(report, value)
    return value


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Smoke-test a rebuilt OpenCV FFmpeg plugin on Windows')
    parser.add_argument('--plugin', type=Path)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--profile', type=Path, default=DEFAULT_PROFILE)
    parser.add_argument('--_child', type=Path, help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args._child is not None:
        try:
            return _child_smoke(args._child)
        except Exception as exc:  # child must return a bounded diagnostic
            print(f'FFmpeg child smoke failed: {exc}', file=sys.stderr)
            return 1
    if args.plugin is None or args.report is None:
        print('--plugin and --report are required.', file=sys.stderr)
        return 2
    try:
        run_smoke(args.plugin, args.report, args.profile)
    except (OSError, RelinkError) as exc:
        print(f'FFmpeg replacement smoke failed: {exc}', file=sys.stderr)
        return 1
    print(f'FFmpeg replacement smoke passed: {args.report}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
