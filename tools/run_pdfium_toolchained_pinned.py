#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run pypdfium2's toolchained build with a non-updating depot_tools pin.

The selected commit is a time-correlated reconstruction candidate, not proven
to be the exact mutable HEAD used by the upstream 5.15.2 release job.  This
wrapper improves future reproducibility but deliberately does not resolve the
historical-source release blocker.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

try:
    from tools.prepare_pdfium_deps_sources import (
        DEFAULT_CONFIG,
        PdfiumDepsError,
        _is_link_or_reparse_point,
        load_config,
        sha256_file,
    )
except ModuleNotFoundError:  # direct ``python tools/...`` invocation
    from prepare_pdfium_deps_sources import (  # type: ignore[no-redef]
        DEFAULT_CONFIG,
        PdfiumDepsError,
        _is_link_or_reparse_point,
        load_config,
        sha256_file,
    )


class PinnedBuildError(RuntimeError):
    """The requested pinned build cannot be performed safely."""


def _run(command: list[str], *, cwd: Path, env: dict[str, str],
         capture: bool = False) -> str:
    try:
        result = subprocess.run(
            command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True, check=False)
    except OSError as exc:
        raise PinnedBuildError(
            f'Cannot run required command: {command[0]}') from exc
    if result.returncode:
        detail = (result.stderr or '').strip()[:2000] if capture else ''
        raise PinnedBuildError(
            f'Command failed ({command[0]}): {detail}')
    return (result.stdout or '').strip() if capture else ''


def verify_build_recipe(source: Path, config: dict) -> None:
    if (not source.is_dir() or _is_link_or_reparse_point(source)):
        raise PinnedBuildError(f'Unsafe pypdfium2 source directory: {source}')
    for relative, expected in config['build_recipe_files'].items():
        path_parts = PurePosixPath(relative).parts
        if (not path_parts or any(part in ('', '.', '..') for part in path_parts)
                or '\\' in relative):
            raise PinnedBuildError(f'Unsafe build recipe path: {relative!r}')
        path = source.joinpath(*path_parts)
        if (not path.is_file() or _is_link_or_reparse_point(path)
                or sha256_file(path) != expected):
            raise PinnedBuildError(
                f'pypdfium2 build recipe does not match 5.15.2: {relative}')


def _git_environment() -> dict[str, str]:
    environment = os.environ.copy()
    environment.update({
        'DEPOT_TOOLS_UPDATE': '0',
        'DEPOT_TOOLS_WIN_TOOLCHAIN': '0',
        'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_TERMINAL_PROMPT': '0',
        'LC_ALL': 'C',
    })
    return environment


def prepare_depot_tools(source: Path, config: dict) -> tuple[Path, dict[str, str]]:
    git = shutil.which('git')
    if not git:
        raise PinnedBuildError('Git is required for the pinned PDFium build.')
    bootstrap = config['bootstrap_depot_tools']
    commit = bootstrap['reconstruction_candidate_commit']
    tree = bootstrap['reconstruction_candidate_tree']
    toolchain_root = source / 'sbuild' / 'toolchained'
    depot_tools = toolchain_root / 'depot_tools'
    for parent in (source / 'sbuild', toolchain_root):
        if parent.exists() and (
                not parent.is_dir() or _is_link_or_reparse_point(parent)):
            raise PinnedBuildError(f'Unsafe toolchain directory: {parent}')
        parent.mkdir(exist_ok=True)
    environment = _git_environment()
    if depot_tools.exists():
        if not depot_tools.is_dir() or _is_link_or_reparse_point(depot_tools):
            raise PinnedBuildError(
                f'Unsafe depot_tools directory: {depot_tools}')
    else:
        depot_tools.mkdir()
        _run([git, 'init'], cwd=depot_tools, env=environment)
        _run(
            [git, 'remote', 'add', 'origin', bootstrap['repository']],
            cwd=depot_tools, env=environment)
        _run(
            [git, 'fetch', '--no-tags', '--depth=1', 'origin', commit],
            cwd=depot_tools, env=environment)
        _run(
            [git, 'checkout', '--detach', 'FETCH_HEAD'],
            cwd=depot_tools, env=environment)
    actual_commit = _run(
        [git, 'rev-parse', 'HEAD^{commit}'], cwd=depot_tools,
        env=environment, capture=True)
    actual_tree = _run(
        [git, 'rev-parse', 'HEAD^{tree}'], cwd=depot_tools,
        env=environment, capture=True)
    status = _run(
        [git, 'status', '--porcelain=v1', '--untracked-files=no'],
        cwd=depot_tools, env=environment, capture=True)
    if actual_commit != commit or actual_tree != tree or status:
        raise PinnedBuildError(
            'Existing depot_tools is changed or not at the reconstruction pin.')
    return depot_tools, environment


def run_build(
        source: Path, config_path: Path, build_args: list[str], *,
        accept_reconstructed_bootstrap: bool,
        prepare_only: bool = False) -> None:
    try:
        config = load_config(config_path)
    except PdfiumDepsError as exc:
        raise PinnedBuildError(str(exc)) from exc
    if not accept_reconstructed_bootstrap:
        raise PinnedBuildError(
            'The depot_tools revision is only a reconstruction candidate; '
            'pass --accept-reconstructed-bootstrap after reviewing the evidence.')
    if any(arg == '--update' or arg.startswith('--update=')
           for arg in build_args):
        raise PinnedBuildError(
            'pypdfium2 --update would mutate the pinned depot_tools checkout.')
    verify_build_recipe(source, config)
    depot_tools, environment = prepare_depot_tools(source, config)
    if prepare_only:
        print(f'Prepared non-updating depot_tools: {depot_tools}')
        return
    command = [
        sys.executable, str(source / 'setupsrc' / 'build_toolchained.py'),
        *build_args]
    _run(command, cwd=source, env=environment)


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Run a PDFium toolchained build with pinned depot_tools')
    parser.add_argument('--config', type=Path, default=DEFAULT_CONFIG)
    parser.add_argument('--pypdfium-source', type=Path, required=True)
    parser.add_argument('--accept-reconstructed-bootstrap', action='store_true')
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('build_args', nargs=argparse.REMAINDER)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    build_args = args.build_args
    if build_args[:1] == ['--']:
        build_args = build_args[1:]
    try:
        run_build(
            args.pypdfium_source.resolve(), args.config, build_args,
            accept_reconstructed_bootstrap=(
                args.accept_reconstructed_bootstrap),
            prepare_only=args.prepare_only)
    except PinnedBuildError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
