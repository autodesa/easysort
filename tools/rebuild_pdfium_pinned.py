#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Acquire, rebuild, and hash-bind PDFium without mutable depot_tools.

The build path is deliberately archive-driven.  It never runs ``gclient`` or
the bootstrap ``depot_tools`` checkout used by the historical upstream job.
The generated evidence is useful only when every fail-closed check succeeds;
it does not, on its own, authorize a release or complete license mapping for
binary toolchain materials.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

try:
    from tools import prepare_pdfium_deps_sources as deps
    from tools import prepare_pdfium_material_bundle as material_bundle
    from tools import prepare_third_party_sources as main_sources
except ModuleNotFoundError:  # direct ``python tools/...`` invocation
    import prepare_pdfium_deps_sources as deps  # type: ignore[no-redef]
    import prepare_pdfium_material_bundle as material_bundle  # type: ignore[no-redef]
    import prepare_third_party_sources as main_sources  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROFILE = PROJECT_ROOT / 'release' / 'pdfium_rebuild_profile.json'
DEFAULT_RUNTIME_MANIFEST = (
    PROJECT_ROOT / 'release' / 'windows_python_runtime_manifest.json')

REBUILD_BLOCKER_ID = 'pdfium-rebuilt-binary-not-integrated'
LEGACY_TECHNICAL_BLOCKER_ID = 'pdfium-deps-source-bundle-incomplete'
MATERIALS_MANIFEST = 'pdfium-rebuild-materials.json'
PREPARED_INPUTS = 'pdfium-prepared-inputs.json'
SOURCE_TREE_MANIFEST = 'pdfium-source-tree-manifest.json'
BUILD_EVIDENCE = 'pdfium-rebuild-evidence.json'
BUILT_DLL = 'pdfium.dll'
ARTIFACT_DIR = 'pdfium-rebuild'
MATERIALS_DIR = 'pdfium-materials'
PACKAGED_PROFILE_NAME = 'pdfium_rebuild_profile.json'
BUNDLE_DLL_PATH = PurePosixPath('_internal/pypdfium2_raw/pdfium.dll')
HANDOFF_MANIFEST = 'PDFIUM-REBUILD-HANDOFF.json'
GIT_DIR = 'git-archives'
BINARY_DIR = 'binary-materials'
ROOT_DIR = 'root-source'
RECIPE_DIR = 'recipe-source'
RECURSIVE_DIR = 'recursive-deps'
CHUNK_SIZE = 1024 * 1024
HEX64 = re.compile(r'^[0-9a-f]{64}$')
TOOL_SOURCE_PATHS = {
    'gn.exe': 'pdfium/buildtools/win/gn.exe',
    'ninja.exe': 'pdfium/third_party/ninja/ninja.exe',
    'clang-cl.exe': (
        'pdfium/third_party/llvm-build/Release+Asserts/bin/clang-cl.exe'),
    'lld-link.exe': (
        'pdfium/third_party/llvm-build/Release+Asserts/bin/lld-link.exe'),
}


class PdfiumRebuildError(RuntimeError):
    """A rebuild input, output, environment, or evidence record is unsafe."""


def _read_json(path: Path, label: str) -> dict:
    try:
        if not path.is_file() or deps._is_link_or_reparse_point(path):
            raise PdfiumRebuildError(f'{label} is missing or unsafe: {path}')
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PdfiumRebuildError(f'{label} is invalid: {path}') from exc
    if not isinstance(value, dict):
        raise PdfiumRebuildError(f'{label} must be a JSON object: {path}')
    return value


def _canonical_bytes(value) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True,
        separators=(',', ':')).encode('utf-8')


def canonical_digest(value) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _semantic_dependency_inputs(config: dict) -> dict:
    """Select build semantics, excluding prose and blocker bookkeeping."""
    keys = (
        'schema_version', 'id', 'parent_source_id', 'parent_version',
        'parent_commit', 'parent_tree', 'parent_source_filename',
        'parent_source_sha256', 'parent_source_size', 'root_deps_member',
        'root_deps_sha256', 'build_recipe_source_id', 'build_profile',
        'build_recipe_files', 'observed_auxiliary_materials',
        'observed_auxiliary_material_count', 'git_archive_inventory',
        'dependencies', 'selected_hooks', 'recursive_deps', 'material_counts')
    missing = [key for key in keys if key not in config]
    if missing:
        raise PdfiumRebuildError(
            'PDFium dependency config is missing build inputs: '
            + ', '.join(missing))
    return {key: config[key] for key in keys}


def semantic_dependency_digest(config: dict) -> str:
    """Public API used by Store/release orchestration."""
    return canonical_digest(_semantic_dependency_inputs(config))


def load_profile(path: Path = DEFAULT_PROFILE) -> dict:
    profile = _read_json(path, 'PDFium rebuild profile')
    required = {
        'schema_version', 'id', 'dependency_config_id', 'target',
        'recipe_archive', 'generated_inputs', 'external_toolchain',
        'reference_wheel', 'smoke_pdf', 'release_authorized', 'notes'}
    if set(profile) != required or profile.get('schema_version') != 1:
        raise PdfiumRebuildError('Unexpected PDFium rebuild profile schema.')
    if profile.get('release_authorized') is not False:
        raise PdfiumRebuildError(
            'The immutable rebuild profile must not authorize a release.')
    for section in ('recipe_archive', 'reference_wheel', 'smoke_pdf'):
        pin = profile[section]
        if (not isinstance(pin, dict)
                or not HEX64.fullmatch(str(pin.get('sha256', '')))
                or not isinstance(pin.get('size'), int)
                or isinstance(pin.get('size'), bool)
                or pin['size'] <= 0):
            raise PdfiumRebuildError(f'Invalid {section} pin.')
    recipe = profile['recipe_archive']
    if (not isinstance(recipe.get('files'), dict)
            or not recipe['files']
            or any(not HEX64.fullmatch(str(value))
                   for value in recipe['files'].values())):
        raise PdfiumRebuildError('Invalid rebuild recipe file pins.')
    target = profile['target']
    if (not isinstance(target, dict)
            or target.get('pe_machine') != 0x8664
            or target.get('output_relative_path') != 'out/Default/pdfium.dll'):
        raise PdfiumRebuildError('Unexpected PDFium rebuild target.')
    toolchain = profile['external_toolchain']
    toolchain_keys = {
        'runner_image', 'runner_image_version', 'visual_studio_version',
        'windows_sdk', 'msvc_tools_version',
        'windows_sdk_install_action'}
    if (not isinstance(toolchain, dict)
            or set(toolchain) != toolchain_keys
            or toolchain.get('visual_studio_version') != '2026'
            or not re.fullmatch(
                r'\d{8}\.\d+\.\d+',
                str(toolchain.get('runner_image_version', '')))
            or not re.fullmatch(
                r'\d+\.\d+\.\d+\.\d+',
                str(toolchain.get('windows_sdk', '')))
            or not re.fullmatch(
                r'\d+\.\d+\.\d+',
                str(toolchain.get('msvc_tools_version', '')))
            or not re.fullmatch(
                r'[0-9a-f]{40}',
                str(toolchain.get('windows_sdk_install_action', '')))):
        raise PdfiumRebuildError('Invalid external toolchain pin.')
    wheel = profile['reference_wheel']
    if (not HEX64.fullmatch(str(wheel.get('dll_sha256', '')))
            or not isinstance(wheel.get('dll_size'), int)
            or wheel['dll_size'] <= 0):
        raise PdfiumRebuildError('Invalid reference PDFium DLL pin.')
    return profile


def _verify_pin(path: Path, pin: dict, label: str) -> None:
    if (not path.is_file() or deps._is_link_or_reparse_point(path)
            or path.stat().st_size != pin['size']
            or deps.sha256_file(path) != pin['sha256']):
        raise PdfiumRebuildError(f'{label} does not match its exact pin: {path}')


def _safe_relative(value: str, label: str) -> PurePosixPath:
    try:
        return deps._safe_archive_member(value)
    except deps.PdfiumDepsError as exc:
        raise PdfiumRebuildError(f'Unsafe {label}: {value!r}') from exc


def _ensure_new_directory(path: Path, label: str) -> Path:
    requested = path.absolute()
    if requested.exists() or requested.is_symlink():
        raise PdfiumRebuildError(
            f'Refusing to merge into existing {label}: {requested}')
    requested.parent.mkdir(parents=True, exist_ok=True)
    requested.mkdir()
    return requested.resolve()


def _exact_children(root: Path, names: set[str], label: str) -> None:
    if not root.is_dir() or deps._is_link_or_reparse_point(root):
        raise PdfiumRebuildError(f'{label} is missing or unsafe: {root}')
    children = list(root.iterdir())
    if ({item.name for item in children} != names
            or any(deps._is_link_or_reparse_point(item) for item in children)):
        raise PdfiumRebuildError(f'{label} inventory is not exact.')


def _download(urls: list[str], destination: Path, pin: dict) -> None:
    errors = []
    for url in urls:
        temporary = destination.with_name(
            f'.{destination.name}.{os.getpid()}.tmp')
        try:
            request = urllib.request.Request(
                url, headers={'User-Agent': 'EasySort PDFium rebuilder/1'})
            with urllib.request.urlopen(request, timeout=180) as response, \
                    temporary.open('wb') as stream:
                shutil.copyfileobj(response, stream, CHUNK_SIZE)
            _verify_pin(temporary, pin, destination.name)
            os.replace(temporary, destination)
            return
        except Exception as exc:  # immutable alternatives are all reported
            errors.append(f'{url}: {exc}')
        finally:
            temporary.unlink(missing_ok=True)
    raise PdfiumRebuildError(
        f'Could not acquire {destination.name}: ' + ' | '.join(errors))


def _copy_cached(cache: Path | None, destination: Path, pin: dict) -> bool:
    if cache is None:
        return False
    source = cache / destination.name
    if not source.exists():
        return False
    _verify_pin(source, pin, destination.name)
    shutil.copyfile(source, destination)
    return True


def _store_cache(cache: Path | None, source: Path, pin: dict) -> None:
    if cache is None:
        return
    cache.mkdir(parents=True, exist_ok=True)
    destination = cache / source.name
    if destination.exists():
        _verify_pin(destination, pin, source.name)
        return
    temporary = destination.with_name(f'.{destination.name}.tmp')
    shutil.copyfile(source, temporary)
    _verify_pin(temporary, pin, source.name)
    os.replace(temporary, destination)


def _root_git_entry(config: dict) -> dict:
    return {
        'id': config['parent_source_id'],
        'filename': config['parent_source_filename'],
        'sha256': config['parent_source_sha256'],
        'size': config['parent_source_size'],
        'repository': 'https://pdfium.googlesource.com/pdfium',
        'commit': config['parent_commit'],
        'tree': config['parent_tree'],
        'archive_prefix': config['root_deps_member'][:-len('DEPS')],
    }


def _acquire_root(config: dict, destination: Path,
                  cache: Path | None) -> None:
    entry = _root_git_entry(config)
    if _copy_cached(cache, destination, entry):
        return
    try:
        main_sources._build_git_archive(entry, destination, timeout=900)
    except main_sources.SourceMaterialError as exc:
        raise PdfiumRebuildError(str(exc)) from exc
    _store_cache(cache, destination, entry)


def _resolved_cipd_package(value: str) -> str:
    return value.replace('${{platform}}', 'windows-amd64')


def _run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None,
         timeout: float = 7200, log: Path | None = None) -> str:
    try:
        if log is None:
            result = subprocess.run(
                command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, check=False, timeout=timeout)
            output = result.stdout or ''
        else:
            with log.open('w', encoding='utf-8', newline='\n') as stream:
                result = subprocess.run(
                    command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                    stdout=stream, stderr=subprocess.STDOUT,
                    text=True, check=False, timeout=timeout)
            output = ''
    except (OSError, subprocess.SubprocessError) as exc:
        raise PdfiumRebuildError(
            f'Cannot run required command: {command[0]}') from exc
    if result.returncode:
        raise PdfiumRebuildError(
            f'Command failed ({command[0]}): {output[-3000:]}')
    return output.strip()


def _acquire_binary_materials(config: dict, output: Path,
                              cache: Path | None) -> None:
    output.mkdir()
    auxiliary = {item['id']: item
                 for item in config['observed_auxiliary_materials']}
    client_pin = auxiliary['bootstrap-cipd-client-windows-amd64']
    client = output / client_pin['archive_filename']
    if not _copy_cached(cache, client, client_pin):
        _download([client_pin['url']], client, client_pin)
        _store_cache(cache, client, client_pin)

    records = [item for item in config['dependencies']
               if item['type'] in ('cipd', 'gcs')]
    records.extend(item for item in config['observed_auxiliary_materials']
                   if item['id'] != client_pin['id'])
    for item in records:
        destination = output / item['archive_filename']
        if _copy_cached(cache, destination, item):
            continue
        material_type = item['type']
        if material_type == 'cipd':
            if os.name != 'nt':
                raise PdfiumRebuildError(
                    'A cache miss for CIPD material requires Windows and the '
                    'hash-pinned Windows CIPD client.')
            package = _resolved_cipd_package(item['package'])
            temporary = destination.with_name(
                f'.{destination.name}.{os.getpid()}.tmp')
            _run([
                str(client), 'pkg-fetch', package,
                '-version', item['version'], '-out', str(temporary),
            ], cwd=output, timeout=1800)
            _verify_pin(temporary, item, destination.name)
            os.replace(temporary, destination)
        elif material_type in ('gcs', 'legacy_gcs'):
            url = 'https://storage.googleapis.com/{}/{}'.format(
                urllib.parse.quote(item['bucket'], safe=''),
                urllib.parse.quote(item['object_name'], safe='/'))
            _download([url], destination, item)
        else:
            raise PdfiumRebuildError(
                f'Unsupported auxiliary material type: {material_type}')
        _store_cache(cache, destination, item)
    try:
        deps.verify_binary_material_archives(config, output)
    except deps.PdfiumDepsError as exc:
        raise PdfiumRebuildError(str(exc)) from exc


def _extract_recursive_evidence(config: dict, git_root: Path,
                                output: Path) -> None:
    output.mkdir()
    inventory = deps.verify_git_archive_inventory(config, git_root)
    by_path = {item['path']: item for item in inventory['archives']}
    for record in config['recursive_deps']:
        archive_record = by_path[record['path']]
        member_name = archive_record['archive_prefix'] + 'DEPS'
        with tarfile.open(
                git_root / archive_record['archive_filename'], 'r:*') as source:
            try:
                member = source.getmember(member_name)
                stream = source.extractfile(member)
            except (KeyError, tarfile.TarError) as exc:
                raise PdfiumRebuildError(
                    f'Missing recursive DEPS: {record["path"]}') from exc
            if stream is None or not member.isfile():
                raise PdfiumRebuildError(
                    f'Invalid recursive DEPS: {record["path"]}')
            data = stream.read(deps.MAX_DEPS_SIZE + 1)
        if (len(data) > deps.MAX_DEPS_SIZE
                or deps.sha256_bytes(data) != record['deps_sha256']):
            raise PdfiumRebuildError(
                f'Recursive DEPS changed: {record["path"]}')
        (output / record['evidence_filename']).write_bytes(data)


def _acquisition_value(config: dict, profile: dict) -> dict:
    return {
        'schema_version': 1,
        'profile_id': profile['id'],
        'profile_sha256': canonical_digest(profile),
        'dependency_config_id': config['id'],
        'dependency_semantic_sha256': semantic_dependency_digest(config),
        'root_archive': {
            'filename': config['parent_source_filename'],
            'sha256': config['parent_source_sha256'],
            'size': config['parent_source_size'],
        },
        'recipe_archive': {
            key: profile['recipe_archive'][key]
            for key in ('filename', 'sha256', 'size')
        },
        'git_archive_count': config['material_counts']['git'],
        'binary_material_count': (
            config['material_counts']['cipd']
            + config['material_counts']['gcs']
            + config['observed_auxiliary_material_count']),
        'recursive_deps_count': len(config['recursive_deps']),
        'mutable_depot_tools_used': False,
        'corresponding_source_complete': False,
        'release_authorized': False,
    }


def acquire_materials(config_path: Path, profile_path: Path, output: Path,
                      *, cache: Path | None = None) -> dict:
    config = deps.load_config(config_path)
    profile = load_profile(profile_path)
    if profile['dependency_config_id'] != config['id']:
        raise PdfiumRebuildError('Profile and dependency config IDs differ.')
    root = _ensure_new_directory(output, 'PDFium material directory')
    cache = cache.resolve() if cache is not None else None
    if cache is not None:
        cache.mkdir(parents=True, exist_ok=True)

    root_dir = root / ROOT_DIR
    root_dir.mkdir()
    root_archive = root_dir / config['parent_source_filename']
    _acquire_root(config, root_archive, cache)

    recipe_dir = root / RECIPE_DIR
    recipe_dir.mkdir()
    recipe_pin = profile['recipe_archive']
    recipe_archive = recipe_dir / recipe_pin['filename']
    if not _copy_cached(cache, recipe_archive, recipe_pin):
        _download(recipe_pin['urls'], recipe_archive, recipe_pin)
        _store_cache(cache, recipe_archive, recipe_pin)

    git_dir = root / GIT_DIR
    cached_git = cache / GIT_DIR if cache is not None else None
    if cached_git is not None and cached_git.is_dir():
        shutil.copytree(cached_git, git_dir)
        try:
            deps.verify_git_archive_inventory(config, git_dir)
        except deps.PdfiumDepsError:
            shutil.rmtree(git_dir)
    if not git_dir.exists():
        if shutil.which('gzip') is None:
            git = shutil.which('git')
            if git:
                git_path = Path(git).resolve()
                candidates = (
                    git_path.parent.parent / 'usr' / 'bin',
                    git_path.parent.parent / 'bin',
                )
                for candidate in candidates:
                    if (candidate / 'gzip.exe').is_file():
                        os.environ['PATH'] = (
                            str(candidate) + os.pathsep
                            + os.environ.get('PATH', ''))
                        break
        deps.inventory_git_sources(config, git_dir, jobs=4, timeout=900)
        deps.verify_git_archive_inventory(config, git_dir)
        if cached_git is not None and not cached_git.exists():
            shutil.copytree(git_dir, cached_git)

    binary_cache = cache / BINARY_DIR if cache is not None else None
    _acquire_binary_materials(config, root / BINARY_DIR, binary_cache)
    _extract_recursive_evidence(config, git_dir, root / RECURSIVE_DIR)
    value = _acquisition_value(config, profile)
    deps._atomic_json(root / MATERIALS_MANIFEST, value)
    verify_materials(config_path, profile_path, root)
    return value


def verify_materials(config_path: Path, profile_path: Path,
                     root: Path) -> dict:
    config = deps.load_config(config_path)
    profile = load_profile(profile_path)
    expected = _acquisition_value(config, profile)
    actual = _read_json(root / MATERIALS_MANIFEST, 'PDFium material manifest')
    if actual != expected:
        raise PdfiumRebuildError('PDFium material manifest changed.')
    _exact_children(root, {
        ROOT_DIR, RECIPE_DIR, GIT_DIR, BINARY_DIR, RECURSIVE_DIR,
        MATERIALS_MANIFEST,
    }, 'PDFium material directory')
    _exact_children(root / ROOT_DIR, {config['parent_source_filename']},
                    'PDFium root source directory')
    _verify_pin(root / ROOT_DIR / config['parent_source_filename'], {
        'sha256': config['parent_source_sha256'],
        'size': config['parent_source_size'],
    }, 'PDFium root archive')
    recipe = profile['recipe_archive']
    _exact_children(root / RECIPE_DIR, {recipe['filename']},
                    'PDFium recipe source directory')
    _verify_pin(root / RECIPE_DIR / recipe['filename'], recipe,
                'PDFium recipe archive')
    try:
        deps.verify_material_archives(
            config_path, root / GIT_DIR, root / BINARY_DIR,
            main_manifest=None)
    except deps.PdfiumDepsError as exc:
        raise PdfiumRebuildError(str(exc)) from exc
    expected_recursive = {
        item['evidence_filename'] for item in config['recursive_deps']}
    _exact_children(root / RECURSIVE_DIR, expected_recursive,
                    'recursive DEPS evidence')
    parent_vars = deps.verify_root_graph(
        config, deps.read_root_deps(
            config, root / ROOT_DIR / config['parent_source_filename']))[0]
    deps.verify_recursive_graph(config, root / RECURSIVE_DIR, parent_vars)
    return actual


def _extract_tar(archive: Path, destination: Path, *, prefix: str = '',
                 symlinks_as_text: bool = False) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    with tarfile.open(archive, 'r:*') as source:
        for member in source:
            name = member.name
            if prefix:
                if name.rstrip('/') == prefix.rstrip('/'):
                    continue
                if not name.startswith(prefix):
                    raise PdfiumRebuildError(
                        f'Archive member is outside expected prefix: {name}')
                name = name[len(prefix):]
            if not name or name == '.':
                continue
            relative = _safe_relative(name.rstrip('/'), 'archive member')
            folded = relative.as_posix().casefold()
            if folded in seen:
                raise PdfiumRebuildError(
                    f'Duplicate archive member: {relative.as_posix()}')
            seen.add(folded)
            target = destination.joinpath(*relative.parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() or target.is_symlink():
                raise PdfiumRebuildError(
                    f'Archive would overwrite a file: {relative.as_posix()}')
            if member.isfile():
                stream = source.extractfile(member)
                if stream is None:
                    raise PdfiumRebuildError(
                        f'Cannot read archive member: {relative.as_posix()}')
                with target.open('wb') as output:
                    shutil.copyfileobj(stream, output, CHUNK_SIZE)
            elif member.issym() and symlinks_as_text:
                # This matches non-symlink-capable Git for Windows checkouts
                # without introducing filesystem indirection into the build.
                target.write_text(member.linkname, encoding='utf-8')
            else:
                raise PdfiumRebuildError(
                    f'Unsupported archive member type: {relative.as_posix()}')


def _extract_zip(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    with zipfile.ZipFile(archive) as source:
        for info in source.infolist():
            if info.filename.startswith('.cipdpkg/'):
                continue
            name = info.filename.rstrip('/')
            if not name:
                continue
            relative = _safe_relative(name, 'ZIP member')
            folded = relative.as_posix().casefold()
            if folded in seen:
                raise PdfiumRebuildError(f'Duplicate ZIP member: {name}')
            seen.add(folded)
            mode = (info.external_attr >> 16) & 0xffff
            if stat.S_ISLNK(mode):
                raise PdfiumRebuildError(f'ZIP symlink is forbidden: {name}')
            target = destination.joinpath(*relative.parts)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() or target.is_symlink():
                raise PdfiumRebuildError(f'ZIP would overwrite a file: {name}')
            with source.open(info) as stream, target.open('wb') as output:
                shutil.copyfileobj(stream, output, CHUNK_SIZE)


def _material_target(pdfium: Path, item: dict) -> Path:
    origin = item['origin']
    base = pdfium
    if origin != 'pdfium/DEPS':
        if not origin.endswith('/DEPS'):
            raise PdfiumRebuildError(f'Unexpected DEPS origin: {origin}')
        parent = _safe_relative(origin[:-len('/DEPS')], 'DEPS origin')
        base = pdfium.joinpath(*parent.parts)
    relative = _safe_relative(item['path'], 'dependency path')
    return base.joinpath(*relative.parts)


def _replace_once(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding='utf-8')
    if text.count(old) != 1:
        raise PdfiumRebuildError(f'Unexpected {label} patch preimage: {path}')
    path.write_text(text.replace(old, new), encoding='utf-8', newline='\n')


def _patch_windows_runtime_dirs(pdfium: Path) -> dict:
    # With an explicit visual_studio_path the pinned build sets this to a
    # list, but setup_toolchain.py needs a single string argument. Use the
    # same runtime directories as the installed-toolchain branch while
    # retaining all explicit VS and SDK settings in args.gn.
    relative = 'build/config/win/visual_studio_version.gni'
    _replace_once(
        pdfium / relative, '  visual_studio_runtime_dirs = []\n',
        '  _runtime_data =\n'
        '      exec_script("../../vs_toolchain.py", [ "get_toolchain_dir" ], "scope")\n'
        '  visual_studio_runtime_dirs = _runtime_data.runtime_dirs\n',
        'Windows runtime directories')
    return {'type': 'windows-runtime-dirs', 'path': relative}


def _apply_recipe(pdfium: Path, recipe: Path, profile: dict) -> list[dict]:
    recipe_pin = profile['recipe_archive']
    for relative, expected in recipe_pin['files'].items():
        path = recipe.joinpath(*_safe_relative(
            relative, 'recipe path').parts)
        if (not path.is_file() or deps._is_link_or_reparse_point(path)
                or deps.sha256_file(path) != expected):
            raise PdfiumRebuildError(f'Recipe file changed: {relative}')

    cpp = pdfium / 'public' / 'cpp'
    changed_cpp = []
    pattern = re.compile(r'"public/(.+)"')
    for path in sorted(cpp.glob('*.h')):
        text = path.read_text(encoding='utf-8')
        changed, count = pattern.subn(r'"../\1"', text)
        if count:
            path.write_text(changed, encoding='utf-8', newline='\n')
            changed_cpp.append(path.relative_to(pdfium).as_posix())
    if not changed_cpp:
        raise PdfiumRebuildError('No public C++ include autopatches applied.')

    _replace_once(
        pdfium / 'public' / 'fpdfview.h',
        '#if defined(COMPONENT_BUILD)',
        '#if 1  // defined(COMPONENT_BUILD)', 'fpdfview')
    _replace_once(
        pdfium / 'BUILD.gn', 'component("pdfium")',
        'shared_library("pdfium")', 'shared-library')
    resources_context = '''\
    libs += [
      "advapi32.lib",
      "gdi32.lib",
      "user32.lib",
    ]
'''
    _replace_once(
        pdfium / 'BUILD.gn', resources_context,
        resources_context + '''\
    sources = [
      "resources.rc"
    ]
''', 'Windows resources')
    old_rc = ('      command = "\\\"$python_path\\\" $_tool_wrapper_path '
              'rc-wrapper $env rc.exe /nologo $werror$sys_include_flags'
              '{{defines}} {{include_dirs}} /fo{{output}} {{source}}"')
    new_rc = ('      command = "rc.exe /nologo $werror$sys_include_flags'
              '{{defines}} {{include_dirs}} /fo{{output}} /dENV=$env '
              '{{source}}"')
    _replace_once(
        pdfium / 'build' / 'toolchain' / 'win' / 'toolchain.gni',
        old_rc, new_rc, 'Windows rc-wrapper')
    runtime_patch = _patch_windows_runtime_dirs(pdfium)
    resource = (recipe / 'patches' / 'win' / 'resources.rc').read_text(
        encoding='utf-8')
    build_version = profile['target']['build_version']
    (pdfium / 'resources.rc').write_text(
        resource.replace('$VERSION_CSV', build_version).replace(
            '$VERSION', build_version),
        encoding='utf-8', newline='\n')
    return [{'type': 'public-include-autopatch', 'paths': changed_cpp}, {
        'type': 'exact-substitutions',
        'recipe_files': [
            'patches/win/use_resources_rc.patch',
            'patches/win/build.patch',
            'patches/win/resources.rc',
        ],
    }, runtime_patch]


def _tree_records(root: Path, *, excluded_top: set[str] = frozenset()) -> list[dict]:
    records = []
    seen: set[str] = set()
    for path in sorted(root.rglob('*'), key=lambda item: item.as_posix()):
        relative = path.relative_to(root)
        if relative.parts and relative.parts[0] in excluded_top:
            continue
        if deps._is_link_or_reparse_point(path):
            raise PdfiumRebuildError(
                f'Source tree contains filesystem indirection: {relative}')
        if path.is_dir():
            continue
        if not path.is_file():
            raise PdfiumRebuildError(
                f'Source tree contains a special file: {relative}')
        name = relative.as_posix()
        folded = name.casefold()
        if folded in seen:
            raise PdfiumRebuildError(
                f'Source tree has a Windows path collision: {name}')
        seen.add(folded)
        records.append({
            'path': name,
            'sha256': deps.sha256_file(path),
            'size': path.stat().st_size,
        })
    return records


def _verify_tree_records(root: Path, records: list[dict], *,
                         excluded_top: set[str] = frozenset()) -> None:
    actual = _tree_records(root, excluded_top=excluded_top)
    if actual != records:
        raise PdfiumRebuildError('Prepared PDFium source tree changed.')


def prepare_workspace(config_path: Path, profile_path: Path,
                      materials: Path, workspace: Path) -> dict:
    config = deps.load_config(config_path)
    profile = load_profile(profile_path)
    acquisition = verify_materials(config_path, profile_path, materials)
    workspace = _ensure_new_directory(workspace, 'PDFium build workspace')
    pdfium = workspace / 'pdfium'
    recipe = workspace / 'recipe'
    _extract_tar(
        materials / ROOT_DIR / config['parent_source_filename'], pdfium,
        prefix=config['root_deps_member'][:-len('DEPS')])
    _extract_tar(
        materials / RECIPE_DIR / profile['recipe_archive']['filename'],
        recipe, prefix=profile['recipe_archive']['prefix'])

    inventory = deps.verify_git_archive_inventory(config, materials / GIT_DIR)
    by_path = {item['path']: item for item in config['dependencies']}
    for archive_record in inventory['archives']:
        item = by_path[archive_record['path']]
        target = _material_target(pdfium, item)
        _extract_tar(
            materials / GIT_DIR / archive_record['archive_filename'], target,
            prefix=archive_record['archive_prefix'], symlinks_as_text=True)

    for item in config['dependencies']:
        if item['type'] not in ('cipd', 'gcs'):
            continue
        archive = materials / BINARY_DIR / item['archive_filename']
        target = _material_target(pdfium, item)
        if item['type'] == 'cipd':
            _extract_zip(archive, target)
        elif 'output_file' in item:
            target.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(archive, target / item['output_file'])
        else:
            _extract_tar(archive, target)

    font = next(item for item in config['observed_auxiliary_materials']
                if item['id'] == 'pdfium-test-fonts-hook')
    _extract_tar(
        materials / BINARY_DIR / font['archive_filename'],
        pdfium / 'third_party' / 'test_fonts')
    for relative, content in profile['generated_inputs'].items():
        target = pdfium.joinpath(*_safe_relative(
            relative, 'generated input').parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding='utf-8', newline='\n')
    patches = _apply_recipe(pdfium, recipe, profile)

    source_records = []
    for name in ('pdfium', 'recipe'):
        for record in _tree_records(workspace / name):
            source_records.append({**record, 'path': f'{name}/{record["path"]}'})
    source_value = {
        'schema_version': 1,
        'file_count': len(source_records),
        'files': source_records,
        'tree_sha256': canonical_digest(source_records),
    }
    prepared = {
        'schema_version': 1,
        'profile_id': profile['id'],
        'profile_sha256': canonical_digest(profile),
        'dependency_config_id': config['id'],
        'dependency_semantic_sha256': semantic_dependency_digest(config),
        'material_manifest_sha256': canonical_digest(acquisition),
        'source_tree_sha256': source_value['tree_sha256'],
        'source_file_count': source_value['file_count'],
        'patches': patches,
        'gn_args': config['build_profile']['gn_args'],
        'mutable_depot_tools_used': False,
        'network_required_for_build': False,
        'release_authorized': False,
    }
    prepared['input_sha256'] = canonical_digest(prepared)
    evidence = workspace / 'evidence'
    evidence.mkdir()
    deps._atomic_json(evidence / SOURCE_TREE_MANIFEST, source_value)
    deps._atomic_json(evidence / PREPARED_INPUTS, prepared)
    verify_workspace(config_path, profile_path, workspace)
    return prepared


def verify_workspace(config_path: Path, profile_path: Path,
                     workspace: Path) -> dict:
    config = deps.load_config(config_path)
    profile = load_profile(profile_path)
    prepared = _read_json(
        workspace / 'evidence' / PREPARED_INPUTS, 'prepared input evidence')
    tree = _read_json(
        workspace / 'evidence' / SOURCE_TREE_MANIFEST,
        'source tree manifest')
    if (prepared.get('profile_sha256') != canonical_digest(profile)
            or prepared.get('dependency_semantic_sha256')
            != semantic_dependency_digest(config)
            or prepared.get('mutable_depot_tools_used') is not False
            or prepared.get('network_required_for_build') is not False
            or prepared.get('release_authorized') is not False):
        raise PdfiumRebuildError('Prepared input identity changed.')
    check = dict(prepared)
    input_digest = check.pop('input_sha256', None)
    if input_digest != canonical_digest(check):
        raise PdfiumRebuildError('Prepared input digest is invalid.')
    records = tree.get('files')
    if (tree.get('schema_version') != 1 or not isinstance(records, list)
            or tree.get('file_count') != len(records)
            or tree.get('tree_sha256') != canonical_digest(records)
            or tree.get('tree_sha256') != prepared.get('source_tree_sha256')):
        raise PdfiumRebuildError('Source tree manifest is invalid.')
    expected = []
    for name in ('pdfium', 'recipe'):
        for record in _tree_records(workspace / name, excluded_top={'out'}):
            expected.append({**record, 'path': f'{name}/{record["path"]}'})
    if expected != records:
        raise PdfiumRebuildError('Prepared PDFium source tree changed.')
    return prepared


def _serialize_gn_args(values: dict) -> str:
    def render(value):
        if isinstance(value, bool):
            return str(value).lower()
        if isinstance(value, str):
            return json.dumps(value)
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        raise PdfiumRebuildError('Unsupported GN argument value.')
    return ''.join(f'{key} = {render(value)}\n'
                   for key, value in values.items())


def _effective_gn_args(config: dict, toolchain: dict) -> dict:
    """Return the exact GN inputs, including the selected installed SDK/MSVC."""
    values = dict(config['build_profile']['gn_args'])
    values.update({
        'visual_studio_path': toolchain['visual_studio_path'],
        'visual_studio_version': toolchain['visual_studio_version'],
        'wdk_path': toolchain['windows_sdk_path'],
        'windows_sdk_path': toolchain['windows_sdk_path'],
        'windows_sdk_version': toolchain['windows_sdk'],
    })
    return values


def _runtime_python_record(runtime: dict) -> dict:
    matches = [
        item for item in runtime.get('files', [])
        if isinstance(item, dict) and item.get('path') == 'python.exe']
    if (len(matches) != 1
            or not HEX64.fullmatch(str(matches[0].get('sha256', '')))
            or not isinstance(matches[0].get('size'), int)
            or isinstance(matches[0].get('size'), bool)
            or matches[0]['size'] <= 0):
        raise PdfiumRebuildError(
            'Windows runtime manifest lacks one exact python.exe pin.')
    return matches[0]


def _pe_info(path: Path) -> dict:
    try:
        with path.open('rb') as stream:
            header = stream.read(64)
            if len(header) != 64 or header[:2] != b'MZ':
                raise PdfiumRebuildError('PDFium output is not a PE file.')
            offset = struct.unpack_from('<I', header, 0x3c)[0]
            stream.seek(offset)
            pe = stream.read(24)
    except OSError as exc:
        raise PdfiumRebuildError('Cannot inspect PDFium output.') from exc
    if len(pe) != 24 or pe[:4] != b'PE\0\0':
        raise PdfiumRebuildError('PDFium output has an invalid PE header.')
    machine = struct.unpack_from('<H', pe, 4)[0]
    characteristics = struct.unpack_from('<H', pe, 22)[0]
    if not characteristics & 0x2000:
        raise PdfiumRebuildError('PDFium output is not marked as a DLL.')
    return {
        'machine': machine,
        'characteristics': characteristics,
        'sha256': deps.sha256_file(path),
        'size': path.stat().st_size,
    }


def _smoke_pdf(dll_path: Path, pdf_path: Path) -> dict:
    if os.name != 'nt':
        raise PdfiumRebuildError('The PDFium load smoke test requires Windows.')
    library = ctypes.WinDLL(str(dll_path))
    library.FPDF_InitLibrary.argtypes = []
    library.FPDF_InitLibrary.restype = None
    library.FPDF_DestroyLibrary.argtypes = []
    library.FPDF_DestroyLibrary.restype = None
    library.FPDF_LoadMemDocument.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
    library.FPDF_LoadMemDocument.restype = ctypes.c_void_p
    library.FPDF_GetPageCount.argtypes = [ctypes.c_void_p]
    library.FPDF_GetPageCount.restype = ctypes.c_int
    library.FPDF_CloseDocument.argtypes = [ctypes.c_void_p]
    library.FPDF_CloseDocument.restype = None
    data = pdf_path.read_bytes()
    buffer = ctypes.create_string_buffer(data)
    document = None
    library.FPDF_InitLibrary()
    try:
        document = library.FPDF_LoadMemDocument(buffer, len(data), None)
        if not document:
            raise PdfiumRebuildError('Rebuilt PDFium could not open smoke PDF.')
        pages = library.FPDF_GetPageCount(document)
        if pages < 1:
            raise PdfiumRebuildError('Rebuilt PDFium reported no smoke pages.')
    finally:
        if document:
            library.FPDF_CloseDocument(document)
        library.FPDF_DestroyLibrary()
    return {
        'passed': True,
        'page_count': pages,
        'pdf_sha256': deps.sha256_file(pdf_path),
        'pdf_size': pdf_path.stat().st_size,
    }


def _reference_info(wheel_path: Path, profile: dict) -> dict:
    pin = profile['reference_wheel']
    _verify_pin(wheel_path, pin, 'reference pypdfium2 wheel')
    try:
        with zipfile.ZipFile(wheel_path) as archive:
            info = archive.getinfo(pin['dll_member'])
            with archive.open(info) as stream:
                digest = hashlib.sha256()
                size = 0
                for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
                    digest.update(chunk)
                    size += len(chunk)
    except (OSError, KeyError, zipfile.BadZipFile) as exc:
        raise PdfiumRebuildError('Reference wheel is invalid.') from exc
    if digest.hexdigest() != pin['dll_sha256'] or size != pin['dll_size']:
        raise PdfiumRebuildError('Reference wheel PDFium DLL changed.')
    return {
        'wheel_sha256': pin['sha256'],
        'dll_sha256': pin['dll_sha256'],
        'dll_size': pin['dll_size'],
    }


def _toolchain_environment(profile: dict, python: Path,
                           runtime_manifest: Path) -> dict:
    expected = profile['external_toolchain']
    image_label = os.environ.get('EASYSORT_PDFIUM_RUNNER_IMAGE', '')
    image_version = os.environ.get('ImageVersion', '')
    if (image_label != expected['runner_image']
            or image_version != expected['runner_image_version']):
        raise PdfiumRebuildError(
            'Windows runner image identity differs from the rebuild profile.')
    sdk = Path(os.environ.get('ProgramFiles(x86)', 'C:/Program Files (x86)')) \
        / 'Windows Kits' / '10'
    sdk_bin = sdk / 'bin' / expected['windows_sdk'] / 'x64'
    if (not (sdk_bin / 'rc.exe').is_file()
            or not (sdk / 'Include' / expected['windows_sdk']).is_dir()
            or not (sdk / 'Lib' / expected['windows_sdk'] / 'um'
                    / 'x64').is_dir()):
        raise PdfiumRebuildError('Pinned Windows SDK is not installed.')
    visual_studio = Path(os.environ.get(
        'ProgramFiles', 'C:/Program Files')) / 'Microsoft Visual Studio'
    matches = list(visual_studio.glob(
        f'*/**/VC/Tools/MSVC/{expected["msvc_tools_version"]}'))
    if len(matches) != 1:
        raise PdfiumRebuildError('Pinned MSVC tools directory is not unique.')
    msvc_root = matches[0].resolve()
    visual_studio_root = msvc_root.parents[3]
    if (not (msvc_root / 'bin' / 'Hostx64' / 'x64' / 'cl.exe').is_file()
            or not (msvc_root / 'include').is_dir()
            or not (msvc_root / 'lib' / 'x64').is_dir()
            or not (visual_studio_root / 'VC' / 'Auxiliary' / 'Build'
                    / 'vcvarsall.bat').is_file()):
        raise PdfiumRebuildError('Pinned MSVC installation is incomplete.')
    runtime = _read_json(runtime_manifest, 'Windows Python runtime manifest')
    trusted_runtime = _read_json(
        DEFAULT_RUNTIME_MANIFEST, 'trusted Windows Python runtime manifest')
    if (runtime != trusted_runtime
            or deps.sha256_file(runtime_manifest)
            != deps.sha256_file(DEFAULT_RUNTIME_MANIFEST)):
        raise PdfiumRebuildError(
            'Windows Python runtime manifest differs from the trusted pin.')
    runtime_target = runtime.get('target')
    if (not isinstance(runtime_target, dict)
            or runtime_target.get('python') != '3.14.10'
            or runtime_target.get('architecture') != 'win_amd64'
            or runtime_target.get('gil') != 'enabled'):
        raise PdfiumRebuildError(
            'Windows Python runtime manifest has the wrong target.')
    if not python.is_file() or deps._is_link_or_reparse_point(python):
        raise PdfiumRebuildError('Pinned Python executable is missing.')
    python_pin = _runtime_python_record(runtime)
    if (python.stat().st_size != python_pin['size']
            or deps.sha256_file(python) != python_pin['sha256']):
        raise PdfiumRebuildError(
            'PDFium build Python executable differs from its runtime pin.')
    version = _run(
        [str(python), '-c',
         'import sys; print(".".join(map(str, sys.version_info[:3])))'],
        cwd=PROJECT_ROOT)
    if version != '3.14.10':
        raise PdfiumRebuildError('PDFium build Python is not 3.14.10.')
    return {
        'runner_image': image_label,
        'runner_image_version': image_version,
        'visual_studio_version': expected['visual_studio_version'],
        'windows_sdk': expected['windows_sdk'],
        'msvc_tools_version': expected['msvc_tools_version'],
        'python_version': version,
        'python_executable_sha256': deps.sha256_file(python),
        'python_runtime_manifest_sha256': deps.sha256_file(runtime_manifest),
        'python_runtime_manifest_id': (
            'cpython-3.14.10-win_amd64-normal-gil'),
        'windows_sdk_path': sdk.resolve().as_posix(),
        'sdk_bin': sdk_bin.resolve().as_posix(),
        'visual_studio_path': visual_studio_root.as_posix(),
        'msvc_root': msvc_root.as_posix(),
    }


def build_workspace(config_path: Path, profile_path: Path, workspace: Path,
                    artifact: Path, reference_wheel: Path, smoke_pdf: Path,
                    python: Path, runtime_manifest: Path) -> dict:
    if os.name != 'nt':
        raise PdfiumRebuildError('The PDFium x64 rebuild requires Windows.')
    # GN and Ninja run from pdfium, while the workflow supplies a workspace
    # relative to the repository. Anchor the output, tools and PATH entries once.
    workspace = workspace.resolve()
    config = deps.load_config(config_path)
    profile = load_profile(profile_path)
    prepared = verify_workspace(config_path, profile_path, workspace)
    toolchain = _toolchain_environment(profile, python, runtime_manifest)
    smoke_pin = profile['smoke_pdf']
    _verify_pin(smoke_pdf, smoke_pin, 'PDF smoke fixture')
    reference = _reference_info(reference_wheel, profile)
    pdfium = workspace / 'pdfium'
    output = pdfium / profile['target']['output_relative_path']
    out_dir = output.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    args_text = _serialize_gn_args(_effective_gn_args(config, toolchain))
    args_path = out_dir / 'args.gn'
    args_path.write_text(args_text, encoding='utf-8', newline='\n')

    shims = workspace / 'python-shims'
    shims.mkdir()
    quoted_python = str(python.resolve())
    for name in ('python3.bat', 'vpython3.bat'):
        (shims / name).write_text(
            f'@"{quoted_python}" %*\n', encoding='utf-8', newline='\r\n')
    environment = os.environ.copy()
    environment.update({
        'DEPOT_TOOLS_UPDATE': '0',
        'DEPOT_TOOLS_WIN_TOOLCHAIN': '0',
        'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_TERMINAL_PROMPT': '0',
        'PYTHONDONTWRITEBYTECODE': '1',
        'VPYTHON_BYPASS': 'EasySort immutable archive rebuild',
        'GYP_MSVS_OVERRIDE_PATH': toolchain['visual_studio_path'],
        'GYP_MSVS_VERSION': toolchain['visual_studio_version'],
        'WINDOWSSDKDIR': toolchain['windows_sdk_path'],
        'PATH': os.pathsep.join((
            str(shims), toolchain['sdk_bin'],
            str(pdfium / 'buildtools' / 'win'),
            str(pdfium / 'third_party' / 'ninja'),
            environment.get('PATH', ''),
        )),
    })
    artifact = _ensure_new_directory(artifact, 'PDFium rebuild artifact')
    gn = pdfium / 'buildtools' / 'win' / 'gn.exe'
    ninja = pdfium / 'third_party' / 'ninja' / 'ninja.exe'
    clang = pdfium / 'third_party' / 'llvm-build' / 'Release+Asserts' / 'bin' / 'clang-cl.exe'
    lld = clang.with_name('lld-link.exe')
    for tool in (gn, ninja, clang, lld):
        if not tool.is_file() or deps._is_link_or_reparse_point(tool):
            raise PdfiumRebuildError(f'Pinned build tool is missing: {tool}')
    toolchain['tools'] = {
        tool.name: deps.sha256_file(tool) for tool in (gn, ninja, clang, lld)}
    _run([str(gn), 'gen', str(out_dir)], cwd=pdfium, env=environment,
         timeout=900, log=artifact / 'gn-gen.log')
    _run([str(ninja), '-v', '-C', str(out_dir),
          profile['target']['gn_target']], cwd=pdfium, env=environment,
         timeout=7200, log=artifact / 'ninja-build.log')
    if not output.is_file() or deps._is_link_or_reparse_point(output):
        raise PdfiumRebuildError('PDFium build did not produce its DLL.')
    verify_workspace(config_path, profile_path, workspace)
    pe = _pe_info(output)
    if pe['machine'] != profile['target']['pe_machine']:
        raise PdfiumRebuildError('PDFium output is not x64.')
    smoke = _smoke_pdf(output, smoke_pdf)
    copied_dll = artifact / BUILT_DLL
    shutil.copyfile(output, copied_dll)
    shutil.copyfile(
        workspace / 'evidence' / PREPARED_INPUTS,
        artifact / PREPARED_INPUTS)
    shutil.copyfile(
        workspace / 'evidence' / SOURCE_TREE_MANIFEST,
        artifact / SOURCE_TREE_MANIFEST)
    evidence = {
        'schema_version': 1,
        'profile_id': profile['id'],
        'profile_sha256': canonical_digest(profile),
        'dependency_config_id': config['id'],
        'dependency_semantic_sha256': semantic_dependency_digest(config),
        'prepared_input_sha256': prepared['input_sha256'],
        'source_tree_sha256': prepared['source_tree_sha256'],
        'gn_args_sha256': hashlib.sha256(args_text.encode()).hexdigest(),
        'toolchain': toolchain,
        'output': pe,
        'reference': {
            **reference,
            'matches_reference': pe['sha256'] == reference['dll_sha256'],
        },
        'smoke_test': smoke,
        'mutable_depot_tools_used': False,
        # The recipe has no network acquisition step, but a hosted runner is
        # not a network-isolated execution environment.  Do not overclaim.
        'network_isolation_enforced': False,
        'release_authorized': False,
    }
    evidence['binding_sha256'] = canonical_digest(evidence)
    deps._atomic_json(artifact / BUILD_EVIDENCE, evidence)
    verify_rebuild_artifact(
        config_path, profile_path, artifact, materials=None)
    return evidence


def verify_rebuild_artifact(
        config_path: Path, profile_path: Path, artifact: Path, *,
        materials: Path | None = None) -> dict:
    """Offline verifier API for Store/release orchestration.

    This verifies the declared immutable build binding.  Callers must also
    verify the corresponding-source attachment before changing blocker state.
    """
    config = deps.load_config(config_path)
    profile = load_profile(profile_path)
    _exact_children(artifact, {
        BUILT_DLL, BUILD_EVIDENCE, PREPARED_INPUTS, SOURCE_TREE_MANIFEST,
        'gn-gen.log', 'ninja-build.log',
    }, 'PDFium rebuild artifact')
    prepared = _read_json(artifact / PREPARED_INPUTS, 'prepared inputs')
    tree = _read_json(artifact / SOURCE_TREE_MANIFEST, 'source tree manifest')
    evidence = _read_json(artifact / BUILD_EVIDENCE, 'PDFium build evidence')
    expected_profile = canonical_digest(profile)
    expected_deps = semantic_dependency_digest(config)
    expected_material_manifest = canonical_digest(
        _acquisition_value(config, profile))
    prepared_keys = {
        'schema_version', 'profile_id', 'profile_sha256',
        'dependency_config_id', 'dependency_semantic_sha256',
        'material_manifest_sha256', 'source_tree_sha256',
        'source_file_count', 'patches', 'gn_args',
        'mutable_depot_tools_used', 'network_required_for_build',
        'release_authorized', 'input_sha256'}
    evidence_keys = {
        'schema_version', 'profile_id', 'profile_sha256',
        'dependency_config_id', 'dependency_semantic_sha256',
        'prepared_input_sha256', 'source_tree_sha256', 'gn_args_sha256',
        'toolchain', 'output', 'reference', 'smoke_test',
        'mutable_depot_tools_used', 'network_isolation_enforced',
        'release_authorized', 'binding_sha256'}
    if (set(prepared) != prepared_keys or set(evidence) != evidence_keys
            or prepared.get('schema_version') != 1
            or evidence.get('schema_version') != 1
            or prepared.get('profile_id') != profile['id']
            or evidence.get('profile_id') != profile['id']
            or prepared.get('dependency_config_id') != config['id']
            or evidence.get('dependency_config_id') != config['id']
            or prepared.get('profile_sha256') != expected_profile
            or evidence.get('profile_sha256') != expected_profile
            or prepared.get('dependency_semantic_sha256') != expected_deps
            or evidence.get('dependency_semantic_sha256') != expected_deps
            or prepared.get('material_manifest_sha256')
            != expected_material_manifest
            or prepared.get('gn_args') != config['build_profile']['gn_args']
            or prepared.get('source_file_count') != tree.get('file_count')):
        raise PdfiumRebuildError('PDFium rebuild identity changed.')
    prepared_check = dict(prepared)
    prepared_digest = prepared_check.pop('input_sha256', None)
    if (prepared_digest != canonical_digest(prepared_check)
            or evidence.get('prepared_input_sha256') != prepared_digest):
        raise PdfiumRebuildError('Prepared input binding is invalid.')
    records = tree.get('files')
    if (not isinstance(records, list)
            or not records
            or tree.get('tree_sha256') != canonical_digest(records)
            or tree.get('file_count') != len(records)
            or evidence.get('source_tree_sha256') != tree.get('tree_sha256')):
        raise PdfiumRebuildError('Source tree binding is invalid.')
    seen_paths: set[str] = set()
    source_hashes: dict[str, str] = {}
    for record in records:
        if not isinstance(record, dict) or set(record) != {
                'path', 'sha256', 'size'}:
            raise PdfiumRebuildError('Invalid source tree record.')
        relative = _safe_relative(str(record.get('path', '')),
                                  'source tree path')
        folded = relative.as_posix().casefold()
        if (relative.parts[0] not in ('pdfium', 'recipe')
                or folded in seen_paths
                or not HEX64.fullmatch(str(record.get('sha256', '')))
                or not isinstance(record.get('size'), int)
                or isinstance(record.get('size'), bool)
                or record['size'] < 0):
            raise PdfiumRebuildError('Invalid source tree record.')
        seen_paths.add(folded)
        source_hashes[relative.as_posix()] = record['sha256']
    evidence_check = dict(evidence)
    binding = evidence_check.pop('binding_sha256', None)
    if binding != canonical_digest(evidence_check):
        raise PdfiumRebuildError('Final PDFium DLL binding is invalid.')
    pe = _pe_info(artifact / BUILT_DLL)
    if pe != evidence.get('output') or pe['machine'] != 0x8664:
        raise PdfiumRebuildError('Built PDFium DLL changed after binding.')
    toolchain = evidence.get('toolchain')
    expected_toolchain = profile['external_toolchain']
    trusted_runtime = _read_json(
        DEFAULT_RUNTIME_MANIFEST, 'trusted Windows Python runtime manifest')
    python_pin = _runtime_python_record(trusted_runtime)
    if not isinstance(toolchain, dict):
        raise PdfiumRebuildError('PDFium toolchain evidence is invalid.')
    try:
        expected_gn_hash = hashlib.sha256(_serialize_gn_args(
            _effective_gn_args(config, toolchain)).encode()).hexdigest()
    except (KeyError, TypeError, PdfiumRebuildError) as exc:
        raise PdfiumRebuildError(
            'PDFium toolchain evidence is invalid.') from exc
    expected_toolchain_keys = {
        'runner_image', 'runner_image_version', 'visual_studio_version',
        'windows_sdk', 'msvc_tools_version', 'python_version',
        'python_executable_sha256', 'python_runtime_manifest_sha256',
        'python_runtime_manifest_id', 'windows_sdk_path', 'sdk_bin',
        'visual_studio_path', 'msvc_root', 'tools'}
    if (set(toolchain) != expected_toolchain_keys
            or evidence.get('gn_args_sha256') != expected_gn_hash
            or toolchain.get('runner_image')
            != expected_toolchain['runner_image']
            or toolchain.get('runner_image_version')
            != expected_toolchain['runner_image_version']
            or toolchain.get('visual_studio_version')
            != expected_toolchain['visual_studio_version']
            or toolchain.get('windows_sdk')
            != expected_toolchain['windows_sdk']
            or toolchain.get('msvc_tools_version')
            != expected_toolchain['msvc_tools_version']
            or toolchain.get('python_version') != '3.14.10'
            or toolchain.get('python_executable_sha256')
            != python_pin['sha256']
            or toolchain.get('python_runtime_manifest_sha256')
            != deps.sha256_file(DEFAULT_RUNTIME_MANIFEST)
            or toolchain.get('python_runtime_manifest_id')
            != 'cpython-3.14.10-win_amd64-normal-gil'
            or not isinstance(toolchain.get('windows_sdk_path'), str)
            or not toolchain['windows_sdk_path']
            or not isinstance(toolchain.get('sdk_bin'), str)
            or not toolchain['sdk_bin']
            or not isinstance(toolchain.get('visual_studio_path'), str)
            or not toolchain['visual_studio_path']
            or not isinstance(toolchain.get('msvc_root'), str)
            or expected_toolchain['msvc_tools_version']
            not in toolchain['msvc_root']
            or not isinstance(toolchain.get('tools'), dict)
            or set(toolchain['tools'])
            != set(TOOL_SOURCE_PATHS)
            or any(not HEX64.fullmatch(str(value))
                   for value in toolchain['tools'].values())):
        raise PdfiumRebuildError('PDFium toolchain evidence is invalid.')
    for tool_name, source_path in TOOL_SOURCE_PATHS.items():
        if source_hashes.get(source_path) != toolchain['tools'][tool_name]:
            raise PdfiumRebuildError(
                f'PDFium tool hash is not bound to the source tree: '
                f'{tool_name}')
    reference = evidence.get('reference', {})
    reference_pin = profile['reference_wheel']
    if (reference.get('wheel_sha256') != reference_pin['sha256']
            or reference.get('dll_sha256') != reference_pin['dll_sha256']
            or reference.get('dll_size') != reference_pin['dll_size']
            or reference.get('matches_reference')
            is not (pe['sha256'] == reference_pin['dll_sha256'])):
        raise PdfiumRebuildError('Reference DLL comparison is invalid.')
    smoke = evidence.get('smoke_test', {})
    smoke_pin = profile['smoke_pdf']
    if (not isinstance(smoke, dict)
            or smoke.get('passed') is not True
            or not isinstance(smoke.get('page_count'), int)
            or smoke['page_count'] < 1
            or smoke.get('pdf_sha256') != smoke_pin['sha256']
            or smoke.get('pdf_size') != smoke_pin['size']
            or evidence.get('mutable_depot_tools_used') is not False
            or evidence.get('network_isolation_enforced') is not False
            or evidence.get('release_authorized') is not False):
        raise PdfiumRebuildError('PDFium build evidence is not fail-closed.')
    smoke_path = PROJECT_ROOT.joinpath(
        *_safe_relative(smoke_pin['relative_path'], 'smoke PDF path').parts)
    if os.name == 'nt' and smoke_path.is_file():
        actual_smoke = _smoke_pdf(artifact / BUILT_DLL, smoke_path)
        if actual_smoke != smoke:
            raise PdfiumRebuildError(
                'Rebuilt PDFium smoke result did not reproduce.')
    if materials is not None:
        material_value = verify_materials(
            config_path, profile_path, materials)
        if prepared.get('material_manifest_sha256') \
                != canonical_digest(material_value):
            raise PdfiumRebuildError(
                'Build evidence is not bound to the provided materials.')
    return evidence


def _packaged_artifact(bundle: Path) -> Path:
    return bundle / 'Third-Party Sources' / ARTIFACT_DIR


def verify_packaged_rebuild(
        config_path: Path, profile_path: Path, bundle: Path) -> dict:
    """Verify the attached rebuild evidence and the DLL actually in a bundle."""
    source_root = bundle / 'Third-Party Sources'
    packaged_profile = source_root / PACKAGED_PROFILE_NAME
    if (not packaged_profile.is_file()
            or deps._is_link_or_reparse_point(packaged_profile)
            or packaged_profile.read_bytes() != profile_path.read_bytes()):
        raise PdfiumRebuildError(
            'Packaged PDFium rebuild profile is missing or changed.')
    evidence = verify_rebuild_artifact(
        config_path, profile_path, _packaged_artifact(bundle))
    target = bundle.joinpath(*BUNDLE_DLL_PATH.parts)
    if (not target.is_file() or deps._is_link_or_reparse_point(target)
            or target.stat().st_size != evidence['output']['size']
            or deps.sha256_file(target) != evidence['output']['sha256']):
        raise PdfiumRebuildError(
            'The packaged pypdfium2 DLL is not the verified rebuild.')
    return evidence


def replace_bundle_pdfium(
        config_path: Path, profile_path: Path, bundle: Path, artifact: Path,
        *, materials: Path | None = None) -> dict:
    """Replace the wheel DLL and retain its self-contained rebuild evidence."""
    profile = load_profile(profile_path)
    evidence = verify_rebuild_artifact(
        config_path, profile_path, artifact, materials=materials)
    source_root = bundle / 'Third-Party Sources'
    if (not source_root.is_dir()
            or deps._is_link_or_reparse_point(source_root)):
        raise PdfiumRebuildError(
            'Third-Party Sources must exist before PDFium replacement.')
    target = bundle.joinpath(*BUNDLE_DLL_PATH.parts)
    if (not target.is_file() or deps._is_link_or_reparse_point(target)):
        raise PdfiumRebuildError(
            f'Expected wheel PDFium DLL is missing: {BUNDLE_DLL_PATH}')
    attachment = _packaged_artifact(bundle)
    packaged_profile = source_root / PACKAGED_PROFILE_NAME
    reference = profile['reference_wheel']
    target_digest = deps.sha256_file(target)
    target_size = target.stat().st_size
    is_original = (target_size == reference['dll_size']
                   and target_digest == reference['dll_sha256'])
    is_rebuilt = (target_size == evidence['output']['size']
                  and target_digest == evidence['output']['sha256'])
    has_attachment = attachment.exists() or attachment.is_symlink()
    has_profile = packaged_profile.exists() or packaged_profile.is_symlink()
    if is_rebuilt and has_attachment and has_profile:
        return verify_packaged_rebuild(config_path, profile_path, bundle)
    if not is_original:
        raise PdfiumRebuildError(
            'Refusing to replace a DLL that is neither the exact locked wheel '
            'DLL nor an already verified rebuild.')
    if has_attachment != has_profile:
        # Recover only transaction-owned, byte-verified partial state left
        # while the original wheel DLL is still intact.
        if has_attachment:
            verify_rebuild_artifact(
                config_path, profile_path, attachment, materials=materials)
            shutil.rmtree(attachment)
        if has_profile:
            if (deps._is_link_or_reparse_point(packaged_profile)
                    or packaged_profile.read_bytes()
                    != profile_path.read_bytes()):
                raise PdfiumRebuildError(
                    'Partial PDFium profile differs from the trusted one.')
            packaged_profile.unlink()
        has_attachment = False
        has_profile = False
    reuse_attachment = has_attachment and has_profile
    if reuse_attachment:
        if (deps._is_link_or_reparse_point(packaged_profile)
                or packaged_profile.read_bytes() != profile_path.read_bytes()):
            raise PdfiumRebuildError(
                'Existing PDFium rebuild profile differs from the trusted one.')
        verify_rebuild_artifact(
            config_path, profile_path, attachment, materials=materials)

    backup_descriptor, backup_name = tempfile.mkstemp(
        prefix=f'.{target.name}.original.', suffix='.tmp', dir=target.parent)
    staged_descriptor, staged_dll_name = tempfile.mkstemp(
        prefix=f'.{target.name}.rebuilt.', suffix='.tmp', dir=target.parent)
    os.close(backup_descriptor)
    os.close(staged_descriptor)
    backup = Path(backup_name)
    staged_dll = Path(staged_dll_name)
    backup_verified = False
    target_published = False
    attachment_published = False
    profile_published = False
    try:
        with backup.open('wb') as output, target.open('rb') as source:
            shutil.copyfileobj(source, output, CHUNK_SIZE)
        if (backup.stat().st_size != reference['dll_size']
                or deps.sha256_file(backup) != reference['dll_sha256']):
            raise PdfiumRebuildError('Original PDFium DLL backup changed.')
        backup_verified = True
        with staged_dll.open('wb') as output, \
                (artifact / BUILT_DLL).open('rb') as source:
            shutil.copyfileobj(source, output, CHUNK_SIZE)
        if (staged_dll.stat().st_size != evidence['output']['size']
                or deps.sha256_file(staged_dll)
                != evidence['output']['sha256']):
            raise PdfiumRebuildError('Staged PDFium rebuild changed.')

        with tempfile.TemporaryDirectory(
                prefix='.pdfium-rebuild-transaction.',
                dir=source_root) as staging_name:
            staging = Path(staging_name)
            staged_attachment = staging / ARTIFACT_DIR
            staged_profile = staging / PACKAGED_PROFILE_NAME
            if not reuse_attachment:
                shutil.copytree(artifact, staged_attachment)
                shutil.copyfile(profile_path, staged_profile)
                verify_rebuild_artifact(
                    config_path, profile_path, staged_attachment,
                    materials=materials)
                if staged_profile.read_bytes() != profile_path.read_bytes():
                    raise PdfiumRebuildError(
                        'Staged PDFium rebuild profile changed.')
                os.replace(staged_attachment, attachment)
                attachment_published = True
                os.replace(staged_profile, packaged_profile)
                profile_published = True
            if (target.stat().st_size != reference['dll_size']
                    or deps.sha256_file(target)
                    != reference['dll_sha256']):
                raise PdfiumRebuildError(
                    'Original PDFium DLL changed during replacement.')
            os.replace(staged_dll, target)
            target_published = True
            result = verify_packaged_rebuild(
                config_path, profile_path, bundle)
        backup.unlink(missing_ok=True)
        target_published = False
        return result
    except Exception as exc:
        rollback_errors = []
        if target_published:
            try:
                if not backup_verified or not backup.is_file():
                    raise PdfiumRebuildError(
                        'Verified original PDFium DLL backup is unavailable.')
                os.replace(backup, target)
                target_published = False
            except (OSError, PdfiumRebuildError) as rollback_exc:
                rollback_errors.append(
                    f'DLL restore failed: {rollback_exc}')
        try:
            if profile_published:
                packaged_profile.unlink(missing_ok=True)
        except OSError as rollback_exc:
            rollback_errors.append(f'profile cleanup failed: {rollback_exc}')
        try:
            if attachment_published and attachment.is_dir():
                shutil.rmtree(attachment)
        except OSError as rollback_exc:
            rollback_errors.append(
                f'attachment cleanup failed: {rollback_exc}')
        if rollback_errors:
            raise PdfiumRebuildError(
                'PDFium replacement failed and rollback was incomplete: '
                + '; '.join(rollback_errors)) from exc
        raise
    finally:
        # Preserve the verified recovery copy if restoring the published DLL
        # itself failed.  In every other state the original target remained
        # intact or was already restored, so the temporary may be removed.
        if not target_published:
            backup.unlink(missing_ok=True)
        staged_dll.unlink(missing_ok=True)


def _verify_generated_manifest_structure(generated: dict,
                                         trusted: dict) -> None:
    """Reject generated-manifest edits outside known automatic fields."""
    metadata = {
        'build_profile', 'dependency_lock_filename',
        'dependency_lock_sha256', 'locked_package_count'}
    if set(generated).difference(set(trusted), metadata):
        raise PdfiumRebuildError(
            'Generated source manifest has untrusted top-level fields.')
    special = {'sources', 'git_sources', 'release_blockers'}
    for key, expected in trusted.items():
        if key not in special and generated.get(key) != expected:
            raise PdfiumRebuildError(
                f'Generated source manifest changed trusted field: {key}')

    for section in ('sources', 'git_sources'):
        actual_items = generated.get(section)
        expected_items = trusted.get(section)
        if (not isinstance(actual_items, list)
                or not isinstance(expected_items, list)
                or len(actual_items) != len(expected_items)):
            raise PdfiumRebuildError(
                f'Generated source manifest changed {section}.')
        for actual, expected in zip(actual_items, expected_items):
            if not isinstance(actual, dict) or not isinstance(expected, dict):
                raise PdfiumRebuildError(
                    f'Generated source manifest has invalid {section}.')
            for key, value in expected.items():
                if actual.get(key) != value:
                    raise PdfiumRebuildError(
                        f'Generated source entry changed: '
                        f'{expected.get("id")} / {key}')
            unexpected = set(actual).difference(expected, {
                'license_files', 'size'})
            if unexpected:
                raise PdfiumRebuildError(
                    f'Generated source entry has untrusted fields: '
                    f'{expected.get("id")}')

    actual_blockers = generated.get('release_blockers')
    expected_blockers = trusted.get('release_blockers')
    if (not isinstance(actual_blockers, list)
            or not isinstance(expected_blockers, list)
            or len(actual_blockers) != len(expected_blockers)):
        raise PdfiumRebuildError('Generated blocker inventory changed.')
    for actual, expected in zip(actual_blockers, expected_blockers):
        if (not isinstance(actual, dict) or not isinstance(expected, dict)
                or set(actual) != set(expected)
                or actual.get('id') != expected.get('id')
                or not isinstance(actual.get('resolved'), bool)
                or not isinstance(actual.get('description'), str)
                or not actual['description'].startswith(
                    str(expected.get('description', '')))):
            raise PdfiumRebuildError(
                'Generated blocker structure differs from trusted manifest.')


def resolve_rebuild_blocker(
        source_manifest_path: Path, config_path: Path, profile_path: Path,
        bundle: Path, *,
        trusted_manifest_path: Path = deps.DEFAULT_MAIN_MANIFEST,
        lock_path: Path = PROJECT_ROOT / 'requirements-windows-store.lock',
        build_profile: str = main_sources.STORE_BUILD_PROFILE) -> dict:
    """Resolve only the dedicated integration gate after bundle verification."""
    evidence = verify_packaged_rebuild(
        config_path, profile_path, bundle)
    try:
        material_bundle.verify_attachment(
            config_path, bundle / 'Third-Party Sources')
    except material_bundle.PdfiumBundleError as exc:
        raise PdfiumRebuildError(
            'The exact PDFium material attachment is not verified.') from exc
    manifest = _read_json(
        source_manifest_path, 'generated third-party source manifest')
    trusted_base = _read_json(
        trusted_manifest_path, 'trusted third-party source manifest')
    try:
        trusted = main_sources._resolve_lock_blocker(
            trusted_base, lock_path, build_profile=build_profile)
    except main_sources.SourceMaterialError as exc:
        raise PdfiumRebuildError(
            'The trusted source manifest/lock transformation is invalid.') \
            from exc
    _verify_generated_manifest_structure(manifest, trusted)
    blockers = manifest.get('release_blockers')
    for blocker_id in (REBUILD_BLOCKER_ID, LEGACY_TECHNICAL_BLOCKER_ID):
        matches = [
            item for item in blockers or []
            if isinstance(item, dict) and item.get('id') == blocker_id]
        if len(matches) != 1 or matches[0].get('resolved') is not False:
            raise PdfiumRebuildError(
                f'Expected one unresolved {blocker_id} blocker.')
        matches[0]['resolved'] = True
        note = (
            ' Automatically verified the exact material attachment and '
            'replaced the locked wheel DLL with immutable rebuild '
            f'{evidence["output"]["sha256"]}; see '
            f'Third-Party Sources/{ARTIFACT_DIR}/{BUILD_EVIDENCE}.')
        description = str(matches[0].get('description', '')).rstrip()
        if note.strip() not in description:
            matches[0]['description'] = description + note
    deps._atomic_json(source_manifest_path, manifest)
    return evidence


def finalize_handoff(
        config_path: Path, profile_path: Path, root: Path, *,
        repository: str, source_commit: str, workflow_run_id: str,
        workflow_run_attempt: str) -> dict:
    """Seal the same-run materials and rebuild into one Store handoff."""
    if (not repository or any(char.isspace() for char in repository)
            or not re.fullmatch(r'[0-9a-f]{40}', source_commit)
            or not workflow_run_id.isdecimal()
            or not workflow_run_attempt.isdecimal()):
        raise PdfiumRebuildError('Invalid PDFium handoff workflow identity.')
    config = deps.load_config(config_path)
    profile = load_profile(profile_path)
    material = verify_materials(
        config_path, profile_path, root / MATERIALS_DIR)
    evidence = verify_rebuild_artifact(
        config_path, profile_path, root / ARTIFACT_DIR,
        materials=root / MATERIALS_DIR)
    packaged_config = root / deps.DEFAULT_CONFIG.name
    packaged_profile = root / PACKAGED_PROFILE_NAME
    for source, destination in (
            (config_path, packaged_config), (profile_path, packaged_profile)):
        if destination.exists() or destination.is_symlink():
            if (not destination.is_file()
                    or deps._is_link_or_reparse_point(destination)
                    or destination.read_bytes() != source.read_bytes()):
                raise PdfiumRebuildError(
                    f'Handoff input already exists and differs: {destination}')
        else:
            shutil.copyfile(source, destination)
    value = {
        'schema_version': 1,
        'id': profile['id'],
        'repository': repository,
        'source_commit': source_commit,
        'workflow_run_id': int(workflow_run_id),
        'workflow_run_attempt': int(workflow_run_attempt),
        'dependency_config_filename': packaged_config.name,
        'dependency_config_sha256': deps.sha256_file(packaged_config),
        'dependency_semantic_sha256': semantic_dependency_digest(config),
        'profile_filename': packaged_profile.name,
        'profile_sha256': canonical_digest(profile),
        'material_manifest_sha256': canonical_digest(material),
        'build_binding_sha256': evidence['binding_sha256'],
        'rebuilt_dll_sha256': evidence['output']['sha256'],
        'release_authorized': False,
    }
    deps._atomic_json(root / HANDOFF_MANIFEST, value)
    verify_handoff(config_path, profile_path, root)
    return value


def verify_handoff(config_path: Path, profile_path: Path,
                   root: Path) -> dict:
    """Offline-verify the complete workflow artifact used by Store jobs."""
    _exact_children(root, {
        MATERIALS_DIR, ARTIFACT_DIR, deps.DEFAULT_CONFIG.name,
        PACKAGED_PROFILE_NAME, HANDOFF_MANIFEST,
    }, 'PDFium rebuild handoff')
    if ((root / deps.DEFAULT_CONFIG.name).read_bytes()
            != config_path.read_bytes()
            or (root / PACKAGED_PROFILE_NAME).read_bytes()
            != profile_path.read_bytes()):
        raise PdfiumRebuildError('PDFium handoff config/profile changed.')
    config = deps.load_config(config_path)
    profile = load_profile(profile_path)
    material = verify_materials(
        config_path, profile_path, root / MATERIALS_DIR)
    evidence = verify_rebuild_artifact(
        config_path, profile_path, root / ARTIFACT_DIR,
        materials=root / MATERIALS_DIR)
    value = _read_json(root / HANDOFF_MANIFEST, 'PDFium rebuild handoff')
    exact = {
        'schema_version', 'id', 'repository', 'source_commit',
        'workflow_run_id', 'workflow_run_attempt',
        'dependency_config_filename', 'dependency_config_sha256',
        'dependency_semantic_sha256', 'profile_filename', 'profile_sha256',
        'material_manifest_sha256', 'build_binding_sha256',
        'rebuilt_dll_sha256', 'release_authorized'}
    if (set(value) != exact or value.get('schema_version') != 1
            or value.get('id') != profile['id']
            or not isinstance(value.get('repository'), str)
            or not value['repository']
            or not re.fullmatch(r'[0-9a-f]{40}',
                                str(value.get('source_commit', '')))
            or not isinstance(value.get('workflow_run_id'), int)
            or not isinstance(value.get('workflow_run_attempt'), int)
            or value.get('dependency_config_filename')
            != deps.DEFAULT_CONFIG.name
            or value.get('dependency_config_sha256')
            != deps.sha256_file(root / deps.DEFAULT_CONFIG.name)
            or value.get('dependency_semantic_sha256')
            != semantic_dependency_digest(config)
            or value.get('profile_filename') != PACKAGED_PROFILE_NAME
            or value.get('profile_sha256') != canonical_digest(profile)
            or value.get('material_manifest_sha256')
            != canonical_digest(material)
            or value.get('build_binding_sha256') != evidence['binding_sha256']
            or value.get('rebuilt_dll_sha256') != evidence['output']['sha256']
            or value.get('release_authorized') is not False):
        raise PdfiumRebuildError('PDFium rebuild handoff binding is invalid.')
    return value


def _download_reference(profile: dict, output: Path) -> None:
    pin = profile['reference_wheel']
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        _verify_pin(output, pin, 'reference wheel')
        return
    _download([pin['url']], output, pin)


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Rebuild PDFium from immutable material archives')
    parser.add_argument('--config', type=Path, default=deps.DEFAULT_CONFIG)
    parser.add_argument('--profile', type=Path, default=DEFAULT_PROFILE)
    commands = parser.add_subparsers(dest='command', required=True)
    acquire = commands.add_parser('acquire')
    acquire.add_argument('--output', type=Path, required=True)
    acquire.add_argument('--cache', type=Path)
    verify_material = commands.add_parser('verify-materials')
    verify_material.add_argument('--materials', type=Path, required=True)
    prepare = commands.add_parser('prepare')
    prepare.add_argument('--materials', type=Path, required=True)
    prepare.add_argument('--workspace', type=Path, required=True)
    verify_prepared = commands.add_parser('verify-workspace')
    verify_prepared.add_argument('--workspace', type=Path, required=True)
    build = commands.add_parser('build')
    build.add_argument('--workspace', type=Path, required=True)
    build.add_argument('--artifact', type=Path, required=True)
    build.add_argument('--reference-wheel', type=Path, required=True)
    build.add_argument('--smoke-pdf', type=Path, required=True)
    build.add_argument('--python', type=Path, required=True)
    build.add_argument('--runtime-manifest', type=Path,
                       default=DEFAULT_RUNTIME_MANIFEST)
    verify = commands.add_parser('verify-artifact')
    verify.add_argument('--artifact', type=Path, required=True)
    verify.add_argument('--materials', type=Path)
    reference = commands.add_parser('download-reference')
    reference.add_argument('--output', type=Path, required=True)
    replace = commands.add_parser('replace-bundle')
    replace.add_argument('--bundle', type=Path, required=True)
    replace.add_argument('--artifact', type=Path, required=True)
    replace.add_argument('--materials', type=Path)
    verify_bundle = commands.add_parser('verify-bundle')
    verify_bundle.add_argument('--bundle', type=Path, required=True)
    resolve = commands.add_parser('resolve-blocker')
    resolve.add_argument('--bundle', type=Path, required=True)
    resolve.add_argument('--source-manifest', type=Path, required=True)
    resolve.add_argument('--trusted-manifest', type=Path,
                         default=deps.DEFAULT_MAIN_MANIFEST)
    resolve.add_argument(
        '--lock', type=Path,
        default=PROJECT_ROOT / 'requirements-windows-store.lock')
    resolve.add_argument(
        '--build-profile', choices=main_sources.BUILD_PROFILES,
        default=main_sources.STORE_BUILD_PROFILE)
    handoff = commands.add_parser('finalize-handoff')
    handoff.add_argument('--root', type=Path, required=True)
    handoff.add_argument('--repository', required=True)
    handoff.add_argument('--source-commit', required=True)
    handoff.add_argument('--workflow-run-id', required=True)
    handoff.add_argument('--workflow-run-attempt', required=True)
    verify_handoff_parser = commands.add_parser('verify-handoff')
    verify_handoff_parser.add_argument('--root', type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'acquire':
            acquire_materials(
                args.config, args.profile, args.output, cache=args.cache)
        elif args.command == 'verify-materials':
            verify_materials(args.config, args.profile, args.materials)
        elif args.command == 'prepare':
            prepare_workspace(
                args.config, args.profile, args.materials, args.workspace)
        elif args.command == 'verify-workspace':
            verify_workspace(args.config, args.profile, args.workspace)
        elif args.command == 'build':
            build_workspace(
                args.config, args.profile, args.workspace, args.artifact,
                args.reference_wheel, args.smoke_pdf, args.python,
                args.runtime_manifest)
        elif args.command == 'verify-artifact':
            verify_rebuild_artifact(
                args.config, args.profile, args.artifact,
                materials=args.materials)
        elif args.command == 'download-reference':
            _download_reference(load_profile(args.profile), args.output)
        elif args.command == 'replace-bundle':
            replace_bundle_pdfium(
                args.config, args.profile, args.bundle, args.artifact,
                materials=args.materials)
        elif args.command == 'verify-bundle':
            verify_packaged_rebuild(
                args.config, args.profile, args.bundle)
        elif args.command == 'resolve-blocker':
            resolve_rebuild_blocker(
                args.source_manifest, args.config, args.profile, args.bundle,
                trusted_manifest_path=args.trusted_manifest,
                lock_path=args.lock, build_profile=args.build_profile)
        elif args.command == 'finalize-handoff':
            finalize_handoff(
                args.config, args.profile, args.root,
                repository=args.repository,
                source_commit=args.source_commit,
                workflow_run_id=args.workflow_run_id,
                workflow_run_attempt=args.workflow_run_attempt)
        else:
            verify_handoff(args.config, args.profile, args.root)
    except (PdfiumRebuildError, deps.PdfiumDepsError) as exc:
        print(f'PDFium immutable rebuild failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
