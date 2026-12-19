#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Create and verify EasySort's scoped local-only network evidence.

This is deliberately a narrow, fail-closed static audit.  It proves that the
reviewed first-party runtime sources use one fixed loopback Ollama endpoint and
that the exact Store lock has no package name matching the reviewed
advertising/telemetry denylist.  It does not claim to prove the runtime
behaviour of Ollama, Windows, or every third-party library.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name

try:
    from tools import prepare_windows_wheelhouse
except ImportError:  # Direct execution from the tools directory.
    import prepare_windows_wheelhouse  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = PROJECT_ROOT / 'release' / 'local_only_network_policy.json'
DEFAULT_LOCK = PROJECT_ROOT / 'requirements-windows-store.lock'
DEFAULT_OUTPUT = PROJECT_ROOT / 'artifacts' / 'LOCAL-NETWORK-AUDIT.json'
URL_PATTERN = re.compile(r'https?://[^\s\"\'<>`]+', flags=re.IGNORECASE)
COMMIT_PATTERN = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})')
SAFE_COMPONENT = re.compile(r'^[A-Za-z0-9_.-]+$')
DYNAMIC_CALLS = frozenset({
    '__import__', 'compile', 'eval', 'exec', 'import_module',
})
DYNAMIC_MODULE_ROOTS = frozenset({
    'importlib', 'imp', 'pkgutil', 'runpy', 'zipimport',
})
MAX_AUDITED_SOURCE_BYTES = 16 * 1024 * 1024
MAX_FIRST_PARTY_PYTHON_FILES = 10_000
MAX_FIRST_PARTY_PYTHON_BYTES = 64 * 1024 * 1024
IGNORED_GENERATED_SOURCE_DIRECTORIES = frozenset({
    '.build-store-venv', '.build-venv', '.git', '.protected-release-venv',
    '.python-runtime', '.release-cache', '.venv',
    '.windows-python-runtime', '.windows-python-runtime-cache',
    '.windows-store-wheelhouse', '.windows-wheelhouse',
    'artifacts', 'build', 'dist', '__pycache__',
})
SAFE_NON_RUNTIME_PYTHON_FILES = frozenset({'setup_app.py'})
SAFE_NON_RUNTIME_PYTHON_DIRECTORIES = frozenset({'tests', 'tools'})
SAFE_RUNTIME_ENTRYPOINT_FILES = frozenset({
    'pyinstaller_runtime.py',
    'pyinstaller_store_runtime.py',
    'sort_photos_ai_gui.py',
    'sort_photos_ai_worker.py',
})


class LocalNetworkAuditError(RuntimeError):
    """The local-only policy, source, lock, or evidence is unsafe."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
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


def _directory_chain_is_safe(path: Path) -> bool:
    """Return whether every existing directory component is direct storage.

    Comparing ``Path.resolve()`` with the requested spelling is not portable:
    Windows may expand an 8.3 short path or normalize path casing without any
    filesystem indirection.  Walking the lexical, absolute path instead keeps
    those harmless aliases valid while still rejecting a symlink, junction,
    or other reparse point in any ancestor.
    """
    current = Path(os.path.abspath(os.fspath(path)))
    while True:
        try:
            if not current.is_dir() or _is_link_or_reparse(current):
                return False
        except OSError:
            return False
        parent = current.parent
        if parent == current:
            return True
        current = parent


def _relative_path(value: object, label: str) -> PurePosixPath:
    if not isinstance(value, str) or not value:
        raise LocalNetworkAuditError(f'{label} must be a non-empty path.')
    path = PurePosixPath(value)
    windows = PureWindowsPath(value)
    if (path.is_absolute() or windows.is_absolute() or windows.drive
            or '\\' in value or any(
                part in ('', '.', '..') or not SAFE_COMPONENT.fullmatch(part)
                for part in path.parts)):
        raise LocalNetworkAuditError(f'Unsafe {label}: {value!r}')
    return path


def _string_list(value: object, label: str) -> tuple[str, ...]:
    if (not isinstance(value, list) or not value
            or any(not isinstance(item, str) or not item for item in value)):
        raise LocalNetworkAuditError(f'{label} must be a non-empty string list.')
    if len(value) != len(set(value)) or value != sorted(value, key=str.casefold):
        raise LocalNetworkAuditError(
            f'{label} must be unique and case-insensitively sorted.')
    return tuple(value)


def load_policy(path: Path) -> dict:
    if not path.is_file() or _is_link_or_reparse(path):
        raise LocalNetworkAuditError(f'Network policy is missing or unsafe: {path}')
    try:
        policy = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise LocalNetworkAuditError(f'Network policy is invalid: {path}') from exc
    if (not isinstance(policy, dict) or policy.get('schema_version') != 1
            or policy.get('application') != 'EasySort'
            or policy.get('build_profile') != 'store-no-heif'):
        raise LocalNetworkAuditError('Network policy identity is invalid.')

    lock = _relative_path(policy.get('dependency_lock'), 'dependency lock')
    if len(lock.parts) != 1:
        raise LocalNetworkAuditError('Dependency lock must be a root-level file.')
    runtime = _string_list(
        policy.get('runtime_source_files'), 'runtime_source_files')
    entrypoints = _string_list(
        policy.get('runtime_entrypoint_files'), 'runtime_entrypoint_files')
    bound = _string_list(
        policy.get('build_binding_files'), 'build_binding_files')
    non_runtime_files = _string_list(
        policy.get('non_runtime_python_files'), 'non_runtime_python_files')
    non_runtime_directories = _string_list(
        policy.get('non_runtime_python_directories'),
        'non_runtime_python_directories')
    for value in (*runtime, *entrypoints, *bound, *non_runtime_files):
        _relative_path(value, 'audited source path')
    for value in (*runtime, *entrypoints, *non_runtime_files):
        if PurePosixPath(value).suffix != '.py':
            raise LocalNetworkAuditError(
                f'Python source policy entry must end in .py: {value!r}')
    for value in non_runtime_directories:
        path = _relative_path(value, 'non-runtime Python directory')
        if len(path.parts) != 1:
            raise LocalNetworkAuditError(
                'Non-runtime Python directories must be root-level names.')
    if set(runtime) & set(bound):
        raise LocalNetworkAuditError(
            'Runtime and build-binding source lists must not overlap.')
    if not set(entrypoints) <= set(runtime):
        raise LocalNetworkAuditError(
            'Every runtime entrypoint must be a declared runtime source.')
    if set(entrypoints) != SAFE_RUNTIME_ENTRYPOINT_FILES:
        raise LocalNetworkAuditError(
            'Runtime entrypoints must exactly cover both executables and both '
            'reviewed PyInstaller runtime hooks.')
    if set(non_runtime_files) & (set(runtime) | set(bound)):
        raise LocalNetworkAuditError(
            'Non-runtime Python files must not overlap audited runtime or '
            'build-binding files.')
    if set(non_runtime_files) != SAFE_NON_RUNTIME_PYTHON_FILES:
        raise LocalNetworkAuditError(
            'The non-runtime Python file allowlist must contain only the '
            'reviewed setup_app.py build/setup helper.')
    if set(non_runtime_directories) != SAFE_NON_RUNTIME_PYTHON_DIRECTORIES:
        raise LocalNetworkAuditError(
            'The non-runtime Python directory allowlist must contain only '
            'the reviewed tests and tools directories.')

    endpoint = policy.get('allowed_endpoint')
    if not isinstance(endpoint, dict) or set(endpoint) != {'url', 'purpose'}:
        raise LocalNetworkAuditError('allowed_endpoint is invalid.')
    url = endpoint.get('url')
    purpose = endpoint.get('purpose')
    if not isinstance(url, str) or not isinstance(purpose, str) or not purpose:
        raise LocalNetworkAuditError('Allowed endpoint URL or purpose is invalid.')
    parsed = urlsplit(url)
    if (parsed.scheme != 'http' or parsed.hostname != '127.0.0.1'
            or parsed.port != 11434 or parsed.username is not None
            or parsed.password is not None or parsed.path not in ('', '/')
            or parsed.query or parsed.fragment):
        raise LocalNetworkAuditError(
            'The only allowed endpoint must be http://127.0.0.1:11434.')

    client = policy.get('ollama_client')
    required_client_fields = {
        'source', 'imported_name', 'host_constant', 'expected_call_count',
        'required_keyword_literals'}
    if not isinstance(client, dict) or set(client) != required_client_fields:
        raise LocalNetworkAuditError('ollama_client policy is invalid.')
    if (client.get('source') not in runtime
            or client.get('imported_name') != 'Client'
            or client.get('host_constant') != 'OLLAMA_HOST'
            or client.get('expected_call_count') != 1):
        raise LocalNetworkAuditError('Ollama client binding is invalid.')
    required_literals = client.get('required_keyword_literals')
    if (not isinstance(required_literals, dict)
            or required_literals != {
                'follow_redirects': False,
                'timeout': 600,
                'trust_env': False,
            }):
        raise LocalNetworkAuditError(
            'Ollama client redirect/proxy isolation policy is invalid.')

    forbidden = _string_list(
        policy.get('forbidden_first_party_import_roots'),
        'forbidden_first_party_import_roots')
    tokens = _string_list(
        policy.get('prohibited_dependency_name_tokens'),
        'prohibited_dependency_name_tokens')
    declared = _string_list(
        policy.get('declared_network_capable_dependencies'),
        'declared_network_capable_dependencies')
    if any(canonicalize_name(item) != item for item in declared):
        raise LocalNetworkAuditError(
            'Declared network-capable dependency names must be canonical.')
    limitations = policy.get('limitations')
    if (not isinstance(limitations, list) or len(limitations) < 3
            or any(not isinstance(item, str) or not item for item in limitations)):
        raise LocalNetworkAuditError('Policy limitations are incomplete.')
    # Keep local variables referenced so validation cannot accidentally be
    # removed as dead-looking code during later refactors.
    if not forbidden or not tokens:
        raise LocalNetworkAuditError('Network policy review lists are empty.')
    return policy


def _load_directory_sources(root: Path, paths: tuple[str, ...]) -> dict[str, bytes]:
    if not root.is_dir() or _is_link_or_reparse(root):
        raise LocalNetworkAuditError(f'Source root is missing or unsafe: {root}')
    root = root.resolve()
    loaded: dict[str, bytes] = {}
    for relative in paths:
        posix = _relative_path(relative, 'source path')
        candidate = root.joinpath(*posix.parts)
        if (not candidate.is_file() or _is_link_or_reparse(candidate)
                or root not in candidate.resolve().parents):
            raise LocalNetworkAuditError(
                f'Audited source is missing or unsafe: {relative}')
        try:
            size = candidate.stat().st_size
            if size > MAX_AUDITED_SOURCE_BYTES:
                raise LocalNetworkAuditError(
                    f'Audited source is unexpectedly large: {relative}')
            loaded[relative] = candidate.read_bytes()
        except OSError as exc:
            raise LocalNetworkAuditError(
                f'Cannot read audited source: {relative}') from exc
    return loaded


def _load_directory_python_sources(root: Path) -> dict[str, bytes]:
    """Load every first-party Python source from a developer source tree.

    Official release evidence uses the Git source ZIP.  This directory mode is
    retained for local checks and tests, so known generated roots are ignored
    while every other Python file remains fail-closed and must be classified.
    """
    if not root.is_dir() or _is_link_or_reparse(root):
        raise LocalNetworkAuditError(f'Source root is missing or unsafe: {root}')
    root = root.resolve()
    loaded: dict[str, bytes] = {}
    folded: set[str] = set()
    total_bytes = 0
    try:
        for current, directory_names, file_names in os.walk(
                root, topdown=True, followlinks=False):
            current_path = Path(current)
            relative_directory = current_path.relative_to(root)
            retained_directories: list[str] = []
            for name in sorted(directory_names, key=str.casefold):
                candidate = current_path / name
                if (name in IGNORED_GENERATED_SOURCE_DIRECTORIES
                        and (relative_directory == Path('.')
                             or name == '__pycache__')):
                    continue
                if _is_link_or_reparse(candidate):
                    raise LocalNetworkAuditError(
                        f'First-party source directory is a link or reparse '
                        f'point: {candidate.relative_to(root).as_posix()}')
                retained_directories.append(name)
            directory_names[:] = retained_directories

            for name in sorted(file_names, key=str.casefold):
                if Path(name).suffix.casefold() != '.py':
                    continue
                candidate = current_path / name
                relative = candidate.relative_to(root).as_posix()
                normalized = _relative_path(
                    relative, 'first-party Python source').as_posix()
                key = normalized.casefold()
                if key in folded:
                    raise LocalNetworkAuditError(
                        f'Duplicate first-party Python source path: {relative}')
                folded.add(key)
                if (not candidate.is_file() or _is_link_or_reparse(candidate)
                        or root not in candidate.resolve().parents):
                    raise LocalNetworkAuditError(
                        f'First-party Python source is missing or unsafe: '
                        f'{relative}')
                size = candidate.stat().st_size
                if size > MAX_AUDITED_SOURCE_BYTES:
                    raise LocalNetworkAuditError(
                        f'First-party Python source is unexpectedly large: '
                        f'{relative}')
                total_bytes += size
                if (len(loaded) >= MAX_FIRST_PARTY_PYTHON_FILES
                        or total_bytes > MAX_FIRST_PARTY_PYTHON_BYTES):
                    raise LocalNetworkAuditError(
                        'First-party Python source inventory exceeds its '
                        'reviewed size limits.')
                loaded[normalized] = candidate.read_bytes()
    except OSError as exc:
        raise LocalNetworkAuditError(
            f'Cannot inventory first-party Python sources: {root}') from exc
    return loaded


def _zip_member_is_link(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_IFMT(mode) == stat.S_IFLNK


def _load_archive_sources(
        archive: Path, paths: tuple[str, ...]
        ) -> tuple[dict[str, bytes], dict[str, bytes]]:
    if not archive.is_file() or _is_link_or_reparse(archive):
        raise LocalNetworkAuditError(
            f'Application source archive is missing or unsafe: {archive}')
    try:
        with zipfile.ZipFile(archive) as source_zip:
            members: dict[str, zipfile.ZipInfo] = {}
            folded: set[str] = set()
            for info in source_zip.infolist():
                name = info.filename.rstrip('/')
                if not name:
                    continue
                normalized = _relative_path(name, 'source archive member').as_posix()
                key = normalized.casefold()
                if key in folded or _zip_member_is_link(info):
                    raise LocalNetworkAuditError(
                        f'Unsafe or duplicate source archive member: {info.filename}')
                folded.add(key)
                if not info.is_dir():
                    members[normalized] = info
            missing = [path for path in paths if path not in members]
            if missing:
                raise LocalNetworkAuditError(
                    'Audited source archive members are missing: '
                    + ', '.join(missing))
            oversized = [
                path for path in paths
                if members[path].file_size > MAX_AUDITED_SOURCE_BYTES]
            if oversized:
                raise LocalNetworkAuditError(
                    'Audited source archive members are unexpectedly large: '
                    + ', '.join(oversized))
            encrypted = [
                path for path in paths if members[path].flag_bits & 0x1]
            if encrypted:
                raise LocalNetworkAuditError(
                    'Audited source archive members must not be encrypted: '
                    + ', '.join(encrypted))
            python_members = {
                name: info for name, info in members.items()
                if PurePosixPath(name).suffix.casefold() == '.py'
            }
            if len(python_members) > MAX_FIRST_PARTY_PYTHON_FILES:
                raise LocalNetworkAuditError(
                    'First-party Python source inventory contains too many files.')
            oversized_python = [
                name for name, info in python_members.items()
                if info.file_size > MAX_AUDITED_SOURCE_BYTES]
            if oversized_python:
                raise LocalNetworkAuditError(
                    'First-party Python sources are unexpectedly large: '
                    + ', '.join(sorted(oversized_python, key=str.casefold)))
            encrypted_python = [
                name for name, info in python_members.items()
                if info.flag_bits & 0x1]
            if encrypted_python:
                raise LocalNetworkAuditError(
                    'First-party Python sources must not be encrypted: '
                    + ', '.join(sorted(encrypted_python, key=str.casefold)))
            if sum(info.file_size for info in python_members.values()) > \
                    MAX_FIRST_PARTY_PYTHON_BYTES:
                raise LocalNetworkAuditError(
                    'First-party Python source inventory exceeds its '
                    'reviewed size limit.')
            requested = {
                path: source_zip.read(members[path]) for path in paths}
            python_sources = {
                path: source_zip.read(info)
                for path, info in python_members.items()
            }
            return requested, python_sources
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        if isinstance(exc, LocalNetworkAuditError):
            raise
        raise LocalNetworkAuditError(
            f'Cannot read application source archive: {archive}') from exc


def _parse_python(data: bytes, path: str) -> ast.Module:
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise LocalNetworkAuditError(
            f'Runtime source is not UTF-8: {path}') from exc
    try:
        return ast.parse(text, filename=path)
    except SyntaxError as exc:
        raise LocalNetworkAuditError(
            f'Runtime source cannot be parsed: {path}: {exc}') from exc


def _python_module_name(path: str) -> str | None:
    """Return the importable module name for a source path, when it has one."""
    source = PurePosixPath(path)
    if source.suffix.casefold() != '.py':
        return None
    parts = list(source.parts)
    if source.name.casefold() == '__init__.py':
        parts.pop()
    else:
        parts[-1] = source.stem
    if not parts or any(not part.isidentifier() for part in parts):
        return None
    return '.'.join(parts)


def _local_module_index(
        python_sources: dict[str, bytes]) -> tuple[
            dict[str, tuple[str, str]], dict[str, str]]:
    """Map case-insensitive import names to their canonical source paths."""
    by_module: dict[str, tuple[str, str]] = {}
    module_by_path: dict[str, str] = {}
    for path in sorted(python_sources, key=str.casefold):
        module = _python_module_name(path)
        if module is None:
            continue
        key = module.casefold()
        previous = by_module.get(key)
        if previous is not None:
            raise LocalNetworkAuditError(
                'First-party Python sources have an ambiguous module name: '
                f'{previous[1]} and {path}')
        by_module[key] = (module, path)
        module_by_path[path] = module
    return by_module, module_by_path


def _resolve_local_module(
        module: str, index: dict[str, tuple[str, str]]) -> list[str]:
    """Resolve a dotted import plus any concrete parent package sources."""
    if not module:
        return []
    parts = module.split('.')
    resolved: list[str] = []
    for length in range(1, len(parts) + 1):
        record = index.get('.'.join(parts[:length]).casefold())
        if record is not None and record[1] not in resolved:
            resolved.append(record[1])
    return resolved


def _import_base_name(
        node: ast.ImportFrom, source_module: str, source_path: str) -> str:
    if node.level == 0:
        return node.module or ''
    source_parts = source_module.split('.')
    if PurePosixPath(source_path).name.casefold() != '__init__.py':
        source_parts.pop()
    parents_to_remove = node.level - 1
    if (not source_parts
            or parents_to_remove >= len(source_parts)):
        raise LocalNetworkAuditError(
            f'Relative import escapes its first-party package: '
            f'{source_path}:{node.lineno}')
    if parents_to_remove:
        source_parts = source_parts[:-parents_to_remove]
    if node.module:
        source_parts.extend(node.module.split('.'))
    return '.'.join(source_parts)


def _derive_runtime_import_closure(
        policy: dict, python_sources: dict[str, bytes]) -> dict:
    """Derive all local modules reachable from the reviewed runtime entries."""
    index, module_by_path = _local_module_index(python_sources)
    entrypoints = tuple(policy['runtime_entrypoint_files'])
    declared = set(policy['runtime_source_files'])
    missing_entries = [path for path in entrypoints if path not in module_by_path]
    if missing_entries:
        raise LocalNetworkAuditError(
            'Runtime entrypoints are missing or not importable Python modules: '
            + ', '.join(missing_entries))

    closure: set[str] = set(entrypoints)
    pending = list(entrypoints)
    edges: set[tuple[str, str, int]] = set()
    position = 0
    while position < len(pending):
        source_path = pending[position]
        position += 1
        source_module = module_by_path.get(source_path)
        if source_module is None:
            raise LocalNetworkAuditError(
                f'Runtime source is not an importable local module: {source_path}')
        tree = _parse_python(python_sources[source_path], source_path)
        for node in ast.walk(tree):
            targets: list[str] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    targets.extend(_resolve_local_module(alias.name, index))
            elif isinstance(node, ast.ImportFrom):
                base = _import_base_name(
                    node, source_module, source_path)
                targets.extend(_resolve_local_module(base, index))
                for alias in node.names:
                    if alias.name == '*':
                        raise LocalNetworkAuditError(
                            'Wildcard imports are not allowed in runtime '
                            f'source: {source_path}:{node.lineno}')
                    candidate = f'{base}.{alias.name}' if base else alias.name
                    targets.extend(_resolve_local_module(candidate, index))
            else:
                continue
            for target in targets:
                edges.add((source_path, target, node.lineno))
                if target not in closure:
                    closure.add(target)
                    pending.append(target)

    unaudited = sorted(closure - declared, key=str.casefold)
    if unaudited:
        raise LocalNetworkAuditError(
            'Runtime import closure contains unaudited local modules: '
            + ', '.join(unaudited))
    unreachable = sorted(declared - closure, key=str.casefold)
    if unreachable:
        raise LocalNetworkAuditError(
            'Declared runtime sources are not reachable from the reviewed '
            'entrypoints: ' + ', '.join(unreachable))
    return {
        'runtime_entrypoints': list(entrypoints),
        'runtime_import_closure': sorted(closure, key=str.casefold),
        'local_import_edges': [
            {'source': source, 'target': target, 'line': line}
            for source, target, line in sorted(
                edges, key=lambda item: (
                    item[0].casefold(), item[2], item[1].casefold()))
        ],
    }


def _classify_first_party_python_sources(
        policy: dict, python_sources: dict[str, bytes],
        runtime_closure: set[str]) -> list[dict]:
    allowed_files = set(policy['non_runtime_python_files'])
    allowed_directories = set(policy['non_runtime_python_directories'])
    missing_allowed = sorted(
        allowed_files - set(python_sources), key=str.casefold)
    if missing_allowed:
        raise LocalNetworkAuditError(
            'Reviewed non-runtime Python files are missing from the source: '
            + ', '.join(missing_allowed))

    inventory: list[dict] = []
    unclassified: list[str] = []
    for path in sorted(python_sources, key=str.casefold):
        if path in runtime_closure:
            classification = 'runtime_import_closure'
        elif path in allowed_files:
            classification = 'reviewed_build_or_setup_file'
        elif PurePosixPath(path).parts[0] in allowed_directories:
            classification = 'reviewed_test_or_tool_file'
        else:
            unclassified.append(path)
            continue
        data = python_sources[path]
        inventory.append({
            'path': path,
            'classification': classification,
            'size': len(data),
            'sha256': sha256_bytes(data),
        })
    if unclassified:
        raise LocalNetworkAuditError(
            'First-party Python sources are outside the runtime closure and '
            'reviewed non-runtime allowlists: '
            + ', '.join(unclassified))
    return inventory


def _audit_runtime_sources(policy: dict, sources: dict[str, bytes]) -> dict:
    runtime = tuple(policy['runtime_source_files'])
    forbidden = set(policy['forbidden_first_party_import_roots'])
    endpoint = policy['allowed_endpoint']['url']
    client_policy = policy['ollama_client']
    client_source = client_policy['source']
    client_name = client_policy['imported_name']
    host_constant = client_policy['host_constant']
    expected_calls = client_policy['expected_call_count']
    required_literals = client_policy['required_keyword_literals']

    import_roots: set[str] = set()
    ollama_imports: list[tuple[str, int]] = []
    client_calls: list[tuple[str, ast.Call]] = []
    client_loads: list[tuple[str, ast.Name]] = []
    host_assignments: list[tuple[str, ast.AST, object]] = []
    host_loads: list[tuple[str, ast.Name]] = []
    url_literals: list[dict] = []

    for path in runtime:
        tree = _parse_python(sources[path], path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split('.', 1)[0]
                    import_roots.add(root)
                    if root in DYNAMIC_MODULE_ROOTS:
                        raise LocalNetworkAuditError(
                            f'Dynamic module loading import {root!r} is not '
                            f'allowed: {path}:{node.lineno}')
                    if root == 'ollama':
                        raise LocalNetworkAuditError(
                            f'Only `from ollama import Client` is allowed: {path}:{node.lineno}')
                    if root in forbidden:
                        raise LocalNetworkAuditError(
                            f'Forbidden first-party network import {root!r}: '
                            f'{path}:{node.lineno}')
            elif isinstance(node, ast.ImportFrom):
                root = (node.module or '').split('.', 1)[0]
                if root:
                    import_roots.add(root)
                if (root in DYNAMIC_MODULE_ROOTS
                        or any(alias.name in DYNAMIC_CALLS for alias in node.names)):
                    raise LocalNetworkAuditError(
                        f'Dynamic code/module loading import is not allowed: '
                        f'{path}:{node.lineno}')
                if root in forbidden:
                    raise LocalNetworkAuditError(
                        f'Forbidden first-party network import {root!r}: '
                        f'{path}:{node.lineno}')
                if root == 'ollama':
                    if (path != client_source or node.level != 0
                            or len(node.names) != 1
                            or node.names[0].name != client_name
                            or node.names[0].asname is not None):
                        raise LocalNetworkAuditError(
                            f'Unexpected Ollama import: {path}:{node.lineno}')
                    ollama_imports.append((path, node.lineno))
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == host_constant:
                        host_assignments.append((path, node, node.value))
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.target.id == host_constant:
                    host_assignments.append((path, node, node.value))
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id in DYNAMIC_CALLS:
                    raise LocalNetworkAuditError(
                        f'Dynamic code/module loading reference is not '
                        f'allowed: {path}:{node.lineno}')
                if node.id == client_name:
                    client_loads.append((path, node))
                if node.id == host_constant:
                    host_loads.append((path, node))
            elif (isinstance(node, ast.Attribute)
                    and node.attr in DYNAMIC_CALLS):
                raise LocalNetworkAuditError(
                    f'Dynamic code/module loading reference is not allowed: '
                    f'{path}:{node.lineno}')
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    if node.func.id == client_name:
                        client_calls.append((path, node))
                    if node.func.id in DYNAMIC_CALLS:
                        raise LocalNetworkAuditError(
                            f'Dynamic code loading is not allowed in runtime source: '
                            f'{path}:{node.lineno}')
                if (isinstance(node.func, ast.Attribute)
                        and node.func.attr in DYNAMIC_CALLS):
                    raise LocalNetworkAuditError(
                        f'Dynamic code/module loading is not allowed in runtime source: '
                        f'{path}:{node.lineno}')
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                for match in URL_PATTERN.findall(node.value):
                    url = match.rstrip('.,);]')
                    url_literals.append({
                        'source': path,
                        'line': node.lineno,
                        'url': url,
                    })
                    if url != endpoint:
                        raise LocalNetworkAuditError(
                            f'Outbound URL literal is not allowed: {url!r} '
                            f'at {path}:{node.lineno}')

    if len(ollama_imports) != 1:
        raise LocalNetworkAuditError(
            'The runtime must contain exactly one reviewed Ollama Client import.')
    if (len(host_assignments) != 1 or host_assignments[0][0] != client_source
            or not isinstance(host_assignments[0][2], ast.Constant)
            or host_assignments[0][2].value != endpoint):
        raise LocalNetworkAuditError(
            'OLLAMA_HOST must be assigned once to the exact loopback endpoint.')
    if len(client_calls) != expected_calls or len(client_loads) != expected_calls:
        raise LocalNetworkAuditError(
            'Every Ollama Client reference must be an audited constructor call.')
    if len(host_loads) != expected_calls:
        raise LocalNetworkAuditError(
            'Every OLLAMA_HOST reference must be the audited Client binding.')

    observations: list[dict] = []
    for path, call in client_calls:
        if path != client_source or call.args:
            raise LocalNetworkAuditError(
                f'Unexpected Ollama Client call: {path}:{call.lineno}')
        keywords = {keyword.arg: keyword.value for keyword in call.keywords}
        expected_keywords = {'host', *required_literals}
        if None in keywords or set(keywords) != expected_keywords:
            raise LocalNetworkAuditError(
                f'Ollama Client keyword boundary is not exact: '
                f'{path}:{call.lineno}')
        host = keywords['host']
        if not isinstance(host, ast.Name) or host.id != host_constant:
            raise LocalNetworkAuditError(
                f'Ollama Client does not use {host_constant}: {path}:{call.lineno}')
        for name, expected in required_literals.items():
            literal = keywords[name]
            if (not isinstance(literal, ast.Constant)
                    or type(literal.value) is not type(expected)
                    or literal.value != expected):
                raise LocalNetworkAuditError(
                    f'Ollama Client {name} must be the reviewed literal '
                    f'{expected!r}: {path}:{call.lineno}')
        observations.append({
            'source': path,
            'line': call.lineno,
            'client': 'ollama.Client',
            'host_binding': host_constant,
            'endpoint': endpoint,
            'follow_redirects': False,
            'trust_env': False,
        })

    return {
        'first_party_import_roots': sorted(import_roots, key=str.casefold),
        'network_observations': observations,
        'absolute_url_literals': sorted(
            url_literals,
            key=lambda item: (item['source'].casefold(), item['line'], item['url'])),
    }


def create_evidence(
        *, policy_path: Path, lock_path: Path, source_commit: str,
        source_root: Path | None = None,
        source_archive: Path | None = None) -> dict:
    if not COMMIT_PATTERN.fullmatch(source_commit):
        raise LocalNetworkAuditError(
            'Source commit must be a full lowercase Git object id.')
    if (source_root is None) == (source_archive is None):
        raise LocalNetworkAuditError(
            'Choose exactly one source root or application source archive.')
    policy = load_policy(policy_path)
    if lock_path.name != policy['dependency_lock']:
        raise LocalNetworkAuditError(
            'Dependency lock filename does not match the network policy.')
    if not lock_path.is_file() or _is_link_or_reparse(lock_path):
        raise LocalNetworkAuditError(
            f'Store dependency lock is missing or unsafe: {lock_path}')
    try:
        wheels = prepare_windows_wheelhouse.parse_lock(lock_path)
    except prepare_windows_wheelhouse.WheelhouseError as exc:
        raise LocalNetworkAuditError(
            f'Store dependency lock is invalid: {exc}') from exc
    package_names = sorted((wheel.name for wheel in wheels), key=str.casefold)
    tokens = tuple(policy['prohibited_dependency_name_tokens'])
    matches = sorted(
        name for name in package_names
        if any(token.casefold() in name.casefold() for token in tokens))
    if matches:
        raise LocalNetworkAuditError(
            'Locked dependency names require advertising/telemetry review: '
            + ', '.join(matches))
    declared = list(policy['declared_network_capable_dependencies'])
    missing_declared = sorted(set(declared) - set(package_names))
    if missing_declared:
        raise LocalNetworkAuditError(
            'Declared network-capable dependencies are missing from the lock: '
            + ', '.join(missing_declared))

    runtime_paths = tuple(policy['runtime_source_files'])
    bound_paths = tuple(policy['build_binding_files'])
    requested = (*runtime_paths, *bound_paths)
    if source_root is not None:
        sources = _load_directory_sources(source_root, requested)
        python_sources = _load_directory_python_sources(source_root)
    else:
        sources, python_sources = _load_archive_sources(
            source_archive, requested)  # type: ignore[arg-type]
    for path in runtime_paths:
        if python_sources.get(path) != sources[path]:
            raise LocalNetworkAuditError(
                f'Runtime source is missing from the complete Python '
                f'inventory: {path}')
    closure_audit = _derive_runtime_import_closure(policy, python_sources)
    python_inventory = _classify_first_party_python_sources(
        policy, python_sources,
        set(closure_audit['runtime_import_closure']))
    source_audit = _audit_runtime_sources(policy, sources)
    audited_files = [
        {
            'path': path,
            'kind': 'runtime_source' if path in runtime_paths else 'build_binding',
            'size': len(sources[path]),
            'sha256': sha256_bytes(sources[path]),
        }
        for path in requested
    ]
    return {
        'schema_version': 1,
        'application': 'EasySort',
        'build_profile': 'store-no-heif',
        'complete': True,
        'errors': [],
        'source_commit': source_commit,
        'policy': {
            'filename': policy_path.name,
            'sha256': sha256_file(policy_path),
        },
        'dependency_lock': {
            'filename': lock_path.name,
            'sha256': sha256_file(lock_path),
            'package_count': len(wheels),
        },
        'allowed_endpoint': policy['allowed_endpoint'],
        'audited_files': audited_files,
        'first_party_python_inventory': python_inventory,
        **closure_audit,
        **source_audit,
        'dependency_review': {
            'locked_packages': package_names,
            'prohibited_name_token_matches': [],
            'declared_network_capable_dependencies': declared,
        },
        'scope_limitations': list(policy['limitations']),
    }


def verify_evidence(
        evidence_path: Path, *, policy_path: Path, lock_path: Path,
        source_commit: str, source_root: Path | None = None,
        source_archive: Path | None = None) -> dict:
    if not evidence_path.is_file() or _is_link_or_reparse(evidence_path):
        raise LocalNetworkAuditError(
            f'Local-network evidence is missing or unsafe: {evidence_path}')
    try:
        actual = json.loads(evidence_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise LocalNetworkAuditError(
            f'Local-network evidence is invalid: {evidence_path}') from exc
    expected = create_evidence(
        policy_path=policy_path,
        lock_path=lock_path,
        source_commit=source_commit,
        source_root=source_root,
        source_archive=source_archive)
    if actual != expected:
        raise LocalNetworkAuditError(
            'Local-network evidence does not match the exact source, policy, '
            'Store lock, and source commit.')
    return actual


def _atomic_json(path: Path, value: dict) -> None:
    if path.exists() and (not path.is_file() or _is_link_or_reparse(path)):
        raise LocalNetworkAuditError(f'Evidence output is unsafe: {path}')
    requested_path = Path(os.path.abspath(os.fspath(path)))
    requested_parent = requested_path.parent
    requested_parent.mkdir(parents=True, exist_ok=True)
    if not _directory_chain_is_safe(requested_parent):
        raise LocalNetworkAuditError(
            f'Evidence output directory is unsafe: {requested_parent}')
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=requested_parent)
    try:
        with os.fdopen(
                descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write('\n')
        os.replace(temporary_name, requested_path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def _add_source_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--source-root', type=Path)
    group.add_argument('--source-archive', type=Path)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--policy', type=Path, default=DEFAULT_POLICY)
    parser.add_argument('--lock', type=Path, default=DEFAULT_LOCK)


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Generate or verify scoped EasySort local-network evidence')
    commands = parser.add_subparsers(dest='command', required=True)
    generate = commands.add_parser('generate')
    _add_source_arguments(generate)
    generate.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    verify = commands.add_parser('verify')
    _add_source_arguments(verify)
    verify.add_argument('--evidence', type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    common = {
        'policy_path': args.policy,
        'lock_path': args.lock,
        'source_commit': args.source_commit,
        'source_root': args.source_root,
        'source_archive': args.source_archive,
    }
    try:
        if args.command == 'generate':
            result = create_evidence(**common)
            _atomic_json(args.output, result)
            print(
                f'Generated local-network evidence for '
                f'{len(result["audited_files"])} bound source files: '
                f'{args.output}')
        else:
            result = verify_evidence(args.evidence, **common)
            print(
                f'Verified local-network evidence for '
                f'{len(result["audited_files"])} bound source files: '
                f'{args.evidence}')
    except LocalNetworkAuditError as exc:
        print(f'Local-network audit failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
