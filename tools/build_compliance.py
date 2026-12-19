#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and offline-verify deterministic third-party license evidence.

The release build must run this script with the same interpreter that runs
PyInstaller.  It deliberately reads license texts from the installed wheels;
it never downloads a current license that might not match the bundled code.
The verifier then binds the exact package/version set to the Windows lock and
rejects any changed, missing, additional, linked, or non-canonical output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from importlib import metadata
from pathlib import Path, PurePosixPath

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

try:
    from tools import prepare_windows_wheelhouse
except ImportError:  # Direct execution from the tools directory.
    import prepare_windows_wheelhouse  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REQUIREMENTS = (
    PROJECT_ROOT / 'requirements.txt',
    PROJECT_ROOT / 'requirements-build.txt',
)
DEFAULT_LOCK = PROJECT_ROOT / 'requirements-windows.lock'
DEFAULT_RUNTIME_MANIFEST = (
    PROJECT_ROOT / 'release' / 'windows_python_runtime_manifest.json')
NOTICE_NAME = 'THIRD_PARTY_NOTICES.md'
LICENSE_ROOT_NAME = 'Third-Party Licenses'
MANIFEST_NAME = 'manifest.json'
MANIFEST_SCHEMA_VERSION = 2
PACKAGED_RUNTIME_MANIFEST_NAME = 'WINDOWS-PYTHON-RUNTIME-MANIFEST.json'
HEX_SHA256 = re.compile(r'^[0-9a-f]{64}$')

LICENSE_FILE_PREFIXES = ('license', 'copying', 'notice', 'copyright')
REQUIRED_PACKAGE_FILES = {
    'opencv-python': {
        'LICENSE.txt',
        'LICENSE-3RD-PARTY.txt',
    },
    'pillow-heif': {
        'LICENSE.txt',
        'LICENSES_bundled.txt',
    },
    'pyinstaller': {
        'COPYING.txt',
    },
    'pypdfium2': {
        'Apache-2.0.txt',
        'BSD-3-Clause.txt',
        'pdfium.txt',
        'pdfium-binaries.txt',
    },
}
REQUIRED_HEIF_COMPONENTS = {'libheif', 'libde265', 'x265'}
NATIVE_BUNDLE_PATTERNS = {
    'pillow-heif': {
        'libheif': re.compile(r'(?i)(?:^|[_.-])libheif(?:[_.-]|$)'),
        'libde265': re.compile(r'(?i)(?:^|[_.-])libde265(?:[_.-]|$)'),
        'x265': re.compile(r'(?i)(?:^|[_.-])(?:lib)?x265(?:[_.-]|$)'),
    },
    'pypdfium2': {
        'pdfium': re.compile(r'(?i)(?:^|[_.-])(?:lib)?pdfium(?:[_.-]|$)'),
    },
}
WINDOWS_HEIF_RUNTIME_PATTERNS = {
    # delvewheel may insert a content hash before .dll in Windows wheels.
    'libgcc_s_seh': re.compile(
        r'(?i)^libgcc_s_seh-1(?:-[0-9a-f]+)?\.dll$'),
    'libstdc++': re.compile(
        r'(?i)^libstdc\+\+-6(?:-[0-9a-f]+)?\.dll$'),
    'libwinpthread': re.compile(
        r'(?i)^libwinpthread-1(?:-[0-9a-f]+)?\.dll$'),
}


class ComplianceError(RuntimeError):
    """A release would be missing required license or source information."""


class MissingRuntimeLicenseError(ComplianceError):
    """An otherwise reviewed runtime license input is absent."""


def is_link_or_reparse_point(path: Path) -> bool:
    """Reject symlinks, junctions, and other Windows reparse points."""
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


def _safe_relative(value: str, label: str) -> str:
    path = PurePosixPath(value)
    if (not value or path.is_absolute() or '\\' in value
            or any(part in ('', '.', '..') for part in path.parts)):
        raise ComplianceError(f'Unsafe {label}: {value!r}')
    return path.as_posix()


def _read_json(path: Path, label: str) -> dict:
    if not path.is_file() or is_link_or_reparse_point(path):
        raise ComplianceError(f'{label} is missing or unsafe: {path}')
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ComplianceError(f'{label} is invalid: {path}') from exc
    if not isinstance(value, dict):
        raise ComplianceError(f'{label} must contain a JSON object.')
    return value


def _reject_tree_indirection(root: Path, label: str) -> None:
    """Inspect each directory entry before a cleanup or recursive read."""
    for directory, names, files in os.walk(
            root, topdown=True, followlinks=False):
        base = Path(directory)
        for name in [*names, *files]:
            path = base / name
            if is_link_or_reparse_point(path):
                raise ComplianceError(
                    f'{label} contains filesystem indirection: {path}')


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def requirement_roots(paths: tuple[Path, ...] | list[Path]) -> set[str]:
    """Return canonical package names declared by requirements files."""
    roots: set[str] = set()
    environment = default_environment()
    environment['extra'] = ''
    for path in paths:
        try:
            lines = path.read_text(encoding='utf-8').splitlines()
        except OSError as exc:
            raise ComplianceError(f'Cannot read requirements file: {path}') from exc
        for number, original in enumerate(lines, 1):
            line = original.split('#', 1)[0].strip()
            if not line:
                continue
            if line.startswith(('-', 'git+', 'http:', 'https:')):
                raise ComplianceError(
                    f'Unsupported release requirement at {path}:{number}: {line}')
            try:
                requirement = Requirement(line)
            except InvalidRequirement as exc:
                raise ComplianceError(
                    f'Invalid requirement at {path}:{number}: {line}') from exc
            if requirement.marker and not requirement.marker.evaluate(environment):
                continue
            roots.add(canonicalize_name(requirement.name))
    return roots


def installed_distribution(name: str):
    try:
        return metadata.distribution(name)
    except metadata.PackageNotFoundError as exc:
        raise ComplianceError(
            f'Required distribution is not installed: {name}') from exc


def dependency_closure(root_names: set[str]) -> list:
    """Resolve installed runtime/build requirements without optional extras."""
    environment = default_environment()
    environment['extra'] = ''
    pending = sorted(root_names)
    found: dict[str, object] = {}
    while pending:
        requested = pending.pop(0)
        if requested in found:
            continue
        package = installed_distribution(requested)
        actual_name = package.metadata.get('Name') or requested
        canonical_name = canonicalize_name(actual_name)
        if canonical_name in found:
            continue
        found[canonical_name] = package
        for value in package.requires or ():
            try:
                requirement = Requirement(value)
            except InvalidRequirement as exc:
                raise ComplianceError(
                    f'Invalid Requires-Dist in {actual_name}: {value}') from exc
            if requirement.marker and not requirement.marker.evaluate(environment):
                continue
            dependency = canonicalize_name(requirement.name)
            if dependency not in found and dependency not in pending:
                pending.append(dependency)
        pending.sort()
    return [found[name] for name in sorted(found)]


def is_license_entry(entry) -> bool:
    path = PurePosixPath(str(entry).replace('\\', '/'))
    name = path.name.lower()
    parts = [part.lower() for part in path.parts]
    for index, part in enumerate(parts[:-1]):
        if part.endswith('.dist-info') and parts[index + 1] == 'licenses':
            return True
    return name.startswith(LICENSE_FILE_PREFIXES)


def safe_license_relative(entry) -> Path:
    """Map a wheel RECORD entry to a safe, useful relative output path."""
    path = PurePosixPath(str(entry).replace('\\', '/'))
    parts = list(path.parts)
    if path.is_absolute() or any(part in ('', '.', '..') for part in parts):
        raise ComplianceError(f'Unsafe license path in wheel metadata: {entry}')
    return Path(*parts)


def package_license_files(package) -> list[tuple[object, Path]]:
    result: list[tuple[object, Path]] = []
    for entry in package.files or ():
        if not is_license_entry(entry):
            continue
        source = Path(package.locate_file(entry))
        if source.is_file():
            result.append((entry, source))
    result.sort(key=lambda item: str(item[0]).casefold())
    return result


def package_urls(package) -> list[str]:
    values: list[str] = []
    for value in package.metadata.get_all('Project-URL') or ():
        _label, separator, url = value.partition(',')
        candidate = url.strip() if separator else value.strip()
        if candidate and candidate not in values:
            values.append(candidate)
    for key in ('Home-page', 'Download-URL'):
        candidate = (package.metadata.get(key) or '').strip()
        if candidate and candidate not in values:
            values.append(candidate)
    if not values:
        name = package.metadata.get('Name') or 'unknown'
        values.append(f'https://pypi.org/project/{name}/{package.version}/')
    return values


def declared_license(package) -> str:
    value = (
        package.metadata.get('License-Expression')
        or package.metadata.get('License')
        or 'See bundled license files'
    )
    return ' '.join(str(value).split())


def copy_distribution_licenses(package, root: Path) -> dict:
    name = package.metadata.get('Name') or 'unknown'
    canonical_name = canonicalize_name(name)
    version = str(package.version)
    files = package_license_files(package)
    if not files:
        raise ComplianceError(
            f'{name} {version} has no installed license text. '
            'Use a reviewed wheel that includes its license before release.')

    package_root = root / 'python' / f'{canonical_name}-{version}'
    copied: list[dict[str, str]] = []
    used_targets: dict[Path, str] = {}
    for entry, source in files:
        relative = safe_license_relative(entry)
        target = package_root / relative
        digest = sha256_file(source)
        previous = used_targets.get(relative)
        if previous is not None:
            if previous != digest:
                raise ComplianceError(
                    f'Conflicting license files for {name}: {relative}')
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        used_targets[relative] = digest
        copied.append({
            'path': target.relative_to(root).as_posix(),
            'sha256': digest,
            'size': target.stat().st_size,
            'source_entry': str(entry).replace('\\', '/'),
        })

    required = REQUIRED_PACKAGE_FILES.get(canonical_name, set())
    copied_names = {Path(item['path']).name for item in copied}
    missing = sorted(required - copied_names)
    if missing:
        raise ComplianceError(
            f'{name} {version} is missing required notice files: '
            f'{", ".join(missing)}')

    return {
        'name': name,
        'canonical_name': canonical_name,
        'version': version,
        'license': declared_license(package),
        'source_urls': package_urls(package),
        'license_files': copied,
    }


def parse_bundled_components(text: str) -> list[dict[str, str]]:
    """Parse pillow-heif's installed native-library inventory."""
    components: list[dict[str, str]] = []
    for block in re.split(r'\n\s*\n', text):
        values: dict[str, str] = {}
        for line in block.splitlines():
            key, separator, value = line.partition(':')
            if separator and key.strip() in ('Name', 'License', 'Files', 'Source code'):
                values[key.strip()] = value.strip()
        if 'Name' not in values or 'License' not in values:
            continue
        source_url = values.get('Source code', '')
        version = ''
        match = re.search(r'/tree/(?:v)?([^/?#]+)', source_url)
        if match:
            version = match.group(1)
        components.append({
            'name': values['Name'],
            'version': version,
            'license': values['License'],
            'files': values.get('Files', ''),
            'source_url': source_url,
        })
    return components


def heif_components(packages: list, license_root: Path) -> list[dict[str, str]]:
    package = next(
        (item for item in packages
         if canonicalize_name(item.metadata.get('Name') or '') == 'pillow-heif'),
        None,
    )
    if package is None:
        return []
    bundled = next(
        (source for entry, source in package_license_files(package)
         if PurePosixPath(str(entry)).name == 'LICENSES_bundled.txt'),
        None,
    )
    if bundled is None:
        raise ComplianceError('pillow-heif LICENSES_bundled.txt is required.')
    components = parse_bundled_components(
        bundled.read_text(encoding='utf-8', errors='strict'))
    present = {canonicalize_name(item['name']) for item in components}
    missing = sorted(REQUIRED_HEIF_COMPONENTS - present)
    if missing:
        raise ComplianceError(
            'pillow-heif native component notices are incomplete: '
            + ', '.join(missing))
    return components


def find_python_license() -> Path | None:
    version_dir = f'python{sys.version_info.major}.{sys.version_info.minor}'
    candidates = (
        Path(sys.base_prefix) / 'LICENSE.txt',
        Path(sys.base_prefix) / 'LICENSE',
        Path(sys.base_prefix) / 'lib' / version_dir / 'LICENSE.txt',
        Path(os.__file__).resolve().parent / 'LICENSE.txt',
    )
    return next((path for path in candidates if path.is_file()), None)


def reviewed_component_license_bytes(
        runtime_manifest: dict, runtime_manifest_path: Path,
        component: str) -> bytes:
    """Read the exact reviewed Tcl/Tk license, rejecting indirection.

    CPython's full Windows ZIP contains the Tcl/Tk DLLs but not their
    ``license.terms`` files.  The runtime manifest therefore binds copies of
    those files taken from the exact CPython source-deps commits used to build
    the DLLs.  Do not fall back to a similarly named file from the build host:
    it may describe a different Tcl/Tk version.
    """
    entry = runtime_manifest['component_licenses'][component]
    relative = _safe_relative(
        entry['path'], f'reviewed {component} runtime license')
    current = runtime_manifest_path.parent
    for part in PurePosixPath(relative).parts:
        current /= part
        if is_link_or_reparse_point(current):
            raise ComplianceError(
                f'Reviewed {component} runtime license is unsafe: {current}')
        if not current.exists():
            raise MissingRuntimeLicenseError(
                f'Reviewed {component} runtime license is missing: {current}')
    if not current.is_file():
        raise ComplianceError(
            f'Reviewed {component} runtime license is unsafe: {current}')
    try:
        data = current.read_bytes()
    except OSError as exc:
        raise ComplianceError(
            f'Reviewed {component} runtime license is unreadable: {current}') \
            from exc
    if (len(data) != entry['size']
            or hashlib.sha256(data).hexdigest() != entry['sha256']):
        raise ComplianceError(
            f'Reviewed {component} runtime license bytes do not match the '
            'runtime manifest.')
    return data


def reviewed_python_license_bytes(path: Path, runtime_manifest: dict) -> bytes:
    """Read the Python license only after its pinned identity is verified."""
    reviewed = runtime_manifest['artifact_license']
    if not path.is_file() or is_link_or_reparse_point(path):
        raise ComplianceError(
            'The bundled Python runtime license does not match the reviewed '
            'runtime manifest.')
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ComplianceError(
            'The bundled Python runtime license is unreadable.') from exc
    if (len(data) != reviewed['size']
            or hashlib.sha256(data).hexdigest() != reviewed['sha256']):
        raise ComplianceError(
            'The bundled Python runtime license does not match the reviewed '
            'runtime manifest.')
    return data


def verify_component_license_block(
        python_license: bytes, component_license: bytes,
        component: str) -> None:
    """Bind canonical LF Tcl/Tk text to the pinned CRLF Python LICENSE."""
    if (not component_license.endswith(b'\n')
            or b'\r' in component_license):
        raise ComplianceError(
            f'Reviewed {component} runtime license is not canonical LF text.')
    normalized_python = python_license.replace(b'\r\n', b'\n')
    if b'\r' in normalized_python:
        raise ComplianceError(
            'The bundled Python runtime license has non-canonical newlines.')
    if normalized_python.count(component_license) != 1:
        raise ComplianceError(
            f'The reviewed {component} runtime license does not occur exactly '
            'once in the bundled Python runtime license.')


def copy_runtime_licenses(
        root: Path, *, allow_missing: bool,
        runtime_manifest: dict | None = None,
        runtime_manifest_path: Path | None = None) -> list[dict]:
    entries: list[dict] = []
    if runtime_manifest is None or runtime_manifest_path is None:
        raise ComplianceError('Reviewed runtime license metadata is required.')

    python_license = find_python_license()
    python_license_bytes: bytes | None = None
    if python_license is None:
        if not allow_missing:
            raise ComplianceError('The bundled Python runtime license was not found.')
    else:
        # This check deliberately precedes the Tcl/Tk block checks: only the
        # exact reviewed aggregate LICENSE may establish provenance.
        python_license_bytes = reviewed_python_license_bytes(
            python_license, runtime_manifest)
        destination = (
            root / 'runtime'
            / f'Python-{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}'
            / 'LICENSE.txt')
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(python_license_bytes)
        entries.append({
            'name': 'Python runtime',
            'version': (
                runtime_manifest.get('target', {}).get('python')
                if runtime_manifest else sys.version.split()[0]),
            'license': 'Python Software Foundation License',
            'source_url': f'https://www.python.org/downloads/release/python-{sys.version_info.major}{sys.version_info.minor}{sys.version_info.micro}/',
            'license_file': destination.relative_to(root).as_posix(),
            'sha256': runtime_manifest['artifact_license']['sha256'],
            'size': runtime_manifest['artifact_license']['size'],
        })

    for name, component in (('Tcl', 'tcl'), ('Tk', 'tk')):
        try:
            component_bytes = reviewed_component_license_bytes(
                runtime_manifest, runtime_manifest_path, component)
        except MissingRuntimeLicenseError:
            if not allow_missing:
                raise
            continue
        reviewed = runtime_manifest['component_licenses'][component]
        if python_license_bytes is None:
            if not allow_missing:
                raise ComplianceError(
                    f'The reviewed {name} runtime license cannot be bound to '
                    'the bundled Python runtime license.')
            continue
        verify_component_license_block(
            python_license_bytes, component_bytes, name)
        destination = root / 'runtime' / 'Tcl-Tk' / f'{name}-license.terms'
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(component_bytes)
        entries.append({
            'name': name,
            'version': str(
                runtime_manifest['bundled_components'][component]),
            'license': 'Tcl/Tk License',
            'source_url': reviewed['source_url'],
            'license_file': destination.relative_to(root).as_posix(),
            'sha256': reviewed['sha256'],
            'size': reviewed['size'],
        })
    return entries


def verify_native_binaries(bundle_root: Path, package_names: set[str]) -> dict:
    if not bundle_root.is_dir():
        raise ComplianceError(f'Application bundle was not found: {bundle_root}')
    # The PDFium rebuild attachment has the same filename as the runtime.
    # Evidence files still belong in the PE inventory, but cannot establish
    # the presence of a library in the application.
    evidence_roots = {'third-party sources', LICENSE_ROOT_NAME.casefold()}

    # Do not let a notice such as pdfium.txt satisfy a binary-presence check.
    # Shared-library filenames differ across the supported platforms, so keep
    # the test extension-based rather than assuming only Windows DLLs.
    def is_native_binary(path: Path) -> bool:
        name = path.name.casefold()
        return (
            name.endswith(('.dll', '.pyd', '.dylib', '.exe', '.so'))
            or '.so.' in name
        )

    filenames = sorted({
        path.name
        for path in bundle_root.rglob('*')
        if is_native_binary(path)
        and path.relative_to(bundle_root).parts[0].casefold() not in evidence_roots
        and path.is_file()
    })
    result: dict[str, dict[str, list[str]]] = {}
    for package_name, component_patterns in NATIVE_BUNDLE_PATTERNS.items():
        if package_name not in package_names:
            continue
        component_patterns = dict(component_patterns)
        if package_name == 'pillow-heif' and sys.platform == 'win32':
            component_patterns.update(WINDOWS_HEIF_RUNTIME_PATTERNS)
        matches: dict[str, list[str]] = {}
        for component, pattern in component_patterns.items():
            values = sorted(name for name in filenames if pattern.search(name))
            if not values:
                raise ComplianceError(
                    f'Bundled native library for {package_name}/{component} '
                    'was not found in the application output.')
            matches[component] = values
        result[package_name] = matches
    return result


def render_notices(manifest: dict) -> str:
    def cell(value) -> str:
        return str(value).replace('|', '\\|').replace('\n', ' ')

    lines = [
        '# EasySort Third-Party Notices',
        '',
        'EasySort is distributed under the GNU General Public License, '
        'version 3 or later. The components listed below remain governed by '
        'their own license terms. License texts and notices present in the '
        'exact installed release packages are copied under '
        f'`{LICENSE_ROOT_NAME}`.',
        '',
        'This inventory is generated during the release build. It is not a '
        'substitute for complete license review or the corresponding-source '
        'duties described in `SOURCE_CODE.md`.',
        '',
        '## Bundled runtimes',
        '',
        '| Component | Version | License | Source | License text |',
        '|---|---|---|---|---|',
    ]
    for entry in manifest['runtimes']:
        lines.append(
            f"| {cell(entry['name'])} | {cell(entry['version'])} | "
            f"{cell(entry['license'])} | "
            f"[upstream]({entry['source_url']}) | "
            f"`{LICENSE_ROOT_NAME}/{entry['license_file']}` |")

    lines.extend([
        '',
        '## Python release environment',
        '',
        'This table includes runtime dependencies and build tools used to '
        'produce the binary. A build tool listed here is not necessarily '
        'installed as an importable package in the end-user application.',
        '',
        '| Distribution | Version | Declared license | Source | License texts |',
        '|---|---|---|---|---|',
    ])
    for package in manifest['python_distributions']:
        source = package['source_urls'][0]
        paths = '<br>'.join(
            f"`{LICENSE_ROOT_NAME}/{item['path']}`"
            for item in package['license_files'])
        lines.append(
            f"| {cell(package['name'])} | {cell(package['version'])} | "
            f"{cell(package['license'])} | "
            f"[upstream]({source}) | {paths} |")

    if manifest['native_components']:
        lines.extend([
            '',
            '## Native components reported by pillow-heif',
            '',
            'The installed pillow-heif wheel declares the following bundled '
            'native components. Its `LICENSES_bundled.txt` is included above. '
            'Corresponding source for the exact versions used by a release '
            'must remain available with that release.',
            '',
            '| Component | Version | License | Files | Corresponding source |',
            '|---|---|---|---|---|',
        ])
        for component in manifest['native_components']:
            source = (
                f"[upstream]({component['source_url']})"
                if component['source_url'] else 'See bundled notice')
            lines.append(
                f"| {cell(component['name'])} | "
                f"{cell(component['version'] or 'See source')} | "
                f"{cell(component['license'])} | "
                f"`{cell(component['files'])}` | {source} |")
    lines.extend([
        '',
        '## Source availability',
        '',
        '`SOURCE_CODE.md` identifies the exact EasySort application source and '
        'the additional release obligations for copyleft components. Before '
        'any public binary release, the publisher must make the exact required '
        'third-party source and license materials available alongside that '
        'release and retain them for the period required by the applicable '
        'licenses.',
        '',
        'When present, `Third-Party Sources/manifest.json` records reviewed '
        'source archives and explicit `release_blockers`. A package is not '
        'ready for public distribution while any such blocker is unresolved.',
        '',
    ])
    return '\n'.join(lines)


def _load_runtime_manifest(path: Path) -> dict:
    value = _read_json(path, 'Reviewed Python runtime manifest')
    target = value.get('target')
    artifact_license = value.get('artifact_license')
    bundled = value.get('bundled_components')
    component_licenses = value.get('component_licenses')
    if (value.get('schema_version') != 1
            or not isinstance(target, dict)
            or not isinstance(target.get('python'), str)
            or target.get('architecture') != 'win_amd64'
            or target.get('gil') != 'enabled'
            or not isinstance(artifact_license, dict)
            or artifact_license.get('path') != 'LICENSE.txt'
            or not isinstance(artifact_license.get('size'), int)
            or isinstance(artifact_license['size'], bool)
            or artifact_license['size'] <= 0
            or not HEX_SHA256.fullmatch(
                str(artifact_license.get('sha256', '')))
            or not isinstance(bundled, dict)
            or not all(
                isinstance(bundled.get(name), str) and bundled[name]
                for name in ('tcl', 'tk'))
            or not isinstance(component_licenses, dict)
            or set(component_licenses) != {'tcl', 'tk'}):
        raise ComplianceError('Reviewed Python runtime manifest is incomplete.')
    for component in ('tcl', 'tk'):
        entry = component_licenses.get(component)
        expected_path = (
            f'runtime-licenses/{component}-{bundled[component]}-license.terms')
        if (not isinstance(entry, dict)
                or entry.get('path') != expected_path
                or not isinstance(entry.get('size'), int)
                or isinstance(entry['size'], bool) or entry['size'] <= 0
                or not HEX_SHA256.fullmatch(str(entry.get('sha256', '')))
                or not isinstance(entry.get('source_url'), str)
                or not re.fullmatch(
                    r'https://codeload\.github\.com/python/'
                    r'cpython-source-deps/tar\.gz/[0-9a-f]{40}',
                    entry['source_url'])
                or not HEX_SHA256.fullmatch(
                    str(entry.get('source_archive_sha256', '')))
                or not isinstance(entry.get('source_member'), str)
                or not re.fullmatch(
                    r'cpython-source-deps-[0-9a-f]{40}/license\.terms',
                    entry['source_member'])):
            raise ComplianceError(
                f'Reviewed {component} runtime license identity is invalid.')
        source_commit = entry['source_url'].rsplit('/', 1)[1]
        if entry['source_member'] != (
                f'cpython-source-deps-{source_commit}/license.terms'):
            raise ComplianceError(
                f'Reviewed {component} runtime license source is inconsistent.')
    return value


def _locked_wheels(path: Path):
    try:
        return prepare_windows_wheelhouse.parse_lock(path)
    except prepare_windows_wheelhouse.WheelhouseError as exc:
        raise ComplianceError(f'Windows dependency lock is invalid: {exc}') from exc


def _dependency_binding(lock_path: Path, wheels) -> dict:
    return {
        'filename': lock_path.name,
        'sha256': sha256_file(lock_path),
        'target': prepare_windows_wheelhouse.TARGET,
        'wheel_count': len(wheels),
    }


def _runtime_manifest_binding(runtime_manifest_path: Path) -> dict:
    """Bind trusted bytes to their one canonical in-package identity."""
    return {
        'filename': PACKAGED_RUNTIME_MANIFEST_NAME,
        'sha256': sha256_file(runtime_manifest_path),
    }


def _validate_package_set(package_entries: list[dict], wheels) -> None:
    actual: dict[str, str] = {}
    for entry in package_entries:
        name = entry.get('canonical_name') if isinstance(entry, dict) else None
        version = entry.get('version') if isinstance(entry, dict) else None
        if (not isinstance(name, str) or canonicalize_name(name) != name
                or not isinstance(version, str) or not version
                or name in actual):
            raise ComplianceError(
                'Generated compliance package inventory is invalid.')
        actual[name] = version
    expected = {wheel.name: wheel.version for wheel in wheels}
    if actual != expected:
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        changed = sorted(
            name for name in set(actual) & set(expected)
            if actual[name] != expected[name])
        details = []
        if missing:
            details.append('missing=' + ', '.join(missing))
        if extra:
            details.append('extra=' + ', '.join(extra))
        if changed:
            details.append('wrong-version=' + ', '.join(changed))
        raise ComplianceError(
            'Compliance package set does not exactly match the Windows lock: '
            + '; '.join(details))


def build_compliance(
        output: Path, bundle_root: Path, requirements: tuple[Path, ...],
        *, lock_path: Path = DEFAULT_LOCK,
        runtime_manifest_path: Path = DEFAULT_RUNTIME_MANIFEST,
        allow_missing_runtime_licenses: bool = False) -> dict:
    requested_output = output.absolute()
    requested_bundle = bundle_root.absolute()
    if (not requested_output.is_dir()
            or is_link_or_reparse_point(requested_output)
            or not requested_bundle.is_dir()
            or is_link_or_reparse_point(requested_bundle)):
        raise ComplianceError('Compliance output or bundle root is unsafe.')
    output = requested_output.resolve()
    bundle_root = requested_bundle.resolve()
    requested_lock = lock_path.absolute()
    requested_runtime_manifest = runtime_manifest_path.absolute()
    if (not requested_lock.is_file()
            or is_link_or_reparse_point(requested_lock)
            or not requested_runtime_manifest.is_file()
            or is_link_or_reparse_point(requested_runtime_manifest)):
        raise ComplianceError('Compliance trust input is missing or unsafe.')
    lock_path = requested_lock.resolve()
    runtime_manifest_path = requested_runtime_manifest.resolve()
    wheels = _locked_wheels(lock_path)
    runtime_manifest = _load_runtime_manifest(runtime_manifest_path)
    expected_python = runtime_manifest['target']['python']
    if sys.version.split()[0] != expected_python:
        raise ComplianceError(
            f'Build interpreter {sys.version.split()[0]} does not match the '
            f'reviewed runtime {expected_python}.')
    license_root = output / LICENSE_ROOT_NAME
    if license_root.exists():
        if (not license_root.is_dir()
                or is_link_or_reparse_point(license_root)):
            raise ComplianceError(
                f'Unsafe compliance output path: {license_root}')
        _reject_tree_indirection(license_root, 'Existing compliance tree')
        shutil.rmtree(license_root)
    license_root.mkdir(parents=True, exist_ok=True)

    roots = requirement_roots(requirements)
    packages = dependency_closure(roots)
    package_entries = [
        copy_distribution_licenses(package, license_root)
        for package in packages
    ]
    _validate_package_set(package_entries, wheels)
    package_names = {entry['canonical_name'] for entry in package_entries}
    runtimes = copy_runtime_licenses(
        license_root,
        allow_missing=allow_missing_runtime_licenses,
        runtime_manifest=runtime_manifest,
        runtime_manifest_path=runtime_manifest_path)
    native_components = heif_components(packages, license_root)
    native_binaries = verify_native_binaries(bundle_root, package_names)

    manifest = {
        'schema_version': MANIFEST_SCHEMA_VERSION,
        'application': 'EasySort',
        'python_version': sys.version.split()[0],
        'dependency_lock': _dependency_binding(lock_path, wheels),
        # The reviewed repository input has a lowercase source filename, but
        # the same exact bytes have a fixed identity in every package.
        'python_runtime_manifest': _runtime_manifest_binding(
            runtime_manifest_path),
        'runtimes': runtimes,
        'python_distributions': package_entries,
        'native_components': native_components,
        'verified_native_binaries': native_binaries,
    }
    manifest_path = license_root / MANIFEST_NAME
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + '\n',
        encoding='utf-8', newline='\n')
    (output / NOTICE_NAME).write_text(
        render_notices(manifest), encoding='utf-8', newline='\n')
    return manifest


def verify_compliance_bundle(
        output: Path, lock_path: Path, runtime_manifest_path: Path,
        *, allow_missing_runtime_licenses: bool = False) -> dict:
    """Reproduce and verify the complete packaged license/notice tree."""
    requested_output = output.absolute()
    if (not requested_output.is_dir()
            or is_link_or_reparse_point(requested_output)):
        raise ComplianceError('Packaged compliance tree is missing or unsafe.')
    output = requested_output.resolve()
    license_root = output / LICENSE_ROOT_NAME
    notice_path = output / NOTICE_NAME
    if (not license_root.is_dir()
            or is_link_or_reparse_point(license_root)
            or not notice_path.is_file()
            or is_link_or_reparse_point(notice_path)):
        raise ComplianceError('Packaged compliance tree is missing or unsafe.')
    _reject_tree_indirection(license_root, 'Packaged compliance tree')

    requested_lock = lock_path.absolute()
    requested_runtime_manifest = runtime_manifest_path.absolute()
    if (not requested_lock.is_file()
            or is_link_or_reparse_point(requested_lock)
            or not requested_runtime_manifest.is_file()
            or is_link_or_reparse_point(requested_runtime_manifest)):
        raise ComplianceError('Compliance trust input is missing or unsafe.')
    lock_path = requested_lock.resolve()
    runtime_manifest_path = requested_runtime_manifest.resolve()
    wheels = _locked_wheels(lock_path)
    runtime_manifest = _load_runtime_manifest(runtime_manifest_path)
    manifest_path = license_root / MANIFEST_NAME
    manifest = _read_json(manifest_path, 'Packaged compliance manifest')
    if (manifest.get('schema_version') != MANIFEST_SCHEMA_VERSION
            or manifest.get('application') != 'EasySort'):
        raise ComplianceError('Packaged compliance manifest has wrong schema.')
    canonical_manifest = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True)
        + '\n')
    try:
        actual_manifest_text = manifest_path.read_text(encoding='utf-8')
    except (OSError, UnicodeError) as exc:
        raise ComplianceError('Packaged compliance manifest is unreadable.') from exc
    if actual_manifest_text != canonical_manifest:
        raise ComplianceError(
            'Packaged compliance manifest is not canonical UTF-8 JSON.')

    if manifest.get('dependency_lock') != _dependency_binding(lock_path, wheels):
        raise ComplianceError(
            'Packaged compliance manifest does not match the dependency lock.')
    expected_runtime_binding = _runtime_manifest_binding(
        runtime_manifest_path)
    if manifest.get('python_runtime_manifest') != expected_runtime_binding:
        raise ComplianceError(
            'Packaged compliance manifest does not match the Python runtime.')
    expected_python = runtime_manifest['target']['python']
    if manifest.get('python_version') != expected_python:
        raise ComplianceError(
            'Packaged compliance Python version does not match the runtime.')

    packages = manifest.get('python_distributions')
    if not isinstance(packages, list):
        raise ComplianceError('Compliance package inventory is missing.')
    _validate_package_set(packages, wheels)
    wheel_by_name = {wheel.name: wheel for wheel in wheels}
    expected_files: dict[str, dict] = {}

    def add_expected_file(item: dict, relative_value: object, label: str) -> str:
        if not isinstance(relative_value, str):
            raise ComplianceError(f'{label} path is invalid.')
        relative = _safe_relative(relative_value, f'{label} path')
        folded = relative.casefold()
        digest = item.get('sha256')
        size = item.get('size')
        if (folded in expected_files
                or not isinstance(digest, str)
                or not HEX_SHA256.fullmatch(digest)
                or not isinstance(size, int) or isinstance(size, bool)
                or size <= 0):
            raise ComplianceError(f'{label} record is invalid: {relative}')
        expected_files[folded] = {
            'path': relative,
            'sha256': digest,
            'size': size,
        }
        return relative

    seen_packages: set[str] = set()
    for package in packages:
        if not isinstance(package, dict):
            raise ComplianceError('Compliance package record is invalid.')
        name = package['canonical_name']
        wheel = wheel_by_name[name]
        if (name in seen_packages
                or canonicalize_name(str(package.get('name', ''))) != name
                or package.get('version') != wheel.version
                or not isinstance(package.get('license'), str)
                or not package['license'].strip()
                or not isinstance(package.get('source_urls'), list)
                or not package['source_urls']
                or any(
                    not isinstance(url, str) or not url.strip()
                    or any(char.isspace() for char in url)
                    for url in package['source_urls'])):
            raise ComplianceError(f'Compliance package metadata is invalid: {name}')
        seen_packages.add(name)
        files = package.get('license_files')
        if not isinstance(files, list) or not files:
            raise ComplianceError(f'Package has no license files: {name}')
        package_prefix = f'python/{name}-{wheel.version}/'.casefold()
        copied_names: set[str] = set()
        for item in files:
            if not isinstance(item, dict):
                raise ComplianceError(f'Invalid license record for {name}.')
            relative = add_expected_file(
                item, item.get('path'), f'{name} license')
            if not relative.casefold().startswith(package_prefix):
                raise ComplianceError(
                    f'Package license is outside its directory: {relative}')
            source_entry = item.get('source_entry')
            if not isinstance(source_entry, str):
                raise ComplianceError(f'Package source entry is invalid: {name}')
            _safe_relative(source_entry, f'{name} wheel license member')
            copied_names.add(PurePosixPath(relative).name)
        missing_required = (
            REQUIRED_PACKAGE_FILES.get(name, set()) - copied_names)
        if missing_required:
            raise ComplianceError(
                f'{name} is missing required packaged notices: '
                + ', '.join(sorted(missing_required)))

    runtimes = manifest.get('runtimes')
    if not isinstance(runtimes, list):
        raise ComplianceError('Compliance runtime inventory is missing.')
    expected_runtime_names = (
        set() if allow_missing_runtime_licenses
        else {'Python runtime', 'Tcl', 'Tk'})
    runtime_by_name: dict[str, dict] = {}
    for entry in runtimes:
        name = entry.get('name') if isinstance(entry, dict) else None
        if (not isinstance(name, str) or name in runtime_by_name
                or not isinstance(entry.get('license'), str)
                or not entry['license'].strip()
                or not isinstance(entry.get('source_url'), str)
                or not entry['source_url'].startswith('https://')):
            raise ComplianceError('Compliance runtime record is invalid.')
        runtime_by_name[name] = entry
        relative = add_expected_file(
            entry, entry.get('license_file'), f'{name} runtime license')
        if not relative.casefold().startswith('runtime/'):
            raise ComplianceError(
                f'Runtime license is outside its directory: {relative}')
    if (not allow_missing_runtime_licenses
            and set(runtime_by_name) != expected_runtime_names):
        raise ComplianceError(
            'Compliance runtime inventory must contain Python, Tcl, and Tk.')
    if not set(runtime_by_name).issubset({'Python runtime', 'Tcl', 'Tk'}):
        raise ComplianceError('Compliance runtime inventory has an extra entry.')

    artifact_license = runtime_manifest['artifact_license']
    python_entry = runtime_by_name.get('Python runtime')
    if python_entry is not None:
        if (python_entry.get('version') != expected_python
                or python_entry.get('sha256') != artifact_license['sha256']
                or python_entry.get('size') != artifact_license['size']
                or python_entry.get('license_file')
                != f'runtime/Python-{expected_python}/LICENSE.txt'):
            raise ComplianceError(
                'Python runtime license does not match reviewed runtime bytes.')
        packaged_runtime_license = output / 'PYTHON-RUNTIME-LICENSE.txt'
        if packaged_runtime_license.exists() and (
                not packaged_runtime_license.is_file()
                or is_link_or_reparse_point(packaged_runtime_license)
                or packaged_runtime_license.stat().st_size
                != artifact_license['size']
                or sha256_file(packaged_runtime_license)
                != artifact_license['sha256']):
            raise ComplianceError(
                'Top-level Python runtime license does not match compliance.')
    bundled = runtime_manifest['bundled_components']
    component_licenses = runtime_manifest['component_licenses']
    for name, component in (('Tcl', 'tcl'), ('Tk', 'tk')):
        entry = runtime_by_name.get(name)
        reviewed = component_licenses[component]
        if entry is not None and (
                entry.get('version') != bundled[component]
                or entry.get('license') != 'Tcl/Tk License'
                or entry.get('sha256') != reviewed['sha256']
                or entry.get('size') != reviewed['size']
                or entry.get('source_url') != reviewed['source_url']
                or entry.get('license_file')
                != f'runtime/Tcl-Tk/{name}-license.terms'):
            raise ComplianceError(
                f'{name} license does not match the reviewed runtime bytes.')

    native_components = manifest.get('native_components')
    if not isinstance(native_components, list):
        raise ComplianceError('Native component inventory is invalid.')
    if 'pillow-heif' not in wheel_by_name and native_components != []:
        raise ComplianceError(
            'HEIF native notices appear in a profile without pillow-heif.')
    if 'pillow-heif' in wheel_by_name:
        names = {
            canonicalize_name(str(item.get('name', '')))
            for item in native_components if isinstance(item, dict)
        }
        if not REQUIRED_HEIF_COMPONENTS.issubset(names):
            raise ComplianceError('HEIF native component notices are incomplete.')
    package_names = set(wheel_by_name)
    expected_native = verify_native_binaries(output, package_names)
    if manifest.get('verified_native_binaries') != expected_native:
        raise ComplianceError(
            'Native binary/license inventory does not reproduce from bundle.')

    expected_file_paths = {
        MANIFEST_NAME.casefold(), *expected_files.keys()}
    expected_directories: set[str] = set()
    for record in expected_files.values():
        parent = PurePosixPath(record['path']).parent
        while parent.as_posix() != '.':
            expected_directories.add(parent.as_posix().casefold())
            parent = parent.parent
    actual_files: dict[str, Path] = {}
    actual_directories: set[str] = set()
    for path in sorted(license_root.rglob('*')):
        relative = path.relative_to(license_root).as_posix()
        _safe_relative(relative, 'packaged compliance tree member')
        folded = relative.casefold()
        if is_link_or_reparse_point(path):
            raise ComplianceError(
                f'Compliance tree contains filesystem indirection: {relative}')
        if path.is_dir():
            if folded in actual_directories:
                raise ComplianceError(
                    f'Compliance tree repeats a directory: {relative}')
            actual_directories.add(folded)
        elif path.is_file():
            if folded in actual_files:
                raise ComplianceError(
                    f'Compliance tree repeats a file: {relative}')
            actual_files[folded] = path
        else:
            raise ComplianceError(
                f'Compliance tree contains a special file: {relative}')
    if set(actual_files) != expected_file_paths:
        raise ComplianceError(
            'Compliance license file set has missing or additional files.')
    if actual_directories != expected_directories:
        raise ComplianceError(
            'Compliance license directory set has missing or additional paths.')
    for folded, record in expected_files.items():
        path = actual_files[folded]
        if (path.stat().st_size != record['size']
                or sha256_file(path) != record['sha256']):
            raise ComplianceError(
                f'Packaged license bytes changed: {record["path"]}')

    try:
        notice = notice_path.read_text(encoding='utf-8')
    except (OSError, UnicodeError) as exc:
        raise ComplianceError('Packaged third-party notice is unreadable.') from exc
    if notice != render_notices(manifest):
        raise ComplianceError(
            'THIRD_PARTY_NOTICES.md does not reproduce from its manifest.')
    return manifest


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description=(
            'Build or offline-verify exact EasySort third-party license '
            'evidence'))
    parser.add_argument(
        '--output', type=Path, required=True,
        help='Built EasySort distribution directory')
    parser.add_argument(
        '--bundle-root', type=Path,
        help='Directory to scan for bundled native libraries; defaults to output')
    parser.add_argument(
        '--requirements', type=Path, nargs='+',
        default=list(DEFAULT_REQUIREMENTS),
        help='Release requirements files whose dependency closure is bundled')
    parser.add_argument(
        '--lock', type=Path, default=DEFAULT_LOCK,
        help='Exact Windows wheel lock that the notice set must match')
    parser.add_argument(
        '--runtime-manifest', type=Path, default=DEFAULT_RUNTIME_MANIFEST,
        help='Reviewed CPython Windows runtime manifest')
    parser.add_argument(
        '--verify-only', action='store_true',
        help='Verify the existing notice/license tree without rewriting it')
    parser.add_argument(
        '--allow-missing-runtime-licenses', action='store_true',
        help='Developer-only escape hatch for non-Windows diagnostic builds')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    bundle_root = args.bundle_root or args.output
    try:
        if args.verify_only:
            manifest = verify_compliance_bundle(
                args.output, args.lock, args.runtime_manifest,
                allow_missing_runtime_licenses=(
                    args.allow_missing_runtime_licenses))
        else:
            manifest = build_compliance(
                args.output, bundle_root, tuple(args.requirements),
                lock_path=args.lock,
                runtime_manifest_path=args.runtime_manifest,
                allow_missing_runtime_licenses=(
                    args.allow_missing_runtime_licenses))
            verify_compliance_bundle(
                args.output, args.lock, args.runtime_manifest,
                allow_missing_runtime_licenses=(
                    args.allow_missing_runtime_licenses))
    except ComplianceError as exc:
        print(f'Compliance build failed: {exc}', file=sys.stderr)
        return 1
    print(
        'Third-party notices verified for '
        f'{len(manifest["python_distributions"])} Python distributions, '
        f'{len(manifest["runtimes"])} runtimes, and '
        f'{len(manifest["native_components"])} native components.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
