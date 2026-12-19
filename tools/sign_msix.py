#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Sign only a strict, independently reverified EasySort release MSIX.

This helper never accepts a PFX path or password. Managed signing services can
sign the unsigned package in their own protected release job instead.  A
development identity, placeholder artwork, non-release BUILD-INFO, forged
roundtrip sidecar, or package/content mismatch is rejected before SignTool.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from pathlib import PurePosixPath
from urllib.parse import unquote
from urllib.parse import urlparse
from xml.etree import ElementTree

try:
    from tools import build_msix
except ImportError:  # Direct execution as ``python tools/sign_msix.py``.
    import build_msix  # type: ignore[no-redef]


FOUNDATION_NAMESPACE = (
    'http://schemas.microsoft.com/appx/manifest/foundation/windows10')
SIGNATURE_NAME = 'AppxSignature.p7x'
CODE_INTEGRITY_CATALOG_NAME = 'AppxMetadata/CodeIntegrity.cat'
CONTENT_TYPES_NAME = '[Content_Types].xml'
CONTENT_TYPES_NAMESPACE = (
    'http://schemas.openxmlformats.org/package/2006/content-types')
CONTENT_TYPES_SIZE_LIMIT = 1024 * 1024
SIGNING_CONTENT_TYPE_OVERRIDES = (
    {
        'PartName': '/AppxSignature.p7x',
        'ContentType': 'application/vnd.ms-appx.signature',
    },
    {
        'PartName': '/AppxMetadata/CodeIntegrity.cat',
        'ContentType': 'application/vnd.ms-pkiseccat',
    },
)
SIGNING_EVIDENCE_SCHEMA_VERSION = 4
OPC_PERCENT_ENCODE_ASCII = frozenset(" !#$%&'()+,;=@[]^`{}")
DEVELOPMENT_MARKERS = (
    'development', 'candidate', 'placeholder', 'toolchain',
)
WINDOWS_RESERVED_NAMES = frozenset({
    'con', 'prn', 'aux', 'nul',
    *(f'com{number}' for number in range(1, 10)),
    *(f'lpt{number}' for number in range(1, 10)),
})
WINDOWS_FORBIDDEN_FILENAME_CHARACTERS = frozenset('<>:"\\|?*')
INLINE_PACKAGE_MEMBERS = frozenset({
    'appxmanifest.xml',
    'build-info.txt',
    CONTENT_TYPES_NAME.casefold(),
    *(f'assets/{name}'.casefold() for name in build_msix.ASSET_SIZES),
})


class SigningError(RuntimeError):
    """The package cannot be signed or its signature cannot be verified."""


def _validate_windows_path_parts(
        relative: PurePosixPath, displayed_name: str) -> None:
    for part in relative.parts:
        stem = part.split('.', 1)[0].casefold()
        if (any(ord(character) < 32 for character in part)
                or any(
                    character in WINDOWS_FORBIDDEN_FILENAME_CHARACTERS
                    for character in part)
                or part.endswith((' ', '.'))
                or stem in WINDOWS_RESERVED_NAMES):
            raise SigningError(
                f'MSIX contains a Windows-unsafe path: {displayed_name!r}')


def validate_thumbprint(value: str) -> str:
    normalized = re.sub(r'\s+', '', value).upper()
    if not re.fullmatch(r'[0-9A-F]{40}', normalized):
        raise SigningError(
            'Certificate thumbprint must be exactly 40 hexadecimal characters.')
    return normalized


def validate_timestamp_url(value: str | None) -> str | None:
    if value is None:
        return None
    parsed = urlparse(value)
    if (parsed.scheme not in ('http', 'https') or not parsed.netloc
            or parsed.username is not None or parsed.password is not None):
        raise SigningError('Timestamp URL must use HTTP or HTTPS.')
    return value


def find_signtool(explicit: Path | None) -> Path:
    if explicit is not None:
        candidate = explicit.resolve()
        if not candidate.is_file() or candidate.is_symlink():
            raise SigningError(f'SignTool.exe was not found: {candidate}')
        return candidate
    discovered = shutil.which('SignTool.exe') or shutil.which('signtool.exe')
    if discovered:
        return Path(discovered).resolve()
    candidates: list[Path] = []
    for variable in ('ProgramFiles(x86)', 'ProgramFiles'):
        value = os.environ.get(variable)
        if not value:
            continue
        root = Path(value) / 'Windows Kits' / '10' / 'bin'
        if root.is_dir():
            candidates.extend(root.glob('*/x64/SignTool.exe'))
    if not candidates:
        raise SigningError(
            'SignTool.exe was not found. Install the Windows 10/11 SDK or '
            'pass --signtool with its full path.')
    return sorted(
        candidates, key=lambda path: path.parent.parent.name)[-1].resolve()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def encode_opc_file_name(value: str) -> str:
    """Mirror MakeAppx's canonical ZIP member encoding."""
    if not value:
        raise SigningError('OPC file name cannot be empty.')
    encoded: list[str] = []
    try:
        for character in value:
            if character == '\\':
                encoded.append('/')
            elif character in OPC_PERCENT_ENCODE_ASCII:
                encoded.append(f'%{ord(character):02X}')
            elif ord(character) > 0x7F:
                encoded.extend(
                    f'%{byte:02X}' for byte in character.encode('utf-8'))
            else:
                encoded.append(character)
    except UnicodeError as exc:
        raise SigningError('OPC file name is not valid Unicode.') from exc
    return ''.join(encoded)


def _atomic_json(path: Path, value: dict) -> None:
    path = path.absolute()
    if path.exists() or path.is_symlink():
        raise SigningError(f'Refusing to overwrite signing evidence: {path}')
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write('\n')
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _read_json(path: Path, label: str) -> dict:
    if not path.is_file() or path.is_symlink():
        raise SigningError(f'{label} is missing or unsafe: {path}')
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SigningError(f'{label} is invalid JSON: {path}') from exc
    if not isinstance(value, dict):
        raise SigningError(f'{label} must contain a JSON object.')
    return value


def _safe_zip_inventory(path: Path, *, signed: bool) -> dict[str, dict]:
    """Read a package without accepting traversal, links, or path aliases."""
    if (not path.is_file() or path.is_symlink()
            or path.suffix.casefold() != '.msix'):
        raise SigningError(f'MSIX package is missing or unsafe: {path}')
    result: dict[str, dict] = {}
    folded: dict[str, str] = {}
    logical_folded: dict[str, str] = {}
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                relative = PurePosixPath(info.filename)
                if (not info.filename or not relative.parts
                        or relative.is_absolute()
                        or '\\' in info.filename
                        or any(part in ('', '.', '..') for part in relative.parts)):
                    raise SigningError(
                        f'MSIX contains an unsafe path: {info.filename!r}')
                _validate_windows_path_parts(relative, info.filename)
                normalized = relative.as_posix()
                expected_name = (
                    f'{normalized}/' if info.is_dir() else normalized)
                if info.filename != expected_name:
                    raise SigningError(
                        'MSIX contains a non-canonical path alias: '
                        f'{info.filename!r}')
                if normalized == CONTENT_TYPES_NAME:
                    logical_name = normalized
                else:
                    try:
                        logical_name = unquote(
                            normalized, encoding='utf-8', errors='strict')
                    except UnicodeError as exc:
                        raise SigningError(
                            'MSIX contains an invalid OPC-encoded path: '
                            f'{normalized!r}') from exc
                    if encode_opc_file_name(logical_name) != normalized:
                        raise SigningError(
                            'MSIX contains a noncanonical OPC-encoded path: '
                            f'{normalized!r}')
                    logical_relative = PurePosixPath(logical_name)
                    if (logical_relative.is_absolute()
                            or logical_relative.as_posix() != logical_name
                            or any(
                                part in ('', '.', '..')
                                for part in logical_relative.parts)):
                        raise SigningError(
                            'MSIX contains an unsafe decoded OPC path: '
                            f'{normalized!r}')
                    _validate_windows_path_parts(
                        logical_relative, logical_name)
                key = normalized.casefold()
                if key in folded:
                    raise SigningError(
                        'MSIX contains a case-insensitive duplicate path: '
                        f'{folded[key]}, {normalized}')
                folded[key] = normalized
                logical_key = logical_name.casefold()
                if logical_key in logical_folded:
                    raise SigningError(
                        'MSIX contains an OPC logical path alias: '
                        f'{logical_folded[logical_key]}, {normalized}')
                logical_folded[logical_key] = normalized
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise SigningError(
                        f'MSIX contains a symbolic link: {normalized}')
                if info.is_dir():
                    continue
                if info.flag_bits & 1:
                    raise SigningError(
                        f'MSIX contains an encrypted member: {normalized}')
                digest = hashlib.sha256()
                size = 0
                capture = (
                    bytearray() if key in INLINE_PACKAGE_MEMBERS else None)
                if (key == CONTENT_TYPES_NAME.casefold()
                        and info.file_size > CONTENT_TYPES_SIZE_LIMIT):
                    raise SigningError(
                        '[Content_Types].xml exceeds the fixed size limit.')
                with archive.open(info) as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                        size += len(chunk)
                        if (key == CONTENT_TYPES_NAME.casefold()
                                and size > CONTENT_TYPES_SIZE_LIMIT):
                            raise SigningError(
                                '[Content_Types].xml exceeds the fixed '
                                'size limit while reading.')
                        digest.update(chunk)
                        if capture is not None:
                            capture.extend(chunk)
                if size != info.file_size:
                    raise SigningError(
                        f'MSIX member size changed while reading: {normalized}')
                result[normalized] = {
                    'size': size,
                    'sha256': digest.hexdigest(),
                }
                if capture is not None:
                    result[normalized]['data'] = bytes(capture)
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        if isinstance(exc, SigningError):
            raise
        raise SigningError(f'MSIX is not a readable ZIP package: {path}') from exc
    signature_paths = [
        name for name in result if name.casefold() == SIGNATURE_NAME.casefold()]
    catalog_paths = [
        name for name in result
        if name.casefold() == CODE_INTEGRITY_CATALOG_NAME.casefold()]
    if signed:
        if len(signature_paths) != 1:
            raise SigningError(
                'Signed MSIX must contain exactly one AppxSignature.p7x.')
        if signature_paths[0] != SIGNATURE_NAME:
            raise SigningError(
                'Signed MSIX must use the canonical AppxSignature.p7x path.')
        if any(path != CODE_INTEGRITY_CATALOG_NAME for path in catalog_paths):
            raise SigningError(
                'Signed MSIX must use the canonical '
                'AppxMetadata/CodeIntegrity.cat path.')
    if not signed and signature_paths:
        raise SigningError(
            'Unsigned MSIX unexpectedly contains AppxSignature.p7x.')
    if not signed and catalog_paths:
        raise SigningError(
            'Unsigned MSIX unexpectedly contains '
            'AppxMetadata/CodeIntegrity.cat.')
    return result


def _required_member(inventory: dict[str, dict], name: str) -> dict:
    matches = [
        value for path, value in inventory.items()
        if path.casefold() == name.casefold()]
    if len(matches) != 1:
        raise SigningError(f'MSIX must contain exactly one {name}.')
    return matches[0]


def _xml_whitespace(value: str | None) -> bool:
    return all(character in ' \t\r\n' for character in (value or ''))


def _parse_content_types(data: bytes, label: str) \
        -> tuple[tuple[tuple[str, str], ...], list[tuple[str, tuple]]]:
    """Parse the narrow OPC content-types grammar without hidden XML nodes."""
    if len(data) > CONTENT_TYPES_SIZE_LIMIT:
        raise SigningError(f'{label} exceeds the fixed size limit.')
    try:
        text = data.decode('utf-8-sig')
    except UnicodeError as exc:
        raise SigningError(f'{label} is not UTF-8 XML.') from exc
    remainder = text
    if remainder.startswith('<?xml'):
        declaration = re.match(
            r'<\?xml(?:[ \t\r\n][^?]*)?\?>', remainder)
        if declaration is None:
            raise SigningError(f'{label} has an invalid XML declaration.')
        remainder = remainder[declaration.end():]
    if '<!' in text or '<?' in remainder:
        raise SigningError(
            f'{label} contains a forbidden XML declaration or node.')
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise SigningError(f'{label} is invalid XML.') from exc
    types_tag = f'{{{CONTENT_TYPES_NAMESPACE}}}Types'
    default_tag = f'{{{CONTENT_TYPES_NAMESPACE}}}Default'
    override_tag = f'{{{CONTENT_TYPES_NAMESPACE}}}Override'
    if root.tag != types_tag or root.attrib:
        raise SigningError(f'{label} has an invalid root element.')
    if not _xml_whitespace(root.text) or not _xml_whitespace(root.tail):
        raise SigningError(f'{label} contains unexpected root text.')

    entries: list[tuple[str, tuple]] = []
    default_extensions: set[str] = set()
    override_parts: set[str] = set()
    for child in root:
        if (len(child) or not _xml_whitespace(child.text)
                or not _xml_whitespace(child.tail)):
            raise SigningError(f'{label} contains nested or text content.')
        attributes = dict(child.attrib)
        if child.tag == default_tag:
            if set(attributes) != {'Extension', 'ContentType'}:
                raise SigningError(
                    f'{label} has an invalid Default element.')
            extension = attributes['Extension']
            content_type = attributes['ContentType']
            if (not extension or extension != extension.strip(' \t\r\n')
                    or not content_type
                    or content_type != content_type.strip(' \t\r\n')):
                raise SigningError(
                    f'{label} has an invalid Default value.')
            duplicate_key = extension.casefold()
            if duplicate_key in default_extensions:
                raise SigningError(
                    f'{label} has a duplicate Default extension.')
            default_extensions.add(duplicate_key)
            kind = 'Default'
        elif child.tag == override_tag:
            if set(attributes) != {'PartName', 'ContentType'}:
                raise SigningError(
                    f'{label} has an invalid Override element.')
            part_name = attributes['PartName']
            content_type = attributes['ContentType']
            if (not part_name.startswith('/')
                    or part_name != part_name.strip(' \t\r\n')
                    or not content_type
                    or content_type != content_type.strip(' \t\r\n')):
                raise SigningError(
                    f'{label} has an invalid Override value.')
            duplicate_key = part_name.casefold()
            if duplicate_key in override_parts:
                raise SigningError(
                    f'{label} has a duplicate Override part name.')
            override_parts.add(duplicate_key)
            kind = 'Override'
        else:
            raise SigningError(f'{label} contains an unexpected element.')
        entries.append((kind, tuple(sorted(attributes.items()))))
    return tuple(sorted(root.attrib.items())), entries


def _verify_content_types_signing_transform(
        unsigned: dict, signed: dict) -> dict:
    """Allow only SignTool's two exact OPC content-type overrides."""
    before_root, before_entries = _parse_content_types(
        unsigned['data'], 'Unsigned [Content_Types].xml')
    after_root, after_entries = _parse_content_types(
        signed['data'], 'Signed [Content_Types].xml')
    if before_root != after_root:
        raise SigningError(
            'SignTool changed [Content_Types].xml root attributes.')

    expected_entries = [
        ('Override', tuple(sorted(value.items())))
        for value in SIGNING_CONTENT_TYPE_OVERRIDES
    ]
    signing_parts = {
        value['PartName'].casefold()
        for value in SIGNING_CONTENT_TYPE_OVERRIDES
    }

    def is_signing_part_alias(value: str) -> bool:
        try:
            decoded = unquote(value, encoding='utf-8', errors='strict')
        except UnicodeError:
            return False
        decoded = decoded.replace('\\', '/')
        parts: list[str] = []
        for part in decoded.split('/'):
            if part in ('', '.'):
                continue
            if part == '..':
                if parts:
                    parts.pop()
                continue
            parts.append(part)
        normalized = '/' + '/'.join(parts)
        return normalized.casefold() in signing_parts

    if any(
            kind == 'Override'
            and is_signing_part_alias(
                dict(attributes).get('PartName', ''))
            for kind, attributes in before_entries):
        raise SigningError(
            'Unsigned [Content_Types].xml predeclares a signing footprint.')

    remaining = list(after_entries)
    for expected in expected_entries:
        if remaining.count(expected) != 1:
            raise SigningError(
                'Signed [Content_Types].xml lacks an exact signing Override.')
        remaining.remove(expected)
    if any(
            kind == 'Override'
            and is_signing_part_alias(
                dict(attributes).get('PartName', ''))
            for kind, attributes in remaining):
        raise SigningError(
            'Signed [Content_Types].xml has a noncanonical signing Override.')
    if remaining != before_entries:
        first_difference = next(
            (
                index for index, (before_entry, after_entry)
                in enumerate(zip(before_entries, remaining))
                if before_entry != after_entry
            ),
            min(len(before_entries), len(remaining)),
        )

        def preview(entries: list[tuple[str, tuple]]) -> str:
            if first_difference >= len(entries):
                return 'missing'
            value = repr(entries[first_difference])
            return value[:500] + ('...' if len(value) > 500 else '')

        raise SigningError(
            'SignTool changed content other than its two '
            '[Content_Types].xml Overrides; '
            f'unsigned entries={len(before_entries)}, '
            f'signed base entries={len(remaining)}, '
            f'first difference={first_difference}, '
            f'unsigned={preview(before_entries)}, '
            f'signed={preview(remaining)}.')
    return {
        'path': CONTENT_TYPES_NAME,
        'verification': 'strict-opc-signing-overrides-v1',
        'unsigned_sha256': unsigned['sha256'],
        'unsigned_size': unsigned['size'],
        'signed_sha256': signed['sha256'],
        'signed_size': signed['size'],
        'added_overrides': [
            dict(value) for value in SIGNING_CONTENT_TYPE_OVERRIDES],
    }


def _parse_manifest(data: bytes) -> tuple[dict[str, str], list[str]]:
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        raise SigningError('AppxManifest.xml is invalid XML.') from exc
    identity = root.find(f'{{{FOUNDATION_NAMESPACE}}}Identity')
    if identity is None:
        raise SigningError('AppxManifest.xml has no package Identity.')
    names = ('Name', 'Publisher', 'Version', 'ProcessorArchitecture')
    values = {name: identity.attrib.get(name, '').strip() for name in names}
    if any(not value for value in values.values()):
        raise SigningError('AppxManifest.xml package Identity is incomplete.')
    if values['ProcessorArchitecture'] != 'x64':
        raise SigningError('Official EasySort MSIX must target x64.')
    visible_values = [values['Name'], values['Publisher']]
    for local_name in ('DisplayName', 'PublisherDisplayName', 'Description'):
        for element in root.iter():
            if str(element.tag).rsplit('}', 1)[-1] == local_name:
                visible_values.append((element.text or '').strip())
    if any(
            marker in value.casefold()
            for value in visible_values for marker in DEVELOPMENT_MARKERS):
        raise SigningError(
            'MSIX identity or display metadata is development-only.')
    return values, visible_values


def _verify_automated_release_state(data: bytes) -> None:
    try:
        lines = data.decode('utf-8-sig').splitlines()
    except UnicodeError as exc:
        raise SigningError('BUILD-INFO.txt is not valid UTF-8.') from exc
    public_values = []
    public_pattern = re.compile(
        r'\s*Public-Release-Ready:\s*(.*?)\s*$', re.IGNORECASE)
    automated_values = []
    automated_pattern = re.compile(
        r'\s*Automated-Release-Content-Verified:\s*(.*?)\s*$',
        re.IGNORECASE)
    for line in lines:
        public_match = public_pattern.fullmatch(line)
        if public_match:
            public_values.append(public_match.group(1))
        automated_match = automated_pattern.fullmatch(line)
        if automated_match:
            automated_values.append(automated_match.group(1))
    if (len(public_values) != 1
            or public_values[0].split(maxsplit=1)[0].casefold() != 'false'):
        raise SigningError(
            'Signing requires exactly one Public-Release-Ready: false field; '
            'human submission authorization is external to the package.')
    if (len(automated_values) != 1
            or automated_values[0].split(maxsplit=1)[0].casefold() != 'true'):
        raise SigningError(
            'Signing requires exactly one '
            'Automated-Release-Content-Verified: true field.')


def _png_dimensions(data: bytes, name: str) -> tuple[int, int]:
    if (len(data) < 24 or not data.startswith(build_msix.PNG_SIGNATURE)
            or data[12:16] != b'IHDR'):
        raise SigningError(f'MSIX asset is not a valid PNG: {name}')
    return int.from_bytes(data[16:20], 'big'), int.from_bytes(data[20:24], 'big')


def _placeholder_bytes(name: str, dimensions: tuple[int, int]) -> bytes:
    with tempfile.TemporaryDirectory(prefix='easysort-placeholder-check-') as tmp:
        path = Path(tmp) / name
        build_msix.write_placeholder_png(path, *dimensions)
        return path.read_bytes()


def _verify_final_assets(inventory: dict[str, dict]) -> dict[str, str]:
    assets: dict[str, str] = {}
    for name, dimensions in build_msix.ASSET_SIZES.items():
        relative = f'Assets/{name}'
        member = _required_member(inventory, relative)
        if _png_dimensions(member['data'], relative) != dimensions:
            raise SigningError(
                f'MSIX asset dimensions do not match policy: {relative}')
        placeholder = _placeholder_bytes(name, dimensions)
        if (member['data'] == placeholder
                or member['data'].startswith(placeholder)):
            raise SigningError(
                f'Refusing to sign a development placeholder asset: {relative}')
        assets[relative] = member['sha256']
    return assets


def _extract_for_release_verification(
        package: Path, inventory: dict[str, dict], destination: Path) -> None:
    destination.mkdir(parents=True)
    try:
        with zipfile.ZipFile(package) as archive:
            infos = {
                info.filename: info for info in archive.infolist()
                if not info.is_dir()
            }
            if set(infos) != set(inventory):
                raise SigningError(
                    'MSIX member set changed during release verification.')
            for relative, item in inventory.items():
                target = destination.joinpath(*PurePosixPath(relative).parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                size = 0
                with archive.open(infos[relative]) as source, target.open('wb') as out:
                    for chunk in iter(
                            lambda: source.read(1024 * 1024), b''):
                        size += len(chunk)
                        digest.update(chunk)
                        out.write(chunk)
                if size != item['size'] or digest.hexdigest() != item['sha256']:
                    raise SigningError(
                        f'MSIX member changed during extraction: {relative}')
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        if isinstance(exc, SigningError):
            raise
        raise SigningError(
            'MSIX could not be extracted for release verification.') from exc


def verify_strict_unsigned_package(
        package: Path, roundtrip_evidence: Path, *,
        trusted_project_root: Path = build_msix.PROJECT_ROOT,
        trusted_source_manifest: Path | None = None) -> dict:
    """Independently reject a forged/development roundtrip sidecar."""
    package = package.resolve()
    evidence_path = roundtrip_evidence.resolve()
    evidence = _read_json(evidence_path, 'MSIX roundtrip evidence')
    inventory = _safe_zip_inventory(package, signed=False)
    digest = sha256_file(package)
    size = package.stat().st_size
    if (evidence.get('schema_version') != 1
            or evidence.get('unsigned') is not True
            or evidence.get('strict_release_gates') is not True
            or evidence.get('msix') != package.name
            or evidence.get('msix_sha256') != digest
            or evidence.get('msix_size') != size):
        raise SigningError(
            'Unsigned MSIX is not bound to strict roundtrip evidence.')

    manifest = _required_member(inventory, 'AppxManifest.xml')
    build_info = _required_member(inventory, 'BUILD-INFO.txt')
    identity, _visible = _parse_manifest(manifest['data'])
    if evidence.get('identity') != identity:
        raise SigningError(
            'Roundtrip evidence identity does not match AppxManifest.xml.')
    _verify_automated_release_state(build_info['data'])
    assets = _verify_final_assets(inventory)

    with tempfile.TemporaryDirectory(prefix='easysort-signing-gate-') as tmp:
        extracted = Path(tmp) / 'package'
        _extract_for_release_verification(package, inventory, extracted)
        try:
            build_msix.verify_input_tree(
                extracted, (),
                trusted_source_manifest=trusted_source_manifest,
                trusted_project_root=trusted_project_root)
        except build_msix.MsixBuildError as exc:
            raise SigningError(
                f'Unsigned MSIX failed the independent release gate: {exc}') from exc
    if package.stat().st_size != size or sha256_file(package) != digest:
        raise SigningError(
            'Unsigned MSIX changed during independent release verification.')
    return {
        'name': package.name,
        'sha256': digest,
        'size': size,
        'identity': identity,
        'manifest_sha256': manifest['sha256'],
        'build_info_sha256': build_info['sha256'],
        'assets': assets,
        'roundtrip_evidence': {
            'name': evidence_path.name,
            'sha256': sha256_file(evidence_path),
            'size': evidence_path.stat().st_size,
        },
    }


def verify_signed_derivation(unsigned: Path, signed: Path) -> dict:
    """Prove SignTool made only its exact, documented package changes."""
    before = _safe_zip_inventory(unsigned.resolve(), signed=False)
    after = _safe_zip_inventory(signed.resolve(), signed=True)
    signature = next(
        name for name in after if name.casefold() == SIGNATURE_NAME.casefold())
    catalogs = [
        name for name in after
        if name.casefold() == CODE_INTEGRITY_CATALOG_NAME.casefold()]
    if catalogs != [CODE_INTEGRITY_CATALOG_NAME]:
        raise SigningError(
            'Signed MSIX must contain exactly one canonical '
            'AppxMetadata/CodeIntegrity.cat.')
    catalog = catalogs[0]
    comparable_after = {
        name: value for name, value in after.items()
        if name not in (signature, catalog)}
    before_names = set(before)
    after_names = set(comparable_after)
    if before_names != after_names:
        added = sorted(after_names - before_names, key=str.casefold)
        removed = sorted(before_names - after_names, key=str.casefold)

        def describe(names: list[str]) -> str:
            def bounded(name: str) -> str:
                if len(name) <= 200:
                    return repr(name)
                remaining = len(name) - 200
                return repr(
                    f'{name[:200]}... ({remaining} more characters)')

            visible = ', '.join(bounded(name) for name in names[:10])
            if len(names) > 10:
                visible += f', ... ({len(names) - 10} more)'
            return visible or 'none'

        raise SigningError(
            'Signed MSIX logical file set differs from the unsigned input; '
            f'added ({len(added)}): {describe(added)}; '
            f'removed ({len(removed)}): {describe(removed)}.')
    before_content_types = [
        name for name in before
        if name.casefold() == CONTENT_TYPES_NAME.casefold()]
    after_content_types = [
        name for name in comparable_after
        if name.casefold() == CONTENT_TYPES_NAME.casefold()]
    if (before_content_types != [CONTENT_TYPES_NAME]
            or after_content_types != [CONTENT_TYPES_NAME]):
        raise SigningError(
            'Unsigned and signed MSIX must contain exactly one canonical '
            '[Content_Types].xml.')
    content_types_transform = _verify_content_types_signing_transform(
        before[CONTENT_TYPES_NAME], comparable_after[CONTENT_TYPES_NAME])
    for name, expected in before.items():
        if name == CONTENT_TYPES_NAME:
            continue
        actual = comparable_after[name]
        if (actual['size'] != expected['size']
                or actual['sha256'] != expected['sha256']):
            raise SigningError(
                f'Signed MSIX changed reviewed package content: {name}')
    return {
        'unchanged_file_count': len(before) - 1,
        'transformed_file_count': 1,
        'content_types_transform': content_types_transform,
        'signature_path': signature,
        'signature_sha256': after[signature]['sha256'],
        'signature_size': after[signature]['size'],
        'code_integrity_catalog_path': catalog,
        'code_integrity_catalog_sha256': after[catalog]['sha256'],
        'code_integrity_catalog_size': after[catalog]['size'],
    }


def verify_package_signature(package: Path, signtool: Path) -> None:
    """Run the platform verifier; a JSON sidecar is never a signature proof."""
    try:
        verified = subprocess.run(
            [str(signtool), 'verify', '/pa', '/v', str(package)],
            check=False, shell=False)
    except OSError as exc:
        raise SigningError(f'Could not start SignTool verification: {exc}') from exc
    if verified.returncode:
        raise SigningError(
            'SignTool could not verify the package signature '
            f'(exit code {verified.returncode}).')


def sign_package(
        source: Path, output: Path, signtool: Path, thumbprint: str, *,
        timestamp_url: str | None = None,
        machine_store: bool = False,
        evidence: Path | None = None,
        roundtrip_evidence: Path | None = None,
        trusted_project_root: Path = build_msix.PROJECT_ROOT,
        trusted_source_manifest: Path | None = None) -> Path:
    source = source.resolve()
    output = output.resolve()
    if (not source.is_file() or source.is_symlink()
            or source.suffix.casefold() != '.msix'):
        raise SigningError(f'Unsigned MSIX is missing or unsafe: {source}')
    if output.suffix.casefold() != '.msix' or output == source:
        raise SigningError('Signed output must be a different .msix path.')
    if output.exists() or output.is_symlink():
        raise SigningError(f'Refusing to overwrite signed output: {output}')
    thumbprint = validate_thumbprint(thumbprint)
    timestamp_url = validate_timestamp_url(timestamp_url)
    roundtrip_evidence = (
        roundtrip_evidence.absolute() if roundtrip_evidence is not None
        else source.with_suffix(source.suffix + '.roundtrip.json'))
    release_input = verify_strict_unsigned_package(
        source, roundtrip_evidence,
        trusted_project_root=trusted_project_root,
        trusted_source_manifest=trusted_source_manifest)
    checksum = output.with_suffix('.msix.sha256')
    evidence = (
        evidence.absolute() if evidence is not None
        else output.with_suffix(output.suffix + '.signing.json'))
    if evidence == output or evidence == checksum:
        raise SigningError('Signing evidence must use a separate path.')
    if evidence.exists() or evidence.is_symlink():
        raise SigningError(f'Refusing to overwrite signing evidence: {evidence}')
    if checksum.is_dir() and not checksum.is_symlink():
        raise SigningError(
            f'Refusing to replace checksum directory: {checksum}')
    unsigned_digest = sha256_file(source)
    unsigned_size = source.stat().st_size
    try:
        checksum.unlink(missing_ok=True)
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, output)
        if (source.stat().st_size != unsigned_size
                or sha256_file(source) != unsigned_digest
                or output.stat().st_size != unsigned_size
                or sha256_file(output) != unsigned_digest):
            raise SigningError(
                'Unsigned MSIX changed while it was copied for signing.')
    except OSError as exc:
        output.unlink(missing_ok=True)
        checksum.unlink(missing_ok=True)
        evidence.unlink(missing_ok=True)
        raise SigningError(f'Could not prepare signed output: {exc}') from exc
    except SigningError:
        output.unlink(missing_ok=True)
        checksum.unlink(missing_ok=True)
        evidence.unlink(missing_ok=True)
        raise
    command = [
        str(signtool), 'sign', '/fd', 'SHA256', '/sha1', thumbprint,
    ]
    if machine_store:
        command.append('/sm')
    if timestamp_url is not None:
        command.extend(('/tr', timestamp_url, '/td', 'SHA256'))
    command.append(str(output))
    try:
        signed = subprocess.run(command, check=False, shell=False)
        if signed.returncode:
            raise SigningError(
                f'SignTool signing failed with exit code {signed.returncode}.')
        signed_digest_before_verify = sha256_file(output)
        signed_size_before_verify = output.stat().st_size
        verify_package_signature(output, signtool)
        digest = sha256_file(output)
        signed_size = output.stat().st_size
        if (digest != signed_digest_before_verify
                or signed_size != signed_size_before_verify):
            raise SigningError(
                'Signed MSIX changed while SignTool was verifying it.')
        checksum.write_text(
            f'{digest}  {output.name}\n', encoding='ascii', newline='\n')
        derivation = verify_signed_derivation(source, output)
        if (output.stat().st_size != signed_size
                or sha256_file(output) != digest):
            raise SigningError(
                'Signed MSIX changed during derivation verification.')
        roundtrip_record = release_input['roundtrip_evidence']
        if (roundtrip_evidence.stat().st_size != roundtrip_record['size']
                or sha256_file(roundtrip_evidence)
                != roundtrip_record['sha256']):
            raise SigningError(
                'Strict roundtrip evidence changed during signing.')
        _atomic_json(evidence, {
            'schema_version': SIGNING_EVIDENCE_SCHEMA_VERSION,
            'status': 'signed-and-signtool-verified',
            'unsigned_package': {
                'name': source.name,
                'sha256': unsigned_digest,
                'size': unsigned_size,
            },
            'signed_package': {
                'name': output.name,
                'sha256': digest,
                'size': signed_size,
            },
            'certificate_thumbprint': thumbprint,
            'machine_certificate_store': bool(machine_store),
            'timestamp_url': timestamp_url,
            'verification': 'SignTool verify /pa /v',
            'strict_roundtrip_evidence': release_input['roundtrip_evidence'],
            'release_identity': release_input['identity'],
            'release_content': {
                'manifest_sha256': release_input['manifest_sha256'],
                'build_info_sha256': release_input['build_info_sha256'],
                'assets': release_input['assets'],
            },
            'signed_derivation': derivation,
        })
    except OSError as exc:
        output.unlink(missing_ok=True)
        checksum.unlink(missing_ok=True)
        evidence.unlink(missing_ok=True)
        raise SigningError(
            f'Could not sign or record the package: {exc}') from exc
    except SigningError:
        output.unlink(missing_ok=True)
        checksum.unlink(missing_ok=True)
        evidence.unlink(missing_ok=True)
        raise

    return output


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Sign and verify a reviewed EasySort MSIX package')
    parser.add_argument('input', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--certificate-thumbprint', required=True)
    parser.add_argument('--timestamp-url')
    parser.add_argument('--machine-store', action='store_true')
    parser.add_argument('--signtool', type=Path)
    parser.add_argument(
        '--evidence', type=Path,
        help='Signing evidence JSON (defaults beside the signed MSIX)')
    parser.add_argument(
        '--roundtrip-evidence', type=Path,
        help='Strict roundtrip JSON (defaults beside the unsigned MSIX)')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    output = args.output
    if output is None:
        output = args.input.with_name(args.input.stem + '-signed.msix')
    try:
        result = sign_package(
            args.input, output, find_signtool(args.signtool),
            args.certificate_thumbprint,
            timestamp_url=args.timestamp_url,
            machine_store=args.machine_store,
            evidence=args.evidence,
            roundtrip_evidence=args.roundtrip_evidence)
    except SigningError as exc:
        print(f'MSIX signing failed: {exc}', file=sys.stderr)
        return 1
    print(f'Signed and verified MSIX: {result}')
    print(f'SHA-256: {result.with_suffix(".msix.sha256")}')
    evidence = (
        args.evidence.absolute() if args.evidence is not None
        else result.with_suffix(result.suffix + '.signing.json'))
    print(f'Signing evidence: {evidence}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
