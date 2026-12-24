#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind an externally approved public revision to one manual signing run.

The source inventory ignores directory entries. Sort the exact ZIP-relative
file paths (forward slashes, case preserved) by Unicode code point. For each
append UTF-8(path), one NUL byte, the 64 lowercase ASCII hex digits of the
SHA-256 of the uncompressed bytes, and one LF. The inventory digest is the
lowercase SHA-256 of that concatenation. ZIP metadata and order affect only
source_zip_sha256.

The approval hash covers the exact bytes written by create: schema_version,
public, execution (without finished_at), and unsigned_msix. Reconstruct these
as UTF-8 JSON with sorted keys, two-space indentation, ensure_ascii=False and
one trailing LF. Approval is an external decision. Retain Akio's approved
commit and hash independently to detect replacement of the entire record.

record-wack makes the returned evidence available before smoke and readiness.
Finalization and full final verification require the exact readiness report
and separate observations of the packaged manifest, GUI launch, missing
Ollama and real local inference. Retain the final file hash independently
for verify-final or the manifest-only require-final check.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import stat
import sys
import tempfile
import uuid
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree

try:
    from tools import run_wack
except ImportError:  # Direct execution as python tools/signing_manifest.py.
    import run_wack  # type: ignore[no-redef]


MANIFEST_NAME = 'SIGNING-MANIFEST.json'
PRE_SIGNING = {'schema_version', 'public', 'execution', 'unsigned_msix'}
APPROVED = PRE_SIGNING | {'approval'}
WACK_RECORDED = APPROVED | {'signed_msix', 'wack'}
FINAL_CHECKS = {
    'final_manifest': {'appx_manifest_sha256'},
    'launch': set(),
    'ollama_guidance': {'ollama_absent'},
    'real_model': {'local_model'},
}
# No final manifest has been issued yet, so readiness extends schema 1.
FINAL = WACK_RECORDED | {'installed_smoke', 'vclibs', 'readiness', *FINAL_CHECKS}
DLL_FIELDS = {'msvcp140_sha256', 'msvcp140_size'}


class SigningManifestError(RuntimeError):
    """A signing record or one of its evidence files is invalid."""


def _regular(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise SigningManifestError(f'Missing or unsafe file: {path}')
    return path


def _unique_object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise SigningManifestError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def _read_json(path: Path) -> tuple[dict, str]:
    """Hash the same bytes that were parsed, including whitespace."""
    try:
        data = _regular(path).read_bytes()
        value = json.loads(data.decode('utf-8'), object_pairs_hook=_unique_object)
    except (OSError, ValueError, RecursionError) as exc:
        raise SigningManifestError(f'Cannot read JSON: {path}') from exc
    if not isinstance(value, dict):
        raise SigningManifestError(f'Expected a JSON object in {path}')
    return value, hashlib.sha256(data).hexdigest()


def _json_bytes(value: dict) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)
            + '\n').encode('utf-8')


def _write(path: Path, value: dict, *, create: bool = False) -> dict:
    _validate(value)
    if create:
        if path.is_symlink() or path.exists():
            raise SigningManifestError(f'Refusing to overwrite {path}')
    else:
        _regular(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(_json_bytes(value))
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return value


def _fields(value: dict, keys: set[str], label: str) -> None:
    if not isinstance(value, dict) or set(value) != keys:
        raise SigningManifestError(f'Invalid or missing fields in {label}.')


def _text(value: str, label: str) -> None:
    if (not isinstance(value, str) or not value or not value.isprintable()
            or value.strip() != value):
        raise SigningManifestError(f'Invalid {label}.')


def _hex(value: str, length: int = 64) -> None:
    if (not isinstance(value, str) or len(value) != length
            or not re.fullmatch('[0-9a-f]+', value)):
        raise SigningManifestError(f'Expected {length} lowercase hex digits.')


def _size(value: int) -> None:
    if type(value) is not int or value <= 0:
        raise SigningManifestError('Expected a positive integer file size.')


def _validate_record(value: dict, suffix: str) -> None:
    _fields(value, {'name', 'sha256', 'size'}, 'file record')
    name = value['name']
    _text(name, 'file name')
    if re.search(r'[\\/:*?"<>|]', name) or Path(name).suffix.lower() != suffix:
        raise SigningManifestError(f'Expected a safe {suffix} file name.')
    _hex(value['sha256'])
    _size(value['size'])


def _now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _timestamp(value: str) -> datetime:
    _text(value, 'UTC timestamp')
    try:
        parsed = datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')
    except ValueError as exc:
        raise SigningManifestError('Invalid UTC timestamp.') from exc
    if parsed.strftime('%Y-%m-%dT%H:%M:%SZ') != value:
        raise SigningManifestError('Invalid UTC timestamp format.')
    return parsed


def pre_signing_sha256(value: dict) -> str:
    frozen = {key: value[key] for key in PRE_SIGNING}
    frozen['execution'] = dict(value['execution'])
    frozen['execution'].pop('finished_at', None)
    return hashlib.sha256(_json_bytes(frozen)).hexdigest()


def _validate_vclibs(runtime: dict) -> None:
    expected = {'package_full_name', 'version'}
    if isinstance(runtime, dict) and DLL_FIELDS.intersection(runtime):
        expected.update(DLL_FIELDS)
    _fields(runtime, expected, 'vclibs')
    version = runtime['version']
    _text(version, 'VCLibs version')
    parts = version.split('.')
    if (len(parts) != 4
            or any(not re.fullmatch('0|[1-9][0-9]{0,4}', n) or int(n) > 65535
                   for n in parts)
            or runtime['package_full_name'] !=
            f'Microsoft.VCLibs.140.00.UWPDesktop_{version}_x64__8wekyb3d8bbwe'):
        raise SigningManifestError('Invalid resolved VCLibs identity or version.')
    if 'msvcp140_sha256' in runtime:
        _hex(runtime['msvcp140_sha256'])
        _size(runtime['msvcp140_size'])


def _validate(value: dict) -> None:
    keys = set(value)
    if (keys not in (PRE_SIGNING, APPROVED, WACK_RECORDED, FINAL)
            or type(value['schema_version']) is not int
            or value['schema_version'] != 1):
        raise SigningManifestError('Invalid signing manifest schema or fields.')
    public = value['public']
    _fields(public, {'repository', 'commit', 'source_zip_sha256',
                     'file_inventory_digest'}, 'public')
    repository = public['repository']
    _text(repository, 'repository')
    if (not re.fullmatch(r'[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+', repository)
            or repository.split('/')[1] in ('.', '..')):
        raise SigningManifestError('Expected an owner/repository path.')
    _hex(public['commit'], 40)
    _hex(public['source_zip_sha256'])
    _hex(public['file_inventory_digest'])

    execution = value['execution']
    fields = {'hostname', 'operator', 'execution_id', 'started_at'}
    if keys == FINAL:
        fields.add('finished_at')
    _fields(execution, fields, 'execution')
    for name in ('hostname', 'operator', 'execution_id'):
        _text(execution[name], name)
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', execution['hostname']):
        raise SigningManifestError('Invalid hostname.')
    if not re.fullmatch(r'[0-9a-f]{32}', execution['execution_id']):
        raise SigningManifestError('Invalid execution ID.')
    started = _timestamp(execution['started_at'])
    _validate_record(value['unsigned_msix'], '.msix')
    if keys == PRE_SIGNING:
        return

    approval = value['approval']
    _fields(approval, {'approved_public_commit', 'approved_manifest_sha256'},
            'approval')
    if (approval['approved_public_commit'] != public['commit']
            or approval['approved_manifest_sha256'] != pre_signing_sha256(value)):
        raise SigningManifestError(
            'Manifest differs from the approved commit or hash.')
    if keys == APPROVED:
        return

    signed = value['signed_msix']
    _validate_record(signed, '.msix')
    unsigned = value['unsigned_msix']
    if (signed['name'].casefold() == unsigned['name'].casefold()
            or signed['sha256'] == unsigned['sha256']):
        raise SigningManifestError(
            'The test copy must be distinct from the unsigned MSIX.')
    wack = value['wack']
    _fields(wack, {'report_name', 'report_sha256', 'report_size', 'result'}, 'wack')
    _validate_record({k: wack['report_' + k] for k in ('name', 'sha256', 'size')},
                     '.xml')
    if wack['result'] != 'pass':
        raise SigningManifestError('WACK did not pass.')
    if keys == WACK_RECORDED:
        return

    if _timestamp(execution['finished_at']) < started:
        raise SigningManifestError('Execution finished before it started.')
    _fields(value['readiness'], {'evidence_sha256'}, 'readiness')
    _hex(value['readiness']['evidence_sha256'])
    for name in ('installed_smoke', *FINAL_CHECKS):
        record = value[name]
        fields = {'result', 'evidence_sha256'}
        if name == 'final_manifest':
            fields.update({'appx_manifest_sha256', 'signed_msix_sha256'})
        _fields(record, fields, name)
        if record['result'] != 'pass':
            raise SigningManifestError(f'{name} did not pass.')
        _hex(record['evidence_sha256'])
    generated = value['final_manifest']
    _hex(generated['appx_manifest_sha256'])
    if generated['signed_msix_sha256'] != signed['sha256']:
        raise SigningManifestError('Final manifest belongs to a different signed MSIX.')
    _validate_vclibs(value['vclibs'])


def load_manifest(path: Path, *, require_approval: bool = True) -> dict:
    value, _ = _read_json(path)
    _validate(value)
    if require_approval and 'approval' not in value:
        raise SigningManifestError('External approval has not been recorded.')
    return value


def file_inventory_digest(source_zip: Path) -> str:
    """Compute the uncompressed file inventory defined in the module docstring."""
    inventory = hashlib.sha256()
    seen = set()
    files = 0
    try:
        with zipfile.ZipFile(_regular(source_zip)) as archive:
            for info in sorted(archive.infolist(), key=lambda item: item.filename):
                name = info.filename
                path = name.removesuffix('/')
                if (info.orig_filename != name or '\\' in name or ':' in name
                        or any(part in ('', '.', '..') for part in path.split('/'))
                        or path.casefold() in seen):
                    raise SigningManifestError(
                        f'Unsafe or duplicate ZIP entry: {name}')
                seen.add(path.casefold())
                kind = stat.S_IFMT(info.external_attr >> 16)
                if kind not in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG):
                    raise SigningManifestError(f'Non-regular ZIP entry: {name}')
                if info.is_dir():
                    continue
                digest = hashlib.sha256()
                with archive.open(info) as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b''):
                        digest.update(block)
                inventory.update(name.encode('utf-8') + b'\0')
                inventory.update(digest.hexdigest().encode('ascii') + b'\n')
                files += 1
    except SigningManifestError:
        raise
    except (OSError, zipfile.BadZipFile, ValueError, EOFError,
            RuntimeError, zlib.error) as exc:
        raise SigningManifestError(f'Invalid source ZIP: {source_zip}') from exc
    if not files:
        raise SigningManifestError('Empty source ZIP.')
    return inventory.hexdigest()


def _file_record(path: Path) -> dict:
    _regular(path)
    return {'name': path.name, 'sha256': run_wack.sha256_file(path),
            'size': path.stat().st_size}


def create_manifest(
        path: Path, *, repository: str, commit: str, source_zip: Path,
        unsigned_msix: Path, operator: str, started_at: str | None = None) -> dict:
    return _write(path, {
        'schema_version': 1,
        'public': {
            'repository': repository,
            'commit': commit,
            'source_zip_sha256': run_wack.sha256_file(_regular(source_zip)),
            'file_inventory_digest': file_inventory_digest(source_zip),
        },
        'execution': {
            'hostname': socket.gethostname(),
            'operator': operator,
            'execution_id': uuid.uuid4().hex,
            'started_at': _now() if started_at is None else started_at,
        },
        'unsigned_msix': _file_record(unsigned_msix),
    }, create=True)


def record_approval(
        path: Path, *, approved_public_commit: str,
        approved_manifest_sha256: str) -> dict:
    value = load_manifest(path, require_approval=False)
    if 'approval' in value:
        raise SigningManifestError('Approval has already been recorded.')
    if run_wack.sha256_file(path) != approved_manifest_sha256:
        raise SigningManifestError('Pre-signing file differs from the approved hash.')
    value['approval'] = {
        'approved_public_commit': approved_public_commit,
        'approved_manifest_sha256': approved_manifest_sha256,
    }
    return _write(path, value)


def _wack_records(
        signed_msix: Path, wack_report: Path, wack_evidence: Path) -> tuple[dict, str]:
    package = _file_record(signed_msix)
    report = _file_record(wack_report)
    try:
        if not run_wack.report_passed(wack_report):
            raise SigningManifestError('WACK XML did not report PASS.')
    except (run_wack.WackError, LookupError, ValueError) as exc:
        raise SigningManifestError('Invalid WACK XML report.') from exc
    evidence, digest = _read_json(wack_evidence)
    _fields(evidence, {'schema_version', 'status', 'package', 'report'},
            'WACK evidence')
    _validate_record(evidence['package'], '.msix')
    _validate_record(evidence['report'], '.xml')
    if (type(evidence['schema_version']) is not int
            or evidence['schema_version'] != 1 or evidence['status'] != 'wack-passed'
            or evidence['package'] != package or evidence['report'] != report):
        raise SigningManifestError('WACK evidence differs from signed MSIX or report.')
    return {'signed_msix': package, 'wack': {
        'report_name': report['name'], 'report_sha256': report['sha256'],
        'report_size': report['size'], 'result': 'pass',
    }}, digest


def verify_wack(value: dict, **inputs) -> str:
    """Return the digest of the exact WACK evidence bytes verified."""
    records, digest = _wack_records(**inputs)
    if any(value.get(key) != record for key, record in records.items()):
        raise SigningManifestError(
            'Signing manifest disagrees with WACK or signed MSIX.')
    return digest


def record_wack(path: Path, **inputs) -> dict:
    value = load_manifest(path)
    if 'wack' in value:
        raise SigningManifestError('WACK has already been recorded.')
    records, _ = _wack_records(**inputs)
    value.update(records)
    return _write(path, value)


def smoke_execution(value: dict) -> dict:
    """The source and run identity shared by capture and offline replay."""
    return {
        'repository': value['public']['repository'],
        'source_commit': value['public']['commit'],
        'execution_id': value['execution']['execution_id'],
    }


def _smoke_records(value: dict, evidence_path: Path) -> tuple[dict, dict]:
    evidence, digest = _read_json(evidence_path)
    package = evidence.get('package')
    framework = evidence.get('framework')
    if (type(evidence.get('schema_version')) is not int
            or evidence['schema_version'] != 3
            or evidence.get('evidence_type')
            != 'final-signed-msix-installed-vclibs-smoke'
            or evidence.get('status') != 'final-signed-package-installed-smoke-passed'
            or 'workflow' in evidence
            or evidence.get('execution') != smoke_execution(value)
            or not isinstance(package, dict) or not isinstance(framework, dict)
            or not isinstance(framework.get('resolved_runtime'), dict)):
        raise SigningManifestError('Invalid installed-smoke execution or result.')
    for key in ('unsigned_msix', 'signed_msix'):
        _validate_record(package.get(key), '.msix')
        if package[key] != value[key]:
            raise SigningManifestError(f'Installed smoke used a different {key}.')
    runtime = framework['resolved_runtime']
    return {
        'installed_smoke': {'result': 'pass', 'evidence_sha256': digest},
        'vclibs': {key: runtime[key] for key in
                   {'package_full_name', 'version'} | DLL_FIELDS if key in runtime},
    }, package


def verify_smoke(value: dict, evidence_path: Path) -> None:
    records, _ = _smoke_records(value, evidence_path)
    if any(value.get(key) != record for key, record in records.items()):
        raise SigningManifestError('Signing manifest disagrees with installed smoke.')


def _appx_manifest_sha256(signed_msix: Path, identity: dict) -> str:
    """Read the generated XML from the signed package without reserializing it."""
    try:
        with zipfile.ZipFile(signed_msix) as archive:
            matches = [item for item in archive.infolist()
                       if item.filename.casefold() == 'appxmanifest.xml']
            if (len(matches) != 1 or matches[0].orig_filename != 'AppxManifest.xml'
                    or stat.S_IFMT(matches[0].external_attr >> 16)
                    not in (0, stat.S_IFREG)):
                raise SigningManifestError(
                    'Expected one regular AppxManifest.xml in the signed MSIX.')
            data = archive.read(matches[0])
        root = ElementTree.fromstring(data)
    except SigningManifestError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError, EOFError, zlib.error,
            LookupError, ValueError, ElementTree.ParseError) as exc:
        raise SigningManifestError('Cannot read signed MSIX AppxManifest.xml.') from exc
    ns = '{http://schemas.microsoft.com/appx/manifest/foundation/windows10}'
    identities = root.findall(ns + 'Identity')
    if (root.tag != ns + 'Package' or len(identities) != 1
            or re.search(rb'@@[A-Z_]+@@', data)
            or identities[0].attrib != identity):
        raise SigningManifestError(
            'Expected the generated AppxManifest.xml for the installed package.')
    return hashlib.sha256(data).hexdigest()


def _installed_app_name(package: dict) -> str:
    identity = package.get('identity')
    _fields(identity, {'Name', 'Publisher', 'Version', 'ProcessorArchitecture'},
            'installed app identity')
    for field, text in identity.items():
        _text(text, f'installed app {field}')
    installed = package.get('installed_identity')
    if not isinstance(installed, dict):
        raise SigningManifestError('Missing installed app identity in smoke evidence.')
    full_name = installed.get('package_full_name')
    _text(full_name, 'installed app package full name')
    prefix = f'{identity["Name"]}_{identity["Version"]}_x64__'
    if (identity['ProcessorArchitecture'] != 'x64'
            or not full_name.startswith(prefix)
            or not re.fullmatch('[a-z0-9]{13}', full_name[len(prefix):])):
        raise SigningManifestError('Installed app full name disagrees with its identity.')
    return full_name


def _readiness_gates(report: dict) -> dict:
    # release_readiness imports this module to check manual WACK and smoke.
    if __package__:
        from . import release_readiness
    else:  # Direct execution as python tools/signing_manifest.py.
        import release_readiness

    if (type(report.get('schema_version')) is not int
            or report['schema_version'] != 1
            or report.get('application') != 'EasySort'
            or report.get('automated_ready') is not True
            or report.get('ready_for_public_store_release') is not False
            or report.get('manual_approval_required') is not True
            or not isinstance(report.get('gates'), list)):
        raise SigningManifestError('Invalid or incomplete readiness report.')

    automated = release_readiness.AUTOMATED_GATE_IDS
    manual = release_readiness.MANUAL_GATES
    expected = {name: ('automated', 'passed') for name in automated}
    expected.update({name: ('manual', 'manual_required') for name, _ in manual})
    gates = {}
    for gate in report['gates']:
        name = gate.get('id') if isinstance(gate, dict) else None
        if not isinstance(name, str) or name not in expected or name in gates:
            raise SigningManifestError('Unknown or duplicate readiness gate.')
        if (gate.get('kind'), gate.get('status')) != expected[name]:
            raise SigningManifestError(
                f'Invalid readiness gate kind or status: {name}.')
        gates[name] = gate
    if gates.keys() != expected.keys():
        raise SigningManifestError('Missing readiness gates.')

    counts = {'automated_passed': len(automated), 'automated_blocked': 0,
              'manual_required': len(manual)}
    summary = report.get('summary')
    if (not isinstance(summary, dict) or summary != counts
            or any(type(n) is not int for n in summary.values())):
        raise SigningManifestError('Invalid readiness summary.')
    return gates


def _readiness_record(
        value: dict, path: Path, wack_digest: str, smoke_digest: str) -> dict:
    report, digest = _read_json(path)
    gates = _readiness_gates(report)
    unsigned = value['unsigned_msix']
    signed_digest = value['signed_msix']['sha256']
    bindings = {
        'msix_strict_roundtrip': {
            'msix': unsigned['name'],
            'msix_sha256': unsigned['sha256'],
            'msix_size': unsigned['size'],
        },
        'signed_msix_wack': {
            'signed_msix_sha256': signed_digest,
            'wack_report_sha256': value['wack']['report_sha256'],
            'wack_evidence_sha256': wack_digest,
            'execution_id': value['execution']['execution_id'],
            'approved_manifest_sha256': value['approval']['approved_manifest_sha256'],
        },
        'signed_msix_installed_vclibs_smoke': {
            'evidence_sha256': smoke_digest,
            'signed_msix_sha256': signed_digest,
        },
    }
    for name, fields in bindings.items():
        evidence = gates[name].get('evidence')
        if not isinstance(evidence, dict):
            raise SigningManifestError(f'Missing readiness evidence for {name}.')
        for key, expected in fields.items():
            actual = evidence.get(key)
            if type(actual) is not type(expected) or actual != expected:
                raise SigningManifestError(f'Mismatched readiness {name}.{key}.')
    return {'evidence_sha256': digest}


def _final_records(
        value: dict, signed_msix: Path, *, wack_digest: str,
        readiness_evidence: Path | None = None, smoke_evidence: Path | None = None,
        **checks: Path | None) -> dict:
    if readiness_evidence is None:
        raise SigningManifestError('Release readiness evidence is required.')
    if smoke_evidence is None:
        raise SigningManifestError('Installed smoke evidence is required.')
    records, package = _smoke_records(value, smoke_evidence)
    context = {
        'execution_id': value['execution']['execution_id'],
        'signed_msix_sha256': value['signed_msix']['sha256'],
        'package_full_name': _installed_app_name(package),
    }
    for name, extra in FINAL_CHECKS.items():
        path = checks.pop(f'{name}_evidence', None)
        if path is None:
            raise SigningManifestError(f'Missing {name} evidence.')
        evidence, digest = _read_json(path)
        _fields(evidence, {'check', 'result', 'observation', *context, *extra}, name)
        if (evidence['check'] != name or evidence['result'] != 'pass'
                or any(evidence[key] != expected for key, expected in context.items())):
            raise SigningManifestError(f'Invalid {name} check, result or execution.')
        _text(evidence['observation'], f'{name} observation')
        record = {'result': evidence['result'], 'evidence_sha256': digest}
        if name == 'final_manifest':
            xml_digest = _appx_manifest_sha256(signed_msix, package['identity'])
            if evidence['appx_manifest_sha256'] != xml_digest:
                raise SigningManifestError('Signed MSIX AppxManifest.xml hash mismatch.')
            record.update(appx_manifest_sha256=xml_digest,
                          signed_msix_sha256=context['signed_msix_sha256'])
        elif name == 'ollama_guidance' and evidence['ollama_absent'] is not True:
            raise SigningManifestError('Guidance must be checked with Ollama absent.')
        elif name == 'real_model':
            _text(evidence['local_model'], 'local model name')
        records[name] = record
    if checks:
        raise SigningManifestError('Unexpected final evidence arguments.')
    records['readiness'] = _readiness_record(
        value, readiness_evidence, wack_digest,
        records['installed_smoke']['evidence_sha256'])
    return records


def _verify_inputs(value: dict, source_zip: Path, unsigned_msix: Path) -> None:
    public = value['public']
    if (run_wack.sha256_file(_regular(source_zip)) != public['source_zip_sha256']
            or file_inventory_digest(source_zip) != public['file_inventory_digest']
            or _file_record(unsigned_msix) != value['unsigned_msix']):
        raise SigningManifestError(
            'Source ZIP or unsigned MSIX differs from approval.')


def finalize(
        path: Path, *, source_zip: Path, unsigned_msix: Path,
        signed_msix: Path, wack_report: Path, wack_evidence: Path,
        readiness_evidence: Path | None = None, **final_inputs: Path) -> dict:
    value = load_manifest(path)
    if 'installed_smoke' in value:
        raise SigningManifestError('Manifest is already final.')
    _verify_inputs(value, source_zip, unsigned_msix)
    if 'wack' in value:
        wack_digest = verify_wack(
            value, signed_msix=signed_msix, wack_report=wack_report,
            wack_evidence=wack_evidence)
    else:
        records, wack_digest = _wack_records(signed_msix, wack_report, wack_evidence)
        value.update(records)
    value.update(_final_records(
        value, signed_msix, wack_digest=wack_digest,
        readiness_evidence=readiness_evidence, **final_inputs))
    value['execution']['finished_at'] = _now()
    return _write(path, value)


def _check_approval(
        value: dict, approved_public_commit: str,
        approved_manifest_sha256: str) -> None:
    if value['approval'] != {
            'approved_public_commit': approved_public_commit,
            'approved_manifest_sha256': approved_manifest_sha256}:
        raise SigningManifestError('Manifest differs from external approval.')


def _verify_evidence(
        value: dict, *, source_zip: Path, unsigned_msix: Path,
        signed_msix: Path | None = None, wack_report: Path | None = None,
        wack_evidence: Path | None = None, **final_inputs: Path | None) -> dict:
    _verify_inputs(value, source_zip, unsigned_msix)
    wack_digest = None
    if 'wack' in value or any((signed_msix, wack_report, wack_evidence)):
        if signed_msix is None or wack_report is None or wack_evidence is None:
            raise SigningManifestError('Supply the signed MSIX and both WACK files.')
        wack_digest = verify_wack(
            value, signed_msix=signed_msix, wack_report=wack_report,
            wack_evidence=wack_evidence)
    if 'installed_smoke' in value or any(final_inputs.values()):
        if set(value) != FINAL or signed_msix is None or wack_digest is None:
            raise SigningManifestError('Final evidence requires a final manifest.')
        records = _final_records(
            value, signed_msix, wack_digest=wack_digest, **final_inputs)
        for name, record in records.items():
            if value[name] != record:
                raise SigningManifestError(f'Signing manifest disagrees with {name}.')
    return value


def verify(
        path: Path, *, source_zip: Path, unsigned_msix: Path,
        approved_public_commit: str, approved_manifest_sha256: str,
        **evidence: Path | None) -> dict:
    value = load_manifest(path)
    _check_approval(value, approved_public_commit, approved_manifest_sha256)
    return _verify_evidence(
        value, source_zip=source_zip, unsigned_msix=unsigned_msix, **evidence)


def require_final(
        path: Path, *, approved_public_commit: str, approved_manifest_sha256: str,
        final_manifest_sha256: str) -> dict:
    """Check both external pins against one snapshot, without the evidence tree."""
    value, digest = _read_json(path)
    if digest != final_manifest_sha256:
        raise SigningManifestError('Final manifest SHA-256 differs from retained hash.')
    _validate(value)
    if set(value) != FINAL:
        raise SigningManifestError('A final signing manifest is required.')
    _check_approval(value, approved_public_commit, approved_manifest_sha256)
    return value


def verify_final(
        path: Path, *, approved_public_commit: str, approved_manifest_sha256: str,
        final_manifest_sha256: str, **inputs: Path) -> dict:
    value = require_final(
        path, approved_public_commit=approved_public_commit,
        approved_manifest_sha256=approved_manifest_sha256,
        final_manifest_sha256=final_manifest_sha256)
    return _verify_evidence(value, **inputs)


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest='command', required=True)
    for action in ('create', 'record-approval', 'record-wack', 'finalize',
                   'verify', 'verify-final', 'require-final'):
        command = commands.add_parser(action)
        command.add_argument('--manifest', type=Path, default=Path(MANIFEST_NAME))
        if action == 'create':
            command.add_argument('--repository', required=True)
            command.add_argument('--commit', required=True)
            command.add_argument('--operator', required=True)
            command.add_argument('--started-at', help='UTC YYYY-MM-DDTHH:MM:SSZ')
        if action in ('create', 'finalize', 'verify', 'verify-final'):
            command.add_argument('--source-zip', type=Path, required=True)
            command.add_argument('--unsigned-msix', type=Path, required=True)
        if action in ('record-approval', 'verify', 'verify-final', 'require-final'):
            command.add_argument('--approved-public-commit', required=True)
            command.add_argument('--approved-manifest-sha256', required=True)
        if action in ('verify-final', 'require-final'):
            command.add_argument('--final-manifest-sha256', required=True)
        if action in ('record-wack', 'finalize', 'verify', 'verify-final'):
            for flag in ('--signed-msix', '--wack-report', '--wack-evidence'):
                command.add_argument(flag, type=Path, required=action != 'verify')
        if action in ('finalize', 'verify', 'verify-final'):
            for name in ('smoke', *FINAL_CHECKS, 'readiness'):
                command.add_argument(
                    '--' + name.replace('_', '-') + '-evidence', type=Path,
                    required=action != 'verify')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = vars(parse_args(argv))
    action = args.pop('command')
    path = args.pop('manifest')
    commands = {'create': create_manifest, 'record-approval': record_approval,
                'record-wack': record_wack, 'finalize': finalize, 'verify': verify,
                'verify-final': verify_final, 'require-final': require_final}
    try:
        value = commands[action](path, **args)
    except (SigningManifestError, OSError) as exc:
        print(f'Signing manifest failed: {exc}', file=sys.stderr)
        return 1
    print(f'{path}  public commit {value["public"]["commit"]}')
    print(f'Pre-signing manifest SHA-256: {pre_signing_sha256(value)}')
    if action == 'verify' and set(value) != FINAL:
        print('Intermediate manifest verified. Finalization is still required.')
    if action in ('verify-final', 'require-final'):
        print(f'Verified final manifest SHA-256: {args["final_manifest_sha256"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
