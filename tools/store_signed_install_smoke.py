#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind a live Appx transcript to the final signed MSIX and its execution.

The ``record`` CLI owns the Windows query, package-context launch, and log.
Use either the workflow identity or an approved manual signing manifest.
Offline replay proves byte consistency, not historical OS execution by itself.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

try:
    from tools import build_msix
    from tools import prepare_store_vclibs
    from tools import sign_msix
    from tools import signing_manifest as manifest_tool
    from tools import store_vclibs_installed_smoke as installed
except ImportError:  # Direct execution as ``python tools/...``.
    import build_msix  # type: ignore[no-redef]
    import prepare_store_vclibs  # type: ignore[no-redef]
    import sign_msix  # type: ignore[no-redef]
    import signing_manifest as manifest_tool  # type: ignore[no-redef]
    import store_vclibs_installed_smoke as installed  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = PROJECT_ROOT / 'release' / 'windows_numpy_toolchain.json'
DEFAULT_SOURCE_MANIFEST = PROJECT_ROOT / 'release' / 'third_party_sources.json'
EVIDENCE_NAME = 'SIGNED-MSIX-INSTALLED-VCLIBS-SMOKE.json'
EVIDENCE_TYPE = 'final-signed-msix-installed-vclibs-smoke'


class SignedInstallSmokeError(RuntimeError):
    """The final signed-package installation evidence is invalid."""


def _file_record(path: Path) -> dict:
    path = installed._regular(path, 'Signed-install evidence input')
    return {
        'name': path.name,
        'sha256': installed.sha256_file(path),
        'size': path.stat().st_size,
    }


def _approved_manifest(path: Path) -> dict:
    try:
        return manifest_tool.load_manifest(path, require_approval=True)
    except manifest_tool.SigningManifestError as exc:
        raise SignedInstallSmokeError(str(exc)) from exc


def _check_manifest_packages(manifest: dict, unsigned: dict, signed: dict) -> None:
    if (manifest['unsigned_msix'] != unsigned
            or manifest.get('signed_msix') != signed):
        raise SignedInstallSmokeError(
            'MSIX bytes differ from the approved signing manifest.')


def _check_package_source(
        unsigned_msix: Path, inventory: dict, source: dict, origin: str) -> None:
    build_info = installed._member_bytes(
        unsigned_msix, inventory, 'BUILD-INFO.txt').decode('utf-8-sig')
    lines = build_info.splitlines()
    try:
        packaged_commit = build_msix._build_info_field(lines, 'Source-Commit')
        packaged_repository = build_msix._build_info_field(
            lines, 'Source-Repository')
    except build_msix.MsixBuildError as exc:
        raise SignedInstallSmokeError(str(exc)) from exc
    if (source['source_commit'] != packaged_commit
            or packaged_repository.rstrip('/')
            != f'https://github.com/{source["repository"]}'):
        raise SignedInstallSmokeError(
            f'{origin} identity differs from the signed package source revision.')


def _signing_chain(
        unsigned_msix: Path, signed_msix: Path, roundtrip_evidence: Path,
        signing_evidence: Path, *, signtool: Path | None,
        project_root: Path, trusted_source_manifest: Path) -> tuple[dict, dict]:
    try:
        release_input = sign_msix.verify_strict_unsigned_package(
            unsigned_msix, roundtrip_evidence,
            trusted_project_root=project_root,
            trusted_source_manifest=trusted_source_manifest)
        derivation = sign_msix.verify_signed_derivation(
            unsigned_msix, signed_msix)
        tool = sign_msix.find_signtool(signtool)
        sign_msix.verify_package_signature(signed_msix, tool)
    except sign_msix.SigningError as exc:
        raise SignedInstallSmokeError(str(exc)) from exc
    signing = installed._read_json(signing_evidence, 'Signing evidence')
    timestamp_value = signing.get('timestamp_url')
    if not isinstance(timestamp_value, str):
        raise SignedInstallSmokeError(
            'Final signing evidence has no timestamp URL.')
    try:
        thumbprint = sign_msix.validate_thumbprint(
            str(signing.get('certificate_thumbprint', '')))
        timestamp_url = sign_msix.validate_timestamp_url(
            timestamp_value)
    except sign_msix.SigningError as exc:
        raise SignedInstallSmokeError(str(exc)) from exc
    if timestamp_url is None or not timestamp_url.startswith('https://'):
        raise SignedInstallSmokeError(
            'Final Store signing evidence requires an HTTPS timestamp URL.')
    expected_unsigned = _file_record(unsigned_msix)
    expected_signed = _file_record(signed_msix)
    expected_roundtrip = release_input['roundtrip_evidence']
    if (signing.get('schema_version')
            != sign_msix.SIGNING_EVIDENCE_SCHEMA_VERSION
            or signing.get('status') != 'signed-and-signtool-verified'
            or signing.get('unsigned_package') != expected_unsigned
            or signing.get('signed_package') != expected_signed
            or signing.get('strict_roundtrip_evidence') != expected_roundtrip
            or signing.get('release_identity') != release_input['identity']
            or signing.get('release_content') != {
                'manifest_sha256': release_input['manifest_sha256'],
                'build_info_sha256': release_input['build_info_sha256'],
                'assets': release_input['assets'],
            }
            or signing.get('signed_derivation') != derivation
            or signing.get('verification') != 'SignTool verify /pa /v'
            or not isinstance(
                signing.get('machine_certificate_store'), bool)):
        raise SignedInstallSmokeError(
            'Signing evidence does not bind the strict unsigned and signed MSIX.')
    return release_input, {
        'evidence': _file_record(signing_evidence),
        'certificate_thumbprint': thumbprint,
        'timestamp_url': timestamp_url,
        'machine_certificate_store': bool(
            signing.get('machine_certificate_store')),
        'signed_derivation': derivation,
        'platform_verified': True,
    }


def build_evidence(
        *, unsigned_msix: Path, signed_msix: Path,
        roundtrip_evidence: Path, signing_evidence: Path,
        framework_appx: Path, policy_path: Path, smoke_log: Path,
        package_full_name: str, package_family_name: str,
        framework_package_full_name: str, repository: str | None = None,
        source_commit: str | None = None, run_id: str | None = None,
        run_attempt: str | None = None, signing_manifest: Path | None = None,
        signtool: Path | None = None,
        project_root: Path = PROJECT_ROOT,
        trusted_source_manifest: Path = DEFAULT_SOURCE_MANIFEST,
        live_capture: dict | None = None) -> dict:
    """Rebuild final installed-package evidence from exact local inputs."""
    unsigned_msix = installed._regular(
        unsigned_msix, 'Strict unsigned MSIX')
    signed_msix = installed._regular(signed_msix, 'Final signed MSIX')
    roundtrip_evidence = installed._regular(
        roundtrip_evidence, 'Strict roundtrip evidence')
    signing_evidence = installed._regular(
        signing_evidence, 'Final signing evidence')
    policy_path = installed._regular(policy_path, 'NumPy toolchain policy')
    workflow_fields = (repository, source_commit, run_id, run_attempt)
    manual = None
    if signing_manifest is None:
        if None in workflow_fields:
            raise SignedInstallSmokeError('Workflow identity is incomplete.')
        source_key = 'workflow'
        source = installed._validate_source_identity(*workflow_fields)
    else:
        if any(field is not None for field in workflow_fields):
            raise SignedInstallSmokeError(
                'Choose either a signing manifest or workflow identity.')
        manual = _approved_manifest(signing_manifest)
        source_key = 'execution'
        source = manifest_tool.smoke_execution(manual)
    release_input, signing = _signing_chain(
        unsigned_msix, signed_msix, roundtrip_evidence, signing_evidence,
        signtool=signtool, project_root=project_root.resolve(),
        trusted_source_manifest=trusted_source_manifest.resolve())

    try:
        policy = prepare_store_vclibs.load_policy(policy_path)
        framework = prepare_store_vclibs.verify_framework(
            framework_appx, policy)
    except prepare_store_vclibs.VCLibsError as exc:
        raise SignedInstallSmokeError(str(exc)) from exc
    installed._validate_resolved_framework_full_name(
        policy, framework_package_full_name)

    inventory = installed._package_inventory(unsigned_msix, signed=False)
    identity, dependency, application = installed._parse_manifest(
        installed._member_bytes(
            unsigned_msix, inventory, 'AppxManifest.xml'))
    if identity != release_input['identity']:
        raise SignedInstallSmokeError(
            'Installed-smoke package identity differs from strict evidence.')
    expected_dependency = {
        'Name': policy['store_framework']['name'],
        'Publisher': policy['store_framework']['publisher'],
        'MinVersion': policy['store_framework']['min_version'],
    }
    if dependency != expected_dependency:
        raise SignedInstallSmokeError(
            'Final MSIX VCLibs dependency differs from the reviewed policy.')
    _check_package_source(
        unsigned_msix, inventory, source,
        'Signing manifest' if manual is not None else 'Workflow')
    installed_identity = installed._validate_installed_package_names(
        identity, package_full_name, package_family_name)
    worker = installed._member_record(inventory, 'EasySortWorker.exe')
    if live_capture is None:
        raise SignedInstallSmokeError(
            'Final signed install evidence requires a live Appx capture.')
    installed_identity['live_capture'] = installed._validate_live_capture(
        live_capture, identity=identity, worker=worker, policy=policy,
        package_full_name=package_full_name,
        package_family_name=package_family_name,
        framework_package_full_name=framework_package_full_name)
    smoke = installed._parse_smoke_log(
        smoke_log, policy, framework_package_full_name,
        live_capture['framework']['install_location'])
    unsigned_record = _file_record(unsigned_msix)
    signed_record = _file_record(signed_msix)
    if manual is not None:
        _check_manifest_packages(manual, unsigned_record, signed_record)
    return {
        'schema_version': 3,
        'evidence_type': EVIDENCE_TYPE,
        'status': 'final-signed-package-installed-smoke-passed',
        source_key: source,
        'package': {
            'unsigned_msix': unsigned_record,
            'signed_msix': signed_record,
            'strict_roundtrip_evidence': _file_record(roundtrip_evidence),
            'identity': identity,
            'application': application,
            'framework_dependency': dependency,
            'installed_identity': installed_identity,
            'worker': worker,
        },
        'signing': signing,
        'framework': installed._framework_evidence(
            framework_appx, framework, policy, live_capture, smoke),
        'smoke_test': smoke,
    }


def record_evidence(output: Path, **inputs) -> dict:
    value = build_evidence(**inputs)
    try:
        installed._atomic_new_json(output, value)
    except installed.InstalledSmokeError as exc:
        raise SignedInstallSmokeError(str(exc)) from exc
    return value


def _check_manual_capture(
        inputs: dict, smoke_log: Path, *, approved_public_commit: str | None,
        approved_manifest_sha256: str | None) -> None:
    """Bind the files before launch. Evidence creation checks them again."""
    if approved_public_commit is None or approved_manifest_sha256 is None:
        raise SignedInstallSmokeError(
            'Manual record requires the externally held approval pin.')
    manual = _approved_manifest(inputs['signing_manifest'])
    if manual['approval'] != {
            'approved_public_commit': approved_public_commit,
            'approved_manifest_sha256': approved_manifest_sha256}:
        raise SignedInstallSmokeError(
            'Signing manifest differs from the external approval pin.')
    if not manifest_tool.WACK_RECORDED.issubset(manual):
        raise SignedInstallSmokeError(
            'Record WACK in the signing manifest before live capture.')
    unsigned = inputs['unsigned_msix']
    signed = inputs['signed_msix']
    _check_manifest_packages(manual, _file_record(unsigned), _file_record(signed))
    if smoke_log.exists() or smoke_log.is_symlink():
        raise SignedInstallSmokeError(
            f'Refusing to overwrite an existing smoke log: {smoke_log}')
    inventory = installed._package_inventory(unsigned, signed=False)
    _check_package_source(
        unsigned, inventory, manifest_tool.smoke_execution(manual),
        'Signing manifest')
    _signing_chain(
        unsigned, signed,
        installed._regular(
            inputs['roundtrip_evidence'], 'Strict roundtrip evidence'),
        installed._regular(inputs['signing_evidence'], 'Final signing evidence'),
        signtool=inputs.get('signtool'),
        project_root=inputs.get('project_root', PROJECT_ROOT).resolve(),
        trusted_source_manifest=inputs.get(
            'trusted_source_manifest', DEFAULT_SOURCE_MANIFEST).resolve())


def record_live_evidence(
        output: Path, *, smoke_log: Path, powershell: Path | None = None,
        process_runner=subprocess.run, platform: str | None = None,
        approved_public_commit: str | None = None,
        approved_manifest_sha256: str | None = None,
        **inputs) -> dict:
    """Own the live Appx query/launch and retain its exact transcript."""
    output = output.absolute()
    smoke_log = smoke_log.absolute()
    if output.exists() or output.is_symlink():
        raise SignedInstallSmokeError(
            f'Refusing to overwrite evidence: {output}')
    if inputs.get('signing_manifest') is not None:
        # Preflight failures must leave existing logs and evidence untouched.
        try:
            _check_manual_capture(
                inputs, smoke_log, approved_public_commit=approved_public_commit,
                approved_manifest_sha256=approved_manifest_sha256)
        except SignedInstallSmokeError:
            raise
        except Exception as exc:
            raise SignedInstallSmokeError(str(exc)) from exc
    elif approved_public_commit is not None or approved_manifest_sha256 is not None:
        raise SignedInstallSmokeError(
            'Workflow mode does not accept an external approval pin.')
    try:
        live_capture = installed.capture_live_installed_smoke(
            signed_msix=inputs['signed_msix'],
            framework_package_full_name=inputs['framework_package_full_name'],
            policy_path=inputs['policy_path'], smoke_log=smoke_log,
            powershell=powershell, process_runner=process_runner,
            platform=platform)
        package = live_capture['package']
        framework = live_capture['framework']
        inputs = dict(inputs)
        for untrusted_claim in (
                'package_full_name', 'package_family_name',
                'live_capture'):
            inputs.pop(untrusted_claim, None)
        value = build_evidence(
            smoke_log=smoke_log,
            package_full_name=package['full_name'],
            package_family_name=package['family_name'],
            live_capture=live_capture, **inputs)
        installed._atomic_new_json(output, value)
    except Exception as exc:
        smoke_log.unlink(missing_ok=True)
        output.unlink(missing_ok=True)
        if isinstance(exc, (SignedInstallSmokeError,
                            installed.InstalledSmokeError)):
            raise
        raise SignedInstallSmokeError(str(exc)) from exc
    return value


def verify_evidence(evidence_path: Path, **inputs) -> dict:
    actual = installed._read_json(
        evidence_path, 'Final signed install-smoke evidence')
    expected = build_evidence(**inputs)
    if actual != expected:
        raise SignedInstallSmokeError(
            'Final signed install-smoke evidence does not reproduce.')
    return actual


def verify_evidence_from_record(
        evidence_path: Path, *, unsigned_msix: Path, signed_msix: Path,
        roundtrip_evidence: Path, signing_evidence: Path,
        framework_appx: Path, framework_package_full_name: str,
        policy_path: Path = DEFAULT_POLICY,
        smoke_log: Path, signtool: Path | None = None,
        signing_manifest: Path | None = None, repository: str | None = None,
        source_commit: str | None = None, run_id: str | None = None,
        run_attempt: str | None = None,
        project_root: Path = PROJECT_ROOT,
        trusted_source_manifest: Path = DEFAULT_SOURCE_MANIFEST) -> dict:
    actual = installed._read_json(
        evidence_path, 'Final signed install-smoke evidence')
    source = actual.get('execution' if signing_manifest is not None else 'workflow')
    package = actual.get('package')
    framework = actual.get('framework')
    resolved = (
        framework.get('resolved_runtime')
        if isinstance(framework, dict) else None)
    installed_identity = (
        package.get('installed_identity') if isinstance(package, dict) else None)
    live_capture = (
        installed_identity.get('live_capture')
        if isinstance(installed_identity, dict) else None)
    if (not isinstance(source, dict)
            or not isinstance(installed_identity, dict)
            or not isinstance(live_capture, dict)
            or not isinstance(framework, dict)
            or not isinstance(resolved, dict)):
        raise SignedInstallSmokeError(
            'Final signed install-smoke evidence has no trusted live-capture '
            'transcript.')
    if framework_package_full_name != str(
            resolved.get('package_full_name', '')):
        raise SignedInstallSmokeError(
            'Selected VCLibs runtime differs from retained live capture.')
    if (signing_manifest is None and repository is None and source_commit is None
            and run_id is None and run_attempt is None):
        # Readiness can replay a retained workflow transcript without CLI inputs.
        repository = str(source.get('repository', ''))
        source_commit = str(source.get('source_commit', ''))
        run_id = str(source.get('workflow_run_id', ''))
        run_attempt = str(source.get('workflow_run_attempt', ''))
    return verify_evidence(
        evidence_path,
        unsigned_msix=unsigned_msix, signed_msix=signed_msix,
        roundtrip_evidence=roundtrip_evidence,
        signing_evidence=signing_evidence, framework_appx=framework_appx,
        policy_path=policy_path, smoke_log=smoke_log,
        package_full_name=str(installed_identity.get('package_full_name', '')),
        package_family_name=str(installed_identity.get('package_family_name', '')),
        framework_package_full_name=framework_package_full_name,
        signing_manifest=signing_manifest,
        repository=repository, source_commit=source_commit,
        run_id=run_id, run_attempt=run_attempt,
        live_capture=live_capture,
        signtool=signtool, project_root=project_root,
        trusted_source_manifest=trusted_source_manifest)


def _common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--unsigned-msix', type=Path, required=True)
    parser.add_argument('--signed-msix', type=Path, required=True)
    parser.add_argument('--roundtrip-evidence', type=Path, required=True)
    parser.add_argument('--signing-evidence', type=Path, required=True)
    parser.add_argument('--framework-appx', type=Path, required=True)
    parser.add_argument('--framework-package-full-name', required=True)
    parser.add_argument('--policy', dest='policy_path', type=Path,
                        default=DEFAULT_POLICY)
    parser.add_argument('--smoke-log', type=Path, required=True)
    parser.add_argument(
        '--signing-manifest', type=Path,
        help='Approved manual signing manifest with WACK already recorded')
    parser.add_argument('--repository')
    parser.add_argument('--source-commit')
    parser.add_argument('--run-id')
    parser.add_argument('--run-attempt')
    parser.add_argument('--signtool', type=Path, required=True)


def _inputs(args) -> dict:
    return {
        name: getattr(args, name) for name in (
            'unsigned_msix', 'signed_msix', 'roundtrip_evidence',
            'signing_evidence', 'framework_appx', 'policy_path', 'smoke_log',
            'framework_package_full_name', 'signing_manifest',
            'repository', 'source_commit',
            'run_id', 'run_attempt', 'signtool')
    }


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Record or verify final signed-MSIX installed smoke evidence')
    subparsers = parser.add_subparsers(dest='command', required=True)
    record = subparsers.add_parser('record')
    verify = subparsers.add_parser('verify')
    for action in (record, verify):
        _common_arguments(action)
    record.add_argument('--output', type=Path, required=True)
    record.add_argument('--powershell', type=Path)
    record.add_argument('--approved-public-commit')
    record.add_argument('--approved-manifest-sha256')
    verify.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args(argv)
    workflow = (args.repository, args.source_commit, args.run_id, args.run_attempt)
    if args.signing_manifest is None:
        if None in workflow:
            parser.error(
                'Workflow mode requires --repository, --source-commit, '
                '--run-id and --run-attempt.')
    elif any(field is not None for field in workflow):
        parser.error('--signing-manifest cannot be mixed with workflow identity.')
    if args.command == 'record':
        pins = (args.approved_public_commit, args.approved_manifest_sha256)
        if args.signing_manifest is not None:
            if None in pins:
                parser.error(
                    'Manual record requires the external approval pin via '
                    '--approved-public-commit and --approved-manifest-sha256.')
        elif any(pin is not None for pin in pins):
            parser.error('Workflow mode does not accept an external approval pin.')
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'record':
            value = record_live_evidence(
                args.output, powershell=args.powershell,
                approved_public_commit=args.approved_public_commit,
                approved_manifest_sha256=args.approved_manifest_sha256,
                **_inputs(args))
            path = args.output
        else:
            inputs = _inputs(args)
            smoke_log = inputs.pop('smoke_log')
            value = verify_evidence_from_record(
                args.evidence, smoke_log=smoke_log, **inputs)
            path = args.evidence
    except (SignedInstallSmokeError, installed.InstalledSmokeError,
            OSError, UnicodeError, json.JSONDecodeError) as exc:
        print(f'Final signed install smoke failed: {exc}', file=sys.stderr)
        return 1
    print(
        'Final signed-MSIX installed VCLibs smoke verified for '
        f'{value["package"]["signed_msix"]["sha256"]}: {path}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
