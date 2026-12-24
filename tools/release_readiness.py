#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Aggregate EasySort release evidence without modifying release inputs.

The checker deliberately cannot approve legal, patent, privacy, Store-account,
or signing decisions.  Those gates remain ``manual_required`` even when every
machine-verifiable artifact passes, so a locally edited JSON file can never
turn the current repository into a publishable release by itself.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Callable

try:
    from tools import build_msix
    from tools import ffmpeg_relink
    from tools import run_wack
    from tools import sign_msix
    from tools import signing_manifest as manifest_tool
    from tools import store_signed_install_smoke
    from tools import verify_store_profile
except ImportError:  # Direct execution as ``python tools/release_readiness.py``.
    import build_msix  # type: ignore[no-redef]
    import ffmpeg_relink  # type: ignore[no-redef]
    import run_wack  # type: ignore[no-redef]
    import sign_msix  # type: ignore[no-redef]
    import signing_manifest as manifest_tool  # type: ignore[no-redef]
    import store_signed_install_smoke  # type: ignore[no-redef]
    import verify_store_profile  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUNDLE = PROJECT_ROOT / 'dist' / 'EasySort'
DEFAULT_SOURCE_MANIFEST = PROJECT_ROOT / 'release' / 'third_party_sources.json'
DEFAULT_BINARY_POLICY = PROJECT_ROOT / 'release' / 'windows_binary_source_map.json'
DEFAULT_SIGNED_INSTALL_EVIDENCE = (
    PROJECT_ROOT / 'artifacts'
    / store_signed_install_smoke.EVIDENCE_NAME)
DEFAULT_SIGNED_INSTALL_LOG = (
    PROJECT_ROOT / 'artifacts' / 'signed-msix-installed-vclibs-smoke.log')
DEFAULT_VCLIBS_FRAMEWORK = (
    PROJECT_ROOT / 'artifacts'
    / 'Microsoft.VCLibs.x64.14.00.Desktop.appx')

# Include the originals of every commit-bound copy, even before a build
# exists for verify_repository_release_binding() to inspect.
REPOSITORY_DOCUMENTS = (
    *(Path(source) for source in build_msix.REPOSITORY_BOUND_FILES.values()),
    Path('docs/HEVC_PATENT_REVIEW.md'),
    Path('docs/FFMPEG_RELINKING.md'),
    Path('docs/STORE_CODEC_PROFILE.md'),
    Path('docs/LOCAL_ONLY_NETWORK_AUDIT.md'),
    Path('docs/SPDX_SBOM.md'),
    Path('docs/NUMPY_WINDOWS_TOOLCHAIN.md'),
    Path('packaging/msix/README.md'),
    Path('packaging/msix/VALIDATION.md'),
)

# The automated gates required for a complete schema 1 report. The manifest
# validator consumes this list, and a test checks it against evaluate().
AUTOMATED_GATE_IDS = (
    'required_documents',
    'third_party_compliance_bundle',
    'build_info',
    'local_only_first_party_network',
    'third_party_sources',
    'windows_binary_inventory',
    'spdx_sbom',
    'store_codec_profile',
    'ffmpeg_relink_windows_smoke',
    'msix_strict_roundtrip',
    'signed_msix_wack',
    'signed_msix_installed_vclibs_smoke',
)

MANUAL_GATES = (
    (
        'public_source_and_policy_urls',
        'Publish the exact source, third-party source materials, Store EULA, '
        'and privacy policy at stable unauthenticated HTTPS URLs and verify '
        'them from outside the publisher account.',
    ),
    (
        'partner_center_identity_and_listing',
        'Reserve the product in Partner Center and review the assigned '
        'identity, publisher, markets, custom license terms, listing text, '
        'support route, final assets, and pricing.',
    ),
    (
        'private_privacy_contact',
        'Provide and test a private contact method for privacy and support '
        'requests instead of asking users to publish personal data in Issues.',
    ),
    (
        'clean_machine_runtime_network_review',
        'Exercise the exact self-signed test copy derived from the Store '
        'submission MSIX on a clean supported Windows '
        'machine, retain runtime network-observation evidence, and confirm '
        'Ollama and the selected model are separately configured for '
        'local-only operation.',
    ),
    (
        'protected_signing_and_submission',
        'Use the protected self-signed test certificate in a Windows release '
        'job, verify that the signing and WACK evidence derives from the exact '
        'strict roundtrip-verified unsigned MSIX, and submit that unsigned '
        'MSIX through Partner Center. Do not submit the self-signed test copy.',
    ),
    (
        'legal_patent_and_commercial_review',
        'Obtain qualified review of GPL/LGPL compliance, HEVC and other codec '
        'patents, privacy, consumer law, tax, export, trademark, Store terms, '
        'and every intended distribution country. That review must explicitly '
        'cover redistribution of the complete, exact PDFium CIPD/GCS '
        'build-only tool archives retained with the release, the '
        'adequacy of their corresponding-source or source-offer path, and all '
        'required licenses and notices. Automated hash, rebuild, inventory, '
        'and SBOM checks establish technical traceability only; they do not '
        'approve those legal conclusions.',
    ),
)


class ReadinessError(RuntimeError):
    """A machine-verifiable release input is missing, stale, or invalid."""


class MissingDocumentsError(ReadinessError):
    """Group missing or unsafe files by where the release gets them."""

    def __init__(self, missing: dict[str, list[str]]):
        self.missing = missing
        details = '; '.join(
            f'{group}=' + ', '.join(paths) for group, paths in missing.items())
        super().__init__('Required release documents are missing or unsafe: '
                         + details)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _require_regular(path: Path, label: str) -> Path:
    if (not path.is_file() or path.is_symlink()
            or build_msix.is_link_or_junction(path)):
        raise ReadinessError(f'{label} is missing or unsafe: {path}')
    return path


def _read_json(path: Path, label: str) -> dict:
    _require_regular(path, label)
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReadinessError(f'{label} is invalid JSON: {path}') from exc
    if not isinstance(value, dict):
        raise ReadinessError(f'{label} must contain a JSON object.')
    return value


def _passed(gate_id: str, message: str, **evidence: object) -> dict:
    gate = {
        'id': gate_id,
        'kind': 'automated',
        'status': 'passed',
        'message': message,
    }
    if evidence:
        gate['evidence'] = evidence
    return gate


def _blocked(gate_id: str, message: str) -> dict:
    return {
        'id': gate_id,
        'kind': 'automated',
        'status': 'blocked',
        'message': message,
    }


def _run_gate(
        gate_id: str, check: Callable[[], tuple[str, dict[str, object]]]) -> dict:
    try:
        message, evidence = check()
    except MissingDocumentsError as exc:
        return {**_blocked(gate_id, str(exc)), 'missing': exc.missing}
    except Exception as exc:  # Report every independent blocker in one run.
        return _blocked(gate_id, str(exc))
    return _passed(gate_id, message, **evidence)


def _require_documents(
        bundle: Path, paths: tuple[Path, ...], *,
        project_root: Path | None = None) -> None:
    missing: dict[str, list[str]] = {}
    if project_root is not None:
        for path in REPOSITORY_DOCUMENTS:
            source = project_root / path
            if not source.is_file() or build_msix.is_link_or_junction(source):
                missing.setdefault('repository', []).append(path.as_posix())
    for path in paths:
        packaged = bundle / path
        if not packaged.is_file() or build_msix.is_link_or_junction(packaged):
            group = ('bundle_copies' if path in build_msix.REPOSITORY_BOUND_FILES
                     else 'bundle_generated')
            missing.setdefault(group, []).append(path.as_posix())
    if missing:
        raise MissingDocumentsError(missing)


def check_documents(project_root: Path, bundle: Path) -> tuple[str, dict[str, object]]:
    required_bundle = build_msix.REQUIRED_COMPLIANCE_PATHS
    _require_documents(bundle, required_bundle, project_root=project_root)
    return (
        'All required repository and packaged compliance documents exist.',
        {
            'repository_document_count': len(REPOSITORY_DOCUMENTS),
            'bundle_document_count': len(required_bundle),
        },
    )


def check_compliance(bundle: Path) -> tuple[str, dict[str, object]]:
    _require_documents(bundle, (
        build_msix.THIRD_PARTY_NOTICE, build_msix.THIRD_PARTY_LICENSE_MANIFEST))
    value = build_msix.verify_compliance_evidence(bundle)
    manifest_path = bundle / build_msix.THIRD_PARTY_LICENSE_MANIFEST
    notice_path = bundle / build_msix.THIRD_PARTY_NOTICE
    distributions = value.get('python_distributions', [])
    runtimes = value.get('runtimes', [])
    native = value.get('native_components', [])
    if not all(isinstance(items, list) for items in (
            distributions, runtimes, native)):
        raise ReadinessError(
            'Verified compliance manifest has invalid inventories.')
    return (
        'The third-party notice and exact license tree reproduce from the '
        'Store lock and reviewed runtime manifest.',
        {
            'manifest_sha256': sha256_file(manifest_path),
            'notice_sha256': sha256_file(notice_path),
            'python_distribution_count': len(distributions),
            'runtime_count': len(runtimes),
            'native_component_count': len(native),
        },
    )


def check_build_info(
        bundle: Path, project_root: Path = PROJECT_ROOT) \
        -> tuple[str, dict[str, object]]:
    build_msix.verify_build_info(bundle)
    binding = build_msix.verify_repository_release_binding(
        bundle, project_root)
    path = bundle / 'BUILD-INFO.txt'
    return (
        'BUILD-INFO records successful automated content verification while '
        'keeping public submission authorization external, and its source '
        'ZIP, policy documents, Store lock, and wheel manifest match '
        'Source-Commit.',
        {
            'path': path.name,
            'sha256': sha256_file(path),
            **binding,
        },
    )


def check_local_network(bundle: Path) -> tuple[str, dict[str, object]]:
    value = build_msix.verify_local_network_evidence(bundle)
    path = bundle / build_msix.LOCAL_NETWORK_AUDIT
    return (
        'The first-party runtime source uses only the fixed loopback Ollama '
        'endpoint, the reviewed dependency-name screen passed, and the '
        'evidence reproduces from the packaged source archive.',
        {
            'audit_sha256': sha256_file(path),
            'audited_file_count': len(value.get('audited_files', [])),
            'network_observation_count': len(
                value.get('network_observations', [])),
            'allowed_endpoint': value.get('allowed_endpoint', {}).get('url'),
        },
    )


def check_sources(
        bundle: Path, trusted_manifest: Path) -> tuple[str, dict[str, object]]:
    _require_documents(bundle, (build_msix.THIRD_PARTY_SOURCE_MANIFEST,))
    build_msix.verify_third_party_sources(bundle, trusted_manifest)
    generated = bundle / build_msix.THIRD_PARTY_SOURCE_MANIFEST
    value = _read_json(generated, 'Generated third-party source manifest')
    supplemental = value.get('supplemental_source_sets', [])
    evidence: dict[str, object] = {
        'manifest_sha256': sha256_file(generated),
        'source_count': len(value.get('sources', [])),
        'git_source_count': len(value.get('git_sources', [])),
        'supplemental_source_set_count': len(supplemental),
    }
    if any(
            isinstance(item, dict)
            and item.get('id') == 'pydantic-core-2.50.4-cargo-vendor'
            for item in supplemental):
        cargo_manifest = (
            bundle / build_msix.PYDANTIC_CARGO_ROOT / 'manifest.json')
        evidence['pydantic_cargo_manifest_sha256'] = sha256_file(
            _require_regular(cargo_manifest, 'Pydantic Cargo source manifest'))
    if any(
            isinstance(item, dict)
            and item.get('id')
            == 'pdfium-159.0.8149.0-windows-toolchained-deps'
            for item in supplemental):
        pdfium_manifest = (
            bundle / build_msix.PDFIUM_ROOT / 'manifest.json')
        pdfium_materials = (
            bundle / build_msix.PDFIUM_ROOT
            / build_msix.prepare_pdfium_material_bundle.MATERIAL_VERIFICATION)
        evidence['pdfium_deps_manifest_sha256'] = sha256_file(
            _require_regular(pdfium_manifest, 'PDFium dependency manifest'))
        evidence['pdfium_material_verification_sha256'] = sha256_file(
            _require_regular(
                pdfium_materials, 'PDFium material verification'))
    return (
        'Every trusted third-party source archive, license material, and '
        'supplemental source set and release blocker passed independent '
        'verification.',
        evidence,
    )


def check_binaries(
        bundle: Path, trusted_policy: Path) -> tuple[str, dict[str, object]]:
    build_msix.verify_binary_inventory(bundle, trusted_policy)
    path = bundle / 'WINDOWS-BINARY-INVENTORY.json'
    value = _read_json(path, 'Windows binary inventory')
    return (
        'Every packaged PE binary still matches the complete trusted inventory.',
        {
            'inventory_sha256': sha256_file(path),
            'binary_count': value.get('binary_count'),
        },
    )


def check_spdx_sbom(
        bundle: Path, project_root: Path,
        trusted_manifest: Path) -> tuple[str, dict[str, object]]:
    _require_documents(bundle, (build_msix.SPDX_SBOM,))
    package_count = build_msix.verify_spdx_sbom(
        bundle, trusted_manifest, project_root)
    path = bundle / build_msix.SPDX_SBOM
    value = _read_json(path, 'Packaged SPDX SBOM')
    files = value.get('files')
    if not isinstance(files, list):
        raise ReadinessError('Packaged SPDX SBOM has no file inventory.')
    return (
        'The deterministic SPDX 2.3 document reproduces from the Store lock, '
        'corresponding sources, Git commit, and complete PE inventory.',
        {
            'sbom_sha256': sha256_file(path),
            'package_count': package_count,
            'binary_file_count': len(files),
            'document_namespace': value.get('documentNamespace'),
        },
    )


def check_store_profile(
        bundle: Path, store_lock: Path,
        standard_lock: Path) -> tuple[str, dict[str, object]]:
    packages = verify_store_profile.verify_store_lock(store_lock, standard_lock)
    files = verify_store_profile.verify_bundle(bundle, store_lock)
    return (
        'The Store lock is the reviewed reduced dependency set and the bundle '
        'contains no named pillow-heif/libheif/libde265/x265 component.',
        {
            'package_count': packages,
            'bundle_file_count': files,
            'store_lock_sha256': sha256_file(store_lock),
        },
    )


def check_ffmpeg(bundle: Path) -> tuple[str, dict[str, object]]:
    source_bundle = bundle / 'Third-Party Sources'
    value = ffmpeg_relink.verify_main_attachment(source_bundle)
    attachment_manifest = (
        source_bundle / ffmpeg_relink.ATTACHMENT_DIR_NAME
        / ffmpeg_relink.ATTACHMENT_MANIFEST_NAME)
    return (
        'The packaged corresponding-source bundle retains and independently '
        'verifies the fixed FFmpeg rebuild and Windows replacement smoke test.',
        {
            'attachment_manifest_sha256': sha256_file(attachment_manifest),
            'rebuilt_dll_sha256': value.get('rebuilt_binary_sha256'),
            'status': value.get('status'),
        },
    )


def check_roundtrip(
        evidence_path: Path, project_root: Path = PROJECT_ROOT,
        trusted_source_manifest: Path = DEFAULT_SOURCE_MANIFEST,
        ) -> tuple[str, dict[str, object]]:
    evidence = _read_json(evidence_path, 'MSIX roundtrip evidence')
    if (evidence.get('schema_version') != 1
            or evidence.get('unsigned') is not True
            or evidence.get('strict_release_gates') is not True):
        raise ReadinessError(
            'MSIX roundtrip evidence did not run the strict release gates.')
    name = evidence.get('msix')
    digest = evidence.get('msix_sha256')
    size = evidence.get('msix_size')
    if (not isinstance(name, str) or Path(name).name != name
            or not isinstance(digest, str) or len(digest) != 64):
        raise ReadinessError('MSIX roundtrip evidence has invalid package data.')
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise ReadinessError('MSIX roundtrip evidence has no package size.')
    package = _require_regular(
        evidence_path.parent / name, 'Roundtripped unsigned MSIX')
    if (package.stat().st_size != size
            or sha256_file(package) != digest.casefold()):
        raise ReadinessError(
            'Roundtripped unsigned MSIX does not match its evidence hash.')
    try:
        release_input = sign_msix.verify_strict_unsigned_package(
            package, evidence_path,
            trusted_project_root=project_root,
            trusted_source_manifest=trusted_source_manifest)
    except sign_msix.SigningError as exc:
        raise ReadinessError(
            f'Unsigned MSIX failed independent strict verification: {exc}') from exc
    return (
        'The unsigned MSIX matches strict roundtrip evidence and independently '
        'passes the complete release-content gate.',
        {
            'msix': name,
            'msix_sha256': digest.casefold(),
            'msix_size': size,
            'evidence_sha256': sha256_file(evidence_path),
            'identity': release_input['identity'],
            'manifest_sha256': release_input['manifest_sha256'],
            'build_info_sha256': release_input['build_info_sha256'],
        },
    )


def check_signed_wack(
        roundtrip_evidence: Path, signing_evidence: Path,
        signed_msix: Path, wack_report: Path,
        wack_evidence: Path, *, project_root: Path = PROJECT_ROOT,
        trusted_source_manifest: Path = DEFAULT_SOURCE_MANIFEST,
        signtool_path: Path | None = None,
        appcert_path: Path | None = None,
        signing_manifest: Path | None = None) -> tuple[str, dict[str, object]]:
    _roundtrip_message, roundtrip = check_roundtrip(
        roundtrip_evidence, project_root, trusted_source_manifest)
    signing = _read_json(signing_evidence, 'MSIX signing evidence')
    if (signing.get('schema_version')
            != sign_msix.SIGNING_EVIDENCE_SCHEMA_VERSION
            or signing.get('status') != 'signed-and-signtool-verified'):
        raise ReadinessError('MSIX signing evidence is incomplete or invalid.')
    try:
        certificate_thumbprint = sign_msix.validate_thumbprint(
            str(signing.get('certificate_thumbprint', '')))
        sign_msix.validate_timestamp_url(signing.get('timestamp_url'))
    except sign_msix.SigningError as exc:
        raise ReadinessError(
            f'MSIX signing certificate evidence is invalid: {exc}') from exc
    unsigned_record = signing.get('unsigned_package')
    signed_record = signing.get('signed_package')
    if not isinstance(unsigned_record, dict) or not isinstance(signed_record, dict):
        raise ReadinessError('MSIX signing evidence lacks package records.')
    if (unsigned_record.get('name') != roundtrip['msix']
            or unsigned_record.get('sha256') != roundtrip['msix_sha256']
            or unsigned_record.get('size') != roundtrip['msix_size']):
        raise ReadinessError(
            'The signed package did not originate from the roundtripped '
            'unsigned MSIX.')
    strict_record = signing.get('strict_roundtrip_evidence')
    release_identity = signing.get('release_identity')
    release_content = signing.get('release_content')
    if (not isinstance(strict_record, dict)
            or strict_record.get('name') != roundtrip_evidence.name
            or strict_record.get('sha256') != sha256_file(roundtrip_evidence)
            or strict_record.get('size') != roundtrip_evidence.stat().st_size
            or release_identity != roundtrip.get('identity')
            or not isinstance(release_content, dict)
            or release_content.get('manifest_sha256')
            != roundtrip.get('manifest_sha256')
            or release_content.get('build_info_sha256')
            != roundtrip.get('build_info_sha256')):
        raise ReadinessError(
            'Signing evidence is not bound to the strict release contents.')

    package = _require_regular(signed_msix, 'Signed MSIX')
    if package.suffix.casefold() not in ('.msix', '.msixbundle'):
        raise ReadinessError('Signed Store package has an invalid extension.')
    signed_digest = sha256_file(package)
    if (signed_record.get('name') != package.name
            or signed_record.get('sha256') != signed_digest
            or signed_record.get('size') != package.stat().st_size):
        raise ReadinessError(
            'Signed MSIX does not match the signing evidence.')
    try:
        with zipfile.ZipFile(package) as archive:
            names = [name.casefold() for name in archive.namelist()]
    except (OSError, zipfile.BadZipFile) as exc:
        raise ReadinessError('Signed MSIX is not a readable package.') from exc
    if names.count('appxsignature.p7x') != 1:
        raise ReadinessError(
            'Signed MSIX must contain exactly one AppxSignature.p7x.')
    unsigned_package = _require_regular(
        roundtrip_evidence.parent / str(roundtrip['msix']),
        'Roundtripped unsigned MSIX')
    try:
        derivation = sign_msix.verify_signed_derivation(
            unsigned_package, package)
        signtool = sign_msix.find_signtool(signtool_path)
        sign_msix.verify_package_signature(package, signtool)
    except sign_msix.SigningError as exc:
        raise ReadinessError(
            f'Live signed-package verification failed: {exc}') from exc
    if signing.get('signed_derivation') != derivation:
        raise ReadinessError(
            'Signing evidence derivation does not match the package contents.')

    if signing_manifest is None:
        wack_details = _check_live_wack(
            package, signed_digest, wack_report, wack_evidence, appcert_path)
        message = (
            'The roundtripped unsigned package, signing output, Appx signature, '
            'live SignTool verification, archived WACK evidence, and a fresh WACK '
            'PASS form one package- and hash-bound chain.')
    else:
        try:
            manifest = manifest_tool.load_manifest(
                signing_manifest, require_approval=True)
            manifest_tool.verify_wack(
                manifest, signed_msix=package, wack_report=wack_report,
                wack_evidence=wack_evidence)
        except manifest_tool.SigningManifestError as exc:
            raise ReadinessError(
                f'Returned WACK evidence verification failed: {exc}') from exc
        if (manifest['unsigned_msix'] != unsigned_record
                or manifest['signed_msix'] != signed_record):
            raise ReadinessError(
                'Signing manifest packages differ from the verified MSIX chain.')
        wack_details = {
            'execution_id': manifest['execution']['execution_id'],
            'approved_manifest_sha256':
                manifest['approval']['approved_manifest_sha256'],
        }
        message = (
            'The returned WACK PASS matches the approved manual execution, '
            'strict unsigned MSIX and live SignTool-verified test copy.')
    return message, {
        'signed_msix_sha256': signed_digest,
        'certificate_thumbprint': certificate_thumbprint,
        'signing_evidence_sha256': sha256_file(signing_evidence),
        'wack_report_sha256': sha256_file(wack_report),
        'wack_evidence_sha256': sha256_file(wack_evidence),
        'signtool': str(signtool),
        **wack_details,
    }


def _check_live_wack(
        package: Path, signed_digest: str, wack_report: Path,
        wack_evidence: Path, appcert_path: Path | None) -> dict[str, object]:
    """Check the archived evidence and require a fresh local WACK run."""
    report = _require_regular(wack_report, 'WACK XML report')
    if not run_wack.report_passed(wack_report):
        raise ReadinessError('Windows App Certification Kit did not report PASS.')
    wack = _read_json(wack_evidence, 'WACK evidence')
    if (wack.get('schema_version') != 1
            or wack.get('status') != 'wack-passed'):
        raise ReadinessError('WACK evidence is incomplete or invalid.')
    wack_package = wack.get('package')
    wack_report_record = wack.get('report')
    if not isinstance(wack_package, dict) or not isinstance(wack_report_record, dict):
        raise ReadinessError('WACK evidence lacks package or report records.')
    if (wack_package.get('name') != package.name
            or wack_package.get('sha256') != signed_digest
            or wack_package.get('size') != package.stat().st_size):
        raise ReadinessError(
            'WACK evidence was generated for a different signed package.')
    if (wack_report_record.get('name') != report.name
            or wack_report_record.get('sha256') != sha256_file(report)
            or wack_report_record.get('size') != report.stat().st_size):
        raise ReadinessError(
            'WACK XML report does not match its package-bound evidence.')
    try:
        appcert = run_wack.find_appcert(appcert_path)
        with tempfile.TemporaryDirectory(
                prefix='easysort-live-wack-') as temporary:
            live_report = Path(temporary) / 'wack-live-report.xml'
            run_wack.run_wack(package, live_report, appcert)
            live_wack_hash = sha256_file(live_report)
    except run_wack.WackError as exc:
        raise ReadinessError(
            f'Live Windows App Certification Kit verification failed: {exc}') \
            from exc
    return {
        'live_wack_report_sha256': live_wack_hash,
        'appcert': str(appcert),
    }


def check_signed_install_smoke(
        evidence_path: Path, smoke_log: Path, framework_appx: Path,
        roundtrip_evidence: Path, signing_evidence: Path,
        signed_msix: Path, *, project_root: Path = PROJECT_ROOT,
        trusted_source_manifest: Path = DEFAULT_SOURCE_MANIFEST,
        signtool_path: Path | None = None,
        signing_manifest: Path | None = None) -> tuple[str, dict[str, object]]:
    """Verify installed evidence for the exact self-signed test copy."""
    roundtrip = _read_json(roundtrip_evidence, 'MSIX roundtrip evidence')
    unsigned_name = roundtrip.get('msix')
    if (not isinstance(unsigned_name, str)
            or Path(unsigned_name).name != unsigned_name):
        raise ReadinessError(
            'MSIX roundtrip evidence has no safe unsigned package name.')
    unsigned_msix = _require_regular(
        roundtrip_evidence.parent / unsigned_name,
        'Roundtripped unsigned MSIX')
    retained = _read_json(
        evidence_path, 'Self-signed test-copy installed-package smoke evidence')
    retained_framework = retained.get('framework')
    retained_runtime = (
        retained_framework.get('resolved_runtime')
        if isinstance(retained_framework, dict) else None)
    framework_package_full_name = (
        retained_runtime.get('package_full_name')
        if isinstance(retained_runtime, dict) else None)
    if not isinstance(framework_package_full_name, str):
        raise ReadinessError(
            'Self-signed test-copy smoke has no resolved runtime.')
    try:
        value = store_signed_install_smoke.verify_evidence_from_record(
            evidence_path,
            unsigned_msix=unsigned_msix,
            signed_msix=signed_msix,
            roundtrip_evidence=roundtrip_evidence,
            signing_evidence=signing_evidence,
            framework_appx=framework_appx,
            framework_package_full_name=framework_package_full_name,
            smoke_log=smoke_log,
            signtool=signtool_path,
            signing_manifest=signing_manifest,
            project_root=project_root,
            trusted_source_manifest=trusted_source_manifest)
        if signing_manifest is not None:
            manifest = manifest_tool.load_manifest(
                signing_manifest, require_approval=True)
            if 'installed_smoke' in manifest:
                manifest_tool.verify_smoke(manifest, evidence_path)
    except (
            manifest_tool.SigningManifestError,
            store_signed_install_smoke.SignedInstallSmokeError,
            store_signed_install_smoke.installed.InstalledSmokeError) as exc:
        raise ReadinessError(
            f'Self-signed test-copy smoke is invalid: {exc}') from exc
    return (
        'The exact self-signed test MSIX was installed with a Microsoft Store-'
        'signed compatible VCLibs runtime and its packaged worker passed the '
        'strict NumPy matrix/FFT '
        'and framework-load smoke before cleanup.',
        {
            'evidence_sha256': sha256_file(evidence_path),
            'smoke_log_sha256': sha256_file(smoke_log),
            'signed_msix_sha256': value['package']['signed_msix']['sha256'],
            'framework_appx_sha256':
                value['framework']['reference']['appx']['sha256'],
            'framework_package_full_name':
                value['framework']['resolved_runtime']['package_full_name'],
        },
    )


def evaluate(args) -> dict:
    bundle = args.bundle.resolve()
    project_root = args.project_root.resolve()
    signing_manifest = getattr(args, 'signing_manifest', None)
    automated = [
        _run_gate(
            'required_documents',
            lambda: check_documents(project_root, bundle)),
        _run_gate(
            'third_party_compliance_bundle',
            lambda: check_compliance(bundle)),
        _run_gate(
            'build_info', lambda: check_build_info(bundle, project_root)),
        _run_gate(
            'local_only_first_party_network',
            lambda: check_local_network(bundle)),
        _run_gate(
            'third_party_sources',
            lambda: check_sources(bundle, args.trusted_source_manifest.resolve())),
        _run_gate(
            'windows_binary_inventory',
            lambda: check_binaries(bundle, args.binary_policy.resolve())),
        _run_gate(
            'spdx_sbom',
            lambda: check_spdx_sbom(
                bundle, project_root,
                args.trusted_source_manifest.resolve())),
        _run_gate(
            'store_codec_profile',
            lambda: check_store_profile(
                bundle, args.store_lock.resolve(),
                args.standard_lock.resolve())),
        _run_gate(
            'ffmpeg_relink_windows_smoke',
            lambda: check_ffmpeg(bundle)),
        _run_gate(
            'msix_strict_roundtrip',
            lambda: check_roundtrip(
                args.msix_roundtrip.resolve(), project_root,
                args.trusted_source_manifest.resolve())),
        _run_gate(
            'signed_msix_wack',
            lambda: check_signed_wack(
                args.msix_roundtrip.resolve(),
                args.signing_evidence.resolve(),
                args.signed_msix.resolve(), args.wack_report.resolve(),
                args.wack_evidence.resolve(),
                signing_manifest=signing_manifest,
                project_root=project_root,
                trusted_source_manifest=args.trusted_source_manifest.resolve(),
                signtool_path=(
                    args.signtool.resolve() if args.signtool else None),
                appcert_path=(
                    args.appcert.resolve() if args.appcert else None))),
        _run_gate(
            'signed_msix_installed_vclibs_smoke',
            lambda: check_signed_install_smoke(
                args.signed_install_smoke_evidence.resolve(),
                args.signed_install_smoke_log.resolve(),
                args.vclibs_framework_appx.resolve(),
                args.msix_roundtrip.resolve(),
                args.signing_evidence.resolve(),
                args.signed_msix.resolve(),
                signing_manifest=signing_manifest,
                project_root=project_root,
                trusted_source_manifest=
                    args.trusted_source_manifest.resolve(),
                signtool_path=(
                    args.signtool.resolve() if args.signtool else None))),
    ]
    manual = [
        {
            'id': gate_id,
            'kind': 'manual',
            'status': 'manual_required',
            'message': message,
        }
        for gate_id, message in MANUAL_GATES
    ]
    automated_ready = all(
        gate['status'] == 'passed' for gate in automated)
    # Deliberately no CLI switch can turn a human/legal decision into a pass.
    manual_ready = False
    return {
        'schema_version': 1,
        'application': 'EasySort',
        'ready_for_public_store_release': automated_ready and manual_ready,
        'automated_ready': automated_ready,
        'manual_approval_required': True,
        'summary': {
            'automated_passed': sum(
                gate['status'] == 'passed' for gate in automated),
            'automated_blocked': sum(
                gate['status'] == 'blocked' for gate in automated),
            'manual_required': len(manual),
        },
        'gates': [*automated, *manual],
    }


def render_text(report: dict) -> str:
    state = (
        'READY' if report['ready_for_public_store_release'] else 'NOT READY')
    lines = [
        f'EasySort public Store release: {state}',
        (
            f'Automated: {report["summary"]["automated_passed"]} passed, '
            f'{report["summary"]["automated_blocked"]} blocked; '
            f'manual: {report["summary"]["manual_required"]} required.'),
    ]
    for gate in report['gates']:
        marker = {
            'passed': 'PASS',
            'blocked': 'BLOCKED',
            'manual_required': 'MANUAL',
        }[gate['status']]
        lines.append(f'[{marker}] {gate["id"]}: {gate["message"]}')
    return '\n'.join(lines) + '\n'


def _atomic_json(path: Path, report: dict) -> None:
    path = path.absolute()
    if path.exists() and (not path.is_file() or path.is_symlink()):
        raise ReadinessError(f'Report output is unsafe: {path}')
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2,
                      sort_keys=True)
            stream.write('\n')
        os.replace(temporary_name, path)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Aggregate EasySort public Store release readiness evidence')
    parser.add_argument('--project-root', type=Path, default=PROJECT_ROOT)
    parser.add_argument('--bundle', type=Path, default=DEFAULT_BUNDLE)
    parser.add_argument(
        '--trusted-source-manifest', type=Path,
        default=DEFAULT_SOURCE_MANIFEST)
    parser.add_argument(
        '--binary-policy', type=Path, default=DEFAULT_BINARY_POLICY)
    parser.add_argument(
        '--store-lock', type=Path,
        default=PROJECT_ROOT / 'requirements-windows-store.lock')
    parser.add_argument(
        '--standard-lock', type=Path,
        default=PROJECT_ROOT / 'requirements-windows.lock')
    parser.add_argument(
        '--msix-roundtrip', type=Path,
        default=(PROJECT_ROOT / 'artifacts'
                 / 'EasySort-unsigned.msix.roundtrip.json'))
    parser.add_argument(
        '--signed-msix', type=Path,
        default=PROJECT_ROOT / 'artifacts' / 'EasySort-signed.msix')
    parser.add_argument(
        '--signing-evidence', type=Path,
        default=(PROJECT_ROOT / 'artifacts'
                 / 'EasySort-signed.msix.signing.json'))
    parser.add_argument(
        '--signing-manifest', type=Path,
        help=('Use the approved manual execution manifest for installed '
              'smoke and returned Windows 11 WACK evidence. SignTool '
              'verification still runs locally.'))
    parser.add_argument(
        '--wack-report', type=Path,
        default=PROJECT_ROOT / 'artifacts' / 'wack-report.xml')
    parser.add_argument(
        '--wack-evidence', type=Path,
        default=(PROJECT_ROOT / 'artifacts'
                 / 'wack-report.xml.evidence.json'))
    parser.add_argument(
        '--signed-install-smoke-evidence', type=Path,
        default=DEFAULT_SIGNED_INSTALL_EVIDENCE)
    parser.add_argument(
        '--signed-install-smoke-log', type=Path,
        default=DEFAULT_SIGNED_INSTALL_LOG)
    parser.add_argument(
        '--vclibs-framework-appx', type=Path,
        default=DEFAULT_VCLIBS_FRAMEWORK)
    parser.add_argument(
        '--signtool', type=Path,
        help='Explicit trusted Windows SDK SignTool.exe path')
    parser.add_argument(
        '--appcert', type=Path,
        help='Explicit trusted Windows App Certification Kit appcert.exe path')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--json', action='store_true')
    exit_mode = parser.add_mutually_exclusive_group()
    exit_mode.add_argument(
        '--report-only', action='store_true',
        help='Return success after reporting; never use in an official gate')
    exit_mode.add_argument(
        '--require-automated', action='store_true',
        help=(
            'Return success only when every automated gate passes. Manual '
            'gates remain manual_required and public-release readiness '
            'remains false; use only after an external protected approval '
            'boundary.'))
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = evaluate(args)
    if args.output is not None:
        try:
            _atomic_json(args.output, report)
        except ReadinessError as exc:
            print(f'Release readiness failed: {exc}', file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_text(report), end='')
    if args.report_only:
        return 0
    if args.require_automated:
        return 0 if report['automated_ready'] else 1
    return 0 if report['ready_for_public_store_release'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
