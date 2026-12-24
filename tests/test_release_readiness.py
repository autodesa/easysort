# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import tempfile
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tools import release_readiness
from tools import signing_manifest


def build_args(root: Path) -> SimpleNamespace:
    return SimpleNamespace(
        project_root=root,
        bundle=root / 'bundle',
        trusted_source_manifest=root / 'trusted-sources.json',
        binary_policy=root / 'binary-policy.json',
        store_lock=root / 'store.lock',
        standard_lock=root / 'standard.lock',
        msix_roundtrip=root / 'unsigned.msix.roundtrip.json',
        signed_msix=root / 'signed.msix',
        signing_evidence=root / 'signed.msix.signing.json',
        wack_report=root / 'wack.xml',
        wack_evidence=root / 'wack.xml.evidence.json',
        signed_install_smoke_evidence=root / 'signed-install.json',
        signed_install_smoke_log=root / 'signed-install.log',
        vclibs_framework_appx=root / 'vclibs.appx',
        signtool=None,
        appcert=None,
    )


class AggregateTests(unittest.TestCase):
    def test_pdfium_legal_gate_does_not_embed_a_stale_bundle_size(self):
        gates = dict(
            (identifier, message)
            for identifier, message in release_readiness.MANUAL_GATES)
        message = gates['legal_patent_and_commercial_review']
        self.assertIn(
            'complete, exact PDFium CIPD/GCS build-only tool archives',
            message)
        self.assertNotRegex(message, r'\b\d+\s*(?:MB|MiB)\b')

    def test_automated_success_cannot_self_approve_manual_gates(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = build_args(Path(temporary))
            success = ('verified', {'sha256': 'a' * 64})
            with (
                    mock.patch.object(
                        release_readiness, 'check_documents',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_compliance',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_build_info',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_local_network',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_sources',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_binaries',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_spdx_sbom',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_store_profile',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_ffmpeg',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_roundtrip',
                        return_value=success),
                    mock.patch.object(
                        release_readiness, 'check_signed_wack',
                        return_value=success) as wack,
                    mock.patch.object(
                        release_readiness, 'check_signed_install_smoke',
                        return_value=success) as smoke):
                report = release_readiness.evaluate(args)
                self.assertIsNone(wack.call_args.kwargs['signing_manifest'])
                self.assertIsNone(smoke.call_args.kwargs['signing_manifest'])
                manifest = args.project_root / 'SIGNING-MANIFEST.json'
                split = release_readiness.parse_args([
                    '--signing-manifest', str(manifest), '--require-automated'])
                self.assertEqual(release_readiness.evaluate(split), report)
                for check in (wack, smoke):
                    self.assertEqual(
                        check.call_args.kwargs['signing_manifest'], manifest)

            self.assertTrue(report['automated_ready'])
            self.assertFalse(report['ready_for_public_store_release'])
            self.assertTrue(report['manual_approval_required'])
            self.assertEqual(report['summary']['automated_blocked'], 0)
            self.assertEqual(
                report['summary']['manual_required'],
                len(release_readiness.MANUAL_GATES))
            self.assertTrue(all(
                gate['status'] == 'manual_required'
                for gate in report['gates'] if gate['kind'] == 'manual'))

    def test_independent_failures_are_reported_together(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = release_readiness.evaluate(build_args(Path(temporary)))
        self.assertFalse(report['automated_ready'])
        self.assertFalse(report['ready_for_public_store_release'])
        self.assertGreater(report['summary']['automated_blocked'], 1)
        identifiers = {gate['id'] for gate in report['gates']}
        self.assertIn('third_party_sources', identifiers)
        self.assertIn('signed_msix_wack', identifiers)

    def test_checkout_without_build_reports_only_missing_bundle_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = build_args(Path(temporary))
            args.project_root = release_readiness.PROJECT_ROOT
            args.trusted_source_manifest = release_readiness.DEFAULT_SOURCE_MANIFEST
            report = release_readiness.evaluate(args)
        gates = {gate['id']: gate for gate in report['gates']}
        documents = gates['required_documents']
        self.assertEqual(documents['status'], 'blocked')
        self.assertNotIn('repository', documents['missing'])
        copies = documents['missing']['bundle_copies']
        generated = documents['missing']['bundle_generated']
        self.assertIn('Third-Party Sources/README.md', copies)
        self.assertIn('WINDOWS-PYTHON-RUNTIME-MANIFEST.json', copies)
        self.assertCountEqual(
            copies + generated,
            [path.as_posix() for path in
             release_readiness.build_msix.REQUIRED_COMPLIANCE_PATHS])
        for gate_id, paths in (
                ('third_party_compliance_bundle', [
                    'THIRD_PARTY_NOTICES.md',
                    'Third-Party Licenses/manifest.json']),
                ('third_party_sources', ['Third-Party Sources/manifest.json']),
                ('spdx_sbom', ['EASYSORT-SPDX-SBOM.spdx.json'])):
            with self.subTest(gate=gate_id):
                self.assertEqual(gates[gate_id]['status'], 'blocked')
                self.assertEqual(
                    gates[gate_id]['missing'], {'bundle_generated': paths})
                self.assertTrue(set(paths).issubset(generated))

    def test_missing_original_is_detected_even_with_packaged_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = build_args(Path(temporary))
            copy = args.bundle / 'Third-Party Sources' / 'README.md'
            copy.parent.mkdir(parents=True)
            copy.touch()
            report = release_readiness.evaluate(args)
        documents = next(gate for gate in report['gates']
                         if gate['id'] == 'required_documents')
        self.assertIn('release/README.md', documents['missing']['repository'])
        self.assertNotIn('Third-Party Sources/README.md',
                         documents['missing']['bundle_copies'])

    def test_text_render_distinguishes_blocked_and_manual(self):
        report = {
            'ready_for_public_store_release': False,
            'summary': {
                'automated_passed': 1,
                'automated_blocked': 1,
                'manual_required': 1,
            },
            'gates': [
                {'id': 'a', 'status': 'passed', 'message': 'ok'},
                {'id': 'b', 'status': 'blocked', 'message': 'missing'},
                {'id': 'c', 'status': 'manual_required', 'message': 'review'},
            ],
        }
        text = release_readiness.render_text(report)
        self.assertIn('NOT READY', text)
        self.assertIn('[PASS] a', text)
        self.assertIn('[BLOCKED] b', text)
        self.assertIn('[MANUAL] c', text)

    def test_require_automated_uses_only_automated_exit_status(self):
        base = {
            'schema_version': 1,
            'application': 'EasySort',
            'ready_for_public_store_release': False,
            'automated_ready': True,
            'manual_approval_required': True,
            'summary': {
                'automated_passed': 12,
                'automated_blocked': 0,
                'manual_required': len(release_readiness.MANUAL_GATES),
            },
            'gates': [],
        }
        with mock.patch.object(
                release_readiness, 'evaluate', return_value=base):
            self.assertEqual(
                release_readiness.main(['--require-automated', '--json']), 0)
        blocked = dict(base, automated_ready=False)
        blocked['summary'] = dict(
            base['summary'], automated_passed=11, automated_blocked=1)
        with mock.patch.object(
                release_readiness, 'evaluate', return_value=blocked):
            self.assertEqual(
                release_readiness.main(['--require-automated', '--json']), 1)
        self.assertFalse(base['ready_for_public_store_release'])
        self.assertTrue(base['manual_approval_required'])

    def test_report_only_and_require_automated_are_mutually_exclusive(self):
        with self.assertRaises(SystemExit):
            release_readiness.parse_args([
                '--report-only', '--require-automated'])


class EvidenceTests(unittest.TestCase):
    def test_source_gate_counts_git_sources_separately_after_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            manifest = bundle / 'Third-Party Sources' / 'manifest.json'
            manifest.parent.mkdir()
            manifest.write_text(json.dumps({
                'sources': [{}, {}],
                'git_sources': [{}],
            }), encoding='utf-8')
            trusted = bundle / 'trusted.json'
            with mock.patch.object(
                    release_readiness.build_msix,
                    'verify_third_party_sources') as verify:
                _, evidence = release_readiness.check_sources(bundle, trusted)
            verify.assert_called_once_with(bundle, trusted)
            self.assertEqual(evidence['source_count'], 2)
            self.assertEqual(evidence['git_source_count'], 1)

    def test_final_signed_install_smoke_is_a_separate_automated_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unsigned = root / 'EasySort-unsigned.msix'
            signed = root / 'EasySort-signed.msix'
            roundtrip = root / 'roundtrip.json'
            signing = root / 'signing.json'
            evidence_path = root / 'signed-install.json'
            log = root / 'signed-install.log'
            framework = root / 'vclibs.appx'
            trusted = root / 'trusted.json'
            for path, data in (
                    (unsigned, b'unsigned'), (signed, b'signed'),
                    (signing, b'{}'),
                    (evidence_path, json.dumps({
                        'framework': {'resolved_runtime': {
                            'package_full_name':
                                'Microsoft.VCLibs_fixture',
                        }},
                    }).encode()),
                    (log, b'pass'), (framework, b'framework'),
                    (trusted, b'{}')):
                path.write_bytes(data)
            roundtrip.write_text(json.dumps({
                'msix': unsigned.name,
            }), encoding='utf-8')
            verified = {
                'package': {
                    'signed_msix': {
                        'sha256': hashlib.sha256(b'signed').hexdigest(),
                    },
                },
                'framework': {
                    'reference': {
                        'appx': {
                            'sha256': hashlib.sha256(
                                b'framework').hexdigest(),
                        },
                    },
                    'resolved_runtime': {
                        'package_full_name': 'Microsoft.VCLibs_fixture',
                    },
                },
            }
            with mock.patch.object(
                    release_readiness.store_signed_install_smoke,
                    'verify_evidence_from_record',
                    return_value=verified) as verify:
                message, details = release_readiness.check_signed_install_smoke(
                    evidence_path, log, framework, roundtrip, signing, signed,
                    project_root=root,
                    trusted_source_manifest=trusted)
            self.assertIn('exact self-signed test MSIX', message)
            self.assertEqual(
                details['signed_msix_sha256'],
                hashlib.sha256(b'signed').hexdigest())
            verify.assert_called_once()
            self.assertEqual(
                verify.call_args.kwargs['framework_package_full_name'],
                'Microsoft.VCLibs_fixture')

    def test_compliance_gate_reports_reproduced_notice_tree(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / 'bundle'
            licenses = bundle / 'Third-Party Licenses'
            licenses.mkdir(parents=True)
            manifest = licenses / 'manifest.json'
            notice = bundle / 'THIRD_PARTY_NOTICES.md'
            manifest.write_text('{}\n', encoding='utf-8')
            notice.write_text('# notice\n', encoding='utf-8')
            verified = {
                'python_distributions': [{}, {}],
                'runtimes': [{}],
                'native_components': [],
            }
            with mock.patch.object(
                    release_readiness.build_msix,
                    'verify_compliance_evidence', return_value=verified) as check:
                message, evidence = release_readiness.check_compliance(bundle)
            check.assert_called_once_with(bundle)
            self.assertIn('license tree', message)
            self.assertEqual(evidence['python_distribution_count'], 2)
            self.assertEqual(evidence['runtime_count'], 1)

    def test_spdx_gate_reports_reproduced_document(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / 'bundle'
            bundle.mkdir()
            sbom = bundle / release_readiness.build_msix.SPDX_SBOM
            sbom.write_text(json.dumps({
                'spdxVersion': 'SPDX-2.3',
                'documentNamespace': 'https://spdx.org/spdxdocs/fixture',
                'files': [{}, {}],
            }), encoding='utf-8')
            trusted = root / 'trusted.json'
            trusted.write_text('{}', encoding='utf-8')
            with mock.patch.object(
                    release_readiness.build_msix, 'verify_spdx_sbom',
                    return_value=24) as verify:
                message, evidence = release_readiness.check_spdx_sbom(
                    bundle, root, trusted)

            verify.assert_called_once_with(bundle, trusted, root)
            self.assertIn('SPDX 2.3', message)
            self.assertEqual(evidence['package_count'], 24)
            self.assertEqual(evidence['binary_file_count'], 2)

    def test_local_network_gate_reports_reproduced_scoped_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / 'bundle'
            bundle.mkdir()
            audit_path = (
                bundle / release_readiness.build_msix.LOCAL_NETWORK_AUDIT)
            audit_path.write_text('{}\n', encoding='utf-8')
            result = {
                'audited_files': [{}, {}],
                'network_observations': [{}],
                'allowed_endpoint': {'url': 'http://127.0.0.1:11434'},
            }
            with mock.patch.object(
                    release_readiness.build_msix,
                    'verify_local_network_evidence',
                    return_value=result) as verify:
                message, evidence = release_readiness.check_local_network(bundle)

            verify.assert_called_once_with(bundle)
            self.assertIn('loopback', message)
            self.assertEqual(2, evidence['audited_file_count'])
            self.assertEqual(1, evidence['network_observation_count'])

    def test_ffmpeg_gate_verifies_the_packaged_nested_attachment(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / 'bundle'
            attachment = (
                bundle / 'Third-Party Sources'
                / release_readiness.ffmpeg_relink.ATTACHMENT_DIR_NAME)
            attachment.mkdir(parents=True)
            manifest = (
                attachment
                / release_readiness.ffmpeg_relink.ATTACHMENT_MANIFEST_NAME)
            manifest.write_text('{"schema_version": 1}\n', encoding='utf-8')
            verified = {
                'status': 'reproduced-and-windows-smoke-tested',
                'rebuilt_binary_sha256': 'a' * 64,
            }

            with mock.patch.object(
                    release_readiness.ffmpeg_relink,
                    'verify_main_attachment', return_value=verified) as check:
                message, evidence = release_readiness.check_ffmpeg(bundle)

            check.assert_called_once_with(bundle / 'Third-Party Sources')
            self.assertIn('packaged corresponding-source', message)
            self.assertEqual(
                evidence['attachment_manifest_sha256'],
                hashlib.sha256(manifest.read_bytes()).hexdigest())
            self.assertEqual(evidence['rebuilt_dll_sha256'], 'a' * 64)

    def test_build_info_gate_includes_repository_release_binding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / 'bundle'
            bundle.mkdir()
            info = bundle / 'BUILD-INFO.txt'
            info.write_text(
                'Automated-Release-Content-Verified: true\n'
                'Public-Release-Ready: false - external authorization required\n',
                encoding='utf-8')
            binding = {
                'source_commit': 'a' * 40,
                'source_archive_sha256': 'b' * 64,
            }
            with (
                    mock.patch.object(
                        release_readiness.build_msix, 'verify_build_info'),
                    mock.patch.object(
                        release_readiness.build_msix,
                        'verify_repository_release_binding',
                        return_value=binding) as verify_binding):
                _message, evidence = release_readiness.check_build_info(
                    bundle, root)

            verify_binding.assert_called_once_with(bundle, root)
            self.assertEqual(evidence['source_commit'], 'a' * 40)
            self.assertEqual(evidence['source_archive_sha256'], 'b' * 64)

    def test_roundtrip_requires_strict_evidence_and_matching_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / 'EasySort-unsigned.msix'
            package.write_bytes(b'unsigned package')
            evidence_path = root / 'roundtrip.json'
            evidence = {
                'schema_version': 1,
                'unsigned': True,
                'strict_release_gates': True,
                'msix': package.name,
                'msix_sha256': hashlib.sha256(package.read_bytes()).hexdigest(),
                'msix_size': package.stat().st_size,
                'identity': {
                    'Name': 'autodesa.EasySort',
                    'Publisher': 'CN=autodesa',
                    'Version': '1.0.0.0',
                    'ProcessorArchitecture': 'x64',
                },
            }
            evidence_path.write_text(json.dumps(evidence), encoding='utf-8')
            verified = {
                'identity': evidence['identity'],
                'manifest_sha256': 'a' * 64,
                'build_info_sha256': 'b' * 64,
            }
            with mock.patch.object(
                    release_readiness.sign_msix,
                    'verify_strict_unsigned_package', return_value=verified):
                message, details = release_readiness.check_roundtrip(evidence_path)
            self.assertIn('strict roundtrip', message)
            self.assertEqual(details['msix'], package.name)

            evidence['strict_release_gates'] = False
            evidence_path.write_text(json.dumps(evidence), encoding='utf-8')
            with self.assertRaises(release_readiness.ReadinessError):
                release_readiness.check_roundtrip(evidence_path)

    @contextmanager
    def _signed_wack_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unsigned = root / 'EasySort-unsigned.msix'
            unsigned.write_bytes(b'unsigned package')
            roundtrip = root / 'roundtrip.json'
            unsigned_hash = hashlib.sha256(unsigned.read_bytes()).hexdigest()
            roundtrip.write_text(json.dumps({
                'schema_version': 1,
                'unsigned': True,
                'strict_release_gates': True,
                'msix': unsigned.name,
                'msix_sha256': unsigned_hash,
                'msix_size': unsigned.stat().st_size,
            }), encoding='utf-8')
            package = root / 'EasySort-signed.msix'
            with zipfile.ZipFile(package, 'w') as archive:
                archive.writestr('AppxManifest.xml', '<Package/>')
                archive.writestr('AppxSignature.p7x', b'signature')
            signed_hash = hashlib.sha256(package.read_bytes()).hexdigest()
            signing = root / 'signing.json'
            identity = {
                'Name': 'autodesa.EasySort',
                'Publisher': 'CN=autodesa',
                'Version': '1.0.0.0',
                'ProcessorArchitecture': 'x64',
            }
            derivation = {
                'unchanged_file_count': 1,
                'transformed_file_count': 1,
                'content_types_transform': {
                    'path': '[Content_Types].xml',
                    'verification': 'strict-opc-signing-overrides-v1',
                    'unsigned_sha256': 'd' * 64,
                    'unsigned_size': 100,
                    'signed_sha256': 'e' * 64,
                    'signed_size': 200,
                    'added_overrides': [
                        dict(value) for value in
                        release_readiness.sign_msix
                        .SIGNING_CONTENT_TYPE_OVERRIDES],
                },
                'signature_path': 'AppxSignature.p7x',
                'signature_sha256': 'a' * 64,
                'signature_size': 9,
                'code_integrity_catalog_path': (
                    'AppxMetadata/CodeIntegrity.cat'),
                'code_integrity_catalog_sha256': 'd' * 64,
                'code_integrity_catalog_size': 10,
            }
            signing.write_text(json.dumps({
                'schema_version': (
                    release_readiness.sign_msix
                    .SIGNING_EVIDENCE_SCHEMA_VERSION),
                'status': 'signed-and-signtool-verified',
                'unsigned_package': {
                    'name': unsigned.name,
                    'sha256': unsigned_hash,
                    'size': unsigned.stat().st_size,
                },
                'signed_package': {
                    'name': package.name,
                    'sha256': signed_hash,
                    'size': package.stat().st_size,
                },
                'certificate_thumbprint': 'A' * 40,
                'timestamp_url': 'https://timestamp.example.test',
                'strict_roundtrip_evidence': {
                    'name': roundtrip.name,
                    'sha256': hashlib.sha256(roundtrip.read_bytes()).hexdigest(),
                    'size': roundtrip.stat().st_size,
                },
                'release_identity': identity,
                'release_content': {
                    'manifest_sha256': 'b' * 64,
                    'build_info_sha256': 'c' * 64,
                    'assets': {},
                },
                'signed_derivation': derivation,
            }), encoding='utf-8')
            report = root / 'wack.xml'
            report.write_text(
                '<REPORT><OVERALL_RESULT>PASS</OVERALL_RESULT></REPORT>',
                encoding='utf-8')
            wack = root / 'wack-evidence.json'
            wack.write_text(json.dumps({
                'schema_version': 1,
                'status': 'wack-passed',
                'package': {
                    'name': package.name,
                    'sha256': signed_hash,
                    'size': package.stat().st_size,
                },
                'report': {
                    'name': report.name,
                    'sha256': hashlib.sha256(report.read_bytes()).hexdigest(),
                    'size': report.stat().st_size,
                },
            }), encoding='utf-8')
            roundtrip_result = ('verified', {
                'msix': unsigned.name,
                'msix_sha256': unsigned_hash,
                'msix_size': unsigned.stat().st_size,
                'identity': identity,
                'manifest_sha256': 'b' * 64,
                'build_info_sha256': 'c' * 64,
            })
            paths = (roundtrip, signing, package, report, wack)
            yield paths, roundtrip_result, derivation

    def test_signed_package_and_explicit_wack_pass_are_required(self):
        with self._signed_wack_inputs() as (paths, roundtrip_result, derivation):
            roundtrip, signing, package, report, wack = paths
            root = package.parent

            def fake_live_wack(_package, live_report, _appcert):
                live_report.write_text(
                    '<REPORT OVERALL_RESULT="PASS"/>', encoding='utf-8')
                return live_report

            with (
                    mock.patch.object(
                        release_readiness, 'check_roundtrip',
                        return_value=roundtrip_result),
                    mock.patch.object(
                        release_readiness.sign_msix, 'verify_signed_derivation',
                        return_value=derivation),
                    mock.patch.object(
                        release_readiness.sign_msix, 'find_signtool',
                        return_value=root / 'SignTool.exe'),
                    mock.patch.object(
                        release_readiness.sign_msix,
                        'verify_package_signature') as live_signature,
                    mock.patch.object(
                        release_readiness.run_wack, 'find_appcert',
                        return_value=root / 'appcert.exe'),
                    mock.patch.object(
                        release_readiness.run_wack, 'run_wack',
                        side_effect=fake_live_wack) as live_wack):
                message, details = release_readiness.check_signed_wack(
                    roundtrip, signing, package, report, wack)
            self.assertIn('hash-bound chain', message)
            self.assertEqual(len(details['signed_msix_sha256']), 64)
            self.assertIn('live_wack_report_sha256', details)
            self.assertNotIn('execution_id', details)
            live_signature.assert_called_once_with(
                package, root / 'SignTool.exe')
            live_wack.assert_called_once()

            signing_value = json.loads(signing.read_text(encoding='utf-8'))
            signing_value['schema_version'] = 3
            signing.write_text(json.dumps(signing_value), encoding='utf-8')
            with (
                    mock.patch.object(
                        release_readiness, 'check_roundtrip',
                        return_value=roundtrip_result),
                    self.assertRaisesRegex(
                        release_readiness.ReadinessError,
                        'signing evidence is incomplete')):
                release_readiness.check_signed_wack(
                    roundtrip, signing, package, report, wack)
            signing_value['schema_version'] = (
                release_readiness.sign_msix.SIGNING_EVIDENCE_SCHEMA_VERSION)
            signing.write_text(json.dumps(signing_value), encoding='utf-8')

            # The same apparently valid JSON/XML sidecars must not pass when
            # the platform verifier rejects the actual package signature.
            with (
                    mock.patch.object(
                        release_readiness, 'check_roundtrip',
                        return_value=roundtrip_result),
                    mock.patch.object(
                        release_readiness.sign_msix, 'verify_signed_derivation',
                        return_value=derivation),
                    mock.patch.object(
                        release_readiness.sign_msix, 'find_signtool',
                        return_value=root / 'SignTool.exe'),
                    mock.patch.object(
                        release_readiness.sign_msix,
                        'verify_package_signature',
                        side_effect=release_readiness.sign_msix.SigningError(
                            'forged signature')),
                    self.assertRaisesRegex(
                        release_readiness.ReadinessError,
                        'Live signed-package verification failed')):
                release_readiness.check_signed_wack(
                    roundtrip, signing, package, report, wack)

            with (
                    mock.patch.object(
                        release_readiness, 'check_roundtrip',
                        return_value=roundtrip_result),
                    mock.patch.object(
                        release_readiness.sign_msix, 'verify_signed_derivation',
                        return_value=derivation),
                    mock.patch.object(
                        release_readiness.sign_msix, 'find_signtool',
                        return_value=root / 'SignTool.exe'),
                    mock.patch.object(
                        release_readiness.sign_msix,
                        'verify_package_signature'),
                    mock.patch.object(
                        release_readiness.run_wack, 'find_appcert',
                        return_value=root / 'appcert.exe'),
                    mock.patch.object(
                        release_readiness.run_wack, 'run_wack',
                        side_effect=release_readiness.run_wack.WackError(
                            'forged WACK sidecar')),
                    self.assertRaisesRegex(
                        release_readiness.ReadinessError,
                        'Live Windows App Certification Kit')):
                release_readiness.check_signed_wack(
                    roundtrip, signing, package, report, wack)

            report.write_text(
                '<REPORT><OVERALL_RESULT>FAIL</OVERALL_RESULT></REPORT>',
                encoding='utf-8')
            with (
                    mock.patch.object(
                        release_readiness, 'check_roundtrip',
                        return_value=roundtrip_result),
                    self.assertRaises(release_readiness.ReadinessError)):
                release_readiness.check_signed_wack(
                    roundtrip, signing, package, report, wack)

    @contextmanager
    def _split_wack(self):
        with self._signed_wack_inputs() as (paths, roundtrip_result, derivation):
            _, _, package, report, wack = paths
            root = package.parent
            source = root / 'source.zip'
            with zipfile.ZipFile(source, 'w') as archive:
                archive.writestr('example.py', b'pass')
            manifest = root / 'SIGNING-MANIFEST.json'
            commit = 'a' * 40
            pre = signing_manifest.create_manifest(
                manifest, repository='autodesa/easysort', commit=commit,
                source_zip=source, operator='Akio',
                unsigned_msix=root / roundtrip_result[1]['msix'])
            signing_manifest.record_approval(
                manifest, approved_public_commit=commit,
                approved_manifest_sha256=signing_manifest.pre_signing_sha256(pre))
            signing_manifest.record_wack(
                manifest, signed_msix=package, wack_report=report,
                wack_evidence=wack)
            with (
                    mock.patch.object(
                        release_readiness, 'check_roundtrip',
                        return_value=roundtrip_result),
                    mock.patch.object(
                        release_readiness.sign_msix, 'verify_signed_derivation',
                        return_value=derivation),
                    mock.patch.object(
                        release_readiness.sign_msix, 'find_signtool',
                        return_value=root / 'SignTool.exe'),
                    mock.patch.object(
                        release_readiness.sign_msix,
                        'verify_package_signature') as live_signature,
                    mock.patch.object(
                        release_readiness.run_wack, 'find_appcert') as locate,
                    mock.patch.object(
                        release_readiness.run_wack, 'run_wack') as live_wack):
                yield paths, manifest, live_signature
                locate.assert_not_called()
                live_wack.assert_not_called()

    def test_split_wack_uses_returned_evidence_and_live_signature(self):
        with self._split_wack() as (paths, manifest, live_signature):
            _, _, package, report, _ = paths
            message, details = release_readiness.check_signed_wack(
                *paths, signing_manifest=manifest)
            live_signature.assert_called_once_with(
                package, package.parent / 'SignTool.exe')
            self.assertIn('returned WACK PASS', message)
            self.assertNotIn('live_wack_report_sha256', details)
            self.assertNotIn('appcert', details)
            self.assertEqual(
                details['wack_report_sha256'], release_readiness.sha256_file(report))
            recorded = json.loads(manifest.read_text(encoding='utf-8'))
            self.assertEqual(
                details['execution_id'], recorded['execution']['execution_id'])
            live_signature.side_effect = release_readiness.sign_msix.SigningError(
                'forged signature')
            with self.assertRaisesRegex(
                    release_readiness.ReadinessError, 'Live signed-package'):
                release_readiness.check_signed_wack(
                    *paths, signing_manifest=manifest)

    def test_split_wack_rejects_tampered_or_missing_report(self):
        with self._split_wack() as (paths, manifest, _):
            report = paths[3]
            report.write_text('<REPORT OVERALL_RESULT="PASS"/>', encoding='utf-8')
            with self.assertRaises(release_readiness.ReadinessError):
                release_readiness.check_signed_wack(
                    *paths, signing_manifest=manifest)
            report.unlink()
            with self.assertRaises(release_readiness.ReadinessError):
                release_readiness.check_signed_wack(
                    *paths, signing_manifest=manifest)

    def test_split_wack_rejects_fail_even_when_all_report_hashes_agree(self):
        with self._split_wack() as (paths, manifest, _):
            _, _, _, report, wack = paths
            report.write_bytes(report.read_bytes().replace(b'PASS', b'FAIL'))
            digest = release_readiness.sha256_file(report)
            for path, section, field in (
                    (wack, 'report', 'sha256'),
                    (manifest, 'wack', 'report_sha256')):
                value = json.loads(path.read_text(encoding='utf-8'))
                value[section][field] = digest
                path.write_text(json.dumps(value), encoding='utf-8')
            with self.assertRaises(release_readiness.ReadinessError):
                release_readiness.check_signed_wack(
                    *paths, signing_manifest=manifest)

    def test_split_wack_rejects_evidence_or_manifest_disagreement(self):
        with self._split_wack() as (paths, manifest, _):
            wack = paths[4]
            for path, section, field, mismatch in (
                    (wack, 'package', 'sha256', '0' * 64),
                    (wack, 'package', 'name', 'other.msix'),
                    (wack, 'package', 'size', 1),
                    (wack, 'report', 'sha256', '0' * 64),
                    (wack, 'report', 'name', 'other.xml'),
                    (wack, 'report', 'size', 1),
                    (manifest, 'execution', 'operator', 'different'),
                    (manifest, 'signed_msix', 'sha256', '0' * 64),
                    (manifest, 'wack', 'report_sha256', '0' * 64),
                    (manifest, 'wack', 'result', 'fail')):
                with self.subTest(path=path.name, section=section, field=field):
                    original = path.read_bytes()
                    value = json.loads(original)
                    value[section][field] = mismatch
                    path.write_text(json.dumps(value), encoding='utf-8')
                    with self.assertRaises(release_readiness.ReadinessError):
                        release_readiness.check_signed_wack(
                            *paths, signing_manifest=manifest)
                    path.write_bytes(original)

    def test_signed_wack_chain_rejects_a_different_package(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unsigned = root / 'unsigned.msix'
            unsigned.write_bytes(b'unsigned')
            unsigned_hash = hashlib.sha256(unsigned.read_bytes()).hexdigest()
            roundtrip = root / 'roundtrip.json'
            roundtrip.write_text(json.dumps({
                'schema_version': 1,
                'unsigned': True,
                'strict_release_gates': True,
                'msix': unsigned.name,
                'msix_sha256': unsigned_hash,
                'msix_size': unsigned.stat().st_size,
            }), encoding='utf-8')
            signed = root / 'signed.msix'
            with zipfile.ZipFile(signed, 'w') as archive:
                archive.writestr('AppxSignature.p7x', b'signature')
            signed_hash = hashlib.sha256(signed.read_bytes()).hexdigest()
            signing = root / 'signing.json'
            identity = {
                'Name': 'autodesa.EasySort',
                'Publisher': 'CN=autodesa',
                'Version': '1.0.0.0',
                'ProcessorArchitecture': 'x64',
            }
            signing.write_text(json.dumps({
                'schema_version': (
                    release_readiness.sign_msix
                    .SIGNING_EVIDENCE_SCHEMA_VERSION),
                'status': 'signed-and-signtool-verified',
                'unsigned_package': {
                    'name': unsigned.name,
                    'sha256': unsigned_hash,
                    'size': unsigned.stat().st_size,
                },
                'signed_package': {
                    'name': signed.name,
                    'sha256': signed_hash,
                    'size': signed.stat().st_size,
                },
                'certificate_thumbprint': 'A' * 40,
                'timestamp_url': None,
                'strict_roundtrip_evidence': {
                    'name': roundtrip.name,
                    'sha256': hashlib.sha256(roundtrip.read_bytes()).hexdigest(),
                    'size': roundtrip.stat().st_size,
                },
                'release_identity': identity,
                'release_content': {
                    'manifest_sha256': 'b' * 64,
                    'build_info_sha256': 'c' * 64,
                    'assets': {},
                },
                'signed_derivation': {},
            }), encoding='utf-8')
            report = root / 'wack.xml'
            report.write_text(
                '<REPORT OVERALL_RESULT="PASS"/>', encoding='utf-8')
            wack = root / 'wack.json'
            wack.write_text(json.dumps({
                'schema_version': 1,
                'status': 'wack-passed',
                'package': {
                    'name': signed.name,
                    'sha256': '0' * 64,
                    'size': signed.stat().st_size,
                },
                'report': {
                    'name': report.name,
                    'sha256': hashlib.sha256(report.read_bytes()).hexdigest(),
                    'size': report.stat().st_size,
                },
            }), encoding='utf-8')

            roundtrip_result = ('verified', {
                'msix': unsigned.name,
                'msix_sha256': unsigned_hash,
                'msix_size': unsigned.stat().st_size,
                'identity': identity,
                'manifest_sha256': 'b' * 64,
                'build_info_sha256': 'c' * 64,
            })
            with (
                    mock.patch.object(
                        release_readiness, 'check_roundtrip',
                        return_value=roundtrip_result),
                    mock.patch.object(
                        release_readiness.sign_msix, 'verify_signed_derivation',
                        return_value={}),
                    mock.patch.object(
                        release_readiness.sign_msix, 'find_signtool',
                        return_value=root / 'SignTool.exe'),
                    mock.patch.object(
                        release_readiness.sign_msix,
                        'verify_package_signature'),
                    self.assertRaisesRegex(
                        release_readiness.ReadinessError,
                        'different signed package')):
                release_readiness.check_signed_wack(
                    roundtrip, signing, signed, report, wack)

    def test_documents_must_exist_in_repository_and_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / 'bundle'
            bundle.mkdir()
            with self.assertRaisesRegex(
                    release_readiness.ReadinessError, 'documents are missing'):
                release_readiness.check_documents(root, bundle)


class OutputTests(unittest.TestCase):
    def test_atomic_json_round_trip(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'report.json'
            report = {'ready_for_public_store_release': False}
            release_readiness._atomic_json(path, report)
            self.assertEqual(
                json.loads(path.read_text(encoding='utf-8')), report)


if __name__ == '__main__':
    unittest.main()
