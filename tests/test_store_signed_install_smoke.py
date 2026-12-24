# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import tempfile
import unittest
import zipfile
from contextlib import ExitStack
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree

from tests.test_signing_manifest import write_readiness_evidence
from tools import signing_manifest
from tools import store_signed_install_smoke as signed_smoke


class SignedInstallEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.unsigned = self.root / 'EasySort-unsigned.msix'
        self.signed = self.root / 'EasySort-signed.msix'
        self.roundtrip = self.root / 'EasySort-unsigned.msix.roundtrip.json'
        self.signing = self.root / 'EasySort-signed.msix.signing.json'
        self.framework = self.root / 'Microsoft.VCLibs.appx'
        self.policy_path = self.root / 'windows_numpy_toolchain.json'
        self.log = self.root / 'signed-install.log'
        self.trusted = self.root / 'trusted.json'
        for path, data in (
                (self.unsigned, b'unsigned'),
                (self.roundtrip, b'{}'),
                (self.framework, b'framework'),
                (self.policy_path, b'{}'),
                (self.log, b'pass'),
                (self.trusted, b'{}')):
            path.write_bytes(data)
        self.commit = 'a' * 40
        self.identity = {
            'Name': 'autodesa.EasySort',
            'Publisher': 'CN=autodesa',
            'Version': '1.0.0.0',
            'ProcessorArchitecture': 'x64',
        }
        self.dependency = {
            'Name': 'Microsoft.VCLibs.140.00.UWPDesktop',
            'Publisher': 'CN=Microsoft Corporation',
            'MinVersion': '14.0.33728.0',
        }
        self.application = {
            'Id': 'EasySort',
            'Executable': 'EasySort.exe',
            'EntryPoint': 'Windows.FullTrustApplication',
        }
        package = ElementTree.Element(
            'Package', xmlns=signed_smoke.sign_msix.FOUNDATION_NAMESPACE)
        ElementTree.SubElement(package, 'Identity', self.identity)
        apps = ElementTree.SubElement(package, 'Applications')
        ElementTree.SubElement(apps, 'Application', self.application)
        self.appx_manifest = ElementTree.tostring(package, encoding='utf-8')
        with zipfile.ZipFile(self.signed, 'w') as archive:
            archive.writestr('AppxManifest.xml', self.appx_manifest)
            archive.writestr('AppxSignature.p7x', b'test-signature')
        self.release_input = {
            'name': self.unsigned.name,
            'sha256': '1' * 64,
            'size': self.unsigned.stat().st_size,
            'identity': self.identity,
            'manifest_sha256': hashlib.sha256(self.appx_manifest).hexdigest(),
            'build_info_sha256': '3' * 64,
            'assets': {'StoreLogo.png': {'sha256': '4' * 64, 'size': 1}},
            'roundtrip_evidence': signed_smoke._file_record(self.roundtrip),
        }
        self.derivation = {
            'unchanged_file_count': 19,
            'transformed_file_count': 1,
            'content_types_transform': {
                'path': '[Content_Types].xml',
                'verification': 'strict-opc-signing-overrides-v1',
                'unsigned_sha256': '7' * 64,
                'unsigned_size': 100,
                'signed_sha256': '8' * 64,
                'signed_size': 200,
                'added_overrides': [
                    dict(value) for value in
                    signed_smoke.sign_msix.SIGNING_CONTENT_TYPE_OVERRIDES],
            },
            'signature_path': 'AppxSignature.p7x',
            'signature_sha256': '5' * 64,
            'signature_size': 10,
            'code_integrity_catalog_path': 'AppxMetadata/CodeIntegrity.cat',
            'code_integrity_catalog_sha256': '6' * 64,
            'code_integrity_catalog_size': 11,
        }
        self.policy = {
            'numpy_distribution': {'version': '2.5.4'},
            'store_framework': {
                'name': self.dependency['Name'],
                'publisher': self.dependency['Publisher'],
                'min_version': self.dependency['MinVersion'],
                'reference_appx': {'identity_version': '14.0.33728.0'},
            },
        }
        self.framework_full = (
            'Microsoft.VCLibs.140.00.UWPDesktop_14.0.33728.0_'
            'x64__8wekyb3d8bbwe')
        self.framework_value = {
            'sha256': signed_smoke.installed.sha256_file(self.framework),
            'size': self.framework.stat().st_size,
            'identity': {
                'name': self.dependency['Name'],
                'publisher': self.dependency['Publisher'],
                'version': '14.0.33728.0',
                'architecture': 'x64',
            },
            'msvcp140_sha256': '6' * 64,
            'msvcp140_size': 123,
        }
        package_full = 'autodesa.EasySort_1.0.0.0_x64__abcdefghijklm'
        package_family = 'autodesa.EasySort_abcdefghijklm'
        package_location = 'C:\\Program Files\\WindowsApps\\pkg'
        framework_location = (
            'C:\\Program Files\\WindowsApps\\' + self.framework_full)
        self.live_capture = {
            'capture_method': signed_smoke.installed.LIVE_CAPTURE_METHOD,
            'package': {
                'full_name': package_full,
                'family_name': package_family,
                'publisher': self.identity['Publisher'],
                'install_location': package_location,
            },
            'installed_worker': {
                'path': package_location + '\\EasySortWorker.exe',
                'sha256': '7' * 64,
                'size': 456,
            },
            'framework': {
                'name': self.dependency['Name'],
                'version': '14.0.33728.0',
                'architecture': 'x64',
                'package_full_name': self.framework_full,
                'package_family_name': (
                    self.dependency['Name'] + '_8wekyb3d8bbwe'),
                'publisher': self.dependency['Publisher'],
                'publisher_id': '8wekyb3d8bbwe',
                'install_location': framework_location,
                'is_development_mode': False,
                'signature_kind': 'Store',
            },
            'launch': {
                'method': signed_smoke.installed.LAUNCH_METHOD,
                'application_id': signed_smoke.installed.APPLICATION_ID,
                'arguments': list(signed_smoke.installed.SMOKE_ARGUMENTS),
                'exit_code': 0,
                'exit_capture': signed_smoke.installed.EXIT_CAPTURE_METHOD,
            },
        }
        signing = {
            'schema_version': (
                signed_smoke.sign_msix.SIGNING_EVIDENCE_SCHEMA_VERSION),
            'status': 'signed-and-signtool-verified',
            'unsigned_package': signed_smoke._file_record(self.unsigned),
            'signed_package': signed_smoke._file_record(self.signed),
            'certificate_thumbprint': 'A' * 40,
            'machine_certificate_store': False,
            'timestamp_url': 'https://timestamp.example.test',
            'verification': 'SignTool verify /pa /v',
            'strict_roundtrip_evidence': self.release_input['roundtrip_evidence'],
            'release_identity': self.identity,
            'release_content': {
                'manifest_sha256': self.release_input['manifest_sha256'],
                'build_info_sha256': self.release_input['build_info_sha256'],
                'assets': self.release_input['assets'],
            },
            'signed_derivation': self.derivation,
        }
        self.signing.write_text(json.dumps(signing), encoding='utf-8')

    def _patches(self, *, commit=None, repository='autodesa/easysort',
                 unsigned_error=None, derivation_error=None, signature_error=None):
        build_info = (
            f'Source-Commit: {commit or self.commit}\n'
            f'Source-Repository: https://github.com/{repository}\n'
        ).encode()

        def member_bytes(_package, _inventory, name):
            if name == 'AppxManifest.xml':
                return self.appx_manifest
            if name == 'BUILD-INFO.txt':
                return build_info
            raise AssertionError(name)

        return (
            mock.patch.object(
                signed_smoke.sign_msix, 'verify_strict_unsigned_package',
                return_value=self.release_input, side_effect=unsigned_error),
            mock.patch.object(
                signed_smoke.sign_msix, 'verify_signed_derivation',
                return_value=self.derivation, side_effect=derivation_error),
            mock.patch.object(
                signed_smoke.sign_msix, 'find_signtool',
                return_value=self.root / 'SignTool.exe'),
            mock.patch.object(
                signed_smoke.sign_msix, 'verify_package_signature',
                side_effect=signature_error),
            mock.patch.object(
                signed_smoke.prepare_store_vclibs, 'load_policy',
                return_value=self.policy),
            mock.patch.object(
                signed_smoke.prepare_store_vclibs, 'verify_framework',
                return_value=self.framework_value),
            mock.patch.object(
                signed_smoke.installed, '_package_inventory',
                return_value={'fixture': {}}),
            mock.patch.object(
                signed_smoke.installed, '_member_bytes',
                side_effect=member_bytes),
            mock.patch.object(
                signed_smoke.installed, '_parse_manifest',
                return_value=(self.identity, self.dependency, self.application)),
            mock.patch.object(
                signed_smoke.installed, '_member_record',
                return_value={
                    'path': 'EasySortWorker.exe',
                    'sha256': '7' * 64,
                    'size': 456,
                }),
            mock.patch.object(
                signed_smoke.installed, '_parse_smoke_log',
                return_value={
                    'log': signed_smoke._file_record(self.log),
                    'arguments': list(signed_smoke.installed.SMOKE_ARGUMENTS),
                    'exit_code': 0,
                    'numpy_matrix_fft_passed': True,
                    'strict_framework_required': True,
                    'loaded_msvcp140_paths': ['C:\\WindowsApps\\vclibs\\msvcp140.dll'],
                    'matching_framework_paths': ['C:\\WindowsApps\\vclibs\\msvcp140.dll'],
                    'loaded_msvcp140_files': [{
                        'path': 'C:\\WindowsApps\\vclibs\\msvcp140.dll',
                        'sha256': '6' * 64,
                        'size': 123,
                    }],
                    'matching_framework_files': [{
                        'path': 'C:\\WindowsApps\\vclibs\\msvcp140.dll',
                        'sha256': '6' * 64,
                        'size': 123,
                    }],
                    'resolved_runtime_matches_reference': True,
                }),
        )

    def _inputs(self):
        return {
            'unsigned_msix': self.unsigned,
            'signed_msix': self.signed,
            'roundtrip_evidence': self.roundtrip,
            'signing_evidence': self.signing,
            'framework_appx': self.framework,
            'policy_path': self.policy_path,
            'smoke_log': self.log,
            'package_full_name': (
                'autodesa.EasySort_1.0.0.0_x64__abcdefghijklm'),
            'package_family_name': 'autodesa.EasySort_abcdefghijklm',
            'framework_package_full_name': self.framework_full,
            'live_capture': self.live_capture,
            'repository': 'autodesa/easysort',
            'source_commit': self.commit,
            'run_id': '123',
            'run_attempt': '2',
            'signtool': self.root / 'SignTool.exe',
            'project_root': self.root,
            'trusted_source_manifest': self.trusted,
        }

    def _manifest(self, *, approve=True, root=None, commit=None):
        root = root or self.root
        commit = commit or self.commit
        source = root / 'source.zip'
        with zipfile.ZipFile(source, 'w') as archive:
            archive.writestr('source.py', b'# public source')
        path = root / 'SIGNING-MANIFEST.json'
        value = signing_manifest.create_manifest(
            path, repository='autodesa/easysort', commit=commit,
            source_zip=source, unsigned_msix=self.unsigned, operator='Akio')
        if approve:
            signing_manifest.record_approval(
                path, approved_public_commit=commit,
                approved_manifest_sha256=signing_manifest.pre_signing_sha256(
                    value))
        return path

    def _record_wack(self, path):
        report = self.root / 'wack-report.xml'
        report.write_bytes(b'<REPORT OVERALL_RESULT="PASS"/>')
        wack = self.root / 'wack-report.xml.evidence.json'
        wack.write_text(json.dumps({
            'schema_version': 1, 'status': 'wack-passed',
            'package': signed_smoke._file_record(self.signed),
            'report': signed_smoke._file_record(report),
        }), encoding='utf-8')
        manifest = signing_manifest.record_wack(
            path, signed_msix=self.signed, wack_report=report, wack_evidence=wack)
        return manifest, report, wack

    def _cli_inputs(self):
        return [
            '--unsigned-msix', str(self.unsigned),
            '--signed-msix', str(self.signed),
            '--roundtrip-evidence', str(self.roundtrip),
            '--signing-evidence', str(self.signing),
            '--framework-appx', str(self.framework),
            '--framework-package-full-name', self.framework_full,
            '--smoke-log', str(self.log), '--policy', str(self.policy_path),
            '--signtool', str(self.root / 'SignTool.exe'),
        ]

    def _final_evidence(self, smoke):
        package = smoke['package']
        installed = package['installed_identity']
        paths = {}
        for check, observation, extra in (
                ('final_manifest', 'Installed identity matches the signed XML.',
                 {'appx_manifest_sha256': self.release_input['manifest_sha256']}),
                ('launch', 'The registered app opened its main window.', {}),
                ('ollama_guidance', 'The app advised checking the Ollama service.',
                 {'ollama_absent': True}),
                ('real_model', 'A test photo was classified and copied.',
                 {'local_model': 'vision-test:latest'})):
            path = self.root / f'{check}.json'
            path.write_text(json.dumps({
                'check': check, 'result': 'pass', 'observation': observation,
                'signed_msix_sha256': package['signed_msix']['sha256'],
                'package_full_name': installed['package_full_name'],
                'execution_id': smoke['execution']['execution_id'],
                **extra,
            }), encoding='utf-8')
            paths[f'{check}_evidence'] = path
        return paths

    def test_manual_record_and_verify_bind_execution_to_approved_manifest(self):
        path = self._manifest()
        manifest, report, wack = self._record_wack(path)
        evidence = self.root / signed_smoke.EVIDENCE_NAME
        args = [*self._cli_inputs(), '--signing-manifest', str(path)]

        def capture(**kwargs):
            kwargs['smoke_log'].write_bytes(b'pass')
            return self.live_capture

        with ExitStack() as stack:
            for patch in self._patches():
                stack.enter_context(patch)
            self.log.unlink()
            stack.enter_context(mock.patch.object(
                signed_smoke.installed, 'capture_live_installed_smoke',
                side_effect=capture))
            self.assertEqual(signed_smoke.main([
                'record', '--output', str(evidence), *args,
                '--approved-public-commit', self.commit,
                '--approved-manifest-sha256',
                manifest['approval']['approved_manifest_sha256']]), 0)
            actual = json.loads(evidence.read_text(encoding='utf-8'))
            self.assertNotIn('workflow', actual)
            self.assertEqual(actual['execution'], {
                'repository': 'autodesa/easysort', 'source_commit': self.commit,
                'execution_id': manifest['execution']['execution_id'],
            })
            verify = ['verify', '--evidence', str(evidence), *args]
            self.assertEqual(signed_smoke.main(verify), 0)
            readiness = write_readiness_evidence(
                self.root / 'release-readiness.json', manifest, wack, evidence)
            final = signing_manifest.finalize(
                path, source_zip=self.root / 'source.zip',
                unsigned_msix=self.unsigned, signed_msix=self.signed,
                wack_report=report, wack_evidence=wack, smoke_evidence=evidence,
                readiness_evidence=readiness,
                **self._final_evidence(actual))
            self.assertEqual(final['final_manifest']['appx_manifest_sha256'],
                             self.release_input['manifest_sha256'])
            self.assertEqual(final['vclibs']['package_full_name'], self.framework_full)
            self.assertEqual(final['vclibs']['msvcp140_size'], 123)
            signing_manifest.verify_smoke(final, evidence)
            self.assertEqual(signed_smoke.main(verify), 0)
            actual['execution']['execution_id'] = 'another-run'
            evidence.write_text(json.dumps(actual), encoding='utf-8')
            self.assertEqual(signed_smoke.main(verify), 1)

    def _manual_inputs(self, path):
        manual = self._inputs()
        for field in ('repository', 'source_commit', 'run_id', 'run_attempt'):
            manual.pop(field)
        manual['signing_manifest'] = path
        return manual

    def test_build_info_mismatch_fails_in_both_modes(self):
        path = self._manifest()
        self._record_wack(path)
        manual = self._manual_inputs(path)
        for mode, inputs in (('manual', manual), ('workflow', self._inputs())):
            for change in ({'commit': 'b' * 40}, {'repository': 'other/easysort'}):
                with self.subTest(mode=mode, change=change), ExitStack() as stack:
                    for patch in self._patches(**change):
                        stack.enter_context(patch)
                    with self.assertRaisesRegex(
                            signed_smoke.SignedInstallSmokeError,
                            'signed package source revision'):
                        signed_smoke.build_evidence(**inputs)

    def _assert_capture_rejected(self, path, message, **changes):
        pins = json.loads(path.read_bytes())['approval']
        for name in pins:
            if name in changes:
                pins[name] = changes.pop(name)
        with ExitStack() as stack:
            for patch in self._patches(**changes):
                stack.enter_context(patch)
            self.log.unlink()
            live = stack.enter_context(mock.patch.object(
                signed_smoke.installed, 'capture_live_installed_smoke'))
            with self.assertRaisesRegex(
                    signed_smoke.SignedInstallSmokeError, message):
                signed_smoke.record_live_evidence(
                    self.root / signed_smoke.EVIDENCE_NAME,
                    **self._manual_inputs(path), **pins)
            live.assert_not_called()

    def test_manual_capture_requires_both_external_pins(self):
        path = self._manifest()
        manifest, _, _ = self._record_wack(path)
        approval = manifest['approval']
        for pins in ({}, {'approved_public_commit': self.commit},
                     {'approved_manifest_sha256': approval['approved_manifest_sha256']}):
            with self.subTest(pins=pins), mock.patch.object(
                    signed_smoke.installed, 'capture_live_installed_smoke') as live:
                with self.assertRaisesRegex(
                        signed_smoke.SignedInstallSmokeError, 'externally held'):
                    signed_smoke.record_live_evidence(
                        self.root / signed_smoke.EVIDENCE_NAME,
                        **self._manual_inputs(path), **pins)
                live.assert_not_called()
                self.assertEqual(self.log.read_bytes(), b'pass')

    def test_manual_capture_rejects_wrong_commit_pin(self):
        path = self._manifest()
        self._record_wack(path)
        self._assert_capture_rejected(
            path, 'external approval pin', approved_public_commit='b' * 40)

    def test_manual_capture_rejects_wrong_hash_pin(self):
        path = self._manifest()
        self._record_wack(path)
        self._assert_capture_rejected(
            path, 'external approval pin', approved_manifest_sha256='f' * 64)

    def test_manual_capture_rejects_pins_from_another_approved_manifest(self):
        path = self._manifest()
        self._record_wack(path)
        other = self.root / 'other'
        other.mkdir()
        other_path = self._manifest(root=other, commit='b' * 40)
        pins = signing_manifest.load_manifest(other_path)['approval']
        with mock.patch.object(
                signing_manifest, 'load_manifest',
                wraps=signing_manifest.load_manifest) as load:
            self._assert_capture_rejected(path, 'external approval pin', **pins)
            load.assert_called_once_with(path, require_approval=True)

    def test_workflow_capture_rejects_external_pins(self):
        for pins in ({'approved_public_commit': self.commit},
                     {'approved_manifest_sha256': 'f' * 64}):
            with self.subTest(pins=pins), mock.patch.object(
                    signed_smoke.installed, 'capture_live_installed_smoke') as live:
                with self.assertRaisesRegex(
                        signed_smoke.SignedInstallSmokeError, 'external approval pin'):
                    signed_smoke.record_live_evidence(
                        self.root / signed_smoke.EVIDENCE_NAME,
                        **self._inputs(), **pins)
                live.assert_not_called()
                self.assertEqual(self.log.read_bytes(), b'pass')

    def test_record_cli_requires_pins_only_in_manual_mode(self):
        command = ['record', *self._cli_inputs(), '--output', 'smoke.json']
        manual = ['--signing-manifest', 'SIGNING-MANIFEST.json']
        workflow = ['--repository', 'autodesa/easysort',
                    '--source-commit', self.commit, '--run-id', '123',
                    '--run-attempt', '2']
        commit = ['--approved-public-commit', self.commit]
        digest = ['--approved-manifest-sha256', 'f' * 64]
        for options in (manual, manual + commit, manual + digest,
                        workflow + commit, workflow + digest):
            with self.subTest(options=options), self.assertRaises(SystemExit):
                signed_smoke.parse_args(command + options)

    def test_manual_capture_rejects_approval_only_manifest(self):
        self._assert_capture_rejected(self._manifest(), 'WACK')

    def test_manual_build_rejects_approval_only_manifest(self):
        with ExitStack() as stack:
            for patch in self._patches():
                stack.enter_context(patch)
            with self.assertRaisesRegex(
                    signed_smoke.SignedInstallSmokeError, 'MSIX bytes differ'):
                signed_smoke.build_evidence(**self._manual_inputs(self._manifest()))

    def test_manual_capture_rejects_substituted_signed_msix(self):
        path = self._manifest()
        self._record_wack(path)
        self.signed.write_bytes(b'substitute')
        self._assert_capture_rejected(path, 'MSIX bytes differ')

    def test_manual_capture_rejects_mismatched_public_commit(self):
        path = self._manifest()
        self._record_wack(path)
        self._assert_capture_rejected(
            path, 'signed package source revision', commit='b' * 40)

    def test_manual_capture_rejects_mismatched_public_repository(self):
        path = self._manifest()
        self._record_wack(path)
        self._assert_capture_rejected(
            path, 'signed package source revision', repository='other/easysort')

    def test_manual_capture_rejects_failed_unsigned_verification(self):
        path = self._manifest()
        self._record_wack(path)
        self._assert_capture_rejected(
            path, 'Strict roundtrip failed',
            unsigned_error=signed_smoke.sign_msix.SigningError(
                'Strict roundtrip failed'))

    def test_manual_capture_rejects_failed_signed_derivation(self):
        path = self._manifest()
        self._record_wack(path)
        self._assert_capture_rejected(
            path, 'Derivation failed',
            derivation_error=signed_smoke.sign_msix.SigningError('Derivation failed'))

    def test_manual_capture_rejects_failed_live_signature(self):
        path = self._manifest()
        self._record_wack(path)
        self._assert_capture_rejected(
            path, 'SignTool failed',
            signature_error=signed_smoke.sign_msix.SigningError('SignTool failed'))

    def test_manual_capture_rejects_unapproved_or_replaced_input(self):
        path = self._manifest(approve=False)
        value = json.loads(path.read_text(encoding='utf-8'))
        digest = signing_manifest.pre_signing_sha256(value)
        command = ['record', *self._cli_inputs(),
                   '--signing-manifest', str(path),
                   '--approved-public-commit', self.commit,
                   '--approved-manifest-sha256', digest,
                   '--output', str(self.root / signed_smoke.EVIDENCE_NAME)]
        with mock.patch.object(
                signed_smoke.installed, 'capture_live_installed_smoke') as live:
            self.assertEqual(signed_smoke.main(command), 1)
            signing_manifest.record_approval(
                path, approved_public_commit=self.commit,
                approved_manifest_sha256=digest)
            self._record_wack(path)
            original = path.read_bytes()
            collision = command.copy()
            collision[collision.index('--smoke-log') + 1] = str(path)
            self.assertEqual(signed_smoke.main(collision), 1)
            self.assertEqual(path.read_bytes(), original)
            self.log.unlink()
            self.unsigned.write_bytes(b'substitute')
            self.assertEqual(signed_smoke.main(command), 1)
            live.assert_not_called()

    def test_workflow_verify_requires_matching_explicit_identity(self):
        evidence = self.root / signed_smoke.EVIDENCE_NAME
        command = [
            'verify', '--evidence', str(evidence), *self._cli_inputs(),
            '--repository', 'autodesa/easysort', '--source-commit', self.commit,
            '--run-id', '123', '--run-attempt', '2',
        ]
        with ExitStack() as stack:
            for patch in self._patches():
                stack.enter_context(patch)
            actual = signed_smoke.record_evidence(evidence, **self._inputs())
            self.assertNotIn('execution', actual)
            self.assertEqual(actual['workflow'], {
                'repository': 'autodesa/easysort', 'source_commit': self.commit,
                'workflow_run_id': 123, 'workflow_run_attempt': 2,
            })
            self.assertEqual(signed_smoke.main(command), 0)
            command[-1] = '3'
            self.assertEqual(signed_smoke.main(command), 1)
        with self.assertRaises(SystemExit):
            signed_smoke.parse_args(command[:-2])
        with self.assertRaises(SystemExit):
            signed_smoke.parse_args(
                [*command, '--signing-manifest', 'SIGNING-MANIFEST.json'])

    def test_final_signed_evidence_is_hash_and_source_bound(self):
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3] as live_signature, \
                patches[4], patches[5], patches[6], patches[7], patches[8], \
                patches[9], patches[10]:
            value = signed_smoke.build_evidence(**self._inputs())
        self.assertEqual(value['evidence_type'], signed_smoke.EVIDENCE_TYPE)
        self.assertEqual(value['schema_version'], 3)
        self.assertEqual(
            value['package']['signed_msix']['sha256'],
            signed_smoke.installed.sha256_file(self.signed))
        self.assertEqual(value['workflow']['source_commit'], self.commit)
        self.assertEqual(
            value['framework']['resolved_runtime']['package_full_name'],
            self.framework_full)
        self.assertTrue(value['signing']['platform_verified'])
        live_signature.assert_called_once()

    def test_changed_signing_evidence_is_rejected(self):
        value = json.loads(self.signing.read_text(encoding='utf-8'))
        value['signed_package']['sha256'] = 'f' * 64
        self.signing.write_text(json.dumps(value), encoding='utf-8')
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
                patches[5], patches[6], patches[7], patches[8], patches[9], \
                patches[10], self.assertRaisesRegex(
                    signed_smoke.SignedInstallSmokeError,
                    'does not bind'):
            signed_smoke.build_evidence(**self._inputs())

    def test_legacy_signing_evidence_schema_is_rejected(self):
        value = json.loads(self.signing.read_text(encoding='utf-8'))
        value['schema_version'] = 3
        self.signing.write_text(json.dumps(value), encoding='utf-8')
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
                patches[5], patches[6], patches[7], patches[8], patches[9], \
                patches[10], self.assertRaisesRegex(
                    signed_smoke.SignedInstallSmokeError,
                    'does not bind'):
            signed_smoke.build_evidence(**self._inputs())

    def test_final_evidence_accepts_newer_store_signed_runtime(self):
        higher_version = '14.0.34000.0'
        higher_full = (
            self.dependency['Name'] + '_' + higher_version
            + '_x64__8wekyb3d8bbwe')
        capture = json.loads(json.dumps(self.live_capture))
        capture['framework']['version'] = higher_version
        capture['framework']['package_full_name'] = higher_full
        capture['framework']['install_location'] = (
            'C:\\Program Files\\WindowsApps\\' + higher_full)
        inputs = self._inputs()
        inputs['framework_package_full_name'] = higher_full
        inputs['live_capture'] = capture
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
                patches[5], patches[6], patches[7], patches[8], patches[9], \
                patches[10]:
            value = signed_smoke.build_evidence(**inputs)
        resolved = value['framework']['resolved_runtime']
        self.assertEqual(resolved['package_full_name'], higher_full)
        self.assertFalse(resolved['matches_reference_appx'])

    def test_live_record_uses_os_returned_identity_and_capture(self):
        output = self.root / signed_smoke.EVIDENCE_NAME
        package_full = 'autodesa.EasySort_1.0.0.0_x64__abcdefghijklm'
        family = 'autodesa.EasySort_abcdefghijklm'
        capture = self.live_capture
        inputs = self._inputs()
        for name in (
                'smoke_log', 'package_full_name', 'package_family_name',
                ):
            inputs.pop(name)
        expected = {'schema_version': 3, 'captured': True}
        with (
                mock.patch.object(
                    signed_smoke.installed, 'capture_live_installed_smoke',
                    return_value=capture) as live,
                mock.patch.object(
                    signed_smoke, 'build_evidence', return_value=expected)
                as build):
            value = signed_smoke.record_live_evidence(
                output, smoke_log=self.log, **inputs)
        self.assertEqual(value, expected)
        live.assert_called_once()
        self.assertEqual(build.call_args.kwargs['package_full_name'], package_full)
        self.assertEqual(build.call_args.kwargs['package_family_name'], family)
        self.assertIs(build.call_args.kwargs['live_capture'], capture)
        self.assertEqual(json.loads(output.read_text()), expected)

    def test_transcript_verifier_rejects_legacy_claim_only_record(self):
        evidence = self.root / signed_smoke.EVIDENCE_NAME
        evidence.write_text(json.dumps({
            'workflow': {},
            'package': {'installed_identity': {
                'package_full_name': 'forged',
                'package_family_name': 'forged',
            }},
            'framework': {'package_full_name': self.framework_full},
        }), encoding='utf-8')
        with self.assertRaisesRegex(
                signed_smoke.SignedInstallSmokeError, 'live-capture'):
            signed_smoke.verify_evidence_from_record(
                evidence, unsigned_msix=self.unsigned,
                signed_msix=self.signed,
                roundtrip_evidence=self.roundtrip,
                signing_evidence=self.signing,
                framework_appx=self.framework,
                framework_package_full_name=self.framework_full,
                smoke_log=self.log)


if __name__ == '__main__':
    unittest.main()
