# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
                (self.signed, b'signed'),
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
        self.release_input = {
            'name': self.unsigned.name,
            'sha256': '1' * 64,
            'size': self.unsigned.stat().st_size,
            'identity': self.identity,
            'manifest_sha256': '2' * 64,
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

    def _patches(self):
        build_info = (
            f'Source-Commit: {self.commit}\n'
            'Source-Repository: https://github.com/autodesa/sort_photos_ai\n'
        ).encode()

        def member_bytes(_package, _inventory, name):
            if name == 'AppxManifest.xml':
                return b'<Package/>'
            if name == 'BUILD-INFO.txt':
                return build_info
            raise AssertionError(name)

        return (
            mock.patch.object(
                signed_smoke.sign_msix, 'verify_strict_unsigned_package',
                return_value=self.release_input),
            mock.patch.object(
                signed_smoke.sign_msix, 'verify_signed_derivation',
                return_value=self.derivation),
            mock.patch.object(
                signed_smoke.sign_msix, 'find_signtool',
                return_value=self.root / 'SignTool.exe'),
            mock.patch.object(
                signed_smoke.sign_msix, 'verify_package_signature'),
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
            'repository': 'autodesa/sort_photos_ai',
            'source_commit': self.commit,
            'run_id': '123',
            'run_attempt': '2',
            'signtool': self.root / 'SignTool.exe',
            'project_root': self.root,
            'trusted_source_manifest': self.trusted,
        }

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
