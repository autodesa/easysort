# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path, PureWindowsPath
from unittest import mock
from xml.sax.saxutils import escape

from tools import build_msix
from tools import store_vclibs_installed_smoke as smoke


COMMIT = '1' * 40
PUBLISHER_ID = 'abc123def456g'
CONTENT_TYPES_UNSIGNED = (
    f'<Types xmlns="{smoke.sign_msix.CONTENT_TYPES_NAMESPACE}">'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/AppxBlockMap.xml" '
    'ContentType="application/vnd.ms-appx.blockmap+xml"/>'
    '</Types>').encode()
CONTENT_TYPES_SIGNED = (
    f'<Types xmlns="{smoke.sign_msix.CONTENT_TYPES_NAMESPACE}">'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/AppxBlockMap.xml" '
    'ContentType="application/vnd.ms-appx.blockmap+xml"/>'
    '<Override PartName="/AppxSignature.p7x" '
    'ContentType="application/vnd.ms-appx.signature"/>'
    '<Override PartName="/AppxMetadata/CodeIntegrity.cat" '
    'ContentType="application/vnd.ms-pkiseccat"/>'
    '</Types>').encode()


class InstalledMsixVclibsSmokeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.framework = (
            self.root / 'Microsoft.VCLibs.x64.14.00.Desktop.appx')
        self.framework.write_bytes(b'pinned framework fixture')
        self.framework_digest = hashlib.sha256(
            self.framework.read_bytes()).hexdigest()
        self.policy = self.root / 'windows_numpy_toolchain.json'
        self.policy_value = {
            'schema_version': 1,
            'numpy_distribution': {
                'name': 'numpy',
                'version': '2.5.4',
                'bundled_runtime': {
                    'filename_pattern':
                        r'^msvcp140-[0-9a-f]{32}\.dll$',
                    'filename': 'msvcp140-' + ('a' * 32) + '.dll',
                    'sha256': 'a' * 64,
                    'size': 10,
                },
            },
            'store_framework': {
                'name': 'Microsoft.VCLibs.140.00.UWPDesktop',
                'publisher': (
                    'CN=Microsoft Corporation, O=Microsoft Corporation, '
                    'L=Redmond, S=Washington, C=US'),
                'min_version': '14.0.33321.0',
                'replacement_import': 'msvcp140.dll',
                'reviewed_required_exports': ['export'],
                'reference_appx': {
                    'filename': self.framework.name,
                    'sha256': self.framework_digest,
                    'size': self.framework.stat().st_size,
                    'identity_version': '14.0.33321.0',
                    'msvcp140_sha256': 'b' * 64,
                    'msvcp140_size': 20,
                },
            },
            'microsoft_redistributable_evidence': {},
            'rtools_build_provenance': {},
        }
        self.policy.write_text(
            json.dumps(self.policy_value, sort_keys=True), encoding='utf-8')
        self.identity = {
            'Name': 'EasySort.DevelopmentCandidate',
            'Publisher': 'CN=EasySort Development Candidate',
            'Version': '1.0.0.0',
            'ProcessorArchitecture': 'x64',
        }
        self.package_full_name = (
            'EasySort.DevelopmentCandidate_1.0.0.0_x64__' + PUBLISHER_ID)
        self.package_family_name = (
            'EasySort.DevelopmentCandidate_' + PUBLISHER_ID)
        self.framework_full_name = (
            'Microsoft.VCLibs.140.00.UWPDesktop_14.0.33321.0_x64__'
            + smoke.MICROSOFT_PUBLISHER_ID)
        self.worker = b'MZ worker fixture'
        loose_root = (
            self.root if os.name == 'nt'
            else Path('//' + str(self.root).lstrip('/')))
        self.loose = loose_root / 'store-development-unpacked'
        self.loose.mkdir()
        (self.loose / 'AppxManifest.xml').write_bytes(self._manifest())
        (self.loose / 'EasySortWorker.exe').write_bytes(self.worker)
        package_location = str(PureWindowsPath(str(self.loose)))
        framework_location = (
            'C:\\Program Files\\WindowsApps\\' + self.framework_full_name)
        self.live_capture = {
            'capture_method': smoke.LIVE_CAPTURE_METHOD,
            'package': {
                'full_name': self.package_full_name,
                'family_name': self.package_family_name,
                'publisher': self.identity['Publisher'],
                'install_location': package_location,
                'is_development_mode': True,
                'signature_kind': 'None',
            },
            'installed_worker': {
                'path': package_location + '\\EasySortWorker.exe',
                'sha256': hashlib.sha256(self.worker).hexdigest(),
                'size': len(self.worker),
            },
            'framework': {
                'name': self.policy_value['store_framework']['name'],
                'version': '14.0.33321.0',
                'architecture': 'x64',
                'package_full_name': self.framework_full_name,
                'package_family_name': (
                    self.policy_value['store_framework']['name'] + '_'
                    + smoke.MICROSOFT_PUBLISHER_ID),
                'publisher': self.policy_value['store_framework']['publisher'],
                'publisher_id': smoke.MICROSOFT_PUBLISHER_ID,
                'install_location': framework_location,
                'is_development_mode': False,
                'signature_kind': 'Store',
            },
            'launch': {
                'method': smoke.LAUNCH_METHOD,
                'application_id': smoke.APPLICATION_ID,
                'arguments': list(smoke.SMOKE_ARGUMENTS),
                'exit_code': 0,
                'exit_capture': smoke.EXIT_CAPTURE_METHOD,
            },
        }
        self.build_info = (
            f'Source-Commit: {COMMIT}\n'
            'Automated-Release-Content-Verified: false - development only\n'
            'Public-Release-Ready: false - development only\n').encode()
        self.source_manifest_value = {
            'schema_version': 1,
            'target': {},
            'package_source_map': {},
            'supplemental_source_sets': [],
            'git_sources': [],
            'sources': [],
            'release_blockers': [{
                'id': smoke.BLOCKER_ID,
                'resolved': False,
                'description': 'Verify installed VCLibs package context.',
            }],
        }
        self.source_manifest = (
            json.dumps(self.source_manifest_value, sort_keys=True)
            .encode('utf-8'))
        policy_digest = hashlib.sha256(self.policy.read_bytes()).hexdigest()
        self.transform_value = {
            'schema_version': 1,
            'transform': 'numpy-msvcp140-to-store-vclibs',
            'policy_sha256': policy_digest,
            'framework_reference': {
                'filename': self.framework.name,
                'sha256': self.framework_digest,
                'size': self.framework.stat().st_size,
                'identity': {
                    'name': self.policy_value['store_framework']['name'],
                    'publisher':
                        self.policy_value['store_framework']['publisher'],
                    'version': '14.0.33321.0',
                    'architecture': 'x64',
                },
            },
        }
        self.inventory_value = {
            'schema_version': 1,
            'complete': True,
            'errors': [],
            'binary_count': 1,
            'binaries': [{
                'path': 'EasySortWorker.exe',
                'size': len(self.worker),
                'sha256': hashlib.sha256(self.worker).hexdigest(),
            }],
        }
        self.unsigned = self.root / 'development-unsigned.msix'
        self.signed = self.root / 'development-installed-smoke.msix'
        members = {
            'AppxManifest.xml': self._manifest(),
            'EasySortWorker.exe': self.worker,
            'BUILD-INFO.txt': self.build_info,
            'windows_numpy_toolchain.json': self.policy.read_bytes(),
            'STORE-VCLIBS-EVIDENCE.json': json.dumps(
                self.transform_value, sort_keys=True).encode(),
            'WINDOWS-BINARY-INVENTORY.json': json.dumps(
                self.inventory_value, sort_keys=True).encode(),
            smoke.sign_msix.encode_opc_file_name(
                'Third-Party Sources/manifest.json'): self.source_manifest,
            '[Content_Types].xml': CONTENT_TYPES_UNSIGNED,
        }
        self._write_package(self.unsigned, members)
        self._write_package(
            self.signed, {
                **members,
                '[Content_Types].xml': CONTENT_TYPES_SIGNED,
                'AppxSignature.p7x': b'dev signature',
                'AppxMetadata/CodeIntegrity.cat': b'dev catalog',
            })
        self.roundtrip = self.root / 'development-unsigned.msix.roundtrip.json'
        self.roundtrip.write_text(json.dumps({
            'schema_version': 1,
            'unsigned': True,
            'msix': self.unsigned.name,
            'msix_sha256': smoke.sha256_file(self.unsigned),
            'msix_size': self.unsigned.stat().st_size,
            'identity': self.identity,
            'staged_file_count': len(members),
            'unpacked_file_count': len(members),
            'makeappx_generated_files': [],
            'strict_release_gates': False,
        }), encoding='utf-8')
        self.log = self.root / smoke.LOG_NAME
        self.log.write_text(
            'NumPy VCLibs smoke test passed: NumPy 2.5.4\n'
            'Loaded msvcp140.dll: '
            'C:\\Program Files\\WindowsApps\\'
            f'{self.framework_full_name}\\msvcp140.dll\n'
            'Loaded msvcp140.dll bytes: '
            f'SHA256={"b" * 64} Size=20 Path='
            'C:\\Program Files\\WindowsApps\\'
            f'{self.framework_full_name}\\msvcp140.dll\n',
            encoding='utf-8')
        self.output = self.root / smoke.EVIDENCE_NAME
        self.signtool = self.root / 'signtool.exe'
        self.signtool.write_bytes(b'MZ test signtool fixture')
        self.framework_result = {
            'filename': self.framework.name,
            'sha256': self.framework_digest,
            'size': self.framework.stat().st_size,
            'identity': {
                'name': self.policy_value['store_framework']['name'],
                'publisher': self.policy_value['store_framework']['publisher'],
                'version': '14.0.33321.0',
                'architecture': 'x64',
            },
            'msvcp140_sha256': 'b' * 64,
            'msvcp140_size': 20,
            'reviewed_exports': ['export'],
        }

    def tearDown(self):
        self.temporary.cleanup()

    def _manifest(self) -> bytes:
        publisher = escape(self.policy_value['store_framework']['publisher'])
        return f'''<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="{smoke.FOUNDATION_NAMESPACE}">
  <Identity Name="{self.identity['Name']}"
    Publisher="{self.identity['Publisher']}"
    Version="{self.identity['Version']}" ProcessorArchitecture="x64" />
  <Dependencies><PackageDependency
    Name="{self.policy_value['store_framework']['name']}"
    Publisher="{publisher}"
    MinVersion="{self.policy_value['store_framework']['min_version']}" />
  </Dependencies>
  <Applications><Application Id="EasySort" Executable="EasySort.exe"
    EntryPoint="Windows.FullTrustApplication" /></Applications>
</Package>'''.encode()

    @staticmethod
    def _write_package(path: Path, members: dict[str, bytes]) -> None:
        with zipfile.ZipFile(path, 'w') as archive:
            for name, data in members.items():
                archive.writestr(name, data)

    def inputs(self, **changes):
        values = {
            'unsigned_msix': self.unsigned,
            'signed_msix': self.signed,
            'roundtrip_evidence': self.roundtrip,
            'framework_appx': self.framework,
            'policy_path': self.policy,
            'smoke_log': self.log,
            'package_full_name': self.package_full_name,
            'package_family_name': self.package_family_name,
            'framework_package_full_name': self.framework_full_name,
            'live_capture': self.live_capture,
            'certificate_thumbprint': 'A' * 40,
            'repository': 'autodesa/sort_photos_ai',
            'source_commit': COMMIT,
            'run_id': '42',
            'run_attempt': '3',
            'signature_verifier': (
                lambda _package, _tool, _thumbprint: None),
        }
        values.update(changes)
        return values

    def record(self):
        with mock.patch.object(
                smoke.prepare_store_vclibs, 'verify_framework',
                return_value=self.framework_result):
            return smoke.record_evidence(self.output, **self.inputs())

    @staticmethod
    def _valid_development_signtool_output(thumbprint: str) -> str:
        return (
            '\x1b[36mVerifying: development-installed-smoke.msix\x1b[0m\n'
            'Signature Index: 0 (Primary Signature)\n'
            'Hash of file (sha256): ABCDEF0123456789\n'
            'SignTool Error: A certificate chain processed, but terminated '
            'in a root\n'
            '    certificate which is not trusted by the trust provider.\n'
            'Signing Certificate Chain:\n'
            f'    SHA1 hash: {thumbprint}\n'
            'File is not timestamped.\n'
            'Number of files successfully Verified: 0\n'
            'Number of warnings: 0\n'
            'Number of errors: 1\n')

    def test_development_signature_verifier_accepts_only_exact_trust_error(self):
        thumbprint = 'AB' * 20
        runner = mock.Mock(return_value=subprocess.CompletedProcess(
            args=[], returncode=1,
            stdout=self._valid_development_signtool_output(thumbprint),
            stderr=''))

        smoke.verify_development_package_signature(
            self.signed, self.signtool, thumbprint.lower(),
            process_runner=runner)

        # SignTool /all has used different success-summary labels across SDK
        # releases. The exact trust error, signer, error/warning counts, hash,
        # signature index, and timestamp state are the stable security gates.
        output_without_file_summary = (
            self._valid_development_signtool_output(thumbprint).replace(
                'Number of files successfully Verified: 0\n', ''))
        runner_without_summary = mock.Mock(
            return_value=subprocess.CompletedProcess(
                args=[], returncode=1, stdout=output_without_file_summary,
                stderr=''))
        smoke.verify_development_package_signature(
            self.signed, self.signtool, thumbprint,
            process_runner=runner_without_summary)

        runner.assert_called_once_with(
            [str(self.signtool.resolve()), 'verify', '/pa', '/v', '/all',
             str(self.signed.absolute())],
            check=False, shell=False, capture_output=True, text=True,
            encoding='utf-8', errors='replace',
            timeout=smoke.DEVELOPMENT_SIGNATURE_TIMEOUT_SECONDS)

    def test_development_signature_verifier_rejects_unexpected_results(self):
        thumbprint = 'AB' * 20
        valid = self._valid_development_signtool_output(thumbprint)
        cases = {
            'unexpected trusted result': (0, valid),
            'unexpected process exit': (2, valid),
            'wrong signer': (1, valid.replace(thumbprint, 'CD' * 20)),
            'other trust error': (
                1, valid.replace(
                    'SignTool Error: A certificate chain processed, but '
                    'terminated in a root\n'
                    '    certificate which is not trusted by the trust '
                    'provider.',
                    'SignTool Error: The file digest is invalid.')),
            'extra error': (
                1, valid + 'SignTool Error: An extra error occurred.\n'),
            'warning': (
                1, valid.replace(
                    'Number of warnings: 0', 'Number of warnings: 1')),
            'wrong error count': (
                1, valid.replace(
                    'Number of errors: 1', 'Number of errors: 2')),
            'multiple signatures': (
                1, valid.replace(
                    'Signature Index: 0 (Primary Signature)',
                    'Signature Index: 0 (Primary Signature)\n'
                    'Signature Index: 0 (Primary Signature)')),
            'timestamped': (
                1, valid.replace(
                    'File is not timestamped.',
                    'The signature is timestamped.')),
            'missing package hash': (
                1, valid.replace('Hash of file (sha256):', 'File hash:')),
        }
        for label, (returncode, output) in cases.items():
            with self.subTest(label=label):
                runner = mock.Mock(return_value=subprocess.CompletedProcess(
                    args=[], returncode=returncode,
                    stdout=output, stderr=''))
                with self.assertRaisesRegex(
                        smoke.InstalledSmokeError,
                        'exact permitted self-signed trust failure'):
                    smoke.verify_development_package_signature(
                        self.signed, self.signtool, thumbprint,
                        process_runner=runner)

    def test_development_signature_verifier_validates_input_and_runtime(self):
        runner = mock.Mock()
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'thumbprint is invalid'):
            smoke.verify_development_package_signature(
                self.signed, self.signtool, 'not-a-thumbprint',
                process_runner=runner)
        runner.assert_not_called()

        runner.side_effect = subprocess.TimeoutExpired('signtool', 300)
        with self.assertRaisesRegex(smoke.InstalledSmokeError, 'timed out'):
            smoke.verify_development_package_signature(
                self.signed, self.signtool, 'AB' * 20,
                process_runner=runner)

        runner.reset_mock(side_effect=True)
        runner.side_effect = OSError('cannot execute')
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'Could not run'):
            smoke.verify_development_package_signature(
                self.signed, self.signtool, 'AB' * 20,
                process_runner=runner)

    def test_build_evidence_passes_normalized_thumbprint_to_verifier(self):
        verifier = mock.Mock()
        with mock.patch.object(
                smoke.prepare_store_vclibs, 'verify_framework',
                return_value=self.framework_result):
            value = smoke.build_evidence(**self.inputs(
                certificate_thumbprint=('ab ' * 19) + 'ab',
                signature_verifier=verifier))
        verifier.assert_called_once_with(
            self.signed.absolute(), None, 'AB' * 20)
        self.assertEqual(value['schema_version'], 5)
        self.assertTrue(
            value['signature']['signtool_integrity_verified'])
        self.assertEqual(
            value['signature']['signtool_trust_result'],
            smoke.DEVELOPMENT_TRUST_RESULT)
        self.assertFalse(value['signature']['chain_trusted'])
        self.assertEqual(value['signature']['trust_store'], 'none')
        self.assertEqual(value['runtime_registration'], {
            'mode': smoke.DEVELOPMENT_REGISTRATION_MODE,
            'source': smoke.DEVELOPMENT_REGISTRATION_SOURCE,
            'signed_package_installed': False,
            'windows_package_context_verified': True,
        })

    def test_build_evidence_requires_live_appx_deployment_capture(self):
        verifier = mock.Mock()
        with (mock.patch.object(
                  smoke.prepare_store_vclibs, 'verify_framework',
                  return_value=self.framework_result),
              self.assertRaisesRegex(
                  smoke.InstalledSmokeError, 'live Appx deployment')):
            smoke.build_evidence(**self.inputs(
                live_capture=None, signature_verifier=verifier))
        verifier.assert_not_called()

    def _live_response(self, **changes):
        package_location = self.live_capture['package']['install_location']
        framework_location = self.live_capture['framework']['install_location']
        value = {
            'package_full_name': self.package_full_name,
            'package_family_name': self.package_family_name,
            'package_publisher': self.identity['Publisher'],
            'package_install_location': package_location,
            'package_is_development_mode': True,
            'package_signature_kind': 'None',
            'worker_path': package_location + '\\EasySortWorker.exe',
            'worker_sha256': hashlib.sha256(self.worker).hexdigest(),
            'worker_size': len(self.worker),
            'framework_name': self.policy_value['store_framework']['name'],
            'framework_version': '14.0.33321.0',
            'framework_architecture': 'X64',
            'framework_package_full_name': self.framework_full_name,
            'framework_package_family_name': (
                self.policy_value['store_framework']['name'] + '_'
                + smoke.MICROSOFT_PUBLISHER_ID),
            'framework_publisher':
                self.policy_value['store_framework']['publisher'],
            'framework_publisher_id': smoke.MICROSOFT_PUBLISHER_ID,
            'framework_install_location': framework_location,
            'framework_is_development_mode': False,
            'framework_signature_kind': 'Store',
            'smoke_exit_code': 0,
            'smoke_output': [
                'NumPy VCLibs smoke test passed: NumPy 2.5.4',
                'Loaded msvcp140.dll: C:\\Program Files\\WindowsApps\\'
                f'{self.framework_full_name}\\msvcp140.dll',
                'Loaded msvcp140.dll bytes: '
                f'SHA256={"b" * 64} Size=20 Path='
                'C:\\Program Files\\WindowsApps\\'
                f'{self.framework_full_name}\\msvcp140.dll',
            ],
        }
        value.update(changes)
        return value

    def _powershell(self):
        path = self.root / 'powershell.exe'
        path.write_bytes(b'MZ test PowerShell')
        return path

    def test_live_capture_queries_os_launches_worker_and_owns_log(self):
        self.log.unlink()
        captured = {}

        def run(command, **_kwargs):
            script_path = Path(command[command.index('-File') + 1])
            captured['script_path'] = script_path
            captured['script'] = script_path.read_text(encoding='utf-8-sig')
            return mock.Mock(
                returncode=0, stdout=json.dumps(self._live_response()),
                stderr='')

        runner = mock.Mock(side_effect=run)
        value = smoke.capture_live_installed_smoke(
            signed_msix=self.signed, loose_layout=self.loose,
            framework_package_full_name=self.framework_full_name,
            policy_path=self.policy,
            smoke_log=self.log, powershell=self._powershell(),
            process_runner=runner, platform='win32')
        self.assertEqual(value, self.live_capture)
        self.assertIn('NumPy VCLibs smoke test passed', self.log.read_text())
        command = runner.call_args.args[0]
        self.assertFalse(runner.call_args.kwargs['shell'])
        self.assertEqual(
            runner.call_args.kwargs['timeout'],
            smoke.LIVE_CAPTURE_TIMEOUT_SECONDS)
        self.assertIn('-ExecutionPolicy', command)
        self.assertEqual(command[command.index('-ExecutionPolicy') + 1], 'Bypass')
        self.assertIn('-File', command)
        self.assertNotIn('-EncodedCommand', command)
        script = captured['script']
        self.assertFalse(captured['script_path'].exists())
        self.assertIn('Get-AppxPackage', script)
        self.assertIn('Invoke-CommandInDesktopPackage', script)
        self.assertIn("-AppId 'EasySort'", script)
        self.assertNotIn('-ApplicationId', script)
        self.assertIn("'EasySort-Appx-Smoke-'", script)
        self.assertIn("'worker-output.log'", script)
        self.assertIn("'worker-error.log'", script)
        self.assertIn("'wrapper-status.json'", script)
        self.assertIn("'wrapper-started.txt'", script)
        self.assertIn('request.capture_parent', script)
        self.assertNotIn(
            '$captureRoot = Join-Path ([IO.Path]::GetTempPath())', script)
        self.assertIn(
            'The package-context capture parent must be outside virtualized',
            script)
        self.assertNotIn("'*S-1-15-2-1:(OI)(CI)(M)'", script)
        self.assertNotIn('run-smoke.cmd', script)
        self.assertNotIn('$env:ComSpec', script)
        self.assertIn('Start-Process', script)
        self.assertIn('-RedirectStandardOutput', script)
        self.assertIn('-RedirectStandardError', script)
        self.assertIn('$process.WaitForExit(', script)
        self.assertIn('$process.ExitCode', script)
        self.assertIn("-Command $innerPowerShell", script)
        self.assertIn("-EncodedCommand ' + $innerCommand", script)
        self.assertIn('Write-AtomicJson', script)
        self.assertIn('Out-Null', script)
        self.assertIn('The package-context wrapper result timed out ', script)
        self.assertIn('$packageContextResultTimeoutSeconds = 240', script)
        self.assertIn('$packageContextPollMilliseconds = 100', script)
        self.assertIn(
            '$packageContextOutputMaxBytes = 2 * 1024 * 1024', script)
        self.assertIn('[IO.FileAttributes]::ReparsePoint', script)
        self.assertIn('[IO.File]::ReadAllLines($outputFile)', script)
        self.assertIn(
            'Start-Sleep -Milliseconds $packageContextPollMilliseconds',
            script)
        self.assertIn('Remove-Item -LiteralPath $captureRoot', script)
        self.assertIn(
            'Could not remove the private package-context capture directory.',
            script)
        self.assertIn("$ProgressPreference = 'SilentlyContinue'", script)
        self.assertNotIn('$capturedOutput', script)
        self.assertNotIn('-PreventBreakaway 2>&1', script)
        request = json.loads(runner.call_args.kwargs['input'])
        self.assertEqual(request['identity_name'], self.identity['Name'])
        self.assertEqual(
            Path(request['capture_parent']), self.signed.parent.absolute())
        self.assertEqual(
            request['expected_install_location'], str(self.loose.absolute()))
        self.assertIn('IsDevelopmentMode', script)
        self.assertIn('SignatureKind', script)
        self.assertIn('expected_install_location', script)
        self.assertIn('$frameworks.Count -ne 1', script)
        self.assertNotIn('$allFrameworks.Count -ne 1', script)
        self.assertEqual(
            request['framework_min_version'],
            self.policy_value['store_framework']['min_version'])

    def test_live_capture_times_out_fail_closed_without_writing_log(self):
        self.log.unlink()
        runner = mock.Mock(side_effect=subprocess.TimeoutExpired(
            cmd='powershell.exe', timeout=smoke.LIVE_CAPTURE_TIMEOUT_SECONDS))
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'timed out after 300 seconds'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                policy_path=self.policy,
                smoke_log=self.log, powershell=self._powershell(),
                process_runner=runner, platform='win32')
        self.assertEqual(
            runner.call_args.kwargs['timeout'],
            smoke.LIVE_CAPTURE_TIMEOUT_SECONDS)
        self.assertFalse(self.log.exists())
        self.assertEqual(
            list(self.signed.parent.glob('.easysort-live-capture-*.ps1')), [])

    def test_live_capture_rejects_installed_worker_hash_mismatch(self):
        self.log.unlink()
        runner = mock.Mock(return_value=mock.Mock(
            returncode=0,
            stdout=json.dumps(self._live_response(worker_sha256='0' * 64)),
            stderr=''))
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'installed worker differs'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                policy_path=self.policy,
                smoke_log=self.log, powershell=self._powershell(),
                process_runner=runner, platform='win32')
        self.assertFalse(self.log.exists())

    def test_live_capture_rejects_non_loose_package_state(self):
        cases = {
            'development mode': {'package_is_development_mode': False},
            'signature kind': {'package_signature_kind': 'Developer'},
        }
        for label, changes in cases.items():
            with self.subTest(label=label):
                self.log.unlink(missing_ok=True)
                runner = mock.Mock(return_value=mock.Mock(
                    returncode=0,
                    stdout=json.dumps(self._live_response(**changes)),
                    stderr=''))
                with self.assertRaisesRegex(
                        smoke.InstalledSmokeError,
                        'unsigned loose registration'):
                    smoke.capture_live_installed_smoke(
                        signed_msix=self.signed,
                        loose_layout=self.loose,
                        policy_path=self.policy,
                        smoke_log=self.log,
                        powershell=self._powershell(),
                        process_runner=runner, platform='win32')
                self.assertFalse(self.log.exists())

    def test_live_capture_rejects_non_store_framework_state(self):
        cases = {
            'development mode': {'framework_is_development_mode': True},
            'signature kind': {'framework_signature_kind': 'None'},
        }
        for label, changes in cases.items():
            with self.subTest(label=label):
                self.log.unlink(missing_ok=True)
                runner = mock.Mock(return_value=mock.Mock(
                    returncode=0,
                    stdout=json.dumps(self._live_response(**changes)),
                    stderr=''))
                with self.assertRaisesRegex(
                        smoke.InstalledSmokeError, 'Store-signed package'):
                    smoke.capture_live_installed_smoke(
                        signed_msix=self.signed,
                        loose_layout=self.loose,
                        policy_path=self.policy,
                        smoke_log=self.log,
                        powershell=self._powershell(),
                        process_runner=runner, platform='win32')
                self.assertFalse(self.log.exists())

    def test_live_capture_rejects_wrong_framework_identity_fields(self):
        cases = {
            'name': {'framework_name': 'Untrusted.Framework'},
            'version': {'framework_version': '14.0.33322.0'},
            'architecture': {'framework_architecture': 'X86'},
            'family': {'framework_package_family_name': 'wrong_family'},
            'publisher': {'framework_publisher': 'CN=Untrusted'},
            'publisher id': {'framework_publisher_id': 'aaaaaaaaaaaaa'},
        }
        for label, changes in cases.items():
            with self.subTest(label=label):
                self.log.unlink(missing_ok=True)
                runner = mock.Mock(return_value=mock.Mock(
                    returncode=0,
                    stdout=json.dumps(self._live_response(**changes)),
                    stderr=''))
                with self.assertRaisesRegex(
                        smoke.InstalledSmokeError,
                        'framework .* differs from policy'):
                    smoke.capture_live_installed_smoke(
                        signed_msix=self.signed,
                        loose_layout=self.loose,
                        framework_package_full_name=self.framework_full_name,
                        policy_path=self.policy, smoke_log=self.log,
                        powershell=self._powershell(),
                        process_runner=runner, platform='win32')
                self.assertFalse(self.log.exists())

    def test_higher_store_framework_records_observed_runtime_bytes(self):
        self.log.unlink()
        higher_version = '14.0.33728.0'
        higher_full_name = (
            self.policy_value['store_framework']['name'] + '_'
            + higher_version + '_x64__' + smoke.MICROSOFT_PUBLISHER_ID)
        higher_location = 'C:\\Program Files\\WindowsApps\\' + higher_full_name
        runtime_path = higher_location + '\\msvcp140.dll'
        runner = mock.Mock(return_value=mock.Mock(
            returncode=0,
            stdout=json.dumps(self._live_response(
                framework_version=higher_version,
                framework_package_full_name=higher_full_name,
                framework_install_location=higher_location,
                smoke_output=[
                    'NumPy VCLibs smoke test passed: NumPy 2.5.4',
                    f'Loaded msvcp140.dll: {runtime_path}',
                    'Loaded msvcp140.dll bytes: '
                    f'SHA256={"c" * 64} Size=321 Path={runtime_path}',
                ])),
            stderr=''))
        capture = smoke.capture_live_installed_smoke(
            signed_msix=self.signed, loose_layout=self.loose,
            framework_package_full_name=higher_full_name,
            policy_path=self.policy, smoke_log=self.log,
            powershell=self._powershell(), process_runner=runner,
            platform='win32')
        with mock.patch.object(
                smoke.prepare_store_vclibs, 'verify_framework',
                return_value=self.framework_result):
            value = smoke.build_evidence(**self.inputs(
                framework_package_full_name=higher_full_name,
                live_capture=capture))
        self.assertEqual(value['schema_version'], 5)
        self.assertEqual(
            value['framework']['reference']['package_full_name'],
            self.framework_full_name)
        resolved = value['framework']['resolved_runtime']
        self.assertEqual(resolved['package_full_name'], higher_full_name)
        self.assertEqual(resolved['msvcp140_sha256'], 'c' * 64)
        self.assertEqual(resolved['msvcp140_size'], 321)
        self.assertFalse(resolved['matches_reference_appx'])
        self.assertFalse(
            value['smoke_test']['resolved_runtime_matches_reference'])

    def test_resolved_framework_below_minimum_is_rejected(self):
        lower = (
            self.policy_value['store_framework']['name']
            + '_14.0.33320.0_x64__' + smoke.MICROSOFT_PUBLISHER_ID)
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'below the package minimum'):
            smoke._validate_resolved_framework_full_name(
                self.policy_value, lower)

    def test_live_capture_rejects_other_install_location(self):
        self.log.unlink()
        runner = mock.Mock(return_value=mock.Mock(
            returncode=0,
            stdout=json.dumps(self._live_response(
                package_install_location='C:\\different\\loose')),
            stderr=''))
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'verified loose layout'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                policy_path=self.policy, smoke_log=self.log,
                powershell=self._powershell(), process_runner=runner,
                platform='win32')
        self.assertFalse(self.log.exists())

    def test_live_capture_rejects_wrong_loaded_framework_bytes(self):
        self.log.unlink()
        framework_path = (
            'C:\\Program Files\\WindowsApps\\'
            f'{self.framework_full_name}\\msvcp140.dll')
        runner = mock.Mock(return_value=mock.Mock(
            returncode=0,
            stdout=json.dumps(self._live_response(smoke_output=[
                'NumPy VCLibs smoke test passed: NumPy 2.5.4',
                f'Loaded msvcp140.dll: {framework_path}',
                'Loaded msvcp140.dll bytes: '
                f'SHA256={"0" * 64} Size=20 Path={framework_path}',
            ])),
            stderr=''))
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError,
                'reference VCLibs runtime bytes differ from policy'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                policy_path=self.policy, smoke_log=self.log,
                powershell=self._powershell(), process_runner=runner,
                platform='win32')
        self.assertFalse(self.log.exists())

    def test_live_capture_binds_loaded_runtime_to_live_framework_path(self):
        self.log.unlink()
        other_path = (
            'D:\\WindowsApps\\'
            f'{self.framework_full_name}\\msvcp140.dll')
        runner = mock.Mock(return_value=mock.Mock(
            returncode=0,
            stdout=json.dumps(self._live_response(smoke_output=[
                'NumPy VCLibs smoke test passed: NumPy 2.5.4',
                f'Loaded msvcp140.dll: {other_path}',
                'Loaded msvcp140.dll bytes: '
                f'SHA256={"b" * 64} Size=20 Path={other_path}',
            ])),
            stderr=''))
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'differs from live Appx state'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                policy_path=self.policy, smoke_log=self.log,
                powershell=self._powershell(), process_runner=runner,
                platform='win32')
        self.assertFalse(self.log.exists())

    def test_live_capture_rejects_ambiguous_or_failed_os_query(self):
        self.log.unlink()
        runner = mock.Mock(return_value=mock.Mock(
            returncode=1, stdout='',
            stderr='The exact EasySort package is not registered exactly once.'))
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'registered exactly once'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                policy_path=self.policy,
                smoke_log=self.log, powershell=self._powershell(),
                process_runner=runner, platform='win32')

        runner = mock.Mock(return_value=mock.Mock(
            returncode=1, stdout='',
            stderr=(
                'The resolved VCLibs framework is missing, ambiguous, '
                'or untrusted.')))
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'ambiguous, or untrusted'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                framework_package_full_name=self.framework_full_name,
                policy_path=self.policy, smoke_log=self.log,
                powershell=self._powershell(), process_runner=runner,
                platform='win32')

    def test_live_capture_rejects_nonzero_worker_even_with_success_line(self):
        self.log.unlink()
        runner = mock.Mock(return_value=mock.Mock(
            returncode=0,
            stdout=json.dumps(self._live_response(smoke_exit_code=9)),
            stderr=''))
        with self.assertRaisesRegex(smoke.InstalledSmokeError, 'exit cleanly'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                policy_path=self.policy,
                smoke_log=self.log, powershell=self._powershell(),
                process_runner=runner, platform='win32')
        self.assertFalse(self.log.exists())

    def test_live_capture_fails_closed_off_windows(self):
        self.log.unlink()
        runner = mock.Mock()
        with self.assertRaisesRegex(smoke.InstalledSmokeError, 'Windows'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                policy_path=self.policy,
                smoke_log=self.log, process_runner=runner, platform='linux')
        runner.assert_not_called()

    def test_live_capture_refuses_caller_supplied_log(self):
        runner = mock.Mock()
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'caller-provided'):
            smoke.capture_live_installed_smoke(
                signed_msix=self.signed, loose_layout=self.loose,
                policy_path=self.policy,
                smoke_log=self.log, powershell=self._powershell(),
                process_runner=runner, platform='win32')
        runner.assert_not_called()

    def test_record_and_verify_bind_every_input(self):
        value = self.record()
        self.assertEqual(value['workflow']['workflow_run_id'], 42)
        self.assertEqual(
            value['package']['source_commit'], COMMIT)
        self.assertFalse(value['official_release_signature'])
        self.assertEqual(
            value['package']['content'][
                'source_manifest_before_resolution']['path'],
            'Third-Party Sources/manifest.json')
        with mock.patch.object(
                smoke.prepare_store_vclibs, 'verify_framework',
                return_value=self.framework_result):
            verified = smoke.verify_evidence(self.output, **self.inputs())
        self.assertEqual(verified, value)

    def test_different_msix_is_rejected(self):
        self.record()
        other = self.root / 'other.msix'
        other.write_bytes(self.unsigned.read_bytes() + b'changed')
        with (mock.patch.object(
                  smoke.prepare_store_vclibs, 'verify_framework',
                  return_value=self.framework_result),
              self.assertRaises(smoke.InstalledSmokeError)):
            smoke.verify_evidence(
                self.output, **self.inputs(unsigned_msix=other))

    def test_different_workflow_run_is_rejected(self):
        self.record()
        with (mock.patch.object(
                  smoke.prepare_store_vclibs, 'verify_framework',
                  return_value=self.framework_result),
              self.assertRaisesRegex(
                  smoke.InstalledSmokeError, 'does not reproduce')):
            smoke.verify_evidence(
                self.output, **self.inputs(run_id='43'))

    def test_runtime_registration_claims_are_not_malleable(self):
        for field, changed in (
                ('mode', 'signed-msix-installation'),
                ('source', 'unverified-layout'),
                ('signed_package_installed', True),
                ('windows_package_context_verified', False)):
            with self.subTest(field=field):
                self.output.unlink(missing_ok=True)
                value = self.record()
                value['runtime_registration'][field] = changed
                self.output.write_text(json.dumps(value), encoding='utf-8')
                with (mock.patch.object(
                          smoke.prepare_store_vclibs, 'verify_framework',
                          return_value=self.framework_result),
                      self.assertRaisesRegex(
                          smoke.InstalledSmokeError, 'does not reproduce')):
                    smoke.verify_evidence(self.output, **self.inputs())

    def test_transcript_replay_rejects_tampered_live_worker_state(self):
        self.record()
        value = json.loads(self.output.read_text(encoding='utf-8'))
        value['package']['installed_identity']['live_capture'][
            'installed_worker']['sha256'] = '0' * 64
        self.output.write_text(json.dumps(value), encoding='utf-8')
        inputs = self.inputs()
        smoke_log = inputs.pop('smoke_log')
        with (mock.patch.object(
                  smoke.prepare_store_vclibs, 'verify_framework',
                  return_value=self.framework_result),
              self.assertRaisesRegex(
                  smoke.InstalledSmokeError, 'installed worker differs')):
            smoke.verify_evidence_from_record(
                self.output, smoke_log=smoke_log, **inputs)

    def test_transcript_replay_rejects_tampered_resolved_runtime(self):
        self.record()
        value = json.loads(self.output.read_text(encoding='utf-8'))
        value['framework']['resolved_runtime']['msvcp140_sha256'] = '0' * 64
        self.output.write_text(json.dumps(value), encoding='utf-8')
        inputs = self.inputs()
        smoke_log = inputs.pop('smoke_log')
        with (mock.patch.object(
                  smoke.prepare_store_vclibs, 'verify_framework',
                  return_value=self.framework_result),
              self.assertRaisesRegex(
                  smoke.InstalledSmokeError, 'does not reproduce')):
            smoke.verify_evidence_from_record(
                self.output, smoke_log=smoke_log, **inputs)

    def test_changed_log_is_rejected(self):
        self.record()
        self.log.write_text('forged success\n', encoding='utf-8')
        with (mock.patch.object(
                  smoke.prepare_store_vclibs, 'verify_framework',
                  return_value=self.framework_result),
              self.assertRaises(smoke.InstalledSmokeError)):
            smoke.verify_evidence(self.output, **self.inputs())

    def test_resolver_requires_verified_package_and_creates_attachment(self):
        self.record()
        bundle = self.root / 'bundle'
        bundle.mkdir()
        (bundle / 'EasySortWorker.exe').write_bytes(self.worker)
        (bundle / 'BUILD-INFO.txt').write_bytes(self.build_info)
        (bundle / 'windows_numpy_toolchain.json').write_bytes(
            self.policy.read_bytes())
        (bundle / 'STORE-VCLIBS-EVIDENCE.json').write_text(
            json.dumps(self.transform_value, sort_keys=True), encoding='utf-8')
        (bundle / 'WINDOWS-BINARY-INVENTORY.json').write_text(
            json.dumps(self.inventory_value, sort_keys=True), encoding='utf-8')
        generated = self.root / 'resolution' / 'manifest.json'
        generated.parent.mkdir()
        generated.write_bytes(self.source_manifest)
        trusted = self.root / 'trusted.json'
        trusted.write_bytes(self.source_manifest)
        attachment = generated.parent / smoke.ATTACHMENT_DIR_NAME
        with (mock.patch.object(
                  smoke.prepare_store_vclibs, 'verify_framework',
                  return_value=self.framework_result),
              mock.patch.object(
                  build_msix, 'verify_manifest_matches_trusted')):
            smoke.resolve_blocker(
                evidence_path=self.output,
                source_manifest=generated,
                trusted_manifest=trusted,
                bundle=bundle,
                attachment_dir=attachment,
                **self.inputs())
            value = smoke.verify_attachment(
                bundle, source_manifest=generated,
                attachment_dir=attachment)
        blocker = next(
            item for item in json.loads(generated.read_text())['release_blockers']
            if item['id'] == smoke.BLOCKER_ID)
        self.assertTrue(blocker['resolved'])
        self.assertIn(smoke.EVIDENCE_NAME, blocker['description'])
        self.assertEqual(value['workflow']['source_commit'], COMMIT)
        attached_evidence = attachment / smoke.EVIDENCE_NAME
        original_evidence = attached_evidence.read_bytes()
        tampered = json.loads(original_evidence)
        tampered['runtime_registration']['signed_package_installed'] = True
        attached_evidence.write_text(json.dumps(tampered), encoding='utf-8')
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError,
                'runtime registration statement'):
            smoke.verify_attachment(
                bundle, source_manifest=generated,
                attachment_dir=attachment)
        attached_evidence.write_bytes(original_evidence)
        (bundle / 'BUILD-INFO.txt').write_text(
            f'Source-Commit: {"2" * 40}\n'
            'Automated-Release-Content-Verified: false - development only\n'
            'Public-Release-Ready: false - development only\n',
            encoding='utf-8')
        with self.assertRaisesRegex(
                smoke.InstalledSmokeError, 'workflow commit'):
            smoke.verify_attachment(
                bundle, source_manifest=generated,
                attachment_dir=attachment)

    def test_attachment_rejects_other_commit_even_with_same_worker(self):
        self.record()
        value = json.loads(self.output.read_text())
        value['workflow']['source_commit'] = '2' * 40
        self.output.write_text(json.dumps(value), encoding='utf-8')
        with self.assertRaises(smoke.InstalledSmokeError):
            smoke.verify_evidence(self.output, **self.inputs())

    def test_resolver_rolls_back_manifest_and_attachment_atomically(self):
        self.record()
        bundle = self.root / 'rollback-bundle'
        bundle.mkdir()
        (bundle / 'EasySortWorker.exe').write_bytes(self.worker)
        (bundle / 'BUILD-INFO.txt').write_bytes(self.build_info)
        (bundle / 'windows_numpy_toolchain.json').write_bytes(
            self.policy.read_bytes())
        (bundle / 'STORE-VCLIBS-EVIDENCE.json').write_text(
            json.dumps(self.transform_value, sort_keys=True), encoding='utf-8')
        (bundle / 'WINDOWS-BINARY-INVENTORY.json').write_text(
            json.dumps(self.inventory_value, sort_keys=True), encoding='utf-8')
        resolution = self.root / 'rollback-resolution'
        resolution.mkdir()
        generated = resolution / 'manifest.json'
        generated.write_bytes(self.source_manifest)
        trusted = self.root / 'rollback-trusted.json'
        trusted.write_bytes(self.source_manifest)
        attachment = resolution / smoke.ATTACHMENT_DIR_NAME

        with (mock.patch.object(
                  smoke.prepare_store_vclibs, 'verify_framework',
                  return_value=self.framework_result),
              mock.patch.object(
                  build_msix, 'verify_manifest_matches_trusted'),
              mock.patch.object(
                  smoke, 'verify_attachment',
                  side_effect=RuntimeError('post-update failure')),
              self.assertRaisesRegex(RuntimeError, 'post-update failure')):
            smoke.resolve_blocker(
                evidence_path=self.output,
                source_manifest=generated,
                trusted_manifest=trusted,
                bundle=bundle,
                attachment_dir=attachment,
                **self.inputs())

        self.assertEqual(generated.read_bytes(), self.source_manifest)
        self.assertFalse(attachment.exists())
        self.assertEqual(
            [], list(resolution.glob(f'.{smoke.ATTACHMENT_DIR_NAME}.*')))


if __name__ == '__main__':
    unittest.main()
