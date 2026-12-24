# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import contextlib
import copy
import hashlib
import io
import json
import socket
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree

from tools import release_readiness
from tools import signing_manifest as manifest


def file_record(path):
    data = path.read_bytes()
    return {'name': path.name, 'sha256': hashlib.sha256(data).hexdigest(),
            'size': len(data)}


def write_readiness_evidence(path, manifest, wack_evidence, smoke_evidence):
    """Use the real readiness report format with successful fixture checks."""
    unsigned = manifest['unsigned_msix']
    wack = json.loads(wack_evidence.read_bytes())
    signed_digest = wack['package']['sha256']
    bindings = {
        'msix_strict_roundtrip': {
            'msix': unsigned['name'], 'msix_sha256': unsigned['sha256'],
            'msix_size': unsigned['size'],
        },
        'signed_msix_wack': {
            'signed_msix_sha256': signed_digest,
            'wack_report_sha256': wack['report']['sha256'],
            'wack_evidence_sha256': file_record(wack_evidence)['sha256'],
            'execution_id': manifest['execution']['execution_id'],
            'approved_manifest_sha256':
                manifest['approval']['approved_manifest_sha256'],
        },
        'signed_msix_installed_vclibs_smoke': {
            'evidence_sha256': file_record(smoke_evidence)['sha256'],
            'signed_msix_sha256': signed_digest,
        },
    }

    def passed(gate_id, _check):
        return release_readiness._passed(
            gate_id, 'Verified', **bindings.get(gate_id, {}))

    with mock.patch.object(release_readiness, '_run_gate', side_effect=passed):
        report = release_readiness.evaluate(release_readiness.parse_args([]))
    release_readiness._atomic_json(path, report)
    return path


class SigningManifestTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / manifest.MANIFEST_NAME
        self.source = self.root / 'source.zip'
        with zipfile.ZipFile(self.source, 'w') as archive:
            archive.writestr('z.py', b'print(42)')
            archive.writestr('docs/', b'')
            archive.writestr('docs/説明.md', b'test')
        self.unsigned = self.root / 'EasySort-unsigned.msix'
        self.unsigned.write_bytes(b'unsigned')
        self.signed = self.root / 'EasySort-signed.msix'
        self.app_identity = {
            'Name': 'autodesa.EasySort', 'Version': '1.0.0.0',
            'Publisher': 'CN=autodesa', 'ProcessorArchitecture': 'x64',
        }
        self.full_name = 'autodesa.EasySort_1.0.0.0_x64__abcdefghijklm'
        root = ElementTree.Element(
            'Package',
            xmlns='http://schemas.microsoft.com/appx/manifest/foundation/windows10')
        ElementTree.SubElement(root, 'Identity', self.app_identity)
        self.xml = ElementTree.tostring(root, encoding='utf-8') + b'\r\n'
        with zipfile.ZipFile(self.signed, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('AppxManifest.xml', self.xml)
            archive.writestr('AppxSignature.p7x', b'signature')
        self.report = self.root / 'wack-report.xml'
        self.report.write_bytes(b'<REPORT OVERALL_RESULT="PASS"/>')
        self.wack = self.root / 'wack-report.xml.evidence.json'
        self.wack.write_text(json.dumps({
            'schema_version': 1, 'status': 'wack-passed',
            'package': file_record(self.signed),
            'report': file_record(self.report),
        }), encoding='utf-8')
        self.smoke = self.root / 'smoke.json'
        self.readiness = self.root / 'release-readiness.json'
        self.inputs = {'source_zip': self.source, 'unsigned_msix': self.unsigned}
        self.returned = {'signed_msix': self.signed, 'wack_report': self.report,
                         'wack_evidence': self.wack}
        self.identity = {'repository': 'autodesa/easysort', 'commit': 'a' * 40,
                         'operator': 'operator / instance-1'}
        self.create = {**self.inputs, **self.identity}
        self.post = {**self.inputs, **self.returned, 'smoke_evidence': self.smoke,
                     'readiness_evidence': self.readiness}
        self.checks = {name: self.root / f'{name}.json' for name in (
            'final_manifest', 'launch', 'ollama_guidance', 'real_model')}
        self.post.update({f'{key}_evidence': path for key, path in self.checks.items()})

    def _write_checks(self):
        for name, path in self.checks.items():
            value = {
                'check': name, 'result': 'pass', 'observation': f'Observed {name}',
                'signed_msix_sha256': file_record(self.signed)['sha256'],
                'execution_id': self.smoke_value['execution']['execution_id'],
                'package_full_name': self.full_name,
            }
            if name == 'final_manifest':
                value['appx_manifest_sha256'] = hashlib.sha256(self.xml).hexdigest()
            if name == 'ollama_guidance':
                value['ollama_absent'] = True
            if name == 'real_model':
                value['local_model'] = 'vision:test'
            path.write_text(json.dumps(value), encoding='utf-8')

    def _prepare(self):
        pre = manifest.create_manifest(self.path, **self.create)
        self.approval = {
            'approved_public_commit': self.identity['commit'],
            'approved_manifest_sha256': file_record(self.path)['sha256'],
        }
        self.assertEqual(manifest.pre_signing_sha256(pre),
                         self.approval['approved_manifest_sha256'])
        self.runtime = {
            'package_full_name':
                'Microsoft.VCLibs.140.00.UWPDesktop_14.0.34000.0_x64__8wekyb3d8bbwe',
            'version': '14.0.34000.0',
            'msvcp140_sha256': 'b' * 64, 'msvcp140_size': 1234,
        }
        self.smoke_value = {
            'schema_version': 3,
            'evidence_type': 'final-signed-msix-installed-vclibs-smoke',
            'status': 'final-signed-package-installed-smoke-passed',
            'execution': {
                'repository': self.identity['repository'],
                'source_commit': self.identity['commit'],
                'execution_id': pre['execution']['execution_id'],
            },
            'package': {'identity': self.app_identity,
                        'installed_identity': {'package_full_name': self.full_name},
                        'unsigned_msix': file_record(self.unsigned),
                        'signed_msix': file_record(self.signed)},
            'framework': {'resolved_runtime': self.runtime},
        }
        self.smoke.write_text(json.dumps(self.smoke_value), encoding='utf-8')
        self._write_checks()
        return pre

    def _approve(self):
        self._prepare()
        approved = manifest.record_approval(self.path, **self.approval)
        self._write_readiness()
        return approved

    def _write_readiness(self):
        write_readiness_evidence(
            self.readiness, manifest.load_manifest(self.path), self.wack, self.smoke)

    def _cli(self, action, *, expected=0, **options):
        args = [action, '--manifest', str(self.path)]
        for key, value in options.items():
            args.extend(['--' + key.replace('_', '-'), str(value)])
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(manifest.main(args), expected, stderr.getvalue())
        return stdout.getvalue()

    def test_cli_lifecycle_and_staged_wack(self):
        self._approve()
        # Use the CLI to create a second run. The run identity must be fresh.
        other = self.root / 'other' / manifest.MANIFEST_NAME
        self.path = other
        output = self._cli('create', **self.create)
        pre = manifest.load_manifest(other, require_approval=False)
        self.assertEqual(pre['execution']['hostname'], socket.gethostname())
        self.assertEqual(pre['unsigned_msix'], file_record(self.unsigned))
        self.assertEqual(pre['public']['source_zip_sha256'],
                         file_record(self.source)['sha256'])
        self.assertEqual(pre['public']['file_inventory_digest'],
                         manifest.file_inventory_digest(self.source))
        execution = self.smoke_value['execution']
        self.assertNotEqual(execution['execution_id'], pre['execution']['execution_id'])
        execution['execution_id'] = pre['execution']['execution_id']
        self.smoke.write_text(json.dumps(self.smoke_value), encoding='utf-8')
        self._write_checks()
        digest = file_record(other)['sha256']
        self.assertIn(digest, output)
        self.approval['approved_manifest_sha256'] = digest
        self._cli('record-approval', **self.approval)
        self._cli('verify', **self.inputs, **self.approval)
        self._cli('record-wack', **self.returned)
        self.assertNotIn('installed_smoke', manifest.load_manifest(other))
        self._cli('verify', **self.inputs, **self.returned, **self.approval)
        self._write_readiness()
        self._cli('finalize', **self.post)
        self._cli('verify', **self.post, **self.approval)
        final = manifest.load_manifest(other)
        self.assertEqual(manifest.pre_signing_sha256(final), digest)
        self.assertIn('finished_at', final['execution'])
        self.assertEqual(final['signed_msix'], file_record(self.signed))
        self.assertEqual(final['wack'], {
            'report_name': self.report.name, 'result': 'pass',
            'report_sha256': file_record(self.report)['sha256'],
            'report_size': self.report.stat().st_size,
        })
        self.assertEqual(final['installed_smoke'], {
            'result': 'pass', 'evidence_sha256': file_record(self.smoke)['sha256']})
        self.assertEqual(final['readiness'], {
            'evidence_sha256': file_record(self.readiness)['sha256']})
        self.assertEqual(final['vclibs'], self.runtime)
        for name, path in self.checks.items():
            expected = {'result': 'pass', 'evidence_sha256': file_record(path)['sha256']}
            if name == 'final_manifest':
                expected.update(appx_manifest_sha256=hashlib.sha256(self.xml).hexdigest(),
                                signed_msix_sha256=file_record(self.signed)['sha256'])
            self.assertEqual(final[name], expected)
        with self.assertRaises(manifest.SigningManifestError):
            manifest.finalize(other, **self.post)

    def test_direct_finalization_without_optional_dll_fields(self):
        self._approve()
        del self.runtime['msvcp140_sha256'], self.runtime['msvcp140_size']
        self.smoke.write_text(json.dumps(self.smoke_value), encoding='utf-8')
        self._write_readiness()
        final = manifest.finalize(self.path, **self.post)
        self.assertEqual(final['vclibs'], self.runtime)
        self.assertEqual(manifest.verify(self.path, **self.post, **self.approval), final)

    def test_each_final_check_is_required_at_both_stages(self):
        self._approve()
        manifest.record_wack(self.path, **self.returned)
        with self.assertRaises(manifest.SigningManifestError):
            manifest.verify(self.path, **self.approval, **self.inputs,
                            **self.returned, launch_evidence=self.checks['launch'])
        for action in (manifest.finalize, manifest.verify):
            if action is manifest.verify:
                manifest.finalize(self.path, **self.post)
            original = self.path.read_bytes()
            for name in (*self.checks, 'readiness'):
                with self.subTest(action=action.__name__, check=name):
                    options = self.post.copy()
                    if action is manifest.verify:
                        options.update(self.approval)
                    del options[f'{name}_evidence']
                    with self.assertRaises(manifest.SigningManifestError):
                        action(self.path, **options)
                    options[f'{name}_evidence'] = self.root / 'absent.json'
                    with self.assertRaises(manifest.SigningManifestError):
                        action(self.path, **options)
                    self.assertEqual(self.path.read_bytes(), original)

    def test_readiness_gate_ids_match_evaluate(self):
        self._approve()
        report = json.loads(self.readiness.read_bytes())
        automated = [g['id'] for g in report['gates'] if g['kind'] == 'automated']
        manual = [g['id'] for g in report['gates'] if g['kind'] == 'manual']
        self.assertEqual(len(automated), 12)
        self.assertCountEqual(automated, release_readiness.AUTOMATED_GATE_IDS)
        self.assertCountEqual(manual, dict(release_readiness.MANUAL_GATES))
        manifest.finalize(self.path, **self.post)

    def _assert_readiness_rejected(self, report):
        original = self.path.read_bytes()
        self.readiness.write_text(json.dumps(report), encoding='utf-8')
        with self.assertRaises(manifest.SigningManifestError):
            manifest.finalize(self.path, **self.post)
        self.assertEqual(self.path.read_bytes(), original)

    def test_finalize_rejects_invalid_readiness_result_or_summary(self):
        self._approve()
        report = json.loads(self.readiness.read_bytes())
        for key, bad in (
                ('schema_version', True), ('schema_version', 2),
                ('application', 'Other'),
                ('automated_ready', False), ('automated_ready', 1),
                ('ready_for_public_store_release', True),
                ('ready_for_public_store_release', 0),
                ('manual_approval_required', False), ('manual_approval_required', 1),
                ('summary', None), ('gates', {})):
            with self.subTest(key=key, bad=bad):
                self._assert_readiness_rejected({**report, key: bad})
        for key, bad in (
                ('automated_passed', 11), ('automated_blocked', 1),
                ('automated_blocked', False), ('manual_required', 0)):
            with self.subTest(key=key, bad=bad):
                summary = {**report['summary'], key: bad}
                self._assert_readiness_rejected({**report, 'summary': summary})

    def test_finalize_rejects_duplicate_readiness_keys(self):
        self._approve()
        original = self.path.read_bytes()
        report = self.readiness.read_bytes()
        self.readiness.write_bytes(b'{"automated_ready": false,' + report[1:])
        with self.assertRaisesRegex(manifest.SigningManifestError, 'Duplicate'):
            manifest.finalize(self.path, **self.post)
        self.assertEqual(self.path.read_bytes(), original)

    def test_finalize_rejects_wrong_missing_extra_or_duplicate_readiness_gates(self):
        self._approve()
        report = json.loads(self.readiness.read_bytes())
        for kind, wrong_kind, wrong_status in (
                ('automated', 'manual', 'blocked'), ('manual', 'automated', 'passed')):
            gate = next(item for item in report['gates'] if item['kind'] == kind)
            rest = [item for item in report['gates'] if item is not gate]
            for case, replacements in (
                    ('missing', []), ('duplicate', [gate, gate]),
                    ('extra', [gate, {**gate, 'id': 'extra'}]),
                    ('unexpected', [{**gate, 'id': 'unexpected'}]),
                    ('kind', [{**gate, 'kind': wrong_kind}]),
                    ('status', [{**gate, 'status': wrong_status}])):
                with self.subTest(kind=kind, case=case):
                    self._assert_readiness_rejected(
                        {**report, 'gates': [*replacements, *rest]})

    def test_finalize_requires_readiness_bound_to_this_run_and_all_evidence(self):
        self._approve()
        manifest.record_wack(self.path, **self.returned)
        original = self.readiness.read_bytes()
        for gate_id, field, bad in (
                ('msix_strict_roundtrip', 'msix', 'other.msix'),
                ('msix_strict_roundtrip', 'msix_sha256', '0' * 64),
                ('msix_strict_roundtrip', 'msix_size', 99),
                ('signed_msix_wack', 'signed_msix_sha256', '0' * 64),
                ('signed_msix_wack', 'wack_report_sha256', '0' * 64),
                ('signed_msix_wack', 'wack_evidence_sha256', '0' * 64),
                ('signed_msix_wack', 'execution_id', '0' * 32),
                ('signed_msix_wack', 'approved_manifest_sha256', '0' * 64),
                ('signed_msix_installed_vclibs_smoke', 'evidence_sha256', '0' * 64),
                ('signed_msix_installed_vclibs_smoke', 'signed_msix_sha256', '0' * 64)):
            with self.subTest(gate=gate_id, field=field):
                report = json.loads(original)
                gate = next(g for g in report['gates'] if g['id'] == gate_id)
                gate['evidence'][field] = bad
                self._assert_readiness_rejected(report)
                del gate['evidence'][field]
                self._assert_readiness_rejected(report)

    def test_final_verification_checks_both_readiness_bytes_and_result(self):
        self._approve()
        final = manifest.finalize(self.path, **self.post)

        def assert_rejected():
            self._cli('verify', expected=1, **self.post, **self.approval)
            self._cli('verify-final', expected=1, **self.post, **self.approval,
                      final_manifest_sha256=file_record(self.path)['sha256'])

        original = self.readiness.read_bytes()
        self.readiness.write_bytes(original + b' ')
        assert_rejected()

        # A matching pin cannot turn a failed readiness result into a pass.
        report = json.loads(original)
        report['automated_ready'] = False
        self.readiness.write_text(json.dumps(report), encoding='utf-8')
        final['readiness']['evidence_sha256'] = file_record(self.readiness)['sha256']
        self.path.write_text(json.dumps(final), encoding='utf-8')
        assert_rejected()

    def test_strict_cli_requires_all_inputs(self):
        self._approve()
        pins = {**self.approval, 'final_manifest_sha256': '0' * 64}
        for command, options in (
                ('finalize', self.post), ('verify-final', {**self.post, **pins}),
                ('require-final', pins)):
            for field in options:
                with self.subTest(command=command, field=field):
                    incomplete = options.copy()
                    del incomplete[field]
                    with self.assertRaises(SystemExit) as error:
                        self._cli(command, **incomplete)
                    self.assertEqual(error.exception.code, 2)

    def test_strict_cli_requires_final_state_exact_bytes_and_external_approval(self):
        self._approve()
        manifest.record_wack(self.path, **self.returned)
        commands = (('verify-final', self.post), ('require-final', {}))
        for command, inputs in commands:
            self._cli(command, expected=1, **inputs, **self.approval,
                      final_manifest_sha256=file_record(self.path)['sha256'])
        manifest.finalize(self.path, **self.post)
        pins = {**self.approval,
                'final_manifest_sha256': file_record(self.path)['sha256']}
        for command, inputs in commands:
            self._cli(command, **inputs, **pins)
            for field, digest in pins.items():
                with self.subTest(command=command, field=field):
                    wrong = {**pins, field: '0' * len(digest)}
                    self._cli(command, expected=1, **inputs, **wrong)
        for path in self.post.values():
            path.unlink()
        self._cli('require-final', **pins)
        self.path.write_bytes(self.path.read_bytes() + b' ')
        self._cli('require-final', expected=1, **pins)

    def test_finalize_rejects_failed_malformed_or_unrelated_checks(self):
        self._approve()
        original = self.path.read_bytes()
        specific = {
            'final_manifest': [('appx_manifest_sha256', 'a' * 64)],
            'ollama_guidance': [('ollama_absent', False), ('ollama_absent', 1)],
            'real_model': [('local_model', '')],
        }
        for name, path in self.checks.items():
            data = path.read_bytes()
            for key, bad in (
                    ('result', 'fail'), ('check', 'installed_smoke'),
                    ('execution_id', '0' * 32), ('signed_msix_sha256', '0' * 64),
                    ('package_full_name', self.runtime['package_full_name']),
                    ('observation', ' '), ('unexpected', True), *specific.get(name, [])):
                with self.subTest(check=name, field=key, value=bad):
                    value = json.loads(data)
                    value[key] = bad
                    path.write_text(json.dumps(value), encoding='utf-8')
                    with self.assertRaises(manifest.SigningManifestError):
                        manifest.finalize(self.path, **self.post)
                    self.assertEqual(self.path.read_bytes(), original)
            path.write_bytes(data)

    def test_framework_cannot_stand_in_for_installed_app(self):
        self._approve()
        self.full_name = self.runtime['package_full_name']
        installed = self.smoke_value['package']['installed_identity']
        installed['package_full_name'] = self.full_name
        self.smoke.write_text(json.dumps(self.smoke_value), encoding='utf-8')
        self._write_checks()
        self._write_readiness()
        with self.assertRaisesRegex(manifest.SigningManifestError, 'app full name'):
            manifest.finalize(self.path, **self.post)

    def test_final_manifest_requires_unique_generated_xml_in_signed_msix(self):
        self._approve()
        for members in (
                {'nested/AppxManifest.xml': self.xml},
                {'AppxManifest.xml': self.xml, 'appxmanifest.xml': self.xml},
                {'AppxManifest.xml': b'<invalid'},
                {'AppxManifest.xml': self.xml.replace(b'EasySort', b'Other')},
                {'AppxManifest.xml': self.xml.replace(
                    b'</Package>', b'<Description>@@DESCRIPTION@@</Description></Package>')}):
            with self.subTest(members=members):
                with zipfile.ZipFile(self.signed, 'w') as archive:
                    for name, data in members.items():
                        archive.writestr(name, data)
                    archive.writestr('AppxSignature.p7x', b'signature')
                # Make every sidecar agree, even on the hash of the bad XML.
                wack = json.loads(self.wack.read_bytes())
                wack['package'] = file_record(self.signed)
                self.wack.write_text(json.dumps(wack), encoding='utf-8')
                self.smoke_value['package']['signed_msix'] = file_record(self.signed)
                self.smoke.write_text(json.dumps(self.smoke_value), encoding='utf-8')
                self.xml = next(iter(members.values()))
                self._write_checks()
                self._write_readiness()
                with self.assertRaisesRegex(manifest.SigningManifestError, 'AppxManifest'):
                    manifest.finalize(self.path, **self.post)

    def test_verify_rejects_tampered_final_sections(self):
        self._approve()
        final = manifest.finalize(self.path, **self.post)
        for name in self.checks:
            for key, bad in (
                    ('result', 'fail'), ('evidence_sha256', 'invalid'),
                    ('evidence_sha256', '0' * 64), ('unexpected', 0)):
                with self.subTest(check=name, field=key, value=bad):
                    changed = copy.deepcopy(final)
                    changed[name][key] = bad
                    self.path.write_text(json.dumps(changed), encoding='utf-8')
                    with self.assertRaises(manifest.SigningManifestError):
                        manifest.verify(self.path, **self.post, **self.approval)
        for field in ('signed_msix_sha256', 'appx_manifest_sha256'):
            with self.subTest(field=field):
                changed = copy.deepcopy(final)
                changed['final_manifest'][field] = '0' * 64
                self.path.write_text(json.dumps(changed), encoding='utf-8')
                with self.assertRaises(manifest.SigningManifestError):
                    manifest.verify(self.path, **self.post, **self.approval)

    def test_verify_revalidates_each_record_even_if_its_hash_matches(self):
        self._approve()
        final = manifest.finalize(self.path, **self.post)
        for name, path in self.checks.items():
            with self.subTest(check=name):
                original = path.read_bytes()
                incomplete = json.loads(original)
                del incomplete['result']
                path.write_text(json.dumps(incomplete), encoding='utf-8')
                changed = copy.deepcopy(final)
                changed[name]['evidence_sha256'] = file_record(path)['sha256']
                self.path.write_text(json.dumps(changed), encoding='utf-8')
                with self.assertRaisesRegex(manifest.SigningManifestError, name):
                    manifest.verify(self.path, **self.post, **self.approval)
                path.write_bytes(original)

    def test_inventory_ignores_order_directories_and_compression(self):
        other = self.root / 'other.zip'
        with zipfile.ZipFile(other, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('docs/説明.md', b'test')
            archive.writestr('z.py', b'print(42)')
        expected = hashlib.sha256(
            'docs/説明.md\0'.encode() + hashlib.sha256(b'test').hexdigest().encode()
            + b'\nz.py\0' + hashlib.sha256(b'print(42)').hexdigest().encode()
            + b'\n').hexdigest()
        self.assertNotEqual(file_record(other)['sha256'], file_record(self.source)['sha256'])
        for path in (self.source, other):
            self.assertEqual(manifest.file_inventory_digest(path), expected)

    def test_inventory_rejects_ambiguous_and_non_regular_entries(self):
        link = zipfile.ZipInfo('linked')
        link.external_attr = stat.S_IFLNK << 16
        # ZipInfo normalizes backslashes during construction on Windows.
        backslash = zipfile.ZipInfo('a/b')
        backslash.filename = 'a\\b'
        for name in ('../file', '/absolute', 'C:/file', 'a//b',
                     backslash, 'Z.py', link):
            with self.subTest(name=name):
                with zipfile.ZipFile(self.source, 'w') as archive:
                    archive.writestr('z.py', b'1')
                    archive.writestr(name, b'2')
                with self.assertRaises(manifest.SigningManifestError):
                    manifest.file_inventory_digest(self.source)

    def test_approval_must_match_original_bytes_and_commit(self):
        pre = self._prepare()
        write_readiness_evidence(
            self.readiness, {**pre, 'approval': self.approval}, self.wack, self.smoke)
        original = self.path.read_bytes()
        for key, wrong in (('approved_public_commit', '0' * 40),
                           ('approved_manifest_sha256', '0' * 64)):
            with self.subTest(key=key), self.assertRaises(manifest.SigningManifestError):
                manifest.record_approval(self.path, **{**self.approval, key: wrong})
        with self.assertRaises(manifest.SigningManifestError):
            manifest.finalize(self.path, **self.post)
        with self.assertRaises(manifest.SigningManifestError):
            manifest.create_manifest(self.path, **self.create)
        self.assertEqual(original, self.path.read_bytes())
        manifest.record_approval(self.path, **self.approval)
        with self.assertRaises(manifest.SigningManifestError):
            manifest.record_approval(self.path, **self.approval)

    def test_tampered_frozen_fields_fail_before_and_after_finalize(self):
        approved = self._approve()
        final = manifest.finalize(self.path, **self.post)
        for stage in (approved, final):
            for section, field, replacement in (
                    ('public', 'commit', 'b' * 40),
                    ('public', 'repository', 'different/source'),
                    ('public', 'source_zip_sha256', '0' * 64),
                    ('public', 'file_inventory_digest', '0' * 64),
                    ('execution', 'operator', 'different operator'),
                    ('execution', 'hostname', 'different-host'),
                    ('execution', 'execution_id', 'f' * 32),
                    ('execution', 'started_at', '2020-01-01T00:00:00Z'),
                    ('unsigned_msix', 'name', 'substitute.msix'),
                    ('unsigned_msix', 'size', 99),
                    ('unsigned_msix', 'sha256', 'f' * 64)):
                with self.subTest(final=stage is final, field=field):
                    changed = copy.deepcopy(stage)
                    changed[section][field] = replacement
                    self.path.write_text(json.dumps(changed), encoding='utf-8')
                    with self.assertRaisesRegex(manifest.SigningManifestError, 'approved'):
                        manifest.load_manifest(self.path)

    def test_external_pin_and_all_evidence_bytes_are_checked(self):
        self._approve()
        final = manifest.finalize(self.path, **self.post)
        for path in self.post.values():
            with self.subTest(path=path.name):
                original = path.read_bytes()
                # A whitespace-only change still invalidates a sealed JSON record.
                sealed = path in (self.smoke, self.readiness, self.wack,
                                  *self.checks.values())
                path.write_bytes(original + (b' ' if sealed else b'!'))
                with self.assertRaises(manifest.SigningManifestError):
                    manifest.verify(self.path, **self.post, **self.approval)
                path.write_bytes(original)
        final['execution']['operator'] = 'replacement'
        final['approval']['approved_manifest_sha256'] = manifest.pre_signing_sha256(final)
        self.path.write_text(json.dumps(final), encoding='utf-8')
        with self.assertRaisesRegex(manifest.SigningManifestError, 'external approval'):
            manifest.verify(self.path, **self.post, **self.approval)

    def test_schema_rejects_wrong_types_lengths_fields_and_missing_records(self):
        self._approve()
        final = manifest.finalize(self.path, **self.post)
        for section, key, bad in (
                (None, 'schema_version', True), (None, 'extra', 1),
                ('public', 'commit', 'a' * 39), ('public', 'commit', 'x' * 40),
                ('public', 'file_inventory_digest', 'g' * 64),
                ('execution', 'operator', ' '), ('execution', 'finished_at', 'yesterday'),
                ('approval', 'extra', True), ('unsigned_msix', 'name', '../test.msix'),
                ('signed_msix', 'size', 0), ('signed_msix', 'size', True),
                ('signed_msix', 'sha256', 'a' * 63), ('wack', 'report_size', 1.5),
                ('wack', 'report_sha256', None), ('wack', 'result', 'fail'),
                ('readiness', 'evidence_sha256', 'A' * 64),
                ('readiness', 'evidence_sha256', 'a' * 63), ('readiness', 'extra', 1),
                ('installed_smoke', 'evidence_sha256', 'a' * 65),
                ('installed_smoke', 'result', 'failed'), ('vclibs', 'version', '1.2'),
                ('vclibs', 'msvcp140_size', -1), ('vclibs', 'unexpected', 1)):
            with self.subTest(section=section, key=key, bad=bad):
                value = copy.deepcopy(final)
                target = value if section is None else value[section]
                target[key] = bad
                self.path.write_text(json.dumps(value), encoding='utf-8')
                with self.assertRaises(manifest.SigningManifestError):
                    manifest.load_manifest(self.path)
        for section in final:
            with self.subTest(missing=section):
                value = copy.deepcopy(final)
                del value[section]
                self.path.write_text(json.dumps(value), encoding='utf-8')
                with self.assertRaises(manifest.SigningManifestError):
                    manifest.load_manifest(self.path)
        self.path.write_text('{"schema_version":1,"schema_version":1}', encoding='utf-8')
        with self.assertRaisesRegex(manifest.SigningManifestError, 'Duplicate'):
            manifest.load_manifest(self.path)

    def test_finalize_refuses_unrelated_or_incomplete_smoke(self):
        self._approve()
        manifest.record_wack(self.path, **self.returned)
        original = self.path.read_bytes()
        for section, field in (('execution', 'execution_id'), ('package', 'signed_msix'),
                               ('package', 'unsigned_msix'), ('package', 'identity'),
                               ('package', 'installed_identity'),
                               ('framework', 'resolved_runtime')):
            with self.subTest(field=field):
                value = copy.deepcopy(self.smoke_value)
                del value[section][field]
                self.smoke.write_text(json.dumps(value), encoding='utf-8')
                self._write_readiness()
                with self.assertRaises(manifest.SigningManifestError):
                    manifest.finalize(self.path, **self.post)
                self.assertEqual(self.path.read_bytes(), original)
        del self.runtime['msvcp140_size']
        self.smoke.write_text(json.dumps(self.smoke_value), encoding='utf-8')
        self._write_readiness()
        with self.assertRaises(manifest.SigningManifestError):
            manifest.finalize(self.path, **self.post)

    def test_finalize_refuses_replacement_of_staged_wack(self):
        self._approve()
        manifest.record_wack(self.path, **self.returned)
        self.report.write_bytes(b'<WACK OVERALL_RESULT="PASS"/>')
        evidence = json.loads(self.wack.read_bytes())
        evidence['report'] = file_record(self.report)
        self.wack.write_text(json.dumps(evidence), encoding='utf-8')
        self._write_readiness()
        with self.assertRaisesRegex(manifest.SigningManifestError, 'disagrees'):
            manifest.finalize(self.path, **self.post)


if __name__ == '__main__':
    unittest.main()
