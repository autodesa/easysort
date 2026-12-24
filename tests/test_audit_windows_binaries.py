# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tools import audit_windows_binaries as binary_audit
from tools import prepare_windows_wheelhouse


def write_pe(path: Path, payload: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = bytearray(64)
    header[:2] = b'MZ'
    header[0x3C:0x40] = (64).to_bytes(4, 'little')
    path.write_bytes(bytes(header) + b'PE\x00\x00' + payload)
    return binary_audit.sha256_file(path)


def complete_policy() -> dict:
    policy = binary_audit.load_policy(binary_audit.DEFAULT_POLICY)
    return {
        'schema_version': 1,
        'target': {
            'python': '3.14.10', 'architecture': 'win_amd64', 'gil': 'enabled'},
        'application_executables': {
            'EasySort.exe': {'source_ids': ['pyinstaller-source']},
            'EasySortWorker.exe': {'source_ids': ['pyinstaller-source']},
        },
        'distributions': {
            'demo-native': {
                'version': '1.2.3',
                'source_ids': ['demo-source'],
            },
        },
        'runtime_rules': [
            {
                'id': 'cpython-runtime',
                'patterns': ['python314.dll'],
                'source_ids': ['cpython-source'],
            },
            {
                'id': 'microsoft-runtime',
                'patterns': ['vcruntime*.dll'],
                'source_not_required_reason': 'Reviewed proprietary runtime.',
            },
        ],
        'verified_relink_evidence': {
            'id': binary_audit.ffmpeg_relink.ATTACHMENT_ID,
            'profile_id': 'opencv-ffmpeg-x64-relink',
            'path': binary_audit.RELINK_BINARY_PATH.as_posix(),
            'source_ids': ['demo-source'],
        },
        'verified_pdfium_build_tools': policy['verified_pdfium_build_tools'],
    }


class PdfiumBuildToolTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.bundle = Path(temporary.name)
        self.policy = complete_policy()
        self.sources = {
            'pyinstaller-source',
            'pdfium-159.0.8149.0-windows-toolchained-deps',
        }
        write_pe(self.bundle / 'EasySort.exe', b'gui')
        write_pe(self.bundle / 'EasySortWorker.exe', b'worker')
        self.entries = self.policy['verified_pdfium_build_tools']
        pins = []
        for entry in self.entries:
            path = self.bundle / entry['path']
            entry['sha256'] = write_pe(path, entry['material_id'].encode())
            entry['size'] = path.stat().st_size
            pins.append({k: v for k, v in entry.items() if k != 'path'})
        attachment = mock.patch.object(
            binary_audit.prepare_pdfium_material_bundle,
            'verify_attachment', return_value={})
        self.verify_attachment = attachment.start()
        self.addCleanup(attachment.stop)
        tools = mock.patch.object(
            binary_audit, 'pdfium_build_tool_pins', return_value=pins)
        tools.start()
        self.addCleanup(tools.stop)

    def _audit(self) -> dict:
        return binary_audit.audit(
            self.bundle, self.policy, self.sources, {}, {})

    def test_both_tools_have_exact_verified_origins(self):
        self.entries.reverse()
        result = self._audit()
        self.verify_attachment.assert_called_once_with(
            binary_audit.rebuild_pdfium_pinned.deps.DEFAULT_CONFIG,
            self.bundle / 'Third-Party Sources')
        self.assertTrue(result['complete'], result['errors'])
        self.assertEqual(result['binary_count'], 4)
        by_path = {item['path']: item for item in result['binaries']}
        from_pins = binary_audit.verified_pdfium_build_tool_origins(
            self.bundle, None, self.sources)
        for entry in self.entries:
            item = by_path[entry['path']]
            self.assertEqual(item['sha256'], entry['sha256'])
            self.assertEqual(item['size'], entry['size'])
            self.assertEqual(
                item['origin'], from_pins[entry['path'].casefold()])
            self.assertEqual(item['origin'], {
                'type': 'verified-pdfium-build-tool',
                'name': entry['material_id'],
                'material_id': entry['material_id'],
                'archive_filename': entry['archive_filename'],
                'sha256': entry['sha256'],
                'size': entry['size'],
                'source_ids': entry['source_ids'],
            })

    def test_changed_tool_bytes_with_original_size_are_rejected(self):
        path = self.bundle / self.entries[0]['path']
        data = path.read_bytes()
        path.write_bytes(data[:-1] + b'!')
        with self.assertRaises(binary_audit.BinaryAuditError):
            self._audit()

    def test_extra_pe_in_binary_materials_has_no_origin(self):
        tool = self.bundle / self.entries[0]['path']
        extra = tool.with_name('extra.exe')
        extra.write_bytes(tool.read_bytes())
        result = self._audit()
        self.assertFalse(result['complete'])
        relative = extra.relative_to(self.bundle).as_posix()
        self.assertTrue(any(
            relative in error and 'no installed-wheel' in error
            and 'verified PDFium build-tool origin' in error
            for error in result['errors']))

    def test_missing_tool_leaves_the_inventory_incomplete(self):
        missing = self.entries[1]['path']
        (self.bundle / missing).unlink()
        with self.assertRaises(binary_audit.BinaryAuditError):
            binary_audit.verified_pdfium_build_tool_origins(
                self.bundle, self.policy, self.sources)
        result = self._audit()
        self.assertFalse(result['complete'])
        self.assertEqual(result['errors'], [
            f'PDFium build-tool binary inventory is incomplete: {missing}'])

    def test_tool_cannot_be_counted_under_another_origin(self):
        tool = self.entries[0]['path']
        self.policy['application_executables'][tool] = {
            'source_ids': ['pyinstaller-source']}
        result = self._audit()
        self.assertFalse(result['complete'])
        self.assertIn(
            'PDFium build-tool binary inventory is incomplete: '
            + tool.casefold(), result['errors'])

    def test_policy_must_match_the_exact_set_of_tool_pins(self):
        first, second = self.entries
        for entries in (
                [first], [first, first], [first, second, first],
                [first, {**second, 'sha256': '0' * 64}],
                [first, {**second, 'material_id': first['material_id']}],
                [first, {**second, 'source_ids': ['pyinstaller-source']}]):
            with self.subTest(entries=entries):
                self.policy['verified_pdfium_build_tools'] = entries
                with self.assertRaises(binary_audit.BinaryAuditError):
                    self._audit()

    def test_unavailable_tool_source_is_rejected(self):
        self.sources = {'pyinstaller-source'}
        with self.assertRaises(binary_audit.BinaryAuditError):
            self._audit()


class BundleAuditTests(unittest.TestCase):
    def _relink_fixture(self, bundle: Path) -> tuple[str, dict]:
        attachment = (
            bundle / 'Third-Party Sources'
            / binary_audit.ffmpeg_relink.ATTACHMENT_DIR_NAME)
        rebuilt = (
            attachment
            / binary_audit.ffmpeg_relink.ATTACHMENT_FILENAMES['rebuilt'])
        rebuilt_digest = write_pe(rebuilt, b'rebuilt relink evidence')
        manifest = (
            attachment / binary_audit.ffmpeg_relink.ATTACHMENT_MANIFEST_NAME)
        manifest.write_text('{"schema_version": 1}\n', encoding='utf-8')
        evidence = {
            'schema_version': 1,
            'id': binary_audit.ffmpeg_relink.ATTACHMENT_ID,
            'status': 'reproduced-and-windows-smoke-tested',
            'profile_id': 'opencv-ffmpeg-x64-relink',
            'source_ids': ['demo-source'],
            'rebuilt_binary_sha256': rebuilt_digest,
            'files': [{
                'role': 'rebuilt',
                'path': rebuilt.name,
                'sha256': rebuilt_digest,
                'size': rebuilt.stat().st_size,
            }],
        }
        return rebuilt_digest, evidence

    def _pdfium_fixture(self, bundle: Path) -> tuple[dict, dict]:
        policy = complete_policy()
        profile_id = 'pdfium-159.0.8149.0-windows-x64-immutable-rebuild'
        policy['verified_pdfium_rebuild_evidence'] = {
            'id': profile_id,
            'profile_id': profile_id,
            'runtime_path': binary_audit.PDFIUM_RUNTIME_PATH.as_posix(),
            'attachment_path': binary_audit.PDFIUM_ATTACHMENT_PATH.as_posix(),
            'source_ids': list(binary_audit.PDFIUM_SOURCE_IDS),
        }
        runtime = bundle.joinpath(*binary_audit.PDFIUM_RUNTIME_PATH.parts)
        digest = write_pe(runtime, b'rebuilt pdfium')
        attachment = bundle.joinpath(*binary_audit.PDFIUM_ATTACHMENT_PATH.parts)
        attachment.parent.mkdir(parents=True, exist_ok=True)
        attachment.write_bytes(runtime.read_bytes())
        evidence_path = bundle.joinpath(
            *binary_audit.PDFIUM_BUILD_EVIDENCE_PATH.parts)
        evidence_path.write_text('{"schema_version": 1}\n', encoding='utf-8')
        profile_path = (
            bundle / 'Third-Party Sources'
            / binary_audit.rebuild_pdfium_pinned.PACKAGED_PROFILE_NAME)
        profile_path.write_text('{}\n', encoding='utf-8')
        evidence = {
            'profile_id': profile_id,
            'profile_sha256': '1' * 64,
            'dependency_semantic_sha256': '2' * 64,
            'binding_sha256': '3' * 64,
            'output': {'sha256': digest, 'size': runtime.stat().st_size},
            'reference': {
                'wheel_sha256': '4' * 64,
                'dll_sha256': '5' * 64,
                'dll_size': 123,
            },
        }
        return policy, evidence

    def test_verified_pdfium_rebuild_classifies_runtime_and_evidence_dlls(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            policy, evidence = self._pdfium_fixture(bundle)
            available = {
                'pyinstaller-source', 'demo-source', 'cpython-source',
                *binary_audit.PDFIUM_SOURCE_IDS,
            }
            with (
                    mock.patch.object(
                        binary_audit.rebuild_pdfium_pinned,
                        'verify_packaged_rebuild', return_value=evidence),
                    mock.patch.object(
                        binary_audit.prepare_pdfium_material_bundle,
                        'verify_attachment', return_value={})):
                result = binary_audit.audit(
                    bundle, policy, available, {}, {})

            self.assertTrue(result['complete'], result['errors'])
            by_path = {item['path']: item for item in result['binaries']}
            runtime = by_path[binary_audit.PDFIUM_RUNTIME_PATH.as_posix()]
            retained = by_path[binary_audit.PDFIUM_ATTACHMENT_PATH.as_posix()]
            self.assertEqual(
                runtime['origin']['type'],
                'verified-pdfium-rebuild-evidence')
            self.assertEqual(runtime['origin']['role'], 'runtime')
            self.assertEqual(retained['origin']['role'], 'rebuild-evidence')
            self.assertEqual(
                runtime['origin']['rebuilt_dll_sha256'], retained['sha256'])

    def test_tampered_pdfium_runtime_fails_before_classification(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            policy, evidence = self._pdfium_fixture(bundle)
            write_pe(
                bundle.joinpath(*binary_audit.PDFIUM_RUNTIME_PATH.parts),
                b'tampered pdfium')
            available = {
                'pyinstaller-source', 'demo-source', 'cpython-source',
                *binary_audit.PDFIUM_SOURCE_IDS,
            }
            with (
                    mock.patch.object(
                        binary_audit.rebuild_pdfium_pinned,
                        'verify_packaged_rebuild', return_value=evidence),
                    mock.patch.object(
                        binary_audit.prepare_pdfium_material_bundle,
                        'verify_attachment', return_value={}),
                    self.assertRaisesRegex(
                        binary_audit.BinaryAuditError,
                        'runtime DLL does not match')):
                binary_audit.audit(bundle, policy, available, {}, {})

    def test_verified_relink_dll_has_an_exact_source_bound_origin(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            _digest, evidence = self._relink_fixture(bundle)

            with mock.patch.object(
                    binary_audit.ffmpeg_relink, 'verify_main_attachment',
                    return_value=evidence) as verify:
                result = binary_audit.audit(
                    bundle, complete_policy(),
                    {'pyinstaller-source', 'demo-source', 'cpython-source'},
                    {}, {})

            verify.assert_called_once_with(bundle / 'Third-Party Sources')
            self.assertTrue(result['complete'])
            by_path = {item['path']: item for item in result['binaries']}
            origin = by_path[
                binary_audit.RELINK_BINARY_PATH.as_posix()]['origin']
            self.assertEqual(origin['type'], 'verified-relink-evidence')
            self.assertEqual(origin['source_ids'], ['demo-source'])
            self.assertRegex(origin['attachment_manifest_sha256'], r'^[0-9a-f]{64}$')

    def test_copied_relink_dll_outside_the_verified_path_is_untrusted(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            _digest, evidence = self._relink_fixture(bundle)
            rebuilt = bundle.joinpath(
                *binary_audit.RELINK_BINARY_PATH.parts)
            (bundle / 'copied-relink.dll').write_bytes(rebuilt.read_bytes())

            with mock.patch.object(
                    binary_audit.ffmpeg_relink, 'verify_main_attachment',
                    return_value=evidence):
                result = binary_audit.audit(
                    bundle, complete_policy(),
                    {'pyinstaller-source', 'demo-source', 'cpython-source'},
                    {}, {})

            self.assertFalse(result['complete'])
            self.assertTrue(any(
                'copied-relink.dll' in error
                and 'verified relink-evidence origin' in error
                for error in result['errors']))

    def test_malformed_relink_attachment_fails_before_classification(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            self._relink_fixture(bundle)

            with (
                    mock.patch.object(
                        binary_audit.ffmpeg_relink, 'verify_main_attachment',
                        side_effect=binary_audit.ffmpeg_relink.RelinkError(
                            'tampered evidence')),
                    self.assertRaisesRegex(
                        binary_audit.BinaryAuditError, 'tampered evidence')):
                binary_audit.audit(
                    bundle, complete_policy(),
                    {'pyinstaller-source', 'demo-source', 'cpython-source'},
                    {}, {})

    def test_every_pe_is_hash_mapped_to_application_wheel_or_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            wheel_digest = write_pe(bundle / '_internal' / 'demo.pyd', b'wheel')
            runtime_digest = write_pe(
                bundle / '_internal' / 'python314.dll', b'python')
            exempt_digest = write_pe(
                bundle / '_internal' / 'vcruntime140.dll', b'microsoft')
            (bundle / 'README.md').write_text('not a binary', encoding='utf-8')

            wheel_catalog = {
                wheel_digest: [{
                    'type': 'distribution',
                    'name': 'demo-native',
                    'version': '1.2.3',
                    'wheel_filename': 'demo_native-1.2.3-cp314-cp314-win_amd64.whl',
                    'wheel_sha256': '1' * 64,
                    'wheel_member': 'demo/demo.pyd',
                }],
            }
            runtime_catalog = {
                runtime_digest: [{
                    'type': 'python-runtime',
                    'runtime_path': 'python314.dll',
                    'runtime_artifact_sha256': 'a' * 64,
                    'runtime_manifest_sha256': 'b' * 64,
                }],
                exempt_digest: [{
                    'type': 'python-runtime',
                    'runtime_path': 'vcruntime140.dll',
                    'runtime_artifact_sha256': 'a' * 64,
                    'runtime_manifest_sha256': 'b' * 64,
                }],
            }
            sources = {'pyinstaller-source', 'demo-source', 'cpython-source'}

            result = binary_audit.audit(
                bundle, complete_policy(), sources,
                wheel_catalog, runtime_catalog, {
                    'verified': True,
                    'manifest_sha256': 'b' * 64,
                    'artifact': {'sha256': 'a' * 64},
                })

            self.assertTrue(result['complete'])
            self.assertEqual(result['binary_count'], 5)
            self.assertEqual(result['errors'], [])
            by_path = {item['path']: item for item in result['binaries']}
            self.assertEqual(
                by_path['_internal/demo.pyd']['origin']['name'], 'demo-native')
            self.assertEqual(
                by_path['_internal/python314.dll']['origin']['name'],
                'cpython-runtime')
            self.assertIn(
                'source_not_required_reason',
                by_path['_internal/vcruntime140.dll']['origin'])

    def test_store_vclibs_transform_retains_exact_numpy_wheel_origin(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            extension = bundle / '_internal' / 'numpy-extension.pyd'
            before = write_pe(extension, b'before transform')
            after = write_pe(extension, b'after transform')
            evidence_path = (
                bundle / binary_audit.prepare_store_vclibs.EVIDENCE_NAME)
            evidence_path.write_text(
                '{"schema_version": 1}\n', encoding='utf-8')
            evidence = {
                'transform': 'numpy-msvcp140-to-store-vclibs',
                'framework_dependency': {
                    'name': 'Microsoft.VCLibs.140.00.UWPDesktop',
                    'publisher': 'CN=Microsoft',
                    'min_version': '14.0.0.0',
                },
                'framework_reference': {'sha256': '3' * 64},
                'policy_sha256': '4' * 64,
                'source_wheel': {
                    'wheel_filename': 'numpy-2.5.4-cp314-cp314-win_amd64.whl',
                    'wheel_sha256': '2' * 64,
                    'lock_filename': 'requirements-windows-store.lock',
                    'lock_sha256': '5' * 64,
                },
                'patched_files': [{
                    'path': '_internal/numpy-extension.pyd',
                    'before_sha256': before,
                    'after_sha256': after,
                }],
            }
            policy = complete_policy()
            policy['distributions']['numpy'] = {
                'version': '2.5.4', 'source_ids': ['numpy-source']}
            wheel_catalog = {
                before: [{
                    'type': 'distribution',
                    'name': 'numpy',
                    'version': '2.5.4',
                    'wheel_filename': evidence['source_wheel']['wheel_filename'],
                    'wheel_sha256': evidence['source_wheel']['wheel_sha256'],
                    'wheel_member': 'numpy/_core/_multiarray_umath.pyd',
                }],
            }

            with mock.patch.object(
                    binary_audit.prepare_store_vclibs, 'verify_bundle',
                    return_value=evidence):
                result = binary_audit.audit(
                    bundle, policy,
                    {'pyinstaller-source', 'demo-source', 'cpython-source',
                     'numpy-source'}, wheel_catalog, {},
                    dependency_binding={
                        'dependency_lock': {
                            'filename': 'requirements-windows-store.lock',
                            'sha256': '5' * 64,
                        },
                    })

            self.assertTrue(result['complete'], result['errors'])
            origin = next(
                item['origin'] for item in result['binaries']
                if item['path'] == '_internal/numpy-extension.pyd')
            self.assertEqual(origin['type'], 'distribution')
            self.assertEqual(origin['name'], 'numpy')
            self.assertEqual(
                origin['store_transform']['before_sha256'], before)
            self.assertEqual(origin['store_transform']['after_sha256'], after)

    def test_runtime_origin_without_pinned_artifact_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            runtime_digest = write_pe(
                bundle / '_internal' / 'python314.dll', b'python')
            result = binary_audit.audit(
                bundle, complete_policy(),
                {'pyinstaller-source', 'demo-source', 'cpython-source'}, {},
                {runtime_digest: [{
                    'type': 'python-runtime',
                    'runtime_path': 'python314.dll',
                }]})
            self.assertFalse(result['complete'])
            self.assertTrue(any(
                'not bound to a reviewed CPython' in value
                for value in result['errors']))

    def test_unknown_or_unmapped_binaries_make_report_incomplete(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            write_pe(bundle / '_internal' / 'mystery.bin', b'unknown')

            result = binary_audit.audit(
                bundle, complete_policy(),
                {'pyinstaller-source', 'demo-source', 'cpython-source'}, {}, {})

            self.assertFalse(result['complete'])
            self.assertTrue(any(
                'mystery.bin' in error and 'no installed-wheel' in error
                for error in result['errors']))

    def test_app_local_ucrt_name_is_not_an_origin_exemption(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            write_pe(bundle / '_internal' / 'ucrtbase.dll', b'untrusted UCRT')

            result = binary_audit.audit(
                bundle, complete_policy(),
                {'pyinstaller-source', 'demo-source', 'cpython-source'}, {}, {})

            self.assertFalse(result['complete'])
            self.assertTrue(any(
                '_internal/ucrtbase.dll' in error
                and 'no installed-wheel' in error
                for error in result['errors']))

    def test_distribution_version_mismatch_is_a_release_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            digest = write_pe(bundle / '_internal' / 'demo.pyd', b'wheel')
            wheel_catalog = {
                digest: [{
                    'type': 'distribution',
                    'name': 'demo-native',
                    'version': '9.9.9',
                    'wheel_filename': 'demo_native-9.9.9-cp314-cp314-win_amd64.whl',
                    'wheel_sha256': '2' * 64,
                    'wheel_member': 'demo/demo.pyd',
                }],
            }

            result = binary_audit.audit(
                bundle, complete_policy(),
                {'pyinstaller-source', 'demo-source', 'cpython-source'},
                wheel_catalog, {})

            self.assertFalse(result['complete'])
            self.assertTrue(any(
                'does not match policy' in error for error in result['errors']))

    def test_binary_extension_must_contain_pe_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            (bundle / 'fake.dll').write_bytes(b'not PE')
            with self.assertRaises(binary_audit.BinaryAuditError):
                binary_audit.scan_bundle(bundle)

    def test_missing_application_executable_is_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')

            result = binary_audit.audit(
                bundle, complete_policy(),
                {'pyinstaller-source', 'demo-source', 'cpython-source'}, {}, {})

            self.assertFalse(result['complete'])
            self.assertIn(
                'Required application executable is missing: EasySortWorker.exe',
                result['errors'])

    def test_distribution_origin_without_exact_wheel_hash_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            write_pe(bundle / 'EasySort.exe', b'gui')
            write_pe(bundle / 'EasySortWorker.exe', b'worker')
            digest = write_pe(bundle / '_internal' / 'demo.pyd', b'wheel')
            result = binary_audit.audit(
                bundle, complete_policy(),
                {'pyinstaller-source', 'demo-source', 'cpython-source'},
                {digest: [{
                    'type': 'distribution',
                    'name': 'demo-native',
                    'version': '1.2.3',
                    'installed_path': 'demo/demo.pyd',
                }]}, {})
            self.assertFalse(result['complete'])
            self.assertTrue(any(
                'hash-verified wheel' in value for value in result['errors']))


class ExactWheelCatalogTests(unittest.TestCase):
    def test_catalog_is_derived_from_hash_verified_wheel_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wheelhouse = root / 'wheelhouse'
            wheelhouse.mkdir()
            filename = 'demo_native-1.2.3-cp314-cp314-win_amd64.whl'
            wheel_path = wheelhouse / filename
            pe = bytearray(64)
            pe[:2] = b'MZ'
            pe[0x3C:0x40] = (64).to_bytes(4, 'little')
            payload = bytes(pe) + b'PE\x00\x00wheel'
            with zipfile.ZipFile(wheel_path, 'w') as archive:
                archive.writestr('demo_native/demo.pyd', payload)
            wheel_sha = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
            lock = root / 'requirements-windows.lock'
            lock.write_text(
                '# EasySort Windows release lock\n'
                f'# Target: {prepare_windows_wheelhouse.TARGET}\n'
                f'# Wheel: {filename}\n'
                f'demo-native==1.2.3 --hash=sha256:{wheel_sha}\n',
                encoding='utf-8')
            wheels = prepare_windows_wheelhouse.parse_lock(lock)
            prepare_windows_wheelhouse.write_manifest(
                wheelhouse, wheels, prepare_windows_wheelhouse.sha256_file(lock))

            catalog, binding = binary_audit.exact_wheel_catalog(lock, wheelhouse)

            digest = hashlib.sha256(payload).hexdigest()
            self.assertEqual(catalog[digest][0]['wheel_sha256'], wheel_sha)
            self.assertEqual(
                binding['dependency_lock']['sha256'],
                prepare_windows_wheelhouse.sha256_file(lock))

    def test_catalog_rejects_wheel_changed_after_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wheelhouse = root / 'wheelhouse'
            wheelhouse.mkdir()
            filename = 'demo_native-1.2.3-cp314-cp314-win_amd64.whl'
            wheel_path = wheelhouse / filename
            with zipfile.ZipFile(wheel_path, 'w') as archive:
                archive.writestr('demo_native/demo.pyd', b'not-pe')
            wheel_sha = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
            lock = root / 'requirements-windows.lock'
            lock.write_text(
                '# EasySort Windows release lock\n'
                f'# Target: {prepare_windows_wheelhouse.TARGET}\n'
                f'# Wheel: {filename}\n'
                f'demo-native==1.2.3 --hash=sha256:{wheel_sha}\n',
                encoding='utf-8')
            wheels = prepare_windows_wheelhouse.parse_lock(lock)
            prepare_windows_wheelhouse.write_manifest(
                wheelhouse, wheels, prepare_windows_wheelhouse.sha256_file(lock))
            wheel_path.write_bytes(wheel_path.read_bytes() + b'tampered')
            with self.assertRaises(binary_audit.BinaryAuditError):
                binary_audit.exact_wheel_catalog(lock, wheelhouse)


class RuntimeCatalogTests(unittest.TestCase):
    def test_site_packages_and_nested_directories_are_never_runtime_origins(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_digest = write_pe(root / 'DLLs' / '_ssl.pyd', b'runtime')
            package_digest = write_pe(
                root / 'Lib' / 'site-packages' / 'unlocked.pyd', b'package')
            nested_digest = write_pe(
                root / 'DLLs' / 'nested' / 'untrusted.pyd', b'nested')

            catalog = binary_audit.runtime_catalog([root])

            self.assertIn(runtime_digest, catalog)
            self.assertNotIn(package_digest, catalog)
            self.assertNotIn(nested_digest, catalog)

    def test_reviewed_manifest_binds_artifact_and_exact_runtime_pe(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_path = root / 'DLLs' / '_ssl.pyd'
            runtime_digest = write_pe(runtime_path, b'runtime')
            manifest_path = root / 'runtime-manifest.json'
            manifest_path.write_text(json.dumps({
                'schema_version': 1,
                'target': {
                    'python': '3.14.10', 'architecture': 'win_amd64',
                    'gil': 'enabled'},
                'artifact': {
                    'filename': 'python-3.14.10-amd64.zip',
                    'size': 1,
                    'sha256': 'a' * 64,
                    'source_url': 'https://example.invalid/python.zip',
                },
                'artifact_license': {},
                'files': [{
                    'path': 'DLLs/_ssl.pyd',
                    'sha256': runtime_digest,
                    'size': runtime_path.stat().st_size,
                }],
            }), encoding='utf-8')

            catalog, provenance = binary_audit.verified_runtime_catalog(
                [root], manifest_path)

            self.assertTrue(provenance['verified'])
            self.assertEqual(
                catalog[runtime_digest][0]['runtime_artifact_sha256'],
                'a' * 64)

    def test_reviewed_manifest_rejects_runtime_with_different_size(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_path = root / 'python314.dll'
            runtime_digest = write_pe(runtime_path, b'runtime')
            manifest_path = root / 'runtime-manifest.json'
            manifest_path.write_text(json.dumps({
                'schema_version': 1,
                'target': {
                    'python': '3.14.10', 'architecture': 'win_amd64',
                    'gil': 'enabled'},
                'artifact': {
                    'filename': 'python-3.14.10-amd64.zip',
                    'size': 1,
                    'sha256': 'a' * 64,
                    'source_url': 'https://example.invalid/python.zip',
                },
                'artifact_license': {},
                'files': [{
                    'path': 'python314.dll',
                    'sha256': runtime_digest,
                    'size': runtime_path.stat().st_size + 1,
                }],
            }), encoding='utf-8')
            with self.assertRaises(binary_audit.BinaryAuditError):
                binary_audit.verified_runtime_catalog([root], manifest_path)


class BlockerTests(unittest.TestCase):
    def test_complete_inventory_atomically_resolves_only_named_blocker(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'manifest.json'
            manifest = {
                'schema_version': 1,
                'release_blockers': [
                    {
                        'id': binary_audit.BLOCKER_ID,
                        'resolved': False,
                        'description': 'Scan final output.',
                    },
                    {
                        'id': 'another-blocker',
                        'resolved': False,
                        'description': 'Remain unresolved.',
                    },
                    {
                        'id': binary_audit.RUNTIME_BLOCKER_ID,
                        'resolved': False,
                        'description': 'Pin the runtime.',
                    },
                    {
                        'id': binary_audit.COMPILED_SOURCE_FINALIZER_ID,
                        'resolved': False,
                        'description': 'Finalize compiled sources.',
                    },
                ],
            }
            path.write_text(json.dumps(manifest), encoding='utf-8')
            inventory = {
                'complete': True,
                'binary_count': 42,
                'target': complete_policy()['target'],
                'binaries': [{
                    'origin': {'type': 'python-runtime'},
                }],
                'python_runtime_provenance': {
                    'verified': True,
                    'target': complete_policy()['target'],
                    'files': [{'path': str(number)} for number in range(37)],
                    'artifact_license': {'path': 'LICENSE.txt'},
                },
            }

            binary_audit.resolve_blocker(path, manifest, inventory)

            result = json.loads(path.read_text(encoding='utf-8'))
            self.assertTrue(result['release_blockers'][0]['resolved'])
            self.assertIn('42 PE files', result['release_blockers'][0]['description'])
            self.assertFalse(result['release_blockers'][1]['resolved'])
            self.assertTrue(result['release_blockers'][2]['resolved'])
            self.assertFalse(result['release_blockers'][3]['resolved'])

    def test_incomplete_inventory_cannot_resolve_blocker(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'manifest.json'
            path.write_text('{}', encoding='utf-8')
            with self.assertRaises(binary_audit.BinaryAuditError):
                binary_audit.resolve_blocker(
                    path, {'release_blockers': []},
                    {'complete': False, 'binary_count': 1})


class PolicyTests(unittest.TestCase):
    def test_git_source_ids_are_available_to_binary_source_mapping(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'manifest.json'
            path.write_text(json.dumps({
                'schema_version': 1,
                'sources': [{'id': 'archive-source'}],
                'git_sources': [{
                    'id': 'git-source',
                    'filename': 'git-source.tar.gz',
                    'sha256': 'a' * 64,
                }],
            }), encoding='utf-8')
            _manifest, source_ids = binary_audit.load_source_ids(path)
            self.assertEqual(source_ids, {'archive-source', 'git-source'})

    def test_supplemental_set_may_extend_an_exact_git_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'manifest.json'
            (root / 'regular-extra.json').write_text(json.dumps({
                'schema_version': 1,
                'id': 'regular-extra',
                'parent_source_id': 'archive-source',
            }), encoding='utf-8')
            (root / 'git-extra.json').write_text(json.dumps({
                'schema_version': 1,
                'id': 'git-extra',
                'parent_source_id': 'git-source',
            }), encoding='utf-8')
            path.write_text(json.dumps({
                'schema_version': 1,
                'sources': [{'id': 'archive-source'}],
                'git_sources': [{
                    'id': 'git-source',
                    'filename': 'git-source.tar.gz',
                    'sha256': 'a' * 64,
                }],
                'supplemental_source_sets': [
                    {
                        'id': 'regular-extra',
                        'parent_source_id': 'archive-source',
                        'manifest': 'regular-extra.json',
                    },
                    {
                        'id': 'git-extra',
                        'parent_source_id': 'git-source',
                        'manifest': 'git-extra.json',
                    },
                ],
            }), encoding='utf-8')

            _manifest, source_ids = binary_audit.load_source_ids(path)

            self.assertEqual(source_ids, {
                'archive-source', 'git-source', 'regular-extra', 'git-extra'})

    def test_supplemental_set_must_extend_a_primary_source(self):
        for invalid_parent in ('missing-source', 'first-extra'):
            with self.subTest(parent=invalid_parent), \
                    tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                path = root / 'manifest.json'
                (root / 'first-extra.json').write_text(json.dumps({
                    'schema_version': 1,
                    'id': 'first-extra',
                    'parent_source_id': 'archive-source',
                }), encoding='utf-8')
                path.write_text(json.dumps({
                    'schema_version': 1,
                    'sources': [{'id': 'archive-source'}],
                    'git_sources': [],
                    'supplemental_source_sets': [
                        {
                            'id': 'first-extra',
                            'parent_source_id': 'archive-source',
                            'manifest': 'first-extra.json',
                        },
                        {
                            'id': 'invalid-extra',
                            'parent_source_id': invalid_parent,
                            'manifest': 'invalid-extra.json',
                        },
                    ],
                }), encoding='utf-8')

                with self.assertRaisesRegex(
                        binary_audit.BinaryAuditError,
                        'invalid supplemental set'):
                    binary_audit.load_source_ids(path)

    def test_checked_in_policy_requires_verified_pdfium_rebuild(self):
        policy = binary_audit.load_policy(binary_audit.DEFAULT_POLICY)
        self.assertEqual(policy['target']['python'], '3.14.10')
        self.assertEqual(
            policy['distributions']['pillow-heif']['version'], '1.8.1')
        self.assertEqual(
            policy['distributions']['numpy']['source_ids'][0], 'numpy-2.5.4')
        self.assertIn(
            'pydantic-core-2.50.4-cargo-vendor',
            policy['distributions']['pydantic-core']['source_ids'])
        self.assertEqual(
            policy['distributions']['pypdfium2']['source_ids'], [
                'pypdfium2-5.15.2',
                'pypdfium2-build-a618c900',
                'pdfium-6688c576',
                'pdfium-159.0.8149.0-windows-toolchained-deps',
            ])
        self.assertEqual(
            policy['distributions']['pypdfium2']['native_binary_origin'],
            'verified-pdfium-rebuild')
        self.assertNotIn('pending', policy['distributions']['pypdfium2'])

    def test_checked_in_policy_matches_both_pdfium_pe_materials(self):
        policy = binary_audit.load_policy(binary_audit.DEFAULT_POLICY)
        pins = binary_audit.pdfium_build_tool_pins()
        sources = ['pdfium-159.0.8149.0-windows-toolchained-deps']
        self.assertEqual(pins, [
            {
                'material_id': 'auxiliary:bootstrap-cipd-client-windows-amd64',
                'archive_filename': 'cipd-client-windows-amd64.exe',
                'sha256': '9c4873c55a480eced9309eb2567ad852'
                          'cec72aa13eb7d348029584054075483a',
                'size': 25724928,
                'source_ids': sources,
            },
            {
                'material_id': 'gcs:win-format',
                'archive_filename': 'pdfium-gcs-clang-format.exe',
                'sha256': 'ee7a1f89733de23daf8ee035f8aebafa'
                          '52410c9f4dd1f05ee12a95ce517a0953',
                'size': 3799552,
                'source_ids': sources,
            },
        ])
        prefix = 'Third-Party Sources/pdfium-deps/binary-materials/'
        self.assertCountEqual(policy['verified_pdfium_build_tools'], [
            {**pin, 'path': prefix + pin['archive_filename']} for pin in pins])

    def test_policy_rejects_invalid_pdfium_build_tool_mappings(self):
        policy = binary_audit.load_policy(binary_audit.DEFAULT_POLICY)
        entry = policy['verified_pdfium_build_tools'][0]
        same_name = {**entry, 'path': 'other/' + entry['archive_filename']}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'policy.json'
            for entries in (
                    None, [], [None], [entry, entry], [entry, same_name],
                    [{**entry, 'material_id': ''}],
                    [{**entry, 'path': '../' + entry['path']}],
                    [{**entry, 'archive_filename': 'other.exe'}],
                    [{**entry, 'sha256': 'x' * 64}],
                    [{**entry, 'size': True}], [{**entry, 'size': 0}],
                    [{**entry, 'source_ids': []}],
                    [{**entry, 'source_ids': [1]}]):
                with self.subTest(entries=entries):
                    policy['verified_pdfium_build_tools'] = entries
                    path.write_text(json.dumps(policy), encoding='utf-8')
                    with self.assertRaises(binary_audit.BinaryAuditError):
                        binary_audit.load_policy(path)

    def test_build_target_must_match_exact_python_and_windows_x64(self):
        policy = complete_policy()
        binary_audit.verify_build_target(
            policy, python_version='3.14.10', machine='AMD64')
        with self.assertRaises(binary_audit.BinaryAuditError):
            binary_audit.verify_build_target(
                policy, python_version='3.14.11', machine='AMD64')
        with self.assertRaises(binary_audit.BinaryAuditError):
            binary_audit.verify_build_target(
                policy, python_version='3.14.10', machine='ARM64')

    def test_pdfium_rebuild_is_required_only_after_both_technical_gates(self):
        blockers = [
            {'id': binary_audit.rebuild_pdfium_pinned.REBUILD_BLOCKER_ID,
             'resolved': False},
            {'id': binary_audit.rebuild_pdfium_pinned
             .LEGACY_TECHNICAL_BLOCKER_ID, 'resolved': False},
        ]
        self.assertFalse(binary_audit.pdfium_rebuild_required({
            'release_blockers': blockers}))
        for item in blockers:
            item['resolved'] = True
        self.assertTrue(binary_audit.pdfium_rebuild_required({
            'release_blockers': blockers}))

    def test_partial_pdfium_blocker_resolution_is_rejected(self):
        with self.assertRaisesRegex(
                binary_audit.BinaryAuditError, 'resolve together'):
            binary_audit.pdfium_rebuild_required({'release_blockers': [
                {'id': binary_audit.rebuild_pdfium_pinned.REBUILD_BLOCKER_ID,
                 'resolved': True},
                {'id': binary_audit.rebuild_pdfium_pinned
                 .LEGACY_TECHNICAL_BLOCKER_ID, 'resolved': False},
            ]})


if __name__ == '__main__':
    unittest.main()
