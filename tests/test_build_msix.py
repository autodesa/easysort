# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest import mock
from xml.etree import ElementTree

from tools import build_msix
from tools import store_vclibs_installed_smoke


def pe_bytes(payload: bytes) -> bytes:
    header = bytearray(64)
    header[:2] = b'MZ'
    header[0x3C:0x40] = (64).to_bytes(4, 'little')
    return bytes(header) + b'PE\x00\x00' + payload


class ValidationTests(unittest.TestCase):
    def test_version_is_normalized_and_bounded(self):
        self.assertEqual(
            build_msix.validate_version('1.02.3.0'), '1.2.3.0')
        for value in (
                '1.2.3', '1.2.a.4', '1.2.3.65536',
                '0.0.0.0', '1.2.3.4'):
            with (
                    self.subTest(value=value),
                    self.assertRaises(build_msix.MsixBuildError)):
                build_msix.validate_version(value)

    def test_identity_and_publisher_reject_unsafe_values(self):
        self.assertEqual(
            build_msix.validate_identity_name('EasySort.Store'),
            'EasySort.Store')
        with self.assertRaises(build_msix.MsixBuildError):
            build_msix.validate_identity_name('bad identity')
        with self.assertRaises(build_msix.MsixBuildError):
            build_msix.validate_publisher('CN=Example\nInjected=true')


class PngTests(unittest.TestCase):
    def test_placeholder_png_has_requested_dimensions(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'asset.png'
            build_msix.write_placeholder_png(path, 44, 27)
            self.assertEqual(
                build_msix.png_dimensions(path), (44, 27))


class ManifestTests(unittest.TestCase):
    def test_manifest_values_are_escaped_and_parseable(self):
        text = build_msix.render_manifest(
            build_msix.DEFAULT_TEMPLATE,
            identity_name='EasySort.Store',
            publisher='CN=Example & Company',
            version='1.2.3.0',
            display_name='EasySort & Files',
            publisher_display_name='Example',
            description='Local <private> sorting')

        root = ElementTree.fromstring(text)
        namespace = {
            'f':
                'http://schemas.microsoft.com/appx/manifest/foundation/windows10',
        }
        identity = root.find('f:Identity', namespace)
        self.assertEqual(
            identity.attrib['Publisher'], 'CN=Example & Company')
        dependency = root.find('f:Dependencies/f:PackageDependency', namespace)
        self.assertIsNotNone(dependency)
        policy = json.loads(
            build_msix.DEFAULT_TRUSTED_NUMPY_POLICY.read_text(
                encoding='utf-8'))['store_framework']
        self.assertEqual(
            dependency.attrib,
            {
                'Name': policy['name'],
                'MinVersion': policy['min_version'],
                'Publisher': policy['publisher'],
            })
        self.assertNotIn('@@', text)


class PythonRuntimeEvidenceTests(unittest.TestCase):
    def create_evidence(self, root: Path) -> tuple[Path, Path]:
        source = root / 'input'
        source.mkdir(parents=True)
        license_bytes = b'python runtime license\n'
        files = [
            {
                'path': ('python.exe' if index == 0
                         else f'DLLs/runtime{index:02d}.pyd'),
                'size': index + 1,
                'sha256': f'{index + 1:064x}',
            }
            for index in range(37)
        ]
        manifest = {
            'schema_version': 1,
            'target': {
                'python': '3.14.10',
                'architecture': 'win_amd64',
                'gil': 'enabled',
            },
            'artifact': {
                'filename': 'python-3.14.10-amd64.zip',
                'size': 123,
                'sha256': 'a' * 64,
                'source_url': (
                    'https://www.python.org/ftp/python/3.14.10/'
                    'python-3.14.10-amd64.zip'),
            },
            'artifact_license': {
                'path': 'LICENSE.txt',
                'size': len(license_bytes),
                'sha256': hashlib.sha256(license_bytes).hexdigest(),
            },
            'bundled_components': {
                'pip': '26.2.2', 'tcl': '9.0.4.0', 'tk': '9.0.4.1'},
            'files': files,
        }
        trusted = root / 'trusted-runtime.json'
        trusted.write_text(json.dumps(manifest), encoding='utf-8')
        packaged = source / build_msix.PYTHON_RUNTIME_MANIFEST
        packaged.write_bytes(trusted.read_bytes())
        (source / build_msix.PYTHON_RUNTIME_LICENSE).write_bytes(license_bytes)
        provenance = {
            'verified': True,
            'manifest': trusted.name,
            'manifest_sha256': hashlib.sha256(
                packaged.read_bytes()).hexdigest(),
            'target': manifest['target'],
            'artifact': {
                name: manifest['artifact'][name]
                for name in ('filename', 'size', 'sha256', 'source_url')
            },
            'artifact_license': manifest['artifact_license'],
            'bundled_components': manifest['bundled_components'],
            'files': files,
        }
        (source / 'WINDOWS-BINARY-INVENTORY.json').write_text(
            json.dumps({'python_runtime_provenance': provenance}),
            encoding='utf-8')
        return source, trusted

    def test_runtime_manifest_license_and_inventory_are_one_chain(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, trusted = self.create_evidence(Path(temporary))
            evidence = build_msix.verify_python_runtime_evidence(
                source, trusted)
            self.assertTrue(evidence['verified'])
            self.assertEqual(len(evidence['files']), 37)

    def test_changed_license_or_inventory_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, trusted = self.create_evidence(Path(temporary))
            (source / build_msix.PYTHON_RUNTIME_LICENSE).write_bytes(b'changed')
            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'runtime license'):
                build_msix.verify_python_runtime_evidence(source, trusted)

            source, trusted = self.create_evidence(Path(temporary) / 'second')
            inventory_path = source / 'WINDOWS-BINARY-INVENTORY.json'
            inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
            inventory['python_runtime_provenance']['artifact']['sha256'] = '0' * 64
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')
            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'not bound'):
                build_msix.verify_python_runtime_evidence(source, trusted)


class ComplianceEvidenceTests(unittest.TestCase):
    def test_compliance_failure_is_a_msix_release_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            with (
                    mock.patch.object(
                        build_msix.build_compliance,
                        'verify_compliance_bundle',
                        side_effect=build_msix.build_compliance.ComplianceError(
                            'changed license')),
                    self.assertRaisesRegex(
                        build_msix.MsixBuildError,
                        'third-party compliance evidence')):
                build_msix.verify_compliance_evidence(bundle)

class StagingTests(unittest.TestCase):
    def test_ffmpeg_toolchain_archive_is_an_automatically_verified_blocker(self):
        self.assertIn(
            build_msix.ffmpeg_relink.TOOLCHAIN_ARCHIVE_BLOCKER_ID,
            build_msix.AUTOMATIC_SOURCE_BLOCKERS)

    def setUp(self):
        # Repository/Git binding is covered by test_release_integrity. These
        # staging fixtures deliberately use synthetic files rather than a Git
        # commit, so isolate the other independent MSIX gates here.
        self.release_binding_patcher = mock.patch.object(
            build_msix, 'verify_repository_release_binding', return_value={})
        self.release_binding_patcher.start()
        self.addCleanup(self.release_binding_patcher.stop)
        self.network_evidence_patcher = mock.patch.object(
            build_msix, 'verify_local_network_evidence', return_value={})
        self.network_evidence_patcher.start()
        self.addCleanup(self.network_evidence_patcher.stop)
        self.runtime_evidence_patcher = mock.patch.object(
            build_msix, 'verify_python_runtime_evidence', return_value={})
        self.runtime_evidence_patcher.start()
        self.addCleanup(self.runtime_evidence_patcher.stop)
        self.vclibs_evidence_patcher = mock.patch.object(
            build_msix, 'verify_store_vclibs_evidence',
            return_value={'patched_files': []})
        self.vclibs_evidence_patcher.start()
        self.addCleanup(self.vclibs_evidence_patcher.stop)
        self.compliance_evidence_patcher = mock.patch.object(
            build_msix, 'verify_compliance_evidence', return_value={})
        self.compliance_evidence_patcher.start()
        self.addCleanup(self.compliance_evidence_patcher.stop)
        self.ffmpeg_attachment_patcher = mock.patch.object(
            build_msix, 'verify_ffmpeg_relink_sources', return_value={})
        self.verify_ffmpeg_attachment = self.ffmpeg_attachment_patcher.start()
        self.addCleanup(self.ffmpeg_attachment_patcher.stop)
        self.spdx_sbom_patcher = mock.patch.object(
            build_msix, 'verify_spdx_sbom', return_value=1)
        self.verify_spdx = self.spdx_sbom_patcher.start()
        self.addCleanup(self.spdx_sbom_patcher.stop)

    def create_input(self, root: Path, *, pdfium_build_tools=None) -> Path:
        source = root / 'input'
        if pdfium_build_tools is None:
            pdfium_build_tools = json.loads(
                build_msix.DEFAULT_TRUSTED_BINARY_POLICY.read_text(
                    encoding='utf-8'))['verified_pdfium_build_tools']
        binary_policy = {
            'schema_version': 1,
            'target': {
                'python': '3.14.10', 'architecture': 'win_amd64',
                'gil': 'enabled'},
            'application_executables': {
                relative.as_posix(): {'source_ids': ['source']}
                for relative in build_msix.REQUIRED_APPLICATION_PATHS
            },
            'distributions': {},
            'runtime_rules': [],
            'verified_relink_evidence': {
                'id': build_msix.ffmpeg_relink.ATTACHMENT_ID,
                'profile_id': 'opencv-ffmpeg-x64-relink',
                'path': build_msix.FFMPEG_RELINK_BINARY.as_posix(),
                'source_ids': ['source'],
            },
            'verified_pdfium_rebuild_evidence': {
                'id': 'pdfium-test-rebuild',
                'profile_id': 'pdfium-test-rebuild',
                'runtime_path': (
                    build_msix.audit_windows_binaries.PDFIUM_RUNTIME_PATH
                    .as_posix()),
                'attachment_path': (
                    build_msix.audit_windows_binaries.PDFIUM_ATTACHMENT_PATH
                    .as_posix()),
                'source_ids': ['source'],
            },
            'verified_pdfium_build_tools': pdfium_build_tools,
        }
        self.trusted_binary_policy = root / 'trusted-binary-policy.json'
        self.trusted_binary_policy.write_text(
            json.dumps(binary_policy), encoding='utf-8')
        for relative in (
                *build_msix.REQUIRED_APPLICATION_PATHS,
                *build_msix.REQUIRED_COMPLIANCE_PATHS):
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'required')
        for relative in build_msix.REQUIRED_APPLICATION_PATHS:
            (source / relative).write_bytes(pe_bytes(relative.name.encode('ascii')))
        lock_path = source / build_msix.STORE_DEPENDENCY_LOCK
        lock_path.write_bytes(build_msix.DEFAULT_TRUSTED_STORE_LOCK.read_bytes())
        wheels = build_msix.prepare_windows_wheelhouse.parse_lock(lock_path)
        wheelhouse_manifest = build_msix.prepare_windows_wheelhouse.render_manifest(
            wheels, hashlib.sha256(lock_path.read_bytes()).hexdigest())
        (source / build_msix.STORE_WHEELHOUSE_MANIFEST).write_text(
            json.dumps(wheelhouse_manifest), encoding='utf-8')
        (source / 'BUILD-INFO.txt').write_text(
            'Build-Profile: store-no-heif\n'
            'Dependency-Lock: requirements-windows-store.lock\n'
            f'Dependency-Lock-SHA256: '
            f'{hashlib.sha256(lock_path.read_bytes()).hexdigest()}\n'
            'Dependency-Wheelhouse-Manifest: '
            'WINDOWS-STORE-WHEELHOUSE-MANIFEST.json\n'
            'Local-Network-Policy: LOCAL-NETWORK-POLICY.json\n'
            'Local-Network-Audit: LOCAL-NETWORK-AUDIT.json\n'
            'Python-Runtime-Manifest: '
            'WINDOWS-PYTHON-RUNTIME-MANIFEST.json\n'
            'Python-Runtime-License: PYTHON-RUNTIME-LICENSE.txt\n'
            'NumPy-Toolchain-Policy: windows_numpy_toolchain.json\n'
            'Store-VCLibs-Evidence: STORE-VCLIBS-EVIDENCE.json\n'
            'Third-Party-License-Manifest: '
            'Third-Party Licenses/manifest.json\n'
            f'Third-Party-License-Manifest-SHA256: '
            f'{hashlib.sha256(b"required").hexdigest()}\n'
            'Third-Party-Notices: THIRD_PARTY_NOTICES.md\n'
            f'Third-Party-Notices-SHA256: '
            f'{hashlib.sha256(b"required").hexdigest()}\n'
            'Automated-Release-Content-Verified: true\n'
            'Public-Release-Ready: false - external authorization required\n',
            encoding='utf-8')
        binary_entries = []
        for relative in build_msix.REQUIRED_APPLICATION_PATHS:
            path = source / relative
            binary_entries.append({
                'path': relative.as_posix(),
                'filename': relative.name,
                'size': path.stat().st_size,
                'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                'origin': {
                    'type': 'pyinstaller-application',
                    'name': relative.as_posix(),
                    'source_ids': ['source'],
                },
            })
        (source / 'WINDOWS-BINARY-INVENTORY.json').write_text(
            json.dumps({
                'schema_version': 1,
                'application': 'EasySort',
                'target': binary_policy['target'],
                'complete': True,
                'policy_sha256': hashlib.sha256(
                    self.trusted_binary_policy.read_bytes()).hexdigest(),
                'dependency_lock': {
                    'filename': build_msix.STORE_DEPENDENCY_LOCK.name,
                    'sha256': hashlib.sha256(lock_path.read_bytes()).hexdigest(),
                },
                'wheelhouse_manifest': {
                    'filename': 'wheelhouse-manifest.json',
                    'sha256': hashlib.sha256(
                        (source / build_msix.STORE_WHEELHOUSE_MANIFEST)
                        .read_bytes()).hexdigest(),
                    'target': wheelhouse_manifest['target'],
                    'wheel_count': len(wheelhouse_manifest['wheels']),
                },
                'binary_count': len(binary_entries),
                'binaries': binary_entries,
                'errors': [],
            }), encoding='utf-8')
        archives = source / build_msix.THIRD_PARTY_SOURCE_ARCHIVES
        archives.mkdir(parents=True, exist_ok=True)
        archive = archives / 'source.tar.gz'
        archive.write_bytes(b'source')
        license_file = (
            source / 'Third-Party Sources' / 'licenses' / 'source' / 'LICENSE')
        license_file.parent.mkdir(parents=True, exist_ok=True)
        license_file.write_bytes(b'license')
        blocker_description = 'Verify the final Windows dependency lock.'
        manifest = {
            'schema_version': 1,
            'target': {},
            'build_profile': build_msix.STORE_BUILD_PROFILE,
            'dependency_lock_filename':
                build_msix.STORE_DEPENDENCY_LOCK.name,
            'dependency_lock_sha256': hashlib.sha256(
                build_msix.DEFAULT_TRUSTED_STORE_LOCK.read_bytes()).hexdigest(),
            'locked_package_count': len(
                build_msix.prepare_third_party_sources.parse_release_lock(
                    build_msix.DEFAULT_TRUSTED_STORE_LOCK)),
            'package_source_map': {},
            'supplemental_source_sets': [],
            'git_sources': [],
            'sources': [{
                'id': 'source',
                'filename': archive.name,
                'sha256': hashlib.sha256(b'source').hexdigest(),
                'size': len(b'source'),
                'required_for_release': True,
                'materials': [{
                    'member': 'source/LICENSE',
                    'output': 'LICENSE',
                }],
                'license_files': [{
                    'path': 'licenses/source/LICENSE',
                    'sha256': hashlib.sha256(b'license').hexdigest(),
                    'source_member': 'source/LICENSE',
                }],
            }],
            'release_blockers': [
                {
                    'id': 'final-windows-lock-not-cross-checked',
                    'resolved': True,
                    'description': (
                        blocker_description
                        + ' Automatically verified against the test lock.'),
                },
                {
                    'id': build_msix.ffmpeg_relink.RELINK_BLOCKER_ID,
                    'resolved': True,
                    'description': (
                        'Rebuild and test the exact FFmpeg plugin. Attached '
                        'and verified nested evidence.'),
                },
                {
                    'id': build_msix.ffmpeg_relink.
                        TOOLCHAIN_ARCHIVE_BLOCKER_ID,
                    'resolved': True,
                    'description': (
                        'Retain the exact FFmpeg Ubuntu build toolchain. '
                        'Attached and verified nested evidence.'),
                },
            ],
        }
        (source / 'Third-Party Sources' / 'manifest.json').write_text(
            json.dumps(manifest), encoding='utf-8')
        trusted = json.loads(json.dumps(manifest))
        for field in (
                'build_profile', 'dependency_lock_filename',
                'dependency_lock_sha256', 'locked_package_count'):
            trusted.pop(field)
        for item in trusted['sources']:
            item.pop('size', None)
            item.pop('license_files', None)
        trusted['release_blockers'][0].update({
            'resolved': False,
            'description': blocker_description,
        })
        trusted['release_blockers'][1].update({
            'resolved': False,
            'description': 'Rebuild and test the exact FFmpeg plugin.',
        })
        trusted['release_blockers'][2].update({
            'resolved': False,
            'description': 'Retain the exact FFmpeg Ubuntu build toolchain.',
        })
        self.trusted_source_manifest = root / 'trusted-source-manifest.json'
        self.trusted_source_manifest.write_text(
            json.dumps(trusted), encoding='utf-8')
        return source

    def verify_input(self, source: Path) -> None:
        build_msix.verify_input_tree(
            source, (),
            trusted_source_manifest=self.trusted_source_manifest,
            trusted_binary_policy=self.trusted_binary_policy)

    def add_pdfium_inventory(self, source: Path) -> tuple[Path, dict[str, dict]]:
        """Add the two exact origins returned by the shared PDFium verifier."""
        audit = build_msix.audit_windows_binaries
        payload = pe_bytes(b'verified rebuilt pdfium')
        digest = hashlib.sha256(payload).hexdigest()
        common = {
            'type': 'verified-pdfium-rebuild-evidence',
            'name': 'pdfium-test-rebuild',
            'profile_id': 'pdfium-test-rebuild',
            'build_evidence': audit.PDFIUM_BUILD_EVIDENCE_PATH.as_posix(),
            'build_evidence_sha256': '1' * 64,
            'binding_sha256': '2' * 64,
            'profile_sha256': '3' * 64,
            'dependency_semantic_sha256': '4' * 64,
            'rebuilt_dll_sha256': digest,
            'reference_wheel_sha256': '5' * 64,
            'reference_dll_sha256': '6' * 64,
            'reference_dll_size': 123,
            'source_ids': ['source'],
        }
        expected = {}
        inventory_path = source / 'WINDOWS-BINARY-INVENTORY.json'
        inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
        for role, relative in (
                ('runtime', audit.PDFIUM_RUNTIME_PATH),
                ('rebuild-evidence', audit.PDFIUM_ATTACHMENT_PATH)):
            path = source.joinpath(*relative.parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            origin = {**common, 'role': role}
            expected[relative.as_posix().casefold()] = origin
            inventory['binaries'].append({
                'path': relative.as_posix(),
                'filename': relative.name,
                'size': len(payload),
                'sha256': digest,
                'origin': origin,
            })
        inventory['binary_count'] = len(inventory['binaries'])
        inventory_path.write_text(json.dumps(inventory), encoding='utf-8')
        return inventory_path, expected

    def test_staging_keeps_compliance_files_and_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.create_input(root)
            staging = build_msix.stage_package(
                source, root / 'staging', build_msix.DEFAULT_TEMPLATE,
                identity_name='EasySort.Store',
                publisher='CN=Example',
                version='1.0.0.0',
                display_name='EasySort',
                publisher_display_name='Example',
                description='Local organizer',
                assets_dir=None,
                allow_placeholder_assets=True,
                trusted_source_manifest=self.trusted_source_manifest,
                trusted_binary_policy=self.trusted_binary_policy)

            self.assertTrue((staging / 'LICENSE').is_file())
            self.assertTrue((staging / 'STORE_EULA.md').is_file())
            self.assertTrue((staging / 'PRIVACY.md').is_file())
            self.assertTrue(
                (staging / 'EasySort-Source.zip').is_file())
            self.assertTrue(
                (staging / 'Third-Party Licenses' / 'manifest.json').is_file())
            self.assertTrue(
                (staging / 'Third-Party Sources' / 'manifest.json').is_file())
            self.assertTrue(
                (staging / 'WINDOWS-BINARY-INVENTORY.json').is_file())
            self.assertTrue(
                (staging / build_msix.LOCAL_NETWORK_POLICY).is_file())
            self.assertTrue(
                (staging / build_msix.LOCAL_NETWORK_AUDIT).is_file())
            self.assertTrue((staging / build_msix.SPDX_SBOM).is_file())
            self.assertTrue((staging / 'AppxManifest.xml').is_file())
            self.assertEqual(
                build_msix.png_dimensions(
                    staging / 'Assets' / 'StoreLogo.png'),
                (50, 50))

    def test_missing_compliance_file_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.create_input(root)
            (source / 'SOURCE_CODE.md').unlink()

            with self.assertRaises(build_msix.MsixBuildError):
                self.verify_input(source)

    def test_build_info_binds_notice_and_license_manifest_hashes(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            (source / build_msix.THIRD_PARTY_NOTICE).write_bytes(b'changed')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError,
                    'Third-Party-Notices hash'):
                self.verify_input(source)

    def test_store_input_rejects_standard_dependency_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            (source / build_msix.STANDARD_DEPENDENCY_LOCK).write_text(
                'must not be present', encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'standard-profile'):
                self.verify_input(source)

    def test_store_wheelhouse_manifest_must_match_store_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            (source / build_msix.STORE_WHEELHOUSE_MANIFEST).write_text(
                '{"schema_version": 1}', encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'does not match the Store lock'):
                self.verify_input(source)

    def test_build_info_cannot_claim_standard_profile(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            info = source / 'BUILD-INFO.txt'
            info.write_text(
                info.read_text(encoding='utf-8').replace(
                    'Build-Profile: store-no-heif',
                    'Build-Profile: standard'),
                encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'Build-Profile'):
                self.verify_input(source)

    def test_changed_binary_after_inventory_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            (source / 'EasySort.exe').write_bytes(pe_bytes(b'tampered'))

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'hash changed'):
                self.verify_input(source)

    def test_unlisted_pe_binary_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            extra = source / '_internal' / 'unlisted.dll'
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_bytes(pe_bytes(b'unlisted'))

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'unlisted'):
                self.verify_input(source)

    def test_binary_inventory_must_match_committed_policy_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            self.trusted_binary_policy.write_text(
                json.dumps({
                    'schema_version': 1,
                    'application_executables': {},
                    'distributions': {},
                    'runtime_rules': [],
                }), encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'trusted policy'):
                self.verify_input(source)

    def test_binary_inventory_must_bind_exact_store_lock_and_wheel_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            inventory_path = source / 'WINDOWS-BINARY-INVENTORY.json'
            inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
            inventory['dependency_lock']['sha256'] = '0' * 64
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'packaged Store lock'):
                self.verify_input(source)

    def test_binary_inventory_cannot_substitute_unreviewed_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            inventory_path = source / 'WINDOWS-BINARY-INVENTORY.json'
            inventory = json.loads(
                inventory_path.read_text(encoding='utf-8'))
            inventory['binaries'][0]['origin']['source_ids'] = [
                'unreviewed-source']
            inventory_path.write_text(
                json.dumps(inventory), encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'source mapping changed'):
                self.verify_input(source)

    def test_symlink_in_application_tree_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.create_input(root)
            target = root / 'outside.txt'
            target.write_text('outside', encoding='utf-8')
            link = source / 'unsafe-link'
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest(
                    'symlinks are not available on this platform')

            with self.assertRaises(build_msix.MsixBuildError):
                self.verify_input(source)

    def test_staging_must_not_be_an_input_ancestor(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'source'
            source.mkdir()

            with self.assertRaises(build_msix.MsixBuildError):
                build_msix.safe_replace_staging(root, source)

    def test_unresolved_source_blocker_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            manifest_path = (
                source / 'Third-Party Sources' / 'manifest.json')
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            manifest['release_blockers'][0].update({
                'resolved': False,
                'description': 'Verify the final Windows dependency lock.',
            })
            manifest_path.write_text(
                json.dumps(manifest), encoding='utf-8')

            with self.assertRaises(build_msix.MsixBuildError):
                self.verify_input(source)

    def test_development_candidate_allows_only_explicit_unresolved_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'explicitly marked'):
                build_msix.verify_input_tree(
                    source, (),
                    trusted_source_manifest=self.trusted_source_manifest,
                    trusted_binary_policy=self.trusted_binary_policy,
                    development_candidate=True)
            info_path = source / 'BUILD-INFO.txt'
            info_path.write_text(
                info_path.read_text(encoding='utf-8').replace(
                    'Automated-Release-Content-Verified: true',
                    'Automated-Release-Content-Verified: false - unresolved gates'),
                encoding='utf-8')
            manifest_path = source / 'Third-Party Sources' / 'manifest.json'
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            manifest['release_blockers'][0].update({
                'resolved': False,
                'description': 'Verify the final Windows dependency lock.',
            })
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')

            build_msix.verify_input_tree(
                source, (),
                trusted_source_manifest=self.trusted_source_manifest,
                trusted_binary_policy=self.trusted_binary_policy,
                development_candidate=True)

    def test_trusted_cargo_supplement_invokes_offline_verifier(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            trusted = json.loads(
                self.trusted_source_manifest.read_text(encoding='utf-8'))
            generated_path = source / 'Third-Party Sources' / 'manifest.json'
            generated = json.loads(generated_path.read_text(encoding='utf-8'))
            supplemental = [{
                'id': 'pydantic-core-2.50.4-cargo-vendor',
                'parent_source_id': 'source',
                'manifest': 'pydantic_core_cargo_sources.json',
            }]
            blocker = {
                'id': 'pydantic-cargo-vendor-bundle-not-attached',
                'resolved': False,
                'description': 'Attach the reviewed Cargo source bundle.',
            }
            trusted['supplemental_source_sets'] = supplemental
            trusted['release_blockers'].append(blocker)
            generated['supplemental_source_sets'] = supplemental
            generated['release_blockers'].append({
                **blocker,
                'resolved': True,
                'description': (
                    blocker['description']
                    + ' Attached and verified nested evidence.'),
            })
            self.trusted_source_manifest.write_text(
                json.dumps(trusted), encoding='utf-8')
            generated_path.write_text(json.dumps(generated), encoding='utf-8')

            with mock.patch.object(
                    build_msix, 'verify_pydantic_cargo_sources') as verify:
                self.verify_input(source)

            verify.assert_called_once_with(source)

    def test_resolved_ffmpeg_blocker_invokes_offline_attachment_verifier(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))

            self.verify_input(source)

            self.verify_ffmpeg_attachment.assert_called_once_with(source)

    def test_ffmpeg_blockers_cannot_be_resolved_independently(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            generated_path = source / 'Third-Party Sources' / 'manifest.json'
            generated = json.loads(
                generated_path.read_text(encoding='utf-8'))
            archive_blocker = next(
                item for item in generated['release_blockers']
                if item['id']
                == build_msix.ffmpeg_relink.TOOLCHAIN_ARCHIVE_BLOCKER_ID)
            archive_blocker['resolved'] = False
            generated_path.write_text(
                json.dumps(generated), encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'resolved together'):
                build_msix.verify_third_party_sources(
                    source, self.trusted_source_manifest,
                    allow_release_blockers=True)
            self.verify_ffmpeg_attachment.assert_not_called()

    def test_resolved_vclibs_blocker_requires_verified_attachment(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            trusted = json.loads(
                self.trusted_source_manifest.read_text(encoding='utf-8'))
            generated_path = source / 'Third-Party Sources' / 'manifest.json'
            generated = json.loads(generated_path.read_text(encoding='utf-8'))
            blocker = {
                'id': store_vclibs_installed_smoke.BLOCKER_ID,
                'resolved': False,
                'description': 'Prove the installed VCLibs package context.',
            }
            trusted['release_blockers'].append(blocker)
            generated['release_blockers'].append({
                **blocker,
                'resolved': True,
                'description': (
                    blocker['description']
                    + ' Automatically verified installed evidence.'),
            })
            self.trusted_source_manifest.write_text(
                json.dumps(trusted), encoding='utf-8')
            generated_path.write_text(
                json.dumps(generated), encoding='utf-8')

            with mock.patch.object(
                    store_vclibs_installed_smoke,
                    'verify_attachment') as verify:
                self.verify_input(source)

            verify.assert_called_once_with(source)

    def test_tampered_vclibs_attachment_blocks_package(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            trusted = json.loads(
                self.trusted_source_manifest.read_text(encoding='utf-8'))
            generated_path = source / 'Third-Party Sources' / 'manifest.json'
            generated = json.loads(generated_path.read_text(encoding='utf-8'))
            blocker = {
                'id': store_vclibs_installed_smoke.BLOCKER_ID,
                'resolved': False,
                'description': 'Prove the installed VCLibs package context.',
            }
            trusted['release_blockers'].append(blocker)
            generated['release_blockers'].append({
                **blocker,
                'resolved': True,
                'description': blocker['description'] + ' forged suffix',
            })
            self.trusted_source_manifest.write_text(
                json.dumps(trusted), encoding='utf-8')
            generated_path.write_text(
                json.dumps(generated), encoding='utf-8')

            with (mock.patch.object(
                      store_vclibs_installed_smoke, 'verify_attachment',
                      side_effect=store_vclibs_installed_smoke
                      .InstalledSmokeError('changed evidence')),
                  self.assertRaisesRegex(
                      build_msix.MsixBuildError, 'changed evidence')):
                self.verify_input(source)

    def test_relink_evidence_binary_origin_is_bound_to_verified_attachment(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            binary_path = source / build_msix.FFMPEG_RELINK_BINARY
            binary_path.parent.mkdir(parents=True, exist_ok=True)
            binary_path.write_bytes(pe_bytes(b'rebuilt evidence'))
            attachment_manifest = source / build_msix.FFMPEG_RELINK_MANIFEST
            attachment_manifest.write_text(
                '{"schema_version": 1}\n', encoding='utf-8')
            digest = hashlib.sha256(binary_path.read_bytes()).hexdigest()
            retained = {
                'schema_version': 1,
                'id': build_msix.ffmpeg_relink.ATTACHMENT_ID,
                'status': 'reproduced-and-windows-smoke-tested',
                'profile_id': 'opencv-ffmpeg-x64-relink',
                'source_ids': ['source'],
                'rebuilt_binary_sha256': digest,
                'files': [{
                    'role': 'rebuilt',
                    'path': binary_path.name,
                    'sha256': digest,
                    'size': binary_path.stat().st_size,
                }],
            }
            self.verify_ffmpeg_attachment.return_value = retained
            inventory_path = source / 'WINDOWS-BINARY-INVENTORY.json'
            inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
            inventory['binaries'].append({
                'path': build_msix.FFMPEG_RELINK_BINARY.as_posix(),
                'filename': binary_path.name,
                'size': binary_path.stat().st_size,
                'sha256': digest,
                'origin': {
                    'type': 'verified-relink-evidence',
                    'name': build_msix.ffmpeg_relink.ATTACHMENT_ID,
                    'profile_id': 'opencv-ffmpeg-x64-relink',
                    'attachment_manifest':
                        build_msix.FFMPEG_RELINK_MANIFEST.as_posix(),
                    'attachment_manifest_sha256': hashlib.sha256(
                        attachment_manifest.read_bytes()).hexdigest(),
                    'source_ids': ['source'],
                },
            })
            inventory['binary_count'] += 1
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')

            self.verify_input(source)

            self.assertGreaterEqual(
                self.verify_ffmpeg_attachment.call_count, 2)

            inventory['binaries'][-1]['origin'][
                'attachment_manifest_sha256'] = '0' * 64
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')
            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'origin is not trusted'):
                self.verify_input(source)

    def test_pdfium_rebuild_origins_use_shared_exact_verifier(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            inventory_path, expected = self.add_pdfium_inventory(source)
            with mock.patch.object(
                    build_msix.audit_windows_binaries,
                    'verified_pdfium_rebuild_origins',
                    return_value=expected) as verify_pdfium:
                self.verify_input(source)
            verify_pdfium.assert_called_once()

            inventory = json.loads(
                inventory_path.read_text(encoding='utf-8'))
            inventory['binaries'][-1]['origin']['binding_sha256'] = '0' * 64
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')
            with (mock.patch.object(
                    build_msix.audit_windows_binaries,
                    'verified_pdfium_rebuild_origins',
                    return_value=expected),
                  self.assertRaisesRegex(
                      build_msix.MsixBuildError, 'origin is not trusted')):
                self.verify_input(source)

    def test_pdfium_inventory_must_retain_both_verified_origins(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            inventory_path, expected = self.add_pdfium_inventory(source)
            inventory = json.loads(
                inventory_path.read_text(encoding='utf-8'))
            missing = inventory['binaries'].pop()
            inventory['binary_count'] = len(inventory['binaries'])
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')
            source.joinpath(*PurePosixPath(missing['path']).parts).unlink()

            with (mock.patch.object(
                    build_msix.audit_windows_binaries,
                    'verified_pdfium_rebuild_origins',
                    return_value=expected),
                  self.assertRaisesRegex(
                      build_msix.MsixBuildError, 'both verified PDFium')):
                self.verify_input(source)

    def test_pdfium_build_tool_policy_must_be_nonempty(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary), pdfium_build_tools=[])
            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'binary policy is incomplete'):
                self.verify_input(source)

    def test_pdfium_build_tool_inventory_must_match_verified_origin(self):
        payload = pe_bytes(b'clang-format')
        relative = (build_msix.PDFIUM_ROOT
                    / build_msix.prepare_pdfium_material_bundle.BINARY_DIR
                    / 'pdfium-gcs-clang-format.exe')
        pin = {
            'material_id': 'gcs:win-format',
            'archive_filename': relative.name,
            'sha256': hashlib.sha256(payload).hexdigest(),
            'size': len(payload),
            'source_ids': ['source'],
        }
        origin = {
            **pin,
            'type': 'verified-pdfium-build-tool',
            'name': pin['material_id'],
        }
        with (tempfile.TemporaryDirectory() as temporary,
              mock.patch.object(
                  build_msix.audit_windows_binaries,
                  'verified_pdfium_build_tool_origins',
                  return_value={relative.as_posix().casefold(): origin})):
            source = self.create_input(
                Path(temporary),
                pdfium_build_tools=[{**pin, 'path': relative.as_posix()}])
            with self.assertRaisesRegex(
                    build_msix.MsixBuildError,
                    'every verified PDFium build-tool'):
                self.verify_input(source)

            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            inventory_path = source / 'WINDOWS-BINARY-INVENTORY.json'
            inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
            entry = {
                'path': relative.as_posix(),
                'filename': relative.name,
                'size': len(payload),
                'sha256': pin['sha256'],
                'origin': origin,
            }
            inventory['binaries'].append(entry)
            inventory['binary_count'] += 1
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')
            self.verify_input(source)

            for field, value in (
                    ('sha256', '0' * 64),
                    ('size', len(payload) + 1),
                    ('origin', {**origin, 'material_id': 'gcs:other'})):
                with self.subTest(field=field):
                    inventory['binaries'][-1] = {**entry, field: value}
                    inventory_path.write_text(
                        json.dumps(inventory), encoding='utf-8')
                    with self.assertRaisesRegex(
                            build_msix.MsixBuildError,
                            'origin is not trusted'):
                        self.verify_input(source)

    def test_development_candidate_may_retain_unresolved_ffmpeg_blocker(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            info_path = source / 'BUILD-INFO.txt'
            info_path.write_text(
                info_path.read_text(encoding='utf-8').replace(
                    'Automated-Release-Content-Verified: true',
                    'Automated-Release-Content-Verified: false - unresolved gates'),
                encoding='utf-8')
            manifest_path = source / 'Third-Party Sources' / 'manifest.json'
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            ffmpeg_blocker = next(
                item for item in manifest['release_blockers']
                if item['id'] == build_msix.ffmpeg_relink.RELINK_BLOCKER_ID)
            ffmpeg_blocker.update({
                'resolved': False,
                'description': 'Rebuild and test the exact FFmpeg plugin.',
            })
            archive_blocker = next(
                item for item in manifest['release_blockers']
                if item['id']
                == build_msix.ffmpeg_relink.TOOLCHAIN_ARCHIVE_BLOCKER_ID)
            archive_blocker.update({
                'resolved': False,
                'description': (
                    'Retain the exact FFmpeg Ubuntu build toolchain.'),
            })
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')

            build_msix.verify_input_tree(
                source, (),
                trusted_source_manifest=self.trusted_source_manifest,
                trusted_binary_policy=self.trusted_binary_policy,
                development_candidate=True)

            self.verify_ffmpeg_attachment.assert_not_called()

    def test_official_package_rejects_unresolved_ffmpeg_blocker(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            manifest_path = source / 'Third-Party Sources' / 'manifest.json'
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            ffmpeg_blocker = next(
                item for item in manifest['release_blockers']
                if item['id'] == build_msix.ffmpeg_relink.RELINK_BLOCKER_ID)
            ffmpeg_blocker.update({
                'resolved': False,
                'description': 'Rebuild and test the exact FFmpeg plugin.',
            })
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError,
                    build_msix.ffmpeg_relink.RELINK_BLOCKER_ID):
                self.verify_input(source)

            self.verify_ffmpeg_attachment.assert_not_called()

    def test_source_archive_hash_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            archive = (
                source / build_msix.THIRD_PARTY_SOURCE_ARCHIVES
                / 'source.tar.gz')
            archive.write_bytes(b'tampered')

            with self.assertRaises(build_msix.MsixBuildError):
                self.verify_input(source)

    def test_source_license_material_hash_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            material = (
                source / 'Third-Party Sources' / 'licenses' / 'source'
                / 'LICENSE')
            material.write_bytes(b'tampered')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'license material'):
                self.verify_input(source)

    def test_source_license_material_mapping_is_trusted(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            alternate = (
                source / 'Third-Party Sources' / 'licenses' / 'source'
                / 'ALTERNATE')
            alternate.write_bytes(b'license')
            manifest_path = (
                source / 'Third-Party Sources' / 'manifest.json')
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            manifest['sources'][0]['license_files'][0]['path'] = (
                'licenses/source/ALTERNATE')
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'trusted inventory'):
                self.verify_input(source)

    def test_development_build_info_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            (source / 'BUILD-INFO.txt').write_text(
                'Automated-Release-Content-Verified: false - development\n'
                'Public-Release-Ready: false - development artifact\n',
                encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError,
                    'Automated-Release-Content-Verified'):
                self.verify_input(source)

    def test_source_manifest_must_match_trusted_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            manifest_path = (
                source / 'Third-Party Sources' / 'manifest.json')
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            manifest['sources'][0]['filename'] = 'substitute.tar.gz'
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'trusted manifest'):
                self.verify_input(source)

    def test_store_source_manifest_cannot_claim_standard_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            manifest_path = (
                source / 'Third-Party Sources' / 'manifest.json')
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            manifest.update({
                'build_profile': 'standard',
                'dependency_lock_filename': 'requirements-windows.lock',
                'dependency_lock_sha256': '0' * 64,
            })
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError,
                    'not bound to the reviewed Store'):
                self.verify_input(source)

    def _add_git_source(self, source: Path) -> tuple[Path, Path]:
        trusted = json.loads(
            self.trusted_source_manifest.read_text(encoding='utf-8'))
        archive_bytes = b'deterministic git archive'
        archive_name = 'vcs-source.tar.gz'
        git_source = {
            'id': 'vcs-source',
            'filename': archive_name,
            'sha256': hashlib.sha256(archive_bytes).hexdigest(),
            'size': len(archive_bytes),
            'repository': 'https://example.invalid/repository',
            'commit': '1' * 40,
            'tree': '2' * 40,
            'archive_prefix': 'vcs-source/',
            'required_for_release': True,
            'materials': [{
                'member': 'vcs-source/LICENSE',
                'output': 'LICENSE',
            }],
        }
        trusted['git_sources'] = [git_source]
        self.trusted_source_manifest.write_text(
            json.dumps(trusted), encoding='utf-8')

        archive = source / build_msix.THIRD_PARTY_SOURCE_ARCHIVES / archive_name
        archive.write_bytes(archive_bytes)
        license_path = (
            source / 'Third-Party Sources' / 'licenses' / 'vcs-source'
            / 'LICENSE')
        license_path.parent.mkdir(parents=True, exist_ok=True)
        license_path.write_bytes(b'git license')
        generated_path = source / 'Third-Party Sources' / 'manifest.json'
        generated = json.loads(generated_path.read_text(encoding='utf-8'))
        generated['git_sources'] = [{
            **git_source,
            'license_files': [{
                'path': 'licenses/vcs-source/LICENSE',
                'sha256': hashlib.sha256(b'git license').hexdigest(),
                'source_member': 'vcs-source/LICENSE',
            }],
        }]
        generated_path.write_text(json.dumps(generated), encoding='utf-8')
        return generated_path, archive

    def test_git_source_inventory_must_match_trusted_commit_and_tree(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            generated_path, _archive = self._add_git_source(source)
            generated = json.loads(generated_path.read_text(encoding='utf-8'))
            generated['git_sources'][0]['commit'] = '3' * 40
            generated_path.write_text(json.dumps(generated), encoding='utf-8')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'Git source entry'):
                self.verify_input(source)

    def test_git_source_archive_hash_and_size_are_verified(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            _generated_path, archive = self._add_git_source(source)
            archive.write_bytes(b'tampered')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'archive size mismatch'):
                self.verify_input(source)

    def test_git_source_material_hash_is_verified(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            self._add_git_source(source)
            material = (
                source / 'Third-Party Sources' / 'licenses' / 'vcs-source'
                / 'LICENSE')
            material.write_bytes(b'tampered')

            with self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'license material'):
                self.verify_input(source)

    def test_valid_git_source_is_available_to_binary_source_mapping(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = self.create_input(Path(temporary))
            self._add_git_source(source)
            policy = json.loads(
                self.trusted_binary_policy.read_text(encoding='utf-8'))
            policy['application_executables']['EasySort.exe']['source_ids'] = [
                'vcs-source']
            self.trusted_binary_policy.write_text(
                json.dumps(policy), encoding='utf-8')
            inventory_path = source / 'WINDOWS-BINARY-INVENTORY.json'
            inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
            inventory['policy_sha256'] = hashlib.sha256(
                self.trusted_binary_policy.read_bytes()).hexdigest()
            easy_sort = next(
                item for item in inventory['binaries']
                if item['path'] == 'EasySort.exe')
            easy_sort['origin']['source_ids'] = ['vcs-source']
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')

            self.verify_input(source)


class PdfiumRebuildEvidenceTests(unittest.TestCase):
    def test_rebuilt_runtime_and_material_attachment_are_both_reverified(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            evidence = {'output': {'sha256': 'a' * 64, 'size': 1}}
            with (
                    mock.patch.object(
                        build_msix.rebuild_pdfium_pinned,
                        'verify_packaged_rebuild', return_value=evidence) as rebuilt,
                    mock.patch.object(
                        build_msix.prepare_pdfium_material_bundle,
                        'verify_attachment', return_value={}) as materials):
                self.assertEqual(
                    build_msix.verify_pdfium_rebuild_sources(bundle), evidence)
            rebuilt.assert_called_once_with(
                build_msix.DEFAULT_TRUSTED_PDFIUM_CONFIG,
                build_msix.rebuild_pdfium_pinned.DEFAULT_PROFILE, bundle)
            materials.assert_called_once_with(
                build_msix.DEFAULT_TRUSTED_PDFIUM_CONFIG,
                bundle / 'Third-Party Sources')

    def test_changed_rebuilt_runtime_fails_msix_verification(self):
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(
                    build_msix.rebuild_pdfium_pinned,
                    'verify_packaged_rebuild',
                    side_effect=(
                        build_msix.rebuild_pdfium_pinned.PdfiumRebuildError(
                            'changed runtime DLL'))), \
                self.assertRaisesRegex(
                    build_msix.MsixBuildError, 'changed runtime DLL'):
            build_msix.verify_pdfium_rebuild_sources(Path(temporary))


class MakeAppxTests(unittest.TestCase):
    def test_makeappx_uses_fixed_argv_without_shell(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = root / 'staging'
            staging.mkdir()
            output = root / 'EasySort.msix'
            expected_output = output.resolve()
            executable = root / 'MakeAppx.exe'
            executable.write_bytes(b'exe')

            def complete(command, **kwargs):
                output.write_bytes(b'msix')
                return mock.Mock(returncode=0)

            with mock.patch.object(
                    build_msix.subprocess, 'run',
                    side_effect=complete) as run:
                result = build_msix.build_msix(
                    staging, output, executable)

            # ``build_msix`` deliberately returns its canonical output path.
            # On Windows, resolving a TemporaryDirectory can expand an 8.3
            # short path such as RUNNER~1, so comparing it to the caller's
            # lexical spelling is not portable.
            self.assertEqual(result, expected_output)
            self.assertFalse(run.call_args.kwargs['shell'])
            self.assertTrue(
                result.with_suffix('.msix.sha256').is_file())


if __name__ == '__main__':
    unittest.main()
