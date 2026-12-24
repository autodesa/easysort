# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import build_spdx_sbom
from tools import ffmpeg_relink
from tools import prepare_windows_wheelhouse


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def pe_bytes(marker: bytes = b'test') -> bytes:
    value = bytearray(128 + len(marker))
    value[:2] = b'MZ'
    struct.pack_into('<I', value, 0x3C, 64)
    value[64:68] = b'PE\x00\x00'
    value[128:] = marker
    return bytes(value)


class SbomFixture:
    def __init__(
            self, root: Path, project_root: Path, commit: str, repository: str):
        self.root = root
        self.project_root = project_root
        self.commit = commit
        self.repository = repository
        self.bundle = root / 'bundle'
        self.bundle.mkdir()
        self.trusted = root / 'trusted-sources.json'
        self.output = self.bundle / build_spdx_sbom.DEFAULT_OUTPUT_NAME
        self.wheel_name = 'demo_pkg-1.0-py3-none-any.whl'
        self.wheel_sha = 'a' * 64
        self.source_data = b'exact corresponding source'
        self.source_sha = sha256_bytes(self.source_data)
        self._write_inputs()

    def _write_inputs(self):
        lock = self.bundle / build_spdx_sbom.STORE_LOCK_NAME
        lock.write_text(
            '# EasySort Windows release lock\n'
            f'# Target: {prepare_windows_wheelhouse.TARGET}\n'
            f'# Wheel: {self.wheel_name}\n'
            f'demo-pkg==1.0 --hash=sha256:{self.wheel_sha}\n',
            encoding='utf-8')
        wheels = prepare_windows_wheelhouse.parse_lock(lock)
        wheelhouse = prepare_windows_wheelhouse.render_manifest(
            wheels, build_spdx_sbom.sha256_file(lock))
        wheelhouse_path = (
            self.bundle / build_spdx_sbom.STORE_WHEELHOUSE_MANIFEST_NAME)
        wheelhouse_path.write_text(
            json.dumps(wheelhouse, indent=2, sort_keys=True) + '\n',
            encoding='utf-8')

        target = {
            'application': 'EasySort',
            'platform': 'Windows x64',
            'python': 'test',
            'demo_wheel': {
                'package': 'demo-pkg',
                'version': '1.0',
                'filename': self.wheel_name,
                'sha256': self.wheel_sha,
            },
        }
        source_entry = {
            'id': 'demo-source',
            'filename': 'demo-source.tar.gz',
            'sha256': self.source_sha,
            'urls': ['https://example.invalid/demo-source.tar.gz'],
            'required_for_release': True,
            # Deliberately not a valid SPDX expression. It must be retained as
            # reviewed text, never promoted into licenseDeclared.
            'license_expression': 'MIT AND additional reviewed terms',
            'components': ['demo-pkg 1.0'],
            'materials': [],
        }
        blocker = {
            'id': 'fixture-review',
            'resolved': False,
            'description': 'Fixture review is deliberately unresolved.',
        }
        trusted = {
            'schema_version': 1,
            'target': target,
            'sources': [source_entry],
            'git_sources': [],
            'supplemental_source_sets': [],
            'package_source_map': {'demo-pkg': ['demo-source']},
            'release_blockers': [blocker],
        }
        self.trusted.write_text(
            json.dumps(trusted, indent=2, sort_keys=True) + '\n',
            encoding='utf-8')

        source_root = self.bundle / 'Third-Party Sources'
        archives = source_root / 'archives'
        archives.mkdir(parents=True)
        (archives / source_entry['filename']).write_bytes(self.source_data)
        generated_entry = {
            **source_entry,
            'size': len(self.source_data),
            'license_files': [],
        }
        generated = {
            **trusted,
            'sources': [generated_entry],
            'build_profile': build_spdx_sbom.STORE_PROFILE,
            'dependency_lock_filename': lock.name,
            'dependency_lock_sha256': build_spdx_sbom.sha256_file(lock),
            'locked_package_count': len(wheels),
        }
        (source_root / 'manifest.json').write_text(
            json.dumps(generated, indent=2, sort_keys=True) + '\n',
            encoding='utf-8')

        application = self.bundle / 'EasySort.exe'
        application.write_bytes(pe_bytes())
        binary = {
            'path': application.name,
            'filename': application.name,
            'size': application.stat().st_size,
            'sha256': build_spdx_sbom.sha256_file(application),
            'origin': {
                'type': 'distribution',
                'name': 'demo-pkg',
                'version': '1.0',
                'wheel_filename': self.wheel_name,
                'wheel_sha256': self.wheel_sha,
                'wheel_members': ['demo/native.pyd'],
                'source_ids': ['demo-source'],
            },
        }
        inventory = {
            'schema_version': 1,
            'application': 'EasySort',
            'target': {'python': 'test', 'architecture': 'win_amd64'},
            'complete': True,
            'binary_count': 1,
            'binaries': [binary],
            'errors': [],
            'dependency_lock': {
                'filename': lock.name,
                'sha256': build_spdx_sbom.sha256_file(lock),
            },
            'wheelhouse_manifest': {
                'filename': 'wheelhouse-manifest.json',
                'sha256': build_spdx_sbom.sha256_file(wheelhouse_path),
                'target': wheelhouse['target'],
                'wheel_count': 1,
            },
        }
        (self.bundle / build_spdx_sbom.BINARY_INVENTORY_NAME).write_text(
            json.dumps(inventory, indent=2, sort_keys=True) + '\n',
            encoding='utf-8')

        (self.bundle / 'BUILD-INFO.txt').write_text(
            'License: GPL-3.0-or-later\n'
            'Build-Profile: store-no-heif\n'
            f'Source-Commit: {self.commit}\n'
            f'Source-Repository: {self.repository}\n'
            f'Dependency-Lock: {lock.name}\n'
            f'Dependency-Lock-SHA256: '
            f'{build_spdx_sbom.sha256_file(lock)}\n'
            f'Dependency-Wheelhouse-Manifest: {wheelhouse_path.name}\n'
            'Automated-Release-Content-Verified: false - test fixture\n'
            'Public-Release-Ready: false - test fixture\n',
            encoding='utf-8')

    def build(self):
        return build_spdx_sbom.prepare(
            self.bundle, self.output, self.project_root, self.trusted)

    def verify(self):
        return build_spdx_sbom.prepare(
            self.bundle, self.output, self.project_root, self.trusted,
            verify_only=True)


class SpdxSbomTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project_root = Path(__file__).resolve().parents[1]
        cls.commit = subprocess.run(
            ['git', '-C', str(cls.project_root), 'rev-parse', 'HEAD'],
            check=True, capture_output=True, text=True,
            encoding='utf-8').stdout.strip().casefold()

    def make_fixture(
            self, root: Path,
            repository: str = 'https://github.com/autodesa/easysort',
    ) -> SbomFixture:
        return SbomFixture(root, self.project_root, self.commit, repository)

    def assert_root_provenance(self, repository: str, expected_path: str):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary), repository)
            fixture.build()
            document = json.loads(fixture.output.read_text(encoding='utf-8'))
        root = next(
            package for package in document['packages']
            if package['name'] == 'EasySort')
        self.assertEqual(
            root['downloadLocation'],
            f'git+https://github.com/{expected_path}.git@{self.commit}')
        self.assertEqual(
            [ref['referenceLocator'] for ref in root['externalRefs']
             if ref['referenceType'] == 'purl'],
            [f'pkg:github/{expected_path.lower()}@{self.commit}'])

    def test_root_provenance_uses_private_repository(self):
        self.assert_root_provenance(
            'https://github.com/autodesa/sort_photos_ai',
            'autodesa/sort_photos_ai')

    def test_root_provenance_uses_public_repository(self):
        self.assert_root_provenance(
            'https://github.com/autodesa/easysort', 'autodesa/easysort')

    def test_root_provenance_normalizes_github_url(self):
        self.assert_root_provenance(
            'https://github.com/Example-Org/My.Repo.git/',
            'Example-Org/My.Repo')

    def test_invalid_source_repository_is_rejected(self):
        for repository in (
                'http://github.com/owner/repo',
                'git@github.com:owner/repo.git',
                'https://github.com.example.org/owner/repo',
                'https://github.com/owner',
                'https://github.com//repo',
                'https://github.com/owner/.git',
                'https://github.com/owner/repo/tree/main',
                'https://github.com/owner/repo?ref=main',
                'https://github.com/owner/repo#readme'):
            with (
                    self.subTest(repository=repository),
                    tempfile.TemporaryDirectory() as temporary):
                fixture = self.make_fixture(Path(temporary), repository)
                with self.assertRaisesRegex(
                        build_spdx_sbom.SbomError, 'Source-Repository'):
                    fixture.build()

    def test_build_is_deterministic_and_offline_verifiable(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            self.assertEqual(fixture.build(), 3)
            first = fixture.output.read_bytes()
            self.assertEqual(fixture.build(), 3)
            self.assertEqual(fixture.output.read_bytes(), first)
            self.assertEqual(fixture.verify(), 3)

            document = json.loads(first)
            self.assertEqual(document['spdxVersion'], 'SPDX-2.3')
            self.assertEqual(document['dataLicense'], 'CC0-1.0')
            self.assertEqual(len(document['files']), 1)
            self.assertIn(self.commit, document['documentNamespace'])
            wheel = next(
                package for package in document['packages']
                if package['name'] == 'demo-pkg')
            wheel_annotation = json.loads(
                wheel['annotations'][0]['comment'])
            self.assertEqual(
                wheel_annotation['easysortWheelSha256'], fixture.wheel_sha)
            self.assertEqual(
                wheel_annotation['easysortCorrespondingSourceIds'],
                ['demo-source'])

    def test_reviewed_license_text_is_not_promoted_to_spdx_expression(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            fixture.build()
            document = json.loads(fixture.output.read_text(encoding='utf-8'))
            source = next(
                package for package in document['packages']
                if package['name'] == 'demo-source')
            self.assertEqual(source['licenseDeclared'], 'NOASSERTION')
            annotation = json.loads(source['annotations'][0]['comment'])
            self.assertEqual(
                annotation['reviewedLicenseExpression'],
                'MIT AND additional reviewed terms')

    def test_output_tampering_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            fixture.build()
            value = json.loads(fixture.output.read_text(encoding='utf-8'))
            value['name'] = 'substituted'
            fixture.output.write_text(json.dumps(value), encoding='utf-8')
            with self.assertRaisesRegex(
                    build_spdx_sbom.SbomError,
                    'does not match its release inputs'):
                fixture.verify()

    def test_incomplete_binary_inventory_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            path = fixture.bundle / build_spdx_sbom.BINARY_INVENTORY_NAME
            value = json.loads(path.read_text(encoding='utf-8'))
            value['complete'] = False
            value['errors'] = ['unmapped binary']
            path.write_text(json.dumps(value), encoding='utf-8')
            with self.assertRaisesRegex(
                    build_spdx_sbom.SbomError, 'not complete and clean'):
                fixture.build()

    def test_source_archive_tampering_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            archive = (
                fixture.bundle / 'Third-Party Sources' / 'archives'
                / 'demo-source.tar.gz')
            archive.write_bytes(b'changed')
            with self.assertRaisesRegex(
                    build_spdx_sbom.SbomError, 'archive hash mismatch'):
                fixture.build()

    def test_binary_origin_must_use_exact_locked_wheel(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            path = fixture.bundle / build_spdx_sbom.BINARY_INVENTORY_NAME
            value = json.loads(path.read_text(encoding='utf-8'))
            value['binaries'][0]['origin']['wheel_sha256'] = 'b' * 64
            path.write_text(json.dumps(value), encoding='utf-8')
            with self.assertRaisesRegex(
                    build_spdx_sbom.SbomError,
                    'does not match Store lock'):
                fixture.build()

    def test_store_vclibs_transform_and_framework_are_bound_in_sbom(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            policy_path = (
                fixture.bundle
                / build_spdx_sbom.audit_windows_binaries.PACKAGED_NUMPY_POLICY)
            policy_path.write_text('{"schema_version":1}\n', encoding='utf-8')
            evidence_path = (
                fixture.bundle
                / build_spdx_sbom.audit_windows_binaries.prepare_store_vclibs
                .EVIDENCE_NAME)
            evidence_path.write_text('{"schema_version":1}\n', encoding='utf-8')
            inventory_path = (
                fixture.bundle / build_spdx_sbom.BINARY_INVENTORY_NAME)
            inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
            binary = inventory['binaries'][0]
            dependency = {
                'name': 'Microsoft.VCLibs.140.00.UWPDesktop',
                'publisher': 'CN=Microsoft',
                'min_version': '14.0.24217.0',
            }
            evidence = {
                'transform': 'numpy-msvcp140-to-store-vclibs',
                'policy_sha256': 'f' * 64,
                'framework_dependency': dependency,
                'framework_reference': {
                    'filename': 'Microsoft.VCLibs.x64.14.00.Desktop.appx',
                    'sha256': 'c' * 64,
                    'size': 123,
                    'identity': {
                        'name': dependency['name'],
                        'publisher': dependency['publisher'],
                        'version': '14.0.33321.0',
                        'architecture': 'x64',
                    },
                    'msvcp140_sha256': 'd' * 64,
                    'msvcp140_size': 456,
                    'reviewed_exports': ['symbol'],
                },
                'source_wheel': {
                    'wheel_filename': fixture.wheel_name,
                    'wheel_sha256': fixture.wheel_sha,
                    'lock_sha256': 'a' * 64,
                },
                'patched_files': [{
                    'path': binary['path'],
                    'before_sha256': 'e' * 64,
                    'after_sha256': binary['sha256'],
                }],
            }
            binary['origin']['store_transform'] = {
                'type': evidence['transform'],
                'evidence': evidence_path.name,
                'evidence_sha256': build_spdx_sbom.sha256_file(evidence_path),
                'before_sha256': 'e' * 64,
                'after_sha256': binary['sha256'],
                'framework_dependency': dependency,
                'framework_reference_sha256': 'c' * 64,
                'lock_sha256': 'a' * 64,
                'policy_sha256': 'f' * 64,
            }
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')

            with mock.patch.object(
                    build_spdx_sbom.audit_windows_binaries.prepare_store_vclibs,
                    'verify_bundle', return_value=evidence):
                self.assertEqual(fixture.build(), 4)

            document = json.loads(fixture.output.read_text(encoding='utf-8'))
            framework = next(
                item for item in document['packages']
                if item['name'] == dependency['name'])
            self.assertEqual(framework['versionInfo'], '14.0.33321.0')
            binding = json.loads(document['comment'])
            self.assertEqual(
                binding['storeVclibsEvidenceSha256'],
                build_spdx_sbom.sha256_file(evidence_path))

    def test_actual_pe_set_must_match_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            (fixture.bundle / 'hidden.data').write_bytes(pe_bytes(b'hidden'))
            with self.assertRaisesRegex(
                    build_spdx_sbom.SbomError,
                    'does not match the actual bundle PE set'):
                fixture.build()

    def test_verified_relink_origin_is_rechecked_and_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            attachment = (
                fixture.bundle / 'Third-Party Sources'
                / ffmpeg_relink.ATTACHMENT_DIR_NAME)
            attachment.mkdir()
            rebuilt = attachment / ffmpeg_relink.ATTACHMENT_FILENAMES['rebuilt']
            rebuilt.write_bytes(pe_bytes(b'relinked'))
            manifest = attachment / ffmpeg_relink.ATTACHMENT_MANIFEST_NAME
            manifest.write_text('{"fixture":true}\n', encoding='utf-8')
            relative = rebuilt.relative_to(fixture.bundle).as_posix()
            source_ids = ['demo-source']
            origin = {
                'type': 'verified-relink-evidence',
                'name': 'opencv-ffmpeg-x64-relink-evidence',
                'profile_id': 'opencv-ffmpeg-x64-relink',
                'attachment_manifest': manifest.relative_to(
                    fixture.bundle).as_posix(),
                'attachment_manifest_sha256':
                    build_spdx_sbom.sha256_file(manifest),
                'source_ids': source_ids,
            }
            inventory_path = (
                fixture.bundle / build_spdx_sbom.BINARY_INVENTORY_NAME)
            inventory = json.loads(
                inventory_path.read_text(encoding='utf-8'))
            inventory['binaries'].append({
                'path': relative,
                'filename': rebuilt.name,
                'size': rebuilt.stat().st_size,
                'sha256': build_spdx_sbom.sha256_file(rebuilt),
                'origin': origin,
            })
            inventory['binary_count'] = len(inventory['binaries'])
            inventory_path.write_text(
                json.dumps(inventory), encoding='utf-8')
            evidence = {
                'id': origin['name'],
                'profile_id': origin['profile_id'],
                'source_ids': source_ids,
                'files': [{
                    'role': 'rebuilt',
                    'path': rebuilt.name,
                    'sha256': build_spdx_sbom.sha256_file(rebuilt),
                    'size': rebuilt.stat().st_size,
                }],
            }
            with mock.patch.object(
                    build_spdx_sbom.ffmpeg_relink,
                    'verify_main_attachment', return_value=evidence) as verify:
                self.assertEqual(fixture.build(), 3)
            verify.assert_called_once_with(
                (fixture.bundle / 'Third-Party Sources').resolve())
            document = json.loads(
                fixture.output.read_text(encoding='utf-8'))
            record = next(
                item for item in document['files']
                if item['fileName'] == './' + relative)
            self.assertEqual(
                json.loads(record['comment'])['origin'], origin)

    def test_verified_pdfium_rebuild_binds_both_dll_inventory_records(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            audit = build_spdx_sbom.audit_windows_binaries
            runtime = fixture.bundle.joinpath(*audit.PDFIUM_RUNTIME_PATH.parts)
            retained = fixture.bundle.joinpath(
                *audit.PDFIUM_ATTACHMENT_PATH.parts)
            runtime.parent.mkdir(parents=True, exist_ok=True)
            retained.parent.mkdir(parents=True, exist_ok=True)
            runtime.write_bytes(pe_bytes(b'pdfium-rebuild'))
            retained.write_bytes(runtime.read_bytes())
            digest = build_spdx_sbom.sha256_file(runtime)
            evidence_path = fixture.bundle.joinpath(
                *audit.PDFIUM_BUILD_EVIDENCE_PATH.parts)
            evidence_path.write_text('{"schema_version":1}\n', encoding='utf-8')
            profile_id = 'pdfium-159.0.8149.0-windows-x64-immutable-rebuild'
            evidence = {
                'profile_id': profile_id,
                'profile_sha256': '1' * 64,
                'dependency_semantic_sha256': '2' * 64,
                'binding_sha256': '3' * 64,
                'output': {'sha256': digest, 'size': runtime.stat().st_size},
                'reference': {'wheel_sha256': '4' * 64,
                              'dll_sha256': '5' * 64, 'dll_size': 42},
            }
            common = {
                'type': 'verified-pdfium-rebuild-evidence',
                'name': profile_id,
                'profile_id': profile_id,
                'build_evidence': audit.PDFIUM_BUILD_EVIDENCE_PATH.as_posix(),
                'build_evidence_sha256':
                    build_spdx_sbom.sha256_file(evidence_path),
                'binding_sha256': '3' * 64,
                'profile_sha256': '1' * 64,
                'dependency_semantic_sha256': '2' * 64,
                'rebuilt_dll_sha256': digest,
                'reference_wheel_sha256': '4' * 64,
                'reference_dll_sha256': '5' * 64,
                'reference_dll_size': 42,
                'source_ids': list(audit.PDFIUM_SOURCE_IDS),
            }
            inventory_path = (
                fixture.bundle / build_spdx_sbom.BINARY_INVENTORY_NAME)
            inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
            for path, role in ((runtime, 'runtime'),
                               (retained, 'rebuild-evidence')):
                inventory['binaries'].append({
                    'path': path.relative_to(fixture.bundle).as_posix(),
                    'filename': path.name,
                    'size': path.stat().st_size,
                    'sha256': digest,
                    'origin': {**common, 'role': role},
                })
            inventory['binary_count'] = len(inventory['binaries'])
            inventory_path.write_text(json.dumps(inventory), encoding='utf-8')
            wheels = prepare_windows_wheelhouse.parse_lock(
                fixture.bundle / build_spdx_sbom.STORE_LOCK_NAME)
            sources = {'demo-source': {}}
            sources.update({item: {} for item in audit.PDFIUM_SOURCE_IDS})
            with (
                    mock.patch.object(
                        audit.rebuild_pdfium_pinned,
                        'verify_packaged_rebuild', return_value=evidence),
                    mock.patch.object(
                        audit.prepare_pdfium_material_bundle,
                        'verify_attachment', return_value={})):
                result = build_spdx_sbom._validate_binary_inventory(
                    fixture.bundle, inventory_path, wheels, sources,
                    require_pdfium_rebuild=True)
            self.assertEqual(result['binary_count'], 3)

    def test_invalid_pdfium_attachment_fails_even_without_tool_entries(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            (fixture.bundle / 'Third-Party Sources' / 'pdfium-deps').mkdir()
            with self.assertRaisesRegex(
                    build_spdx_sbom.SbomError,
                    'PDFium build-tool evidence cannot support'):
                fixture.build()

    def test_verified_pdfium_build_tool_must_match_and_keep_its_origin(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            audit = build_spdx_sbom.audit_windows_binaries
            tool = (
                fixture.bundle / 'Third-Party Sources' / 'pdfium-deps'
                / 'binary-materials' / 'pdfium-gcs-clang-format.exe')
            tool.parent.mkdir(parents=True)
            tool.write_bytes(pe_bytes(b'clang-format'))
            relative = tool.relative_to(fixture.bundle).as_posix()
            origin = {
                'type': 'verified-pdfium-build-tool',
                'name': 'gcs:win-format',
                'material_id': 'gcs:win-format',
                'archive_filename': tool.name,
                'sha256': build_spdx_sbom.sha256_file(tool),
                'size': tool.stat().st_size,
                'source_ids': ['demo-source'],
            }
            entry = {
                'path': relative,
                'filename': tool.name,
                'size': origin['size'],
                'sha256': origin['sha256'],
                'origin': origin,
            }
            path = fixture.bundle / build_spdx_sbom.BINARY_INVENTORY_NAME
            inventory = json.loads(path.read_text(encoding='utf-8'))
            inventory['binaries'].append(entry)
            inventory['binary_count'] = len(inventory['binaries'])
            path.write_text(json.dumps(inventory), encoding='utf-8')
            with mock.patch.object(
                    audit, 'verified_pdfium_build_tool_origins',
                    return_value={relative.casefold(): origin}) as verify:
                fixture.build()
                verify.assert_called_once_with(
                    fixture.bundle.resolve(), None, {'demo-source'})
                document = json.loads(
                    fixture.output.read_text(encoding='utf-8'))
                record = next(
                    item for item in document['files']
                    if item['fileName'] == './' + relative)
                self.assertEqual(
                    json.loads(record['comment'])['origin'], origin)

                for change in (
                        {'sha256': 'f' * 64},
                        {'size': origin['size'] + 1},
                        {'origin': {**origin, 'material_id': 'changed'}}):
                    with self.subTest(change=change):
                        inventory['binaries'][-1] = {**entry, **change}
                        path.write_text(
                            json.dumps(inventory), encoding='utf-8')
                        with self.assertRaisesRegex(
                                build_spdx_sbom.SbomError,
                                'Verified PDFium build-tool origin'):
                            fixture.build()

                inventory['binaries'][-1] = {
                    **entry, 'origin': inventory['binaries'][0]['origin']}
                path.write_text(json.dumps(inventory), encoding='utf-8')
                with self.assertRaisesRegex(
                        build_spdx_sbom.SbomError,
                        'omits one or more verified PDFium build tools'):
                    fixture.build()

    def test_python_runtime_artifact_and_pe_provenance_are_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.make_fixture(Path(temporary))
            inventory_path = (
                fixture.bundle / build_spdx_sbom.BINARY_INVENTORY_NAME)
            inventory = json.loads(
                inventory_path.read_text(encoding='utf-8'))
            binary = inventory['binaries'][0]
            runtime_path = 'DLLs/example.pyd'
            artifact_sha = 'c' * 64
            runtime_manifest_sha = 'd' * 64
            binary['origin'] = {
                'type': 'python-runtime',
                'name': 'cpython-test',
                'matched_runtime_paths': [runtime_path],
                'runtime_artifact_sha256': artifact_sha,
                'runtime_manifest_sha256': runtime_manifest_sha,
                'source_ids': ['demo-source'],
            }
            inventory['python_runtime_provenance'] = {
                'verified': True,
                'manifest': 'runtime.json',
                'manifest_sha256': runtime_manifest_sha,
                'target': {'python': '3.14.10', 'architecture': 'win_amd64'},
                'artifact': {
                    'filename': 'python-3.14.10-amd64.zip',
                    'sha256': artifact_sha,
                    'source_url': (
                        'https://www.python.org/ftp/python/3.14.10/'
                        'python-3.14.10-amd64.zip'),
                },
                'files': [{
                    'path': runtime_path,
                    'sha256': binary['sha256'],
                    'size': binary['size'],
                }],
            }
            inventory_path.write_text(
                json.dumps(inventory), encoding='utf-8')

            self.assertEqual(fixture.build(), 4)
            document = json.loads(
                fixture.output.read_text(encoding='utf-8'))
            runtime = next(
                package for package in document['packages']
                if package['name'] == 'CPython Windows runtime')
            self.assertEqual(
                json.loads(runtime['annotations'][0]['comment'])
                ['runtimeArtifactSha256'], artifact_sha)
            file_id = document['files'][0]['SPDXID']
            self.assertTrue(any(
                relation['spdxElementId'] == file_id
                and relation['relationshipType'] == 'GENERATED_FROM'
                and relation['relatedSpdxElement'] == runtime['SPDXID']
                for relation in document['relationships']))


if __name__ == '__main__':
    unittest.main()
