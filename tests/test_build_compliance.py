# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import build_compliance as compliance


class RequirementTests(unittest.TestCase):
    def test_requirement_roots_ignore_comments_and_false_markers(self):
        with tempfile.TemporaryDirectory() as temporary:
            requirements = Path(temporary) / 'requirements.txt'
            requirements.write_text(
                'Pillow>=10  # image support\n'
                'typing-extensions; python_version < "3"\n',
                encoding='utf-8')

            roots = compliance.requirement_roots([requirements])

        self.assertEqual(roots, {'pillow'})

    def test_requirement_roots_reject_remote_requirements(self):
        with tempfile.TemporaryDirectory() as temporary:
            requirements = Path(temporary) / 'requirements.txt'
            requirements.write_text(
                'https://example.invalid/package.whl\n', encoding='utf-8')

            with self.assertRaises(compliance.ComplianceError):
                compliance.requirement_roots([requirements])


class LicensePathTests(unittest.TestCase):
    def test_dist_info_license_path_is_preserved_safely(self):
        value = compliance.safe_license_relative(
            'example-1.0.dist-info/licenses/vendor/LICENSE.txt')
        self.assertEqual(
            value,
            Path('example-1.0.dist-info/licenses/vendor/LICENSE.txt'))

    def test_python_module_inside_non_metadata_licenses_package_is_ignored(self):
        self.assertFalse(
            compliance.is_license_entry('packaging/licenses/_spdx.py'))

    def test_parent_traversal_is_rejected(self):
        with self.assertRaises(compliance.ComplianceError):
            compliance.safe_license_relative('../LICENSE.txt')


class RuntimeLicenseTests(unittest.TestCase):
    def test_checked_in_component_licenses_match_reviewed_descriptors(self):
        manifest_path = compliance.DEFAULT_RUNTIME_MANIFEST
        manifest = compliance._load_runtime_manifest(manifest_path)

        values = {
            component: compliance.reviewed_component_license_bytes(
                manifest, manifest_path, component)
            for component in ('tcl', 'tk')
        }

        self.assertEqual(len(values['tcl']), 2255)
        self.assertEqual(len(values['tk']), 2267)

    def test_component_license_occurs_once_after_crlf_normalization(self):
        compliance.verify_component_license_block(
            b'prefix\r\ncanonical terms\r\nsuffix\r\n',
            b'canonical terms\n', 'Tcl')

    def test_duplicate_component_license_block_fails_closed(self):
        with self.assertRaisesRegex(
                compliance.ComplianceError, 'exactly once'):
            compliance.verify_component_license_block(
                b'canonical terms\r\ncanonical terms\r\n',
                b'canonical terms\n', 'Tcl')

    def test_missing_component_license_block_fails_closed(self):
        with self.assertRaisesRegex(
                compliance.ComplianceError, 'exactly once'):
            compliance.verify_component_license_block(
                b'other terms\r\n', b'canonical terms\n', 'Tcl')

    def test_component_license_with_noncanonical_newlines_fails_closed(self):
        with self.assertRaisesRegex(
                compliance.ComplianceError, 'canonical LF'):
            compliance.verify_component_license_block(
                b'canonical terms\r\n', b'canonical terms\r\n', 'Tcl')

    def test_allow_missing_does_not_allow_component_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_license = root / 'LICENSE.txt'
            runtime_license.write_bytes(b'python\r\ntcl terms\r\ntk terms\r\n')
            license_root = root / 'runtime-licenses'
            license_root.mkdir()
            (license_root / 'tcl-9.0.4.0-license.terms').write_bytes(
                b'tampered\n')
            (license_root / 'tk-9.0.4.1-license.terms').write_bytes(
                b'tk terms\n')
            manifest = {
                'artifact_license': {
                    'size': runtime_license.stat().st_size,
                    'sha256': compliance.sha256_file(runtime_license),
                },
                'bundled_components': {
                    'tcl': '9.0.4.0', 'tk': '9.0.4.1'},
                'component_licenses': {
                    'tcl': {
                        'path': 'runtime-licenses/tcl-9.0.4.0-license.terms',
                        'size': len(b'tcl terms\n'),
                        'sha256': compliance.hashlib.sha256(
                            b'tcl terms\n').hexdigest(),
                        'source_url': 'https://example.invalid/tcl',
                    },
                    'tk': {
                        'path': 'runtime-licenses/tk-9.0.4.1-license.terms',
                        'size': len(b'tk terms\n'),
                        'sha256': compliance.hashlib.sha256(
                            b'tk terms\n').hexdigest(),
                        'source_url': 'https://example.invalid/tk',
                    },
                },
            }
            manifest_path = root / 'runtime.json'
            manifest_path.write_text('{}', encoding='utf-8')
            output = root / 'output'
            output.mkdir()

            with (mock.patch.object(
                    compliance, 'find_python_license',
                    return_value=runtime_license),
                  self.assertRaisesRegex(
                      compliance.ComplianceError, 'bytes do not match')):
                compliance.copy_runtime_licenses(
                    output, allow_missing=True,
                    runtime_manifest=manifest,
                    runtime_manifest_path=manifest_path)


class PillowHeifNoticeTests(unittest.TestCase):
    def test_native_component_versions_and_sources_are_parsed(self):
        text = '''
Name: libheif
License: LGPLv3
Files: libheif.[dylib|so|dll]
Source code: https://github.com/strukturag/libheif/tree/v1.23.6

Name: x265
License: GPLv2
Files: libx265.[dylib|so|dll]
Source code: https://github.com/MulticoreWareinc/x265/tree/4.3
'''

        values = compliance.parse_bundled_components(text)

        self.assertEqual(values[0]['name'], 'libheif')
        self.assertEqual(values[0]['version'], '1.23.6')
        self.assertEqual(values[1]['name'], 'x265')
        self.assertEqual(values[1]['version'], '4.3')


class NativeBundleTests(unittest.TestCase):
    def test_required_native_files_are_verified(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('libheif.dll', 'libde265.dll', 'libx265.dll', 'pdfium.dll'):
                (root / name).write_bytes(b'binary')

            with mock.patch.object(compliance.sys, 'platform', 'linux'):
                result = compliance.verify_native_binaries(
                    root, {'pillow-heif', 'pypdfium2'})

        self.assertIn('x265', result['pillow-heif'])
        self.assertIn('pdfium', result['pypdfium2'])

    def test_missing_required_native_file_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(compliance.ComplianceError):
                compliance.verify_native_binaries(
                    Path(temporary), {'pillow-heif'})

    def test_notice_filename_does_not_count_as_native_binary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'pdfium.txt').write_text('notice', encoding='utf-8')

            with self.assertRaises(compliance.ComplianceError):
                compliance.verify_native_binaries(root, {'pypdfium2'})

    def test_windows_heif_runtime_dlls_are_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('libheif.dll', 'libde265.dll', 'libx265.dll'):
                (root / name).write_bytes(b'binary')
            with (mock.patch.object(compliance.sys, 'platform', 'win32'),
                  self.assertRaises(compliance.ComplianceError)):
                compliance.verify_native_binaries(root, {'pillow-heif'})

    def test_windows_hashed_heif_runtime_dll_names_are_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            names = (
                'libheif-a1b2c3.dll',
                'libde265-a1b2c3.dll',
                'libx265-a1b2c3.dll',
                'libgcc_s_seh-1-a1b2c3.dll',
                'libstdc++-6-a1b2c3.dll',
                'libwinpthread-1-a1b2c3.dll',
            )
            for name in names:
                (root / name).write_bytes(b'binary')

            with mock.patch.object(compliance.sys, 'platform', 'win32'):
                result = compliance.verify_native_binaries(
                    root, {'pillow-heif'})

        self.assertEqual(
            result['pillow-heif']['libgcc_s_seh'],
            ['libgcc_s_seh-1-a1b2c3.dll'])


class NoticeRenderingTests(unittest.TestCase):
    def test_notice_mentions_copyleft_source_availability(self):
        manifest = {
            'runtimes': [],
            'python_distributions': [{
                'name': 'pillow-heif',
                'version': '1.8.1',
                'license': 'BSD-3-Clause',
                'source_urls': ['https://example.invalid/source'],
                'license_files': [{
                    'path': 'python/pillow-heif-1.8.1/LICENSE.txt',
                    'sha256': '0' * 64,
                    'source_entry': 'LICENSE.txt',
                }],
            }],
            'native_components': [{
                'name': 'x265',
                'version': '4.3',
                'license': 'GPLv2',
                'files': 'libx265.dll',
                'source_url': 'https://example.invalid/x265',
            }],
        }

        text = compliance.render_notices(manifest)

        self.assertIn('x265', text)
        self.assertIn('SOURCE_CODE.md', text)
        self.assertIn('pillow-heif', text)
        self.assertIn('build tools', text)
        self.assertIn('release_blockers', text)

    def test_notice_omits_pillow_heif_section_when_profile_has_none(self):
        manifest = {
            'runtimes': [],
            'python_distributions': [],
            'native_components': [],
        }

        text = compliance.render_notices(manifest)

        self.assertNotIn('Native components reported by pillow-heif', text)
        self.assertNotIn('installed pillow-heif wheel', text)


class ComplianceBundleVerificationTests(unittest.TestCase):
    def make_bundle(self, root: Path):
        output = root / 'bundle'
        output.mkdir()
        (output / 'pdfium.dll').write_bytes(b'not-a-real-pe-but-a-native-name')
        lock = root / 'requirements-windows-store.lock'
        lock.write_text(
            '# EasySort Windows release lock\n'
            f'# Target: {compliance.prepare_windows_wheelhouse.TARGET}\n'
            '# Wheel: pypdfium2-5.15.2-py3-none-win_amd64.whl\n'
            f'pypdfium2==5.15.2 --hash=sha256:{"1" * 64}\n',
            encoding='utf-8')
        python_license = b'python license\r\ntcl\r\ntk\r\n'
        component_license_bytes = {'tcl': b'tcl\n', 'tk': b'tk\n'}
        component_licenses = {}
        for component, version, commit in (
                ('tcl', '9.0.4.0', '1' * 40),
                ('tk', '9.0.4.1', '2' * 40)):
            relative = (
                f'runtime-licenses/{component}-{version}-license.terms')
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            data = component_license_bytes[component]
            path.write_bytes(data)
            component_licenses[component] = {
                'path': relative,
                'size': len(data),
                'sha256': compliance.hashlib.sha256(data).hexdigest(),
                'source_url': (
                    'https://codeload.github.com/python/'
                    f'cpython-source-deps/tar.gz/{commit}'),
                'source_archive_sha256': (
                    '3' * 64 if component == 'tcl' else '4' * 64),
                'source_member': (
                    f'cpython-source-deps-{commit}/license.terms'),
            }
        runtime_manifest = root / 'windows_python_runtime_manifest.json'
        runtime_manifest.write_text(json.dumps({
            'schema_version': 1,
            'target': {
                'python': '3.14.10',
                'architecture': 'win_amd64',
                'gil': 'enabled',
            },
            'artifact_license': {
                'path': 'LICENSE.txt',
                'size': len(python_license),
                'sha256': compliance.hashlib.sha256(
                    python_license).hexdigest(),
            },
            'bundled_components': {
                'pip': '26.2.2', 'tcl': '9.0.4.0', 'tk': '9.0.4.1',
            },
            'component_licenses': component_licenses,
        }, indent=2, sort_keys=True) + '\n', encoding='utf-8')

        license_root = output / compliance.LICENSE_ROOT_NAME
        package_files = []
        for name, data in (
                ('Apache-2.0.txt', b'apache\n'),
                ('BSD-3-Clause.txt', b'bsd\n'),
                ('pdfium.txt', b'pdfium\n'),
                ('pdfium-binaries.txt', b'binaries\n')):
            relative = (
                'python/pypdfium2-5.15.2/'
                f'pypdfium2-5.15.2.dist-info/licenses/{name}')
            path = license_root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            package_files.append({
                'path': relative,
                'sha256': compliance.hashlib.sha256(data).hexdigest(),
                'size': len(data),
                'source_entry': (
                    f'pypdfium2-5.15.2.dist-info/licenses/{name}'),
            })
        runtime_entries = []
        for name, version, relative, data in (
                ('Python runtime', '3.14.10',
                 'runtime/Python-3.14.10/LICENSE.txt', python_license),
                ('Tcl', '9.0.4.0',
                 'runtime/Tcl-Tk/Tcl-license.terms',
                 component_license_bytes['tcl']),
                ('Tk', '9.0.4.1',
                 'runtime/Tcl-Tk/Tk-license.terms',
                 component_license_bytes['tk'])):
            path = license_root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            runtime_entries.append({
                'name': name,
                'version': version,
                'license': (
                    'Python Software Foundation License'
                    if name == 'Python runtime' else 'Tcl/Tk License'),
                'source_url': (
                    'https://www.python.org/downloads/release/python-31410/'
                    if name == 'Python runtime'
                    else component_licenses[name.casefold()]['source_url']),
                'license_file': relative,
                'sha256': compliance.hashlib.sha256(data).hexdigest(),
                'size': len(data),
            })
        manifest = {
            'schema_version': compliance.MANIFEST_SCHEMA_VERSION,
            'application': 'EasySort',
            'python_version': '3.14.10',
            'dependency_lock': {
                'filename': lock.name,
                'sha256': compliance.sha256_file(lock),
                'target': compliance.prepare_windows_wheelhouse.TARGET,
                'wheel_count': 1,
            },
            'python_runtime_manifest': {
                'filename': compliance.PACKAGED_RUNTIME_MANIFEST_NAME,
                'sha256': compliance.sha256_file(runtime_manifest),
            },
            'runtimes': runtime_entries,
            'python_distributions': [{
                'name': 'pypdfium2',
                'canonical_name': 'pypdfium2',
                'version': '5.15.2',
                'license': 'Apache-2.0 OR BSD-3-Clause',
                'source_urls': ['https://pypi.org/project/pypdfium2/5.15.2/'],
                'license_files': package_files,
            }],
            'native_components': [],
            'verified_native_binaries': {
                'pypdfium2': {'pdfium': ['pdfium.dll']},
            },
        }
        manifest_path = license_root / compliance.MANIFEST_NAME
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + '\n',
            encoding='utf-8')
        (output / compliance.NOTICE_NAME).write_text(
            compliance.render_notices(manifest), encoding='utf-8')
        return output, lock, runtime_manifest, manifest

    def verify(self, output, lock, runtime_manifest):
        return compliance.verify_compliance_bundle(
            output, lock, runtime_manifest)

    def test_exact_bundle_verifies(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, _manifest = self.make_bundle(Path(temporary))
            value = self.verify(output, lock, runtime)
        self.assertEqual(value['python_version'], '3.14.10')

    def test_pdfium_rebuild_attachment_cannot_replace_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, _manifest = self.make_bundle(Path(temporary))
            attachment = output / 'Third-Party Sources/pdfium-rebuild/pdfium.dll'
            attachment.parent.mkdir(parents=True)
            (output / 'pdfium.dll').rename(attachment)
            with self.assertRaisesRegex(compliance.ComplianceError,
                                        'pypdfium2/pdfium'):
                self.verify(output, lock, runtime)

            installed = output / '_internal/pypdfium2_raw/pdfium.dll'
            installed.parent.mkdir(parents=True)
            installed.write_bytes(attachment.read_bytes())
            self.verify(output, lock, runtime)

    def test_repository_runtime_manifest_binds_to_its_packaged_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, manifest = self.make_bundle(Path(temporary))
            packaged = output / compliance.PACKAGED_RUNTIME_MANIFEST_NAME
            packaged.write_bytes(runtime.read_bytes())
            runtime_digest = compliance.sha256_file(runtime)

            value = self.verify(output, lock, packaged)

        self.assertEqual(
            manifest['python_runtime_manifest'], {
                'filename': compliance.PACKAGED_RUNTIME_MANIFEST_NAME,
                'sha256': runtime_digest,
            })
        self.assertEqual(value['python_runtime_manifest'],
                         manifest['python_runtime_manifest'])

    def test_repository_runtime_manifest_name_is_not_accepted_as_an_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, manifest = self.make_bundle(Path(temporary))
            manifest['python_runtime_manifest']['filename'] = runtime.name
            manifest_path = (
                output / compliance.LICENSE_ROOT_NAME / compliance.MANIFEST_NAME)
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + '\n',
                encoding='utf-8')

            with self.assertRaisesRegex(
                    compliance.ComplianceError, 'does not match the Python'):
                self.verify(output, lock, runtime)

    def test_changed_license_bytes_fail(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, manifest = self.make_bundle(Path(temporary))
            relative = manifest['python_distributions'][0]['license_files'][0]['path']
            (output / compliance.LICENSE_ROOT_NAME / relative).write_bytes(
                b'changed')
            with self.assertRaisesRegex(
                    compliance.ComplianceError, 'license bytes changed'):
                self.verify(output, lock, runtime)

    def test_tcl_record_must_match_reviewed_runtime_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, manifest = self.make_bundle(Path(temporary))
            entry = next(
                item for item in manifest['runtimes'] if item['name'] == 'Tcl')
            forged = b'forged Tcl terms\n'
            path = output / compliance.LICENSE_ROOT_NAME / entry['license_file']
            path.write_bytes(forged)
            entry['sha256'] = compliance.hashlib.sha256(forged).hexdigest()
            entry['size'] = len(forged)
            manifest_path = (
                output / compliance.LICENSE_ROOT_NAME / compliance.MANIFEST_NAME)
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + '\n',
                encoding='utf-8')
            (output / compliance.NOTICE_NAME).write_text(
                compliance.render_notices(manifest), encoding='utf-8')

            with self.assertRaisesRegex(
                    compliance.ComplianceError, 'reviewed runtime bytes'):
                self.verify(output, lock, runtime)

    def test_extra_license_file_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, _manifest = self.make_bundle(Path(temporary))
            (output / compliance.LICENSE_ROOT_NAME / 'extra.txt').write_text(
                'unexpected', encoding='utf-8')
            with self.assertRaisesRegex(
                    compliance.ComplianceError, 'missing or additional'):
                self.verify(output, lock, runtime)

    def test_license_tree_symlink_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, _manifest = self.make_bundle(Path(temporary))
            link = output / compliance.LICENSE_ROOT_NAME / 'redirect'
            try:
                link.symlink_to(Path(temporary), target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest('Directory symlinks are unavailable')
            with self.assertRaisesRegex(
                    compliance.ComplianceError, 'filesystem indirection'):
                self.verify(output, lock, runtime)

    def test_tampered_notice_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, _manifest = self.make_bundle(Path(temporary))
            (output / compliance.NOTICE_NAME).write_text(
                'stale notice\n', encoding='utf-8')
            with self.assertRaisesRegex(
                    compliance.ComplianceError, 'does not reproduce'):
                self.verify(output, lock, runtime)

    def test_manifest_package_version_must_match_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, lock, runtime, manifest = self.make_bundle(Path(temporary))
            manifest['python_distributions'][0]['version'] = '5.15.1'
            manifest_path = (
                output / compliance.LICENSE_ROOT_NAME / compliance.MANIFEST_NAME)
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + '\n',
                encoding='utf-8')
            (output / compliance.NOTICE_NAME).write_text(
                compliance.render_notices(manifest), encoding='utf-8')
            with self.assertRaisesRegex(
                    compliance.ComplianceError, 'exactly match'):
                self.verify(output, lock, runtime)


if __name__ == '__main__':
    unittest.main()
