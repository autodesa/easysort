# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from tools import prepare_windows_python_runtime as runtime


class RuntimeProvisionTests(unittest.TestCase):
    def make_fixture(self, root: Path):
        cache = root / 'cache'
        cache.mkdir()
        archive = cache / 'python-test-amd64.zip'
        python = b'MZ' + b'python runtime'
        extension = b'MZ' + b'extension runtime'
        license_bytes = b'Windows runtime license\n'
        site_bytes = b'# reviewed standard-library file\n'
        pip_bytes = b'__version__ = "26.2.2"\n'
        tcl_bytes = b'# reviewed Tcl script\n'
        with zipfile.ZipFile(archive, 'w') as bundle:
            bundle.writestr('python.exe', python)
            bundle.writestr('DLLs/core.pyd', extension)
            bundle.writestr('LICENSE.txt', license_bytes)
            bundle.writestr('Lib/site.py', site_bytes)
            bundle.writestr('Lib/site-packages/pip/__init__.py', pip_bytes)
            bundle.writestr('tcl/tcl9.0/init.tcl', tcl_bytes)
        artifact_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        metadata = json.dumps({'versions': [{
            'id': 'pythoncore-3.14-64',
            'url': 'https://www.python.org/python-test-amd64.zip',
            'hash': {'sha256': artifact_digest},
            'executable': '.\\python.exe',
            'display-name': 'Python 3.14.10',
        }]}, separators=(',', ':')).encode()
        (cache / 'windows-test.json').write_bytes(metadata)
        manifest = {
            'schema_version': 1,
            'target': {
                'python': '3.14.10',
                'architecture': 'win_amd64',
                'gil': 'enabled',
            },
            'artifact': {
                'filename': archive.name,
                'size': archive.stat().st_size,
                'sha256': artifact_digest,
                'source_url': 'https://www.python.org/python-test-amd64.zip',
                'official_metadata_url': (
                    'https://www.python.org/windows-test.json'),
                'official_metadata_id': 'pythoncore-3.14-64',
                'official_metadata_size': len(metadata),
                'official_metadata_sha256': hashlib.sha256(metadata).hexdigest(),
            },
            'bundled_components': {
                'pip': '26.2.2', 'tcl': '9.0.4.0', 'tk': '9.0.4.1'},
            'artifact_license': {
                'path': 'LICENSE.txt',
                'size': len(license_bytes),
                'sha256': hashlib.sha256(license_bytes).hexdigest(),
            },
            'files': [
                {
                    'path': 'python.exe', 'size': len(python),
                    'sha256': hashlib.sha256(python).hexdigest(),
                },
                {
                    'path': 'DLLs/core.pyd', 'size': len(extension),
                    'sha256': hashlib.sha256(extension).hexdigest(),
                },
            ],
        }
        manifest_path = root / 'runtime.json'
        manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        return manifest_path, cache

    def test_checked_in_manifest_pins_normal_gil_runtime_and_every_pe(self):
        manifest = runtime.load_manifest(runtime.DEFAULT_MANIFEST)
        self.assertEqual(manifest['target'], {
            'python': '3.14.10',
            'architecture': 'win_amd64',
            'gil': 'enabled',
        })
        self.assertEqual(len(manifest['files']), 37)
        self.assertEqual(manifest['bundled_components']['pip'], '26.2.2')
        self.assertEqual(manifest['bundled_components']['tcl'], '9.0.4.0')
        self.assertEqual(manifest['bundled_components']['tk'], '9.0.4.1')

    def test_cached_metadata_archive_license_and_pe_inventory_work_offline(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest, cache = self.make_fixture(root)
            output = root / 'runtime'

            evidence = runtime.prepare(
                manifest, output, cache, verify_only=False)
            verified = runtime.prepare(
                manifest, output, cache, verify_only=True)

            self.assertTrue(evidence['verified'])
            self.assertFalse(verified['downloaded'])
            self.assertTrue((output / 'DLLs' / 'core.pyd').is_file())

    def test_modified_pure_python_file_is_rejected_offline(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest, cache = self.make_fixture(root)
            output = root / 'runtime'
            runtime.prepare(manifest, output, cache)

            (output / 'Lib' / 'site.py').write_text(
                'import attacker_controlled_module\n', encoding='utf-8')

            with self.assertRaisesRegex(
                    runtime.RuntimeProvisionError,
                    'does not match the reviewed ZIP'):
                runtime.prepare(manifest, output, cache, verify_only=True)

    def test_added_python_startup_hooks_are_rejected_offline(self):
        for relative in (
                Path('Lib/site-packages/sitecustomize.py'),
                Path('Lib/site-packages/injected.pth')):
            with self.subTest(relative=relative), \
                    tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                manifest, cache = self.make_fixture(root)
                output = root / 'runtime'
                runtime.prepare(manifest, output, cache)
                target = output / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text('import injected\n', encoding='utf-8')

                with self.assertRaisesRegex(
                        runtime.RuntimeProvisionError,
                        'file inventory does not match'):
                    runtime.prepare(
                        manifest, output, cache, verify_only=True)

    def test_added_directory_is_rejected_offline(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest, cache = self.make_fixture(root)
            output = root / 'runtime'
            runtime.prepare(manifest, output, cache)
            (output / 'unexpected-empty-directory').mkdir()

            with self.assertRaisesRegex(
                    runtime.RuntimeProvisionError,
                    'directory inventory does not match'):
                runtime.prepare(manifest, output, cache, verify_only=True)

    def test_runtime_symlink_is_rejected_offline(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest, cache = self.make_fixture(root)
            output = root / 'runtime'
            runtime.prepare(manifest, output, cache)
            target = output / 'Lib' / 'site.py'
            target.unlink()
            try:
                target.symlink_to(output / 'LICENSE.txt')
            except (OSError, NotImplementedError):
                self.skipTest('The test environment cannot create symlinks.')

            with self.assertRaisesRegex(
                    runtime.RuntimeProvisionError,
                    'filesystem indirection'):
                runtime.prepare(manifest, output, cache, verify_only=True)

    def test_modified_cached_official_metadata_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest, cache = self.make_fixture(root)
            (cache / 'windows-test.json').write_bytes(b'changed')
            with self.assertRaises(runtime.RuntimeProvisionError):
                runtime.prepare(manifest, root / 'runtime', cache)

    def test_zip_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'bad.zip'
            with zipfile.ZipFile(archive, 'w') as bundle:
                bundle.writestr('../outside', b'bad')
            with self.assertRaises(runtime.RuntimeProvisionError):
                runtime.extract_archive(archive, root / 'runtime')

    def test_zip_windows_alternate_stream_name_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'bad.zip'
            with zipfile.ZipFile(archive, 'w') as bundle:
                bundle.writestr('Lib/site.py:injected', b'bad')
            with self.assertRaisesRegex(
                    runtime.RuntimeProvisionError, 'unsafe Windows member'):
                runtime.extract_archive(archive, root / 'runtime')


if __name__ == '__main__':
    unittest.main()
