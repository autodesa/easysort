# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path, PurePosixPath

from tools import prepare_windows_wheelhouse
from tools import release_integrity


class ReleaseBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self._git('init', '-q')
        self._git('config', 'user.email', 'release-test@example.invalid')
        self._git('config', 'user.name', 'Release Test')
        (self.repo / 'LICENSE').write_text(
            'canonical license\n', encoding='utf-8', newline='\n')
        self.filename = 'demo-1.0-py3-none-any.whl'
        self.wheel_sha = hashlib.sha256(b'locked wheel').hexdigest()
        self.lock_text = (
            '# EasySort Windows release lock\n'
            f'# Target: {prepare_windows_wheelhouse.TARGET}\n'
            f'# Wheel: {self.filename}\n'
            f'demo==1.0 --hash=sha256:{self.wheel_sha}\n'
        )
        (self.repo / 'requirements-windows-store.lock').write_text(
            self.lock_text, encoding='utf-8', newline='\n')
        (self.repo / 'app.py').write_text(
            'print("bound")\n', encoding='utf-8', newline='\n')
        self._git('add', '.')
        self._git('commit', '-q', '-m', 'fixture')
        self.commit = self._git('rev-parse', 'HEAD').strip()
        self.bundle = self.root / 'bundle'
        self.bundle.mkdir()
        for name in ('LICENSE', 'requirements-windows-store.lock'):
            (self.bundle / name).write_bytes((self.repo / name).read_bytes())
        self._git(
            'archive', '--format=zip',
            f'--output={self.bundle / "EasySort-Source.zip"}', self.commit)
        lock = self.bundle / 'requirements-windows-store.lock'
        wheels = prepare_windows_wheelhouse.parse_lock(lock)
        manifest = prepare_windows_wheelhouse.render_manifest(
            wheels, release_integrity.sha256_file(lock))
        (self.bundle / 'WINDOWS-STORE-WHEELHOUSE-MANIFEST.json').write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + '\n',
            encoding='utf-8')
        (self.bundle / 'BUILD-INFO.txt').write_text(
            'EasySort release metadata\n'
            f'Source-Commit: {self.commit}\n'
            'Dependency-Lock: requirements-windows-store.lock\n'
            f'Dependency-Lock-SHA256: {release_integrity.sha256_file(lock)}\n'
            'Dependency-Wheelhouse-Manifest: '
            'WINDOWS-STORE-WHEELHOUSE-MANIFEST.json\n'
            'Automated-Release-Content-Verified: true\n'
            'Public-Release-Ready: false - external authorization required\n',
            encoding='utf-8')

    def tearDown(self):
        self.temporary.cleanup()

    def _git(self, *arguments):
        completed = subprocess.run(
            ['git', '-C', str(self.repo), *arguments], check=True,
            capture_output=True, text=True)
        return completed.stdout

    def _verify(self):
        return release_integrity.verify_release_binding(
            self.bundle, self.repo,
            repository_files={
                Path('LICENSE'): PurePosixPath('LICENSE'),
                Path('requirements-windows-store.lock'):
                    PurePosixPath('requirements-windows-store.lock'),
            },
            lock_relative=Path('requirements-windows-store.lock'),
            wheelhouse_manifest_relative=Path(
                'WINDOWS-STORE-WHEELHOUSE-MANIFEST.json'))

    def _verify_strict_locations(self):
        return release_integrity.verify_release_binding(
            self.bundle, self.repo,
            repository_files={
                Path('LICENSE'): PurePosixPath('LICENSE'),
                Path('requirements-windows-store.lock'):
                    PurePosixPath('requirements-windows-store.lock'),
            },
            lock_relative=Path('requirements-windows-store.lock'),
            wheelhouse_manifest_relative=Path(
                'WINDOWS-STORE-WHEELHOUSE-MANIFEST.json'),
            expected_repository_url=(
                'https://github.com/autodesa/sort_photos_ai'),
            require_source_locations=True)

    def _add_strict_locations(self, *, repository=None, tree=None,
                              archive_url=None):
        repository = repository or (
            'https://github.com/autodesa/sort_photos_ai')
        tree = tree or f'{repository}/tree/{self.commit}'
        lines = [
            f'Source-Repository: {repository}',
            f'Source-Tree: {tree}',
            'Application-Source-Archive-In-Package: EasySort-Source.zip',
        ]
        if archive_url is not None:
            lines.append(f'Source-Archive-URL: {archive_url}')
        path = self.bundle / 'BUILD-INFO.txt'
        path.write_text(
            path.read_text(encoding='utf-8') + '\n'.join(lines) + '\n',
            encoding='utf-8')

    def test_source_documents_lock_and_wheel_manifest_are_bound_to_commit(self):
        result = self._verify()
        self.assertEqual(result['source_commit'], self.commit)
        self.assertEqual(result['locked_wheel_count'], 1)
        self.assertGreaterEqual(result['source_archive_file_count'], 3)

    def test_packaged_document_cannot_differ_from_source_commit(self):
        (self.bundle / 'LICENSE').write_text('substituted\n', encoding='utf-8')
        with self.assertRaises(release_integrity.ReleaseIntegrityError):
            self._verify()

    def test_packaged_document_line_endings_cannot_differ_from_commit(self):
        (self.bundle / 'LICENSE').write_bytes(b'canonical license\r\n')
        with self.assertRaises(release_integrity.ReleaseIntegrityError):
            self._verify()

    def test_source_archive_substitution_is_rejected(self):
        archive_path = self.bundle / 'EasySort-Source.zip'
        with zipfile.ZipFile(archive_path, 'w') as archive:
            archive.writestr('app.py', 'print("changed")\n')
        with self.assertRaises(release_integrity.ReleaseIntegrityError):
            self._verify()

    def test_wheelhouse_manifest_must_be_derived_from_packaged_lock(self):
        path = self.bundle / 'WINDOWS-STORE-WHEELHOUSE-MANIFEST.json'
        value = json.loads(path.read_text(encoding='utf-8'))
        value['wheels'][0]['sha256'] = '0' * 64
        path.write_text(json.dumps(value), encoding='utf-8')
        with self.assertRaises(release_integrity.ReleaseIntegrityError):
            self._verify()

    def test_build_info_duplicate_field_is_rejected(self):
        path = self.bundle / 'BUILD-INFO.txt'
        path.write_text(
            path.read_text(encoding='utf-8')
            + f'Source-Commit: {self.commit}\n', encoding='utf-8')
        with self.assertRaises(release_integrity.ReleaseIntegrityError):
            self._verify()

    def test_strict_source_locations_are_bound_to_official_commit(self):
        self._add_strict_locations(archive_url=(
            'https://github.com/autodesa/sort_photos_ai/archive/'
            f'{self.commit}.zip'))
        value = self._verify_strict_locations()
        self.assertEqual(value['source_commit'], self.commit)

    def test_strict_source_repository_substitution_is_rejected(self):
        self._add_strict_locations(
            repository='https://github.com/attacker/fork')
        with self.assertRaisesRegex(
                release_integrity.ReleaseIntegrityError,
                'reviewed repository'):
            self._verify_strict_locations()

    def test_strict_source_tree_substitution_is_rejected(self):
        self._add_strict_locations(tree=(
            'https://github.com/autodesa/sort_photos_ai/tree/main'))
        with self.assertRaisesRegex(
                release_integrity.ReleaseIntegrityError,
                'does not identify Source-Commit'):
            self._verify_strict_locations()

    def test_present_source_archive_url_must_be_exact(self):
        self._add_strict_locations(archive_url=(
            'https://github.com/autodesa/sort_photos_ai/archive/main.zip'))
        with self.assertRaisesRegex(
                release_integrity.ReleaseIntegrityError,
                'Source-Archive-URL'):
            self._verify_strict_locations()

    def test_strict_package_must_name_embedded_source_archive(self):
        repository = 'https://github.com/autodesa/sort_photos_ai'
        path = self.bundle / 'BUILD-INFO.txt'
        path.write_text(
            path.read_text(encoding='utf-8')
            + f'Source-Repository: {repository}\n'
            + f'Source-Tree: {repository}/tree/{self.commit}\n',
            encoding='utf-8')
        with self.assertRaisesRegex(
                release_integrity.ReleaseIntegrityError,
                'packaged application source archive'):
            self._verify_strict_locations()


if __name__ == '__main__':
    unittest.main()
