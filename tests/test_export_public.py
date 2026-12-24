# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(
    shutil.which('bash') and shutil.which('git'), 'requires bash and git')
class ExportPublicTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name) / 'repo'
        self.output = Path(temporary.name) / 'export'
        self.repo.mkdir()
        self._git('init', '-q')
        self._git('config', 'user.name', 'Export Test')
        self._git('config', 'user.email', 'export-test@example.invalid')
        (self.repo / 'tools').mkdir()
        for name in ('export_public.sh', 'public_export_excludes.txt'):
            shutil.copyfile(
                PROJECT_ROOT / 'tools' / name, self.repo / 'tools' / name)

    def _git(self, *args):
        subprocess.run(
            ['git', *args], cwd=self.repo, check=True, capture_output=True)

    def _export(self, files):
        for relative, content in files.items():
            path = self.repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self._git('add', '.')
        self._git('-c', 'commit.gpgSign=false', 'commit', '-qm', 'fixture')
        return subprocess.run(
            ['bash', 'tools/export_public.sh', 'HEAD', '../export'],
            cwd=self.repo, capture_output=True, text=True)

    def _assert_rejected(self, files, reason):
        result = self._export(files)
        self.assertEqual(1, result.returncode, result.stderr)
        for path in files:
            self.assertIn(f'SCAN FAIL: {reason}: {path}', result.stderr.splitlines())

    def test_msix_artwork_is_allowed_case_insensitively(self):
        files = {
            f'packaging/msix/assets/Logo.{ext}': b'image'
            for ext in ('png', 'JPG', 'JpEg', 'gif', 'WebP', 'bmp', 'ICO',
                        'tif', 'TiFf')
        }
        result = self._export(files)
        self.assertEqual(0, result.returncode, result.stderr)
        for path in files:
            self.assertTrue((self.output / path).is_file(), path)

    def test_images_elsewhere_are_rejected(self):
        files = {
            'docs/photo.png': b'image',
            'packaging/msix/assets-backup/Logo.PNG': b'image',
        }
        self._assert_rejected(files, 'media/data file outside tests/fixtures')

    def test_msix_artwork_is_checked_for_tokens(self):
        path = 'packaging/msix/assets/Logo.png'
        # Construct the token at runtime so this source file passes the scan.
        self._assert_rejected({path: b'ghp_' + b'A' * 20}, 'secret-looking content in')

    def test_msix_artwork_is_checked_for_suspicious_names(self):
        path = 'packaging/msix/assets/secret.png'
        self._assert_rejected({path: b'image'}, 'suspicious file name')

    def test_non_image_media_and_data_in_msix_assets_are_rejected(self):
        files = {
            f'packaging/msix/assets/data.{ext}': b'data'
            for ext in ('pdf', 'db', 'sqlite', 'sqlite3', 'CSV', 'mp4',
                        'mov', 'avi', 'mkv', 'webm', 'mp3', 'wav')
        }
        self._assert_rejected(files, 'media/data file outside tests/fixtures')

    def test_fixture_image_is_allowed(self):
        path = 'tests/fixtures/photo.png'
        result = self._export({path: b'image'})
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue((self.output / path).is_file())

    def test_only_recovery_workflow_is_excluded(self):
        protected = '.github/workflows/protected-store-release.yml'
        recovery = '.github/workflows/recover-run7-evidence.yml'
        content = b'name: protected release\n'
        result = self._export({
            '.gitattributes': b'*.yml text eol=lf\n',
            protected: content,
            recovery: b'name: recovery\n',
        })
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(content, (self.output / protected).read_bytes())
        self.assertFalse((self.output / recovery).exists())


if __name__ == '__main__':
    unittest.main()
