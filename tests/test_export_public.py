# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import ntpath
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from unittest import mock


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _diagnostics(executable, result=None):
    code = result.returncode if result is not None else 'not run'
    stdout = result.stdout if result is not None else '<unavailable>'
    stderr = result.stderr if result is not None else '<unavailable>'
    return (f'executable: {executable}\nexit code: {code}\n'
            f'stdout: {stdout}\nstderr: {stderr}')


def _resolve_tools():
    git = shutil.which('git')
    if not git:
        raise RuntimeError(_diagnostics('git (not found on PATH)'))
    if sys.platform != 'win32':
        bash = shutil.which('bash')
        if not bash:
            raise RuntimeError(_diagnostics('bash (not found on PATH)'))
        return os.path.abspath(git), os.path.abspath(bash)

    # A bare bash can launch the System32 WSL stub instead of Git Bash.
    git = ntpath.abspath(git)
    roots = [PureWindowsPath(git).parent.parent]
    for variable in ('ProgramFiles', 'ProgramFiles(x86)'):
        if os.environ.get(variable):
            roots.append(PureWindowsPath(os.environ[variable]) / 'Git')

    attempted = []
    for root in roots:
        candidate = ntpath.abspath(root / 'bin' / 'bash.exe')
        attempted.append(candidate)
        if not os.path.isfile(candidate):
            continue
        if any('system32' in PureWindowsPath(ntpath.normcase(path)).parts
               for path in (candidate, ntpath.realpath(candidate))):
            continue
        return git, candidate
    raise RuntimeError(
        'Git Bash not found\n' + _diagnostics(', '.join(attempted)))


def _probe_bash(bash):
    try:
        result = subprocess.run(
            [bash, '-c', 'echo ok'], capture_output=True, text=True,
            errors='replace')
    except OSError as exc:
        raise RuntimeError(
            f'Could not start Bash probe: {exc}\n{_diagnostics(bash)}') from exc
    if result.returncode:
        raise RuntimeError(f'Bash probe failed\n{_diagnostics(bash, result)}')


class ExportToolResolutionTests(unittest.TestCase):
    def _windows_tools(self, git, files, **environment):
        paths = {'git': git, 'bash': r'C:\Windows\System32\bash.exe'}
        with (
            mock.patch.object(sys, 'platform', 'win32'),
            mock.patch.object(os, 'environ', environment),
            mock.patch.object(shutil, 'which', side_effect=paths.get) as which,
            mock.patch.object(os.path, 'isfile', side_effect=files.__contains__),
            mock.patch.object(ntpath, 'realpath', side_effect=ntpath.abspath),
        ):
            try:
                return _resolve_tools()
            finally:
                which.assert_called_once_with('git')

    def test_windows_git_layouts(self):
        bash = r'D:\Git\bin\bash.exe'
        files = {bash, r'C:\Program Files\Git\bin\bash.exe'}
        for directory in ('cmd', 'bin'):
            with self.subTest(directory=directory):
                git = rf'D:\Git\{directory}\git.exe'
                tools = self._windows_tools(
                    git, files, ProgramFiles=r'C:\Program Files')
                self.assertEqual((git, bash), tools)

    def test_windows_ignores_system32_bash(self):
        git = r'C:\Windows\System32\cmd\git.exe'
        bash = r'C:\Program Files\Git\bin\bash.exe'
        files = {r'C:\Windows\System32\bash.exe',
                 r'C:\Windows\System32\bin\bash.exe', bash}
        self.assertEqual(
            (git, bash),
            self._windows_tools(git, files, ProgramFiles=r'C:\Program Files'))

    def test_windows_tries_program_files_x86(self):
        git = r'D:\Git\cmd\git.exe'
        bash = r'C:\Program Files (x86)\Git\bin\bash.exe'
        environment = {'ProgramFiles': r'C:\Program Files',
                       'ProgramFiles(x86)': r'C:\Program Files (x86)'}
        self.assertEqual(
            (git, bash), self._windows_tools(git, {bash}, **environment))

    def test_windows_missing_git_bash_is_an_error(self):
        with self.assertRaises(RuntimeError) as error:
            self._windows_tools(
                r'D:\Git\cmd\git.exe', set(), ProgramFiles=r'C:\Program Files')
        for detail in (r'D:\Git\bin\bash.exe',
                       r'C:\Program Files\Git\bin\bash.exe',
                       'exit code: not run', 'stdout:', 'stderr:'):
            self.assertIn(detail, str(error.exception))

    def test_posix_uses_absolute_paths_from_which(self):
        paths = {'git': 'tools/git', 'bash': 'tools/bash'}
        with (mock.patch.object(sys, 'platform', 'linux'),
              mock.patch.object(shutil, 'which', side_effect=paths.get)):
            self.assertEqual(
                (os.path.abspath('tools/git'), os.path.abspath('tools/bash')),
                _resolve_tools())

    def test_failed_probe_reports_both_streams(self):
        bash = r'D:\Git\bin\bash.exe'
        result = subprocess.CompletedProcess(
            [bash, '-c', 'echo ok'], 7, stdout='notice', stderr='failure')
        with (mock.patch.object(subprocess, 'run', return_value=result) as run,
              self.assertRaises(RuntimeError) as error):
            _probe_bash(bash)
        run.assert_called_once_with(
            result.args, capture_output=True, text=True, errors='replace')
        for detail in (bash, 'exit code: 7', 'stdout: notice',
                       'stderr: failure'):
            self.assertIn(detail, str(error.exception))

    def test_probe_start_error_is_reported(self):
        bash = r'D:\Git\bin\bash.exe'
        with (mock.patch.object(
                  subprocess, 'run', side_effect=OSError('denied')),
              self.assertRaises(RuntimeError) as error):
            _probe_bash(bash)
        for detail in (bash, 'denied', 'exit code: not run',
                       'stdout:', 'stderr:'):
            self.assertIn(detail, str(error.exception))


class ExportPublicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.git, cls.bash = _resolve_tools()
        _probe_bash(cls.bash)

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
            [self.git, *args], cwd=self.repo, check=True, capture_output=True)

    def _export(self, files):
        for relative, content in files.items():
            path = self.repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self._git('add', '.')
        self._git('-c', 'commit.gpgSign=false', 'commit', '-qm', 'fixture')
        return subprocess.run(
            [self.bash, 'tools/export_public.sh', 'HEAD', '../export'],
            cwd=self.repo, capture_output=True, text=True, errors='replace')

    def _assert_rejected(self, files, reason):
        result = self._export(files)
        details = _diagnostics(self.bash, result)
        self.assertEqual(1, result.returncode, details)
        for path in files:
            self.assertIn(
                f'SCAN FAIL: {reason}: {path}',
                result.stderr.splitlines(), details)

    def test_msix_artwork_is_allowed_case_insensitively(self):
        files = {
            f'packaging/msix/assets/Logo.{ext}': b'image'
            for ext in ('png', 'JPG', 'JpEg', 'gif', 'WebP', 'bmp', 'ICO',
                        'tif', 'TiFf')
        }
        result = self._export(files)
        details = _diagnostics(self.bash, result)
        self.assertEqual(0, result.returncode, details)
        for path in files:
            self.assertTrue(
                (self.output / path).is_file(), f'{path}\n{details}')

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
        details = _diagnostics(self.bash, result)
        self.assertEqual(0, result.returncode, details)
        self.assertTrue((self.output / path).is_file(), f'{path}\n{details}')

    def test_only_recovery_workflow_is_excluded(self):
        protected = '.github/workflows/protected-store-release.yml'
        recovery = '.github/workflows/recover-run7-evidence.yml'
        content = b'name: protected release\n'
        result = self._export({
            '.gitattributes': b'*.yml text eol=lf\n',
            protected: content,
            recovery: b'name: recovery\n',
        })
        details = _diagnostics(self.bash, result)
        self.assertEqual(0, result.returncode, details)
        self.assertEqual(
            content, (self.output / protected).read_bytes(), details)
        self.assertFalse((self.output / recovery).exists(), details)


if __name__ == '__main__':
    unittest.main()
