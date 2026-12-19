# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import prepare_windows_wheelhouse as wheelhouse


def lock_text(filename: str, digest: str) -> str:
    return (
        '# EasySort Windows release lock\n'
        f'# Target: {wheelhouse.TARGET}\n\n'
        f'# Wheel: {filename}\n'
        f'example-package==1.2.3 --hash=sha256:{digest}\n'
    )


class LockParsingTests(unittest.TestCase):
    def test_checked_in_lock_names_every_exact_wheel(self):
        wheels = wheelhouse.parse_lock(wheelhouse.DEFAULT_LOCK)
        self.assertEqual(len(wheels), 24)
        self.assertEqual(len({item.filename.casefold() for item in wheels}), 24)
        self.assertTrue(all(len(item.sha256) == 64 for item in wheels))

    def test_wheel_filename_must_match_lock_entry(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'lock.txt'
            path.write_text(lock_text(
                'different-1.2.3-py3-none-any.whl', 'a' * 64),
                encoding='utf-8')
            with self.assertRaises(wheelhouse.WheelhouseError):
                wheelhouse.parse_lock(path)

    def test_unpaired_wheel_comment_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'lock.txt'
            path.write_text(
                f'# Target: {wheelhouse.TARGET}\n'
                '# Wheel: example_package-1.2.3-py3-none-any.whl\n',
                encoding='utf-8')
            with self.assertRaises(wheelhouse.WheelhouseError):
                wheelhouse.parse_lock(path)


class WheelhouseTests(unittest.TestCase):
    def create_lock(self, root: Path, content: bytes = b'wheel') -> tuple[Path, str]:
        filename = 'example_package-1.2.3-py3-none-any.whl'
        digest = hashlib.sha256(content).hexdigest()
        lock = root / 'requirements-windows.lock'
        lock.write_text(lock_text(filename, digest), encoding='utf-8')
        return lock, filename

    def test_prepare_uses_fixed_pip_arguments_and_writes_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, filename = self.create_lock(root)
            output = root / 'wheelhouse'

            def fake_run(command, **kwargs):
                self.assertFalse(kwargs['shell'])
                self.assertIn('--require-hashes', command)
                self.assertIn('--no-deps', command)
                self.assertEqual(command[command.index('--platform') + 1], 'win_amd64')
                output.mkdir(exist_ok=True)
                (output / filename).write_bytes(b'wheel')
                return mock.Mock(returncode=0)

            with mock.patch.object(
                    wheelhouse.subprocess, 'run', side_effect=fake_run):
                self.assertEqual(wheelhouse.prepare(lock, output), 1)

            self.assertTrue((output / wheelhouse.MANIFEST_NAME).is_file())
            self.assertEqual(
                wheelhouse.prepare(lock, output, verify_only=True), 1)

    def test_tampered_cached_wheel_is_rejected_before_pip(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, filename = self.create_lock(root)
            output = root / 'wheelhouse'
            output.mkdir()
            (output / filename).write_bytes(b'tampered')

            with (mock.patch.object(wheelhouse.subprocess, 'run') as run,
                  self.assertRaisesRegex(
                      wheelhouse.WheelhouseError, 'invalid cached wheel')):
                wheelhouse.prepare(lock, output)
            run.assert_not_called()

    def test_unexpected_file_and_case_collision_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, filename = self.create_lock(root)
            output = root / 'wheelhouse'
            output.mkdir()
            (output / filename).write_bytes(b'wheel')
            (output / 'unexpected.txt').write_text('bad', encoding='utf-8')
            wheels = wheelhouse.parse_lock(lock)

            with self.assertRaises(wheelhouse.WheelhouseError):
                wheelhouse.verify_directory(
                    output, wheels, require_manifest=False,
                    lock_digest=wheelhouse.sha256_file(lock))

    def test_verify_only_requires_matching_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, filename = self.create_lock(root)
            output = root / 'wheelhouse'
            output.mkdir()
            (output / filename).write_bytes(b'wheel')

            with self.assertRaisesRegex(
                    wheelhouse.WheelhouseError, 'manifest is missing'):
                wheelhouse.prepare(lock, output, verify_only=True)


if __name__ == '__main__':
    unittest.main()
