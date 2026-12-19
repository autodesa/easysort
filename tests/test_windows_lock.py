# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from zipfile import ZIP_DEFLATED, ZipFile

from packaging.requirements import Requirement

from tools import windows_lock


def make_wheel(
        directory: Path, name: str, version: str,
        requirements: tuple[str, ...] = ()) -> Path:
    filename_name = name.replace('-', '_')
    path = directory / f'{filename_name}-{version}-py3-none-any.whl'
    metadata = [
        'Metadata-Version: 2.1',
        f'Name: {name}',
        f'Version: {version}',
    ]
    metadata.extend(f'Requires-Dist: {item}' for item in requirements)
    metadata.append('')
    with ZipFile(path, 'w', compression=ZIP_DEFLATED) as archive:
        archive.writestr(
            f'{filename_name}-{version}.dist-info/METADATA',
            '\n'.join(metadata),
        )
    return path


class WheelClosureTests(unittest.TestCase):
    def test_windows_only_dependency_is_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_wheel(
                root, 'builder', '1.0',
                ('win-helper>=2; sys_platform == "win32"',),
            )
            records = windows_lock.wheel_records(root)

            missing = windows_lock.missing_requirements(records)

        self.assertEqual([item.name for item in missing], ['win-helper'])

    def test_non_windows_dependency_is_ignored(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_wheel(
                root, 'builder', '1.0',
                ('linux-helper; sys_platform == "linux"',),
            )
            records = windows_lock.wheel_records(root)

            missing = windows_lock.missing_requirements(records)

        self.assertEqual(missing, [])

    def test_wrong_transitive_version_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_wheel(root, 'app', '1.0', ('helper>=2',))
            make_wheel(root, 'helper', '1.0')
            records = windows_lock.wheel_records(root)

            with self.assertRaises(windows_lock.LockError):
                windows_lock.validate_records(
                    records, [Requirement('app==1.0')])


class LockRenderingTests(unittest.TestCase):
    def test_rendered_lock_has_exact_wheel_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wheel = make_wheel(root, 'Example_Package', '1.2.3')
            record = windows_lock.read_wheel(wheel)

            text = windows_lock.render_lock({record.canonical_name: record})
            parsed = windows_lock.parse_lock(text)
            expected = hashlib.sha256(wheel.read_bytes()).hexdigest()

        self.assertEqual(str(parsed['example-package'][0]), '1.2.3')
        self.assertEqual(parsed['example-package'][1], expected)
        self.assertIn(f'# Wheel: {wheel.name}', text)

    def test_lock_without_target_is_rejected(self):
        with self.assertRaises(windows_lock.LockError):
            windows_lock.parse_lock(
                'example==1.0 --hash=sha256:' + '0' * 64 + '\n')

    def test_unhashed_line_is_rejected(self):
        text = (
            f'# Target: {windows_lock.TARGET_DESCRIPTION}\n'
            'example==1.0\n')
        with self.assertRaises(windows_lock.LockError):
            windows_lock.parse_lock(text)

    def test_checked_in_lock_contains_expected_windows_roots(self):
        roots = windows_lock.requirement_file_entries(
            windows_lock.DEFAULT_REQUIREMENTS)

        count = windows_lock.verify_lock(windows_lock.DEFAULT_OUTPUT, roots)

        self.assertEqual(count, 24)

    def test_digest_command_hashes_the_selected_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'lock.txt'
            path.write_bytes(b'locked\n')
            expected = hashlib.sha256(b'locked\n').hexdigest()

            with mock.patch('builtins.print') as output:
                result = windows_lock.main(['digest', str(path)])

        self.assertEqual(result, 0)
        output.assert_called_once_with(expected)


if __name__ == '__main__':
    unittest.main()
