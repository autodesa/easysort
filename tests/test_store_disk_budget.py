# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from tools import store_disk_budget


class StoreDiskBudgetTests(unittest.TestCase):
    def test_counts_exact_files_and_conservative_copies(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / 'bundle'
            bundle.mkdir()
            (bundle / 'one.bin').write_bytes(b'a' * 11)
            nested = bundle / 'nested'
            nested.mkdir()
            (nested / 'two.bin').write_bytes(b'b' * 7)
            handoff = root / 'handoff.bin'
            handoff.write_bytes(b'c' * 5)
            usage = mock.Mock(total=1000, used=100, free=900)
            with mock.patch.object(
                    store_disk_budget.shutil, 'disk_usage', return_value=usage):
                report = store_disk_budget.evaluate(
                    root, [(bundle, 3)], [handoff], 100)
            self.assertEqual(report['planned_additional_bytes'], 54)
            self.assertEqual(report['required_free_bytes'], 154)
            self.assertEqual(report['planned'][0]['files'], 2)
            self.assertEqual(report['measured'][0]['bytes'], 5)
            self.assertEqual(report['status'], 'sufficient')

    def test_reports_shortfall_without_weakening_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / 'payload'
            payload.write_bytes(b'x' * 20)
            usage = mock.Mock(total=100, used=80, free=20)
            with mock.patch.object(
                    store_disk_budget.shutil, 'disk_usage', return_value=usage):
                report = store_disk_budget.evaluate(
                    root, [(payload, 2)], [], 5)
            self.assertEqual(report['status'], 'insufficient')
            self.assertEqual(report['shortfall_bytes'], 25)

    def test_rejects_escape_and_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root.parent / 'outside-disk-budget-fixture'
            with self.assertRaises(store_disk_budget.DiskBudgetError):
                store_disk_budget.evaluate(root, [(outside, 1)], [], 0)
            target = root / 'target'
            target.write_bytes(b'x')
            link = root / 'link'
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest('Symlinks are not available on this platform.')
            with self.assertRaises(store_disk_budget.DiskBudgetError):
                store_disk_budget.evaluate(root, [(link, 1)], [], 0)

    def test_rejects_link_in_measured_path_ancestor(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root.parent / f'outside-disk-budget-tree-{root.name}'
            outside.mkdir()
            child = outside / 'payload.bin'
            child.write_bytes(b'outside')
            linked_parent = root / 'linked-parent'
            try:
                linked_parent.symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest('Directory symlinks are not available.')
            try:
                with self.assertRaisesRegex(
                        store_disk_budget.DiskBudgetError,
                        'unsafe link or reparse point'):
                    store_disk_budget.evaluate(
                        root, [(linked_parent / child.name, 1)], [], 0)
            finally:
                linked_parent.unlink(missing_ok=True)
                child.unlink(missing_ok=True)
                outside.rmdir()

    def test_cli_writes_diagnostic_report_even_when_insufficient(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / 'payload'
            payload.write_bytes(b'x' * 20)
            output = root / 'report.json'
            usage = mock.Mock(total=100, used=99, free=1)
            with (
                    mock.patch.object(
                        store_disk_budget.shutil, 'disk_usage',
                        return_value=usage),
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO())):
                result = store_disk_budget.main([
                    '--workspace', str(root),
                    '--planned-copy', str(payload), '2',
                    '--reserve-gib', '0',
                    '--output', str(output),
                ])
            self.assertEqual(result, 1)
            self.assertEqual(
                json.loads(output.read_text(encoding='utf-8'))['status'],
                'insufficient')


if __name__ == '__main__':
    unittest.main()
