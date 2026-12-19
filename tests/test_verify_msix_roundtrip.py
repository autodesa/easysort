# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import verify_msix_roundtrip as msix


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class InventoryTests(unittest.TestCase):
    def test_direct_script_help_works_from_repository_root(self):
        completed = subprocess.run(
            [sys.executable, 'tools/verify_msix_roundtrip.py', '--help'],
            cwd=PROJECT_ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(0, completed.returncode, completed.stderr)

    def test_inventory_rejects_case_insensitive_collision(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / 'Notice.txt'
            second = root / 'NOTICE.TXT'
            first.write_text('one', encoding='utf-8')
            # A case-insensitive filesystem cannot physically retain both
            # spellings.  Supply the two lexical entries returned by a
            # case-sensitive package source so the collision branch is tested
            # identically on Windows and POSIX.
            if not second.exists():
                second.write_text('two', encoding='utf-8')
            with (
                    mock.patch.object(
                        type(root), 'rglob', return_value=[first, second]),
                    self.assertRaisesRegex(
                        msix.MsixRoundtripError, 'case-insensitive')):
                msix.file_inventory(root)

    def test_compare_accepts_only_makeappx_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staged = root / 'staged'
            unpacked = root / 'unpacked'
            staged.mkdir()
            (staged / 'file.txt').write_text('same', encoding='utf-8')
            shutil.copytree(staged, unpacked)
            (unpacked / 'AppxBlockMap.xml').write_text(
                '<BlockMap/>', encoding='utf-8')
            (unpacked / '[Content_Types].xml').write_text(
                '<Types/>', encoding='utf-8')

            inventory, generated = msix.compare_staging_and_unpacked(
                staged, unpacked)

            self.assertIn('file.txt', inventory)
            self.assertEqual(
                {name.casefold() for name in generated},
                msix.GENERATED_PACKAGE_FILES)

    def test_compare_rejects_signing_footprints_in_unsigned_package(self):
        for relative in (
                Path('AppxSignature.p7x'),
                Path('AppxMetadata/CodeIntegrity.cat')):
            with (
                    self.subTest(relative=relative),
                    tempfile.TemporaryDirectory() as temporary):
                root = Path(temporary)
                staged = root / 'staged'
                unpacked = root / 'unpacked'
                staged.mkdir()
                shutil.copytree(staged, unpacked)
                target = unpacked / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b'preseeded')

                with self.assertRaisesRegex(
                        msix.MsixRoundtripError, 'unexpectedly contains'):
                    msix.compare_staging_and_unpacked(staged, unpacked)

    def test_compare_rejects_changed_staged_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staged = root / 'staged'
            unpacked = root / 'unpacked'
            staged.mkdir()
            unpacked.mkdir()
            (staged / 'file.txt').write_text('before', encoding='utf-8')
            (unpacked / 'file.txt').write_text('after', encoding='utf-8')

            with self.assertRaisesRegex(
                    msix.MsixRoundtripError, 'changed staged file'):
                msix.compare_staging_and_unpacked(staged, unpacked)


class IdentityTests(unittest.TestCase):
    def test_smoke_manifest_identity_is_exact(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'smoke'
            staging = msix.create_smoke_staging(root)
            identity = msix.verify_identity(
                staging / 'AppxManifest.xml',
                identity_name='EasySort.ToolchainTest',
                publisher='CN=EasySort Toolchain Test',
                version='1.0.0.0')
            self.assertEqual(identity['ProcessorArchitecture'], 'x64')


class MakeAppxTests(unittest.TestCase):
    def test_makeappx_uses_fixed_argv_without_shell(self):
        completed = mock.Mock(returncode=0)
        with mock.patch.object(
                msix.subprocess, 'run', return_value=completed) as run:
            msix.run_makeappx(
                ['MakeAppx.exe', 'pack', '/d', 'stage', '/p', 'out.msix'],
                'pack')
        self.assertEqual(run.call_count, 1)
        self.assertFalse(run.call_args.kwargs['shell'])
        self.assertFalse(run.call_args.kwargs['check'])

    def test_roundtrip_refuses_stale_evidence_sidecar(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work = root / 'work'
            staging = msix.create_smoke_staging(work)
            output = work / 'EasySort-unsigned.msix'
            output.with_suffix('.msix.sha256').write_text(
                'stale', encoding='ascii')
            with self.assertRaisesRegex(
                    msix.MsixRoundtripError, 'evidence'):
                msix.validate_output_paths(
                    staging, output, work / 'unpacked')

    def test_roundtrip_writes_evidence_only_after_unpack_validation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work = root / 'work'
            staging = msix.create_smoke_staging(work)
            output = work / 'EasySort-unsigned.msix'
            unpacked = work / 'unpacked'
            calls: list[str] = []

            def fake_makeappx(command, operation):
                calls.append(operation)
                if operation == 'pack':
                    Path(command[command.index('/p') + 1]).write_bytes(b'msix')
                else:
                    target = Path(command[command.index('/d') + 1])
                    shutil.copytree(staging, target)
                    (target / 'AppxBlockMap.xml').write_text(
                        '<BlockMap/>', encoding='utf-8')
                    (target / '[Content_Types].xml').write_text(
                        '<Types/>', encoding='utf-8')

            with mock.patch.object(
                    msix, 'run_makeappx', side_effect=fake_makeappx):
                evidence = msix.roundtrip(
                    staging, output, unpacked, root / 'MakeAppx.exe',
                    identity_name='EasySort.ToolchainTest',
                    publisher='CN=EasySort Toolchain Test',
                    version='1.0.0.0',
                    required=(Path('EasySort.exe'), Path('AppxManifest.xml')))

            self.assertEqual(calls, ['pack', 'unpack'])
            self.assertTrue(output.with_suffix('.msix.sha256').is_file())
            self.assertTrue(
                output.with_suffix('.msix.roundtrip.json').is_file())
            self.assertEqual(evidence['msix_sha256'], msix.sha256_file(output))
            self.assertEqual(evidence['msix_size'], output.stat().st_size)
            self.assertFalse(evidence['strict_release_gates'])

    def test_strict_roundtrip_rechecks_release_gate_after_unpack(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work = root / 'work'
            staging = msix.create_smoke_staging(work)
            output = work / 'EasySort-unsigned.msix'
            unpacked = work / 'unpacked'

            def fake_makeappx(command, operation):
                if operation == 'pack':
                    Path(command[command.index('/p') + 1]).write_bytes(b'msix')
                else:
                    target = Path(command[command.index('/d') + 1])
                    shutil.copytree(staging, target)
                    (target / 'AppxBlockMap.xml').write_text(
                        '<BlockMap/>', encoding='utf-8')
                    (target / '[Content_Types].xml').write_text(
                        '<Types/>', encoding='utf-8')

            with (mock.patch.object(
                      msix, 'run_makeappx', side_effect=fake_makeappx),
                  mock.patch.object(
                      msix.build_msix, 'verify_input_tree') as verify):
                evidence = msix.roundtrip(
                    staging, output, unpacked, root / 'MakeAppx.exe',
                    identity_name='EasySort.ToolchainTest',
                    publisher='CN=EasySort Toolchain Test',
                    version='1.0.0.0', strict_release=True)

            self.assertEqual(verify.call_count, 2)
            self.assertTrue(evidence['strict_release_gates'])


if __name__ == '__main__':
    unittest.main()
