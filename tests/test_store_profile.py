# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import verify_store_profile as store_profile


def add_store_dependency_evidence(root: Path) -> None:
    lock = root / store_profile.STORE_LOCK_NAME
    lock.write_bytes(store_profile.DEFAULT_STORE_LOCK.read_bytes())
    wheels = store_profile.prepare_windows_wheelhouse.parse_lock(lock)
    manifest = store_profile.prepare_windows_wheelhouse.render_manifest(
        wheels, hashlib.sha256(lock.read_bytes()).hexdigest())
    (root / store_profile.STORE_WHEELHOUSE_MANIFEST_NAME).write_text(
        json.dumps(manifest), encoding='utf-8')


class StoreLockTests(unittest.TestCase):
    def test_checked_in_store_lock_is_standard_lock_without_pillow_heif(self):
        count = store_profile.verify_store_lock(
            store_profile.DEFAULT_STORE_LOCK,
            store_profile.DEFAULT_STANDARD_LOCK)

        self.assertEqual(count, 23)

    def test_store_lock_rejects_forbidden_package(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            standard = root / 'standard.lock'
            store = root / 'store.lock'
            header = '# Target: CPython 3.14 / Windows x86-64 (win_amd64)\n'
            entry = 'pillow-heif==1.0 --hash=sha256:' + '0' * 64 + '\n'
            standard.write_text(header + entry, encoding='utf-8')
            store.write_text(header + entry, encoding='utf-8')

            with self.assertRaisesRegex(
                    store_profile.StoreProfileError, 'forbidden packages'):
                store_profile.verify_store_lock(store, standard)


class StoreBundleTests(unittest.TestCase):
    def test_clean_bundle_and_pinned_worker_are_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'EasySort.exe').write_bytes(b'application')
            worker = root / 'EasySortWorker.exe'
            worker.write_bytes(b'worker')
            add_store_dependency_evidence(root)
            completed = mock.Mock(
                returncode=0, stdout=store_profile.EXPECTED_WORKER_OUTPUT + '\n')

            files = store_profile.verify_bundle(root, verify_vclibs=False)
            with mock.patch.object(
                    store_profile.subprocess, 'run',
                    return_value=completed) as run:
                store_profile.verify_worker(worker)

        self.assertEqual(files, 4)
        run.assert_called_once()
        self.assertFalse(run.call_args.kwargs['shell'])

    def test_bundle_rejects_each_heif_component_name(self):
        for name in (
                'pillow_heif', 'libheif-1.dll', 'libde265.dll',
                'libx265-209.dll'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as value:
                root = Path(value)
                (root / 'EasySort.exe').write_bytes(b'application')
                add_store_dependency_evidence(root)
                path = root / name
                if '.' in name:
                    path.write_bytes(b'native')
                else:
                    path.mkdir()

                with self.assertRaisesRegex(
                        store_profile.StoreProfileError, 'excluded'):
                    store_profile.verify_bundle(root, verify_vclibs=False)

    def test_bundle_rejects_private_numpy_msvcp_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'EasySort.exe').write_bytes(b'application')
            add_store_dependency_evidence(root)
            (root / 'msvcp140-a4c2229bdc2a2a630acdc095b4d86008.dll').write_bytes(
                b'private runtime')

            with self.assertRaisesRegex(
                    store_profile.StoreProfileError, 'private MSVCP'):
                store_profile.verify_bundle(root, verify_vclibs=False)

    def test_bundle_rejects_each_app_local_ucrt_family(self):
        for name in (
                'api-ms-win-core-file-l1-1-0.dll',
                'API-MS-WIN-CRT-STRING-L1-1-0.DLL',
                'ucrtbase.dll'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as value:
                root = Path(value)
                (root / 'EasySort.exe').write_bytes(b'application')
                add_store_dependency_evidence(root)
                runtime = root / '_internal' / name
                runtime.parent.mkdir()
                runtime.write_bytes(b'app-local runtime')

                with self.assertRaisesRegex(
                        store_profile.StoreProfileError,
                        'app-local UCRT/API-set'):
                    store_profile.verify_bundle(root, verify_vclibs=False)

    def test_bundle_requires_vclibs_transform_evidence_by_default(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'EasySort.exe').write_bytes(b'application')
            add_store_dependency_evidence(root)

            with self.assertRaisesRegex(
                    store_profile.StoreProfileError, 'VCLibs transform'):
                store_profile.verify_bundle(root)

    def test_corresponding_source_superset_is_not_treated_as_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'EasySort.exe').write_bytes(b'application')
            add_store_dependency_evidence(root)
            archive = root / 'Third-Party Sources' / 'archives' / 'x265.tar.gz'
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b'corresponding source only')

            self.assertEqual(
                store_profile.verify_bundle(root, verify_vclibs=False), 4)

    def test_app_local_ucrt_is_not_exempted_as_source_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'EasySort.exe').write_bytes(b'application')
            add_store_dependency_evidence(root)
            runtime = root / 'Third-Party Sources' / 'ucrtbase.dll'
            runtime.parent.mkdir()
            runtime.write_bytes(b'app-local runtime')

            with self.assertRaisesRegex(
                    store_profile.StoreProfileError,
                    'app-local UCRT/API-set'):
                store_profile.verify_bundle(root, verify_vclibs=False)

    def test_forbidden_license_or_notice_is_not_exempted_as_source(self):
        for relative in (
                Path('Third-Party Licenses') / 'x265' / 'COPYING',
                Path('THIRD_PARTY_NOTICES.md')):
            with self.subTest(path=relative), tempfile.TemporaryDirectory() as value:
                root = Path(value)
                (root / 'EasySort.exe').write_bytes(b'application')
                add_store_dependency_evidence(root)
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    'x265 is bundled in this application', encoding='utf-8')

                with self.assertRaisesRegex(
                        store_profile.StoreProfileError, 'excluded'):
                    store_profile.verify_bundle(root, verify_vclibs=False)

    def test_bundle_rejects_standard_dependency_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'EasySort.exe').write_bytes(b'application')
            add_store_dependency_evidence(root)
            (root / 'requirements-windows.lock').write_bytes(b'wrong profile')

            with self.assertRaisesRegex(
                    store_profile.StoreProfileError, 'standard-profile'):
                store_profile.verify_bundle(root, verify_vclibs=False)

    def test_bundle_rejects_mismatched_store_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'EasySort.exe').write_bytes(b'application')
            add_store_dependency_evidence(root)
            (root / store_profile.STORE_WHEELHOUSE_MANIFEST_NAME).write_text(
                '{}', encoding='utf-8')

            with self.assertRaisesRegex(
                    store_profile.StoreProfileError, 'does not match'):
                store_profile.verify_bundle(root, verify_vclibs=False)

    def test_bundle_rejects_standard_profile_source_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'EasySort.exe').write_bytes(b'application')
            add_store_dependency_evidence(root)
            source_manifest = root / 'Third-Party Sources' / 'manifest.json'
            source_manifest.parent.mkdir(parents=True)
            source_manifest.write_text(json.dumps({
                'build_profile': 'standard',
                'dependency_lock_filename': 'requirements-windows.lock',
                'dependency_lock_sha256': '0' * 64,
                'locked_package_count': 24,
                'target': {},
            }), encoding='utf-8')

            with self.assertRaisesRegex(
                    store_profile.StoreProfileError,
                    'not bound to the exact Store'):
                store_profile.verify_bundle(root, verify_vclibs=False)

    def test_worker_rejects_standard_profile(self):
        with tempfile.TemporaryDirectory() as temporary:
            worker = Path(temporary) / 'EasySortWorker.exe'
            worker.write_bytes(b'worker')
            completed = mock.Mock(
                returncode=0,
                stdout='Build profile: standard; HEIC/HEIF: enabled\n')

            with (mock.patch.object(
                    store_profile.subprocess, 'run',
                    return_value=completed),
                  self.assertRaisesRegex(
                      store_profile.StoreProfileError, 'required codec')):
                store_profile.verify_worker(worker)


if __name__ == '__main__':
    unittest.main()
