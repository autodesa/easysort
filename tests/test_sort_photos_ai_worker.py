# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

import sort_photos_ai_worker as worker


class WorkerMainTests(unittest.TestCase):
    def test_loaded_runtime_hash_and_size_are_streamed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'msvcp140.dll'
            content = (b'vclibs fixture' * 100000) + b'end'
            path.write_bytes(content)

            digest, size = worker._sha256_and_size(path)

        self.assertEqual(digest, hashlib.sha256(content).hexdigest())
        self.assertEqual(size, len(content))

    def test_numpy_smoke_reports_machine_readable_runtime_bytes(self):
        path = (
            r'C:\Program Files\WindowsApps'
            r'\Microsoft.VCLibs.140.00.UWPDesktop_14.0.33321.0_x64__'
            r'8wekyb3d8bbwe\msvcp140.dll')
        fake_numpy = types.SimpleNamespace(
            __version__='2.5.4',
            float64=object(),
            array=lambda *_args, **_kwargs: object(),
            linalg=types.SimpleNamespace(det=lambda _value: 1.0),
            fft=types.SimpleNamespace(fft=lambda _value: object()),
            isfinite=lambda _value: True,
            all=lambda value: bool(value),
        )
        output = StringIO()
        with (mock.patch.dict(sys.modules, {'numpy': fake_numpy}),
              mock.patch.object(
                  worker, '_loaded_msvcp140_paths', return_value=[path]),
              mock.patch.object(
                  worker, '_sha256_and_size', return_value=('a' * 64, 1234)),
              redirect_stdout(output)):
            result = worker.numpy_vclibs_smoke_test(
                require_store_framework=True)

        self.assertEqual(result, [path])
        self.assertIn(
            'Loaded msvcp140.dll bytes: '
            f'SHA256={"a" * 64} Size=1234 Path={path}',
            output.getvalue().splitlines())

    def test_store_vclibs_path_requires_exact_package_family_and_filename(self):
        valid = (
            r'C:\Program Files\WindowsApps'
            r'\Microsoft.VCLibs.140.00.UWPDesktop_14.0.33321.0_x64__'
            r'8wekyb3d8bbwe\msvcp140.dll')
        self.assertTrue(worker._is_store_vclibs_runtime(valid))
        self.assertFalse(worker._is_store_vclibs_runtime(
            valid.replace('msvcp140.dll', 'copied-msvcp140.dll')))
        self.assertFalse(worker._is_store_vclibs_runtime(
            valid.replace('8wekyb3d8bbwe', 'untrustedpublisher')))

    def test_build_profile_report_does_not_start_normal_worker(self):
        output = StringIO()
        with (mock.patch.object(
                  sys, 'argv', ['EasySortWorker', '--build-profile']),
              mock.patch.object(worker, 'main') as main,
              redirect_stdout(output)):
            result = worker.worker_main()

        self.assertEqual(result, 0)
        main.assert_not_called()
        self.assertEqual(
            output.getvalue().strip(),
            f'Build profile: {worker.BUILD_PROFILE}; '
            f'HEIC/HEIF: {"enabled" if worker.HEIF_ENABLED else "disabled"}')

    def test_pdf_smoke_test_renders_without_starting_normal_worker(self):
        output = StringIO()
        with (mock.patch.object(
                  sys, 'argv', ['EasySortWorker', '--pdf-smoke-test', 'test.pdf']),
              mock.patch.object(worker, 'preview_pdf', return_value=[b'jpeg']) as preview,
              mock.patch.object(worker, 'main') as main,
              redirect_stdout(output)):
            result = worker.worker_main()

        self.assertEqual(result, 0)
        preview.assert_called_once_with(Path('test.pdf'))
        main.assert_not_called()
        self.assertIn('PDF smoke test passed', output.getvalue())

    def test_other_arguments_are_handled_by_normal_worker(self):
        with (mock.patch.object(sys, 'argv', ['EasySortWorker', '--help']),
              mock.patch.object(worker, 'main', return_value=7) as main):
            result = worker.worker_main()

        self.assertEqual(result, 7)
        main.assert_called_once_with()

    def test_numpy_vclibs_smoke_test_does_not_start_normal_worker(self):
        with (mock.patch.object(
                  sys, 'argv', [
                      'EasySortWorker', '--numpy-vclibs-smoke-test']),
              mock.patch.object(
                  worker, 'numpy_vclibs_smoke_test', return_value=['runtime'])
              as smoke,
              mock.patch.object(worker, 'main') as main):
            result = worker.worker_main()

        self.assertEqual(result, 0)
        smoke.assert_called_once_with(require_store_framework=False)
        main.assert_not_called()

    def test_installed_store_smoke_requires_framework_origin(self):
        with (mock.patch.object(
                  sys, 'argv', [
                      'EasySortWorker', '--numpy-vclibs-smoke-test',
                      '--require-store-framework']),
              mock.patch.object(
                  worker, 'numpy_vclibs_smoke_test', return_value=['runtime'])
              as smoke,
              mock.patch.object(worker, 'main') as main):
            result = worker.worker_main()

        self.assertEqual(result, 0)
        smoke.assert_called_once_with(require_store_framework=True)
        main.assert_not_called()


if __name__ == '__main__':
    unittest.main()
