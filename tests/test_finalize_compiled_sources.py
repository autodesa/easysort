# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import finalize_compiled_sources as finalizer


class CompiledSourceFinalizerTests(unittest.TestCase):
    def fixture(self, root: Path, *, unresolved_other: bool = False) -> Path:
        bundle = root / 'bundle'
        source_root = bundle / 'Third-Party Sources'
        source_root.mkdir(parents=True)
        manifest = {
            'schema_version': 1,
            'release_blockers': [
                {'id': 'technical-precondition',
                 'resolved': not unresolved_other,
                 'description': 'Dedicated verifier evidence.'},
                {'id': finalizer.FINALIZER_ID, 'resolved': False,
                 'description': 'Aggregate compiled-source gate.'},
            ],
        }
        (source_root / 'manifest.json').write_text(
            json.dumps(manifest), encoding='utf-8')
        return bundle

    def test_reverifies_every_evidence_family_before_atomic_resolution(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.fixture(Path(temporary))
            with (
                    mock.patch.object(finalizer.build_msix,
                                      'verify_store_dependency_evidence') as lock,
                    mock.patch.object(finalizer.build_msix,
                                      'verify_python_runtime_evidence') as runtime,
                    mock.patch.object(finalizer.build_msix,
                                      'verify_store_vclibs_evidence') as vclibs,
                    mock.patch.object(finalizer.build_msix,
                                      'verify_binary_inventory') as inventory,
                    mock.patch.object(
                        finalizer.build_msix,
                        'verify_ffmpeg_relink_sources',
                        return_value={'toolchain_archive': {
                            'manifest_sha256': 'a' * 64}}) as ffmpeg,
                    mock.patch.object(finalizer.build_msix,
                                      'verify_third_party_sources') as sources):
                result = finalizer.finalize(
                    bundle, Path('trusted.json'), Path('policy.json'))

            self.assertTrue(result['release_blockers'][1]['resolved'])
            self.assertTrue(json.loads(
                (bundle / 'Third-Party Sources' / 'manifest.json')
                .read_text(encoding='utf-8'))['release_blockers'][1]['resolved'])
            lock.assert_called_once_with(bundle.resolve())
            runtime.assert_called_once_with(bundle.resolve())
            vclibs.assert_called_once_with(bundle.resolve())
            inventory.assert_called_once_with(bundle.resolve(), Path('policy.json'))
            ffmpeg.assert_called_once_with(bundle.resolve())
            self.assertEqual(sources.call_count, 2)
            self.assertTrue(sources.call_args_list[0].kwargs[
                'allow_release_blockers'])
            self.assertFalse(sources.call_args_list[1].kwargs[
                'allow_release_blockers'])

    def test_unresolved_precondition_cannot_finalize(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.fixture(Path(temporary), unresolved_other=True)
            with (mock.patch.object(finalizer, '_reverify_evidence'),
                  self.assertRaisesRegex(
                      finalizer.CompiledSourceFinalizerError,
                      'technical-precondition')):
                finalizer.finalize(bundle)
            value = json.loads(
                (bundle / 'Third-Party Sources' / 'manifest.json')
                .read_text(encoding='utf-8'))
            self.assertFalse(value['release_blockers'][1]['resolved'])

    def test_failed_dedicated_verifier_does_not_mutate_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.fixture(Path(temporary))
            path = bundle / 'Third-Party Sources' / 'manifest.json'
            before = path.read_bytes()
            with (
                    mock.patch.object(
                        finalizer.build_msix,
                        'verify_store_dependency_evidence',
                        side_effect=finalizer.build_msix.MsixBuildError(
                            'changed lock')),
                    self.assertRaisesRegex(
                        finalizer.CompiledSourceFinalizerError,
                        'changed lock')):
                finalizer.finalize(bundle)
            self.assertEqual(path.read_bytes(), before)

    def test_failed_post_update_verifier_atomically_restores_original(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.fixture(Path(temporary))
            path = bundle / 'Third-Party Sources' / 'manifest.json'
            before = path.read_bytes()
            with (
                    mock.patch.object(finalizer, '_reverify_evidence'),
                    mock.patch.object(
                        finalizer.build_msix,
                        'verify_third_party_sources',
                        side_effect=finalizer.build_msix.MsixBuildError(
                            'post-update mismatch')),
                    self.assertRaisesRegex(
                        finalizer.CompiledSourceFinalizerError,
                        'original bytes were restored')):
                finalizer.finalize(bundle)
            self.assertEqual(path.read_bytes(), before)

    def test_arbitrary_post_update_failure_restores_original_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.fixture(Path(temporary))
            path = bundle / 'Third-Party Sources' / 'manifest.json'
            before = path.read_bytes()
            with (
                    mock.patch.object(finalizer, '_reverify_evidence'),
                    mock.patch.object(
                        finalizer.build_msix,
                        'verify_third_party_sources',
                        side_effect=RuntimeError('unexpected verifier bug')),
                    self.assertRaisesRegex(
                        finalizer.CompiledSourceFinalizerError,
                        'unexpected verifier bug')):
                finalizer.finalize(bundle)
            self.assertEqual(path.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
