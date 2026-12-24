# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from tools import store_candidate_handoff as handoff


REPOSITORY = 'autodesa/easysort'
COMMIT = 'a' * 40
RUN_ID = '123456789'
RUN_ATTEMPT = '2'
REBUILT_SHA = 'b' * 64


class StoreCandidateHandoffTests(unittest.TestCase):
    def make_artifact(self, root: Path) -> Path:
        artifact = root / 'artifact'
        sources = artifact / handoff.SOURCE_DIRECTORY
        attachment = sources / 'ffmpeg-relink'
        attachment.mkdir(parents=True)
        (sources / 'manifest.json').write_text(json.dumps({
            'build_profile': handoff.BUILD_PROFILE,
            'dependency_lock_filename': handoff.LOCK_FILENAME,
        }), encoding='utf-8')
        (attachment / 'manifest.json').write_text(
            '{"attachment": true}\n', encoding='utf-8')
        (artifact / 'ffmpeg-relink-evidence.json').write_text(json.dumps({
            'rebuilt_binary_sha256': REBUILT_SHA,
        }), encoding='utf-8')
        for name in (
                'ffmpeg-relink-build-evidence.json',
                'ffmpeg-relink-inputs.json',
                'ffmpeg-relink-smoke.json'):
            (artifact / name).write_text('{}\n', encoding='utf-8')
        (artifact / 'opencv_videoio_ffmpeg_64.dll').write_bytes(b'MZfixture')
        return artifact

    def arguments(self) -> dict[str, str]:
        return {
            'repository': REPOSITORY,
            'source_commit': COMMIT,
            'run_id': RUN_ID,
            'run_attempt': RUN_ATTEMPT,
        }

    @contextmanager
    def verification(
            self, *, attachment_sha: str = REBUILT_SHA,
            final_sha: str = REBUILT_SHA):
        with mock.patch.object(
                handoff.ffmpeg_relink, 'verify_main_attachment',
                return_value={'rebuilt_binary_sha256': attachment_sha}), \
                mock.patch.object(
                    handoff.ffmpeg_relink, 'verify_final_evidence',
                    return_value={'rebuilt_binary_sha256': final_sha}):
            yield

    def test_create_and_recompute_exact_same_run_handoff(self):
        with tempfile.TemporaryDirectory() as temporary:
            artifact = self.make_artifact(Path(temporary))
            evidence = artifact / handoff.OUTPUT_FILENAME
            with self.verification():
                created = handoff.write_evidence(
                    artifact, evidence, **self.arguments())
                verified = handoff.verify_evidence(
                    artifact, evidence, **self.arguments())
            self.assertEqual(created, verified)
            self.assertEqual(created['workflow_run_id'], RUN_ID)
            self.assertNotIn(
                handoff.OUTPUT_FILENAME,
                {item['path'] for item in created['files']})

    def test_create_evidence_calls_real_verify_final_evidence(self):
        # Regression: create_evidence must pass the keyword-only
        # profile_path and source_manifest_path the real
        # verify_final_evidence requires.  Mocking that function (as
        # the other tests do) let a missing-argument TypeError reach
        # the hosted handoff step; here only verify_main_attachment
        # is stubbed, so the real verifier runs and its RelinkError
        # must surface as HandoffError, never as TypeError.
        with tempfile.TemporaryDirectory() as temporary:
            artifact = self.make_artifact(Path(temporary))
            attachment = (artifact / handoff.SOURCE_DIRECTORY
                          / 'ffmpeg-relink')
            profile = handoff.ffmpeg_relink.DEFAULT_PROFILE
            (attachment / 'ffmpeg_relink_profile.json').write_bytes(
                profile.read_bytes())
            with mock.patch.object(
                    handoff.ffmpeg_relink, 'verify_main_attachment',
                    return_value={
                        'rebuilt_binary_sha256': REBUILT_SHA}):
                with self.assertRaisesRegex(
                        handoff.HandoffError,
                        'Final FFmpeg evidence is invalid'):
                    handoff.create_evidence(
                        artifact, **self.arguments())

    def test_changed_or_added_artifact_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            artifact = self.make_artifact(Path(temporary))
            evidence = artifact / handoff.OUTPUT_FILENAME
            with self.verification():
                handoff.write_evidence(
                    artifact, evidence, **self.arguments())
                (artifact / 'unexpected.txt').write_text(
                    'changed', encoding='utf-8')
                with self.assertRaisesRegex(
                        handoff.HandoffError, 'top-level entries'):
                    handoff.verify_evidence(
                        artifact, evidence, **self.arguments())

    def test_different_run_or_commit_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            artifact = self.make_artifact(Path(temporary))
            evidence = artifact / handoff.OUTPUT_FILENAME
            with self.verification():
                handoff.write_evidence(
                    artifact, evidence, **self.arguments())
                changed = self.arguments()
                changed['run_id'] = '987654321'
                with self.assertRaises(handoff.HandoffError):
                    handoff.verify_evidence(artifact, evidence, **changed)
                changed = self.arguments()
                changed['source_commit'] = 'c' * 40
                with self.assertRaises(handoff.HandoffError):
                    handoff.verify_evidence(artifact, evidence, **changed)

    def test_standard_profile_source_bundle_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            artifact = self.make_artifact(Path(temporary))
            manifest = artifact / handoff.SOURCE_DIRECTORY / 'manifest.json'
            manifest.write_text(json.dumps({
                'build_profile': 'standard',
                'dependency_lock_filename': 'requirements-windows.lock',
            }), encoding='utf-8')
            with self.verification(), self.assertRaisesRegex(
                    handoff.HandoffError, 'Store profile and lock'):
                handoff.create_evidence(artifact, **self.arguments())

    def test_top_level_and_nested_ffmpeg_evidence_must_agree(self):
        with tempfile.TemporaryDirectory() as temporary:
            artifact = self.make_artifact(Path(temporary))
            with self.verification(attachment_sha='d' * 64), \
                    self.assertRaisesRegex(handoff.HandoffError, 'disagree'):
                handoff.create_evidence(artifact, **self.arguments())

    def test_evidence_path_is_fixed_inside_artifact(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = self.make_artifact(root)
            with self.verification(), self.assertRaisesRegex(
                    handoff.HandoffError, 'fixed artifact path'):
                handoff.write_evidence(
                    artifact, root / 'outside.json', **self.arguments())

    def test_linked_artifact_member_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = self.make_artifact(root)
            outside = root / 'outside.txt'
            outside.write_text('outside', encoding='utf-8')
            linked = artifact / handoff.SOURCE_DIRECTORY / 'linked.txt'
            try:
                linked.symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest('Symbolic links are unavailable.')
            with self.verification(), self.assertRaisesRegex(
                    handoff.HandoffError, 'non-regular'):
                handoff.create_evidence(artifact, **self.arguments())


if __name__ == '__main__':
    unittest.main()
