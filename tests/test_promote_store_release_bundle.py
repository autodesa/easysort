# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import codecs
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import build_msix
from tools import promote_store_release_bundle as promotion


class BuildInfoRewriteTests(unittest.TestCase):
    def test_rewrite_is_narrow_and_preserves_bom_and_newlines(self):
        original = (
            codecs.BOM_UTF8
            + b'Build-Profile: store-no-heif\r\n'
            + b'Public-Release-Ready: false - protected boundary pending\r\n'
            + b'Automated-Release-Content-Verified: false - pending\r\n'
            + b'Source-Commit: ' + b'a' * 40 + b'\r\n')
        promoted = promotion._promoted_build_info(original)
        self.assertTrue(promoted.startswith(codecs.BOM_UTF8))
        self.assertIn(
            b'Public-Release-Ready: false - protected boundary pending\r\n',
            promoted)
        self.assertIn(
            b'Automated-Release-Content-Verified: true\r\n', promoted)
        self.assertEqual(
            promoted.replace(
                b'Automated-Release-Content-Verified: true',
                b'Automated-Release-Content-Verified: false - pending'),
            original)

    def test_rewrite_rejects_invalid_or_ambiguous_fields(self):
        for value in (
                b'Public-Release-Ready: true\n',
                b'Build-Profile: store-no-heif\n',
                (b'Public-Release-Ready: false\n'
             b'Automated-Release-Content-Verified: true\n'),
            (b'Public-Release-Ready: false\n'
             b'Automated-Release-Content-Verified: false\n'
             b'Automated-Release-Content-Verified: false\n'),
            (b'Public-Release-Ready: false\n'
             b'Public-Release-Ready: false\n'
             b'Automated-Release-Content-Verified: false\n')):
            with self.subTest(value=value):
                with self.assertRaises(promotion.PromotionError):
                    promotion._promoted_build_info(value)


class PromotionTransactionTests(unittest.TestCase):
    def _fixture(self, root: Path) -> tuple[Path, bytes, bytes]:
        bundle = root / 'bundle'
        bundle.mkdir()
        build_info = (
            b'Public-Release-Ready: false - generated candidate\n'
            b'Automated-Release-Content-Verified: false - pending\n')
        sbom = b'{"old":"sbom"}\n'
        (bundle / promotion.BUILD_INFO).write_bytes(build_info)
        (bundle / promotion.SPDX_SBOM).write_bytes(sbom)
        return bundle, build_info, sbom

    def test_promote_rebuilds_sbom_and_runs_development_then_strict_checks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle, _old_info, _old_sbom = self._fixture(root)
            trusted = root / 'trusted.json'
            policy = root / 'policy.json'
            trusted.write_text('{}', encoding='utf-8')
            policy.write_text('{}', encoding='utf-8')

            def rebuild(_bundle, output, _project, _trusted, *, verify_only):
                self.assertFalse(verify_only)
                output.write_bytes(b'{"new":"sbom"}\n')
                return 1

            with (
                    mock.patch.object(
                        promotion.build_msix, 'verify_input_tree') as verify,
                    mock.patch.object(
                        promotion.build_msix, 'verify_third_party_sources')
                    as verify_sources,
                    mock.patch.object(
                        promotion.build_spdx_sbom, 'prepare',
                        side_effect=rebuild) as rebuild_sbom):
                promotion.promote_bundle(
                    bundle, project_root=root,
                    trusted_source_manifest=trusted,
                    binary_policy=policy)

            self.assertEqual(verify.call_count, 2)
            self.assertTrue(verify.call_args_list[0].kwargs['development_candidate'])
            self.assertFalse(verify.call_args_list[1].kwargs['development_candidate'])
            verify_sources.assert_called_once_with(
                bundle.resolve(), trusted.resolve(),
                allow_release_blockers=False)
            rebuild_sbom.assert_called_once()
            self.assertEqual(
                (bundle / promotion.BUILD_INFO).read_text(encoding='utf-8'),
                'Public-Release-Ready: false - generated candidate\n'
                'Automated-Release-Content-Verified: true\n')
            self.assertEqual(
                (bundle / promotion.SPDX_SBOM).read_bytes(),
                b'{"new":"sbom"}\n')

    def test_unresolved_source_blocker_stops_before_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle, old_info, old_sbom = self._fixture(root)
            with (
                    mock.patch.object(
                        promotion.build_msix, 'verify_input_tree'),
                    mock.patch.object(
                        promotion.build_msix, 'verify_third_party_sources',
                        side_effect=build_msix.MsixBuildError(
                            'release blockers remain unresolved')),
                    mock.patch.object(
                        promotion.build_spdx_sbom, 'prepare') as rebuild):
                with self.assertRaisesRegex(
                        promotion.PromotionError, 'unresolved'):
                    promotion.promote_bundle(bundle, project_root=root)
            rebuild.assert_not_called()
            self.assertEqual(
                (bundle / promotion.BUILD_INFO).read_bytes(), old_info)
            self.assertEqual((bundle / promotion.SPDX_SBOM).read_bytes(), old_sbom)

    def test_strict_failure_rolls_back_both_owned_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle, old_info, old_sbom = self._fixture(root)

            def check(_bundle, _required, **kwargs):
                if not kwargs['development_candidate']:
                    raise build_msix.MsixBuildError('strict failure')

            def rebuild(_bundle, output, *_args, **_kwargs):
                output.write_bytes(b'{"new":"sbom"}\n')
                return 1

            with (
                    mock.patch.object(
                        promotion.build_msix, 'verify_input_tree',
                        side_effect=check),
                    mock.patch.object(
                        promotion.build_msix, 'verify_third_party_sources'),
                    mock.patch.object(
                        promotion.build_spdx_sbom, 'prepare',
                        side_effect=rebuild)):
                with self.assertRaisesRegex(
                        promotion.PromotionError, 'strict failure'):
                    promotion.promote_bundle(bundle, project_root=root)
            self.assertEqual(
                (bundle / promotion.BUILD_INFO).read_bytes(), old_info)
            self.assertEqual((bundle / promotion.SPDX_SBOM).read_bytes(), old_sbom)


if __name__ == '__main__':
    unittest.main()
