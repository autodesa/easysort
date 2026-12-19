# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import prepare_third_party_sources as sources


def make_archive(path: Path, member: str = 'source/LICENSE') -> str:
    payload = b'license terms\n'
    with tarfile.open(path, 'w:gz') as archive:
        info = tarfile.TarInfo(member)
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_manifest(path: Path, archive_name: str, digest: str, *, blockers=None):
    value = {
        'schema_version': 1,
        'target': {'platform': 'test'},
        'sources': [{
            'id': 'component-1',
            'filename': archive_name,
            'sha256': digest,
            'urls': ['https://example.invalid/source.tar.gz'],
            'required_for_release': True,
            'components': ['component'],
            'license_expression': 'MIT',
            'materials': [{
                'member': 'source/LICENSE',
                'output': 'LICENSE',
            }],
            'notes': 'test',
        }],
        'release_blockers': blockers or [],
    }
    path.write_text(json.dumps(value), encoding='utf-8')


def add_git_source(
        manifest: Path, archive_name: str, digest: str, size: int,
        *, prefix: str = 'git-source/'):
    value = json.loads(manifest.read_text(encoding='utf-8'))
    value['git_sources'] = [{
        'id': 'git-component',
        'filename': archive_name,
        'sha256': digest,
        'size': size,
        'repository': 'https://example.invalid/source.git',
        'commit': '1' * 40,
        'tree': '2' * 40,
        'archive_prefix': prefix,
        'required_for_release': True,
        'components': ['component'],
        'license_expression': 'MIT',
        'materials': [{
            'member': 'git-source/LICENSE',
            'output': 'LICENSE',
        }],
        'notes': 'test',
    }]
    manifest.write_text(json.dumps(value), encoding='utf-8')


class ManifestValidationTests(unittest.TestCase):
    def test_repository_manifest_is_valid_and_uses_https(self):
        manifest = sources.load_manifest(sources.DEFAULT_MANIFEST)

        self.assertGreaterEqual(len(manifest['sources']), 10)
        self.assertTrue(all(
            url.startswith('https://')
            for entry in manifest['sources'] for url in entry['urls']))
        self.assertTrue(sources.unresolved_blockers(manifest))

    def test_reviewed_wheels_match_checked_in_windows_lock(self):
        manifest = sources.load_manifest(sources.DEFAULT_MANIFEST)

        count = sources.verify_target_lock(manifest, sources.DEFAULT_LOCK)

        self.assertEqual(count, 24)

    def test_checked_in_store_lock_has_its_own_profile_binding(self):
        manifest = sources.load_manifest(sources.DEFAULT_MANIFEST)
        store_lock = sources.PROJECT_ROOT / 'requirements-windows-store.lock'

        generated = sources._resolve_lock_blocker(
            manifest, store_lock, build_profile=sources.STORE_BUILD_PROFILE)

        self.assertEqual(generated['build_profile'], 'store-no-heif')
        self.assertEqual(
            generated['dependency_lock_sha256'],
            sources.sha256_file(store_lock))
        self.assertEqual(generated['locked_package_count'], 23)
        reviewed = {
            value['package'] for key, value in generated['target'].items()
            if key.endswith('_wheel')
        }
        self.assertNotIn('pillow-heif', reviewed)
        self.assertEqual(len(reviewed), 23)
        store_manifest = json.loads(json.dumps(manifest))
        store_manifest['target'] = sources.target_for_profile(
            store_manifest['target'], sources.STORE_BUILD_PROFILE)
        store_count = sources.verify_target_lock(
            store_manifest,
            sources.PROJECT_ROOT / 'requirements-windows-store.lock',
            build_profile=sources.STORE_BUILD_PROFILE)
        self.assertEqual(store_count, 23)

    def test_windows_lock_package_without_reviewed_source_is_rejected(self):
        manifest = sources.load_manifest(sources.DEFAULT_MANIFEST)
        manifest['target'].pop('altgraph_wheel')

        with self.assertRaisesRegex(
                sources.SourceMaterialError, "missing=\\['altgraph'\\]"):
            sources.verify_target_lock(manifest, sources.DEFAULT_LOCK)

    def test_compiled_runtime_sources_and_unstable_vcs_roots_are_pinned(self):
        manifest = sources.load_manifest(sources.DEFAULT_MANIFEST)
        source_ids = {entry['id'] for entry in manifest['sources']}
        expected = {
            'numpy-2.5.4',
            'openblas-446c436e',
            'pillow-13.0.0',
            'pillow-libavif-1.4.2',
            'pydantic-core-2.50.4',
            'pypdfium2-build-a618c900',
            'pyinstaller-6.22.3',
            'cpython-3.14.10',
            'cpython-openssl-9781f5eb',
            'cpython-mpdecimal-48316ec0',
            'cpython-sqlite-ef547e54',
            'cpython-tcl-53c758cb',
            'cpython-tk-a6a5bee1',
            'cpython-zlib-ng-a502e047',
            'cpython-zstd-eef946ae',
        }
        self.assertTrue(expected.issubset(source_ids))

        vcs = {
            entry['id']: entry
            for entry in manifest['git_sources']
        }
        self.assertEqual(
            vcs['pdfium-6688c576']['commit'],
            '6688c576fd851f4159c6fae39396da50939de110')
        self.assertEqual(
            vcs['pdfium-6688c576']['tree'],
            '6f636697e0fc83833486c384a7906c960a4e0e81')
        self.assertEqual(
            vcs['pillow-libyuv-644251f']['sha256'],
            'ccc11fbb02077b9385a37606d9edce34eb5e588b5626c894eb1e883c9c2da114')

    def test_git_source_with_unsafe_prefix_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / 'manifest.json'
            write_manifest(manifest, 'source.tar.gz', '0' * 64)
            add_git_source(
                manifest, 'git-source.tar.gz', '0' * 64, 1,
                prefix='../outside/')

            with self.assertRaises(sources.SourceMaterialError):
                sources.load_manifest(manifest)

    def test_unsafe_archive_filename_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / 'manifest.json'
            write_manifest(manifest, '../source.tar.gz', '0' * 64)

            with self.assertRaises(sources.SourceMaterialError):
                sources.load_manifest(manifest)

    def test_non_https_url_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / 'manifest.json'
            write_manifest(manifest, 'source.tar.gz', '0' * 64)
            value = json.loads(manifest.read_text(encoding='utf-8'))
            value['sources'][0]['urls'] = ['http://example.invalid/source.tar.gz']
            manifest.write_text(json.dumps(value), encoding='utf-8')

            with self.assertRaises(sources.SourceMaterialError):
                sources.load_manifest(manifest)

    def test_invalid_optional_regular_archive_size_is_rejected(self):
        for invalid in (0, True, '1'):
            with self.subTest(size=invalid), \
                    tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                manifest = root / 'manifest.json'
                write_manifest(manifest, 'source.tar.gz', '0' * 64)
                value = json.loads(manifest.read_text(encoding='utf-8'))
                value['sources'][0]['size'] = invalid
                manifest.write_text(json.dumps(value), encoding='utf-8')

                with self.assertRaisesRegex(
                        sources.SourceMaterialError, 'archive size'):
                    sources.load_manifest(manifest)

    def test_byte_unstable_gitiles_archive_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / 'manifest.json'
            write_manifest(manifest, 'source.tar.gz', '0' * 64)
            value = json.loads(manifest.read_text(encoding='utf-8'))
            value['sources'][0]['urls'] = [
                'https://example.googlesource.com/project/'
                '+archive/refs/tags/v1.0.tar.gz']
            manifest.write_text(json.dumps(value), encoding='utf-8')

            with self.assertRaisesRegex(
                    sources.SourceMaterialError, 'Gitiles'):
                sources.load_manifest(manifest)

    def test_unstable_codec_tags_use_immutable_release_archives(self):
        manifest = sources.load_manifest(sources.DEFAULT_MANIFEST)
        regular_sources = {
            entry['id']: entry for entry in manifest['sources']}

        self.assertEqual(
            regular_sources['libvpx-v1.16.0']['urls'],
            ['https://storage.googleapis.com/downloads.webmproject.org/'
             'releases/webm/libvpx-1.16.0.tar.gz?'
             'generation=1769542965383190'])
        self.assertEqual(
            regular_sources['libvpx-v1.16.0']['size'], 5629199)
        self.assertEqual(
            regular_sources['libvpx-v1.16.0']['sha256'],
            'b19c48b6384c5f9352d4c861a9659e3e7041918aad23da63e84559674816adac')
        self.assertEqual(
            regular_sources['aom-v3.14.1']['urls'],
            ['https://storage.googleapis.com/aom-releases/'
             'libaom-3.14.1.tar.gz?generation=1779477091458380'])
        self.assertEqual(
            regular_sources['aom-v3.14.1']['size'], 6368868)
        self.assertEqual(
            regular_sources['aom-v3.14.1']['sha256'],
            '44bf90dbd23e734d50e70a8c41c285193922938bd0d3bc2ee56764d181d55ef5')

    def test_supplemental_source_set_must_match_its_trusted_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / 'third_party_sources.json'
            config_name = 'pydantic_core_cargo_sources.json'
            config_source = (
                sources.DEFAULT_MANIFEST.parent / config_name)
            (root / config_name).write_bytes(config_source.read_bytes())
            value = json.loads(sources.DEFAULT_MANIFEST.read_text(
                encoding='utf-8'))
            for field in (
                    'source_archive_count',
                    'extracted_license_material_count'):
                with self.subTest(field=field):
                    changed = json.loads(json.dumps(value))
                    changed['supplemental_source_sets'][0][field] += 1
                    manifest.write_text(
                        json.dumps(changed), encoding='utf-8')

                    with self.assertRaisesRegex(
                            sources.SourceMaterialError,
                            'Supplemental source manifest does not match'):
                        sources.load_manifest(manifest)


class SourcePreparationTests(unittest.TestCase):
    def test_git_tree_mismatch_stops_before_archive_generation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            entry = {
                'id': 'git-component',
                'filename': 'git-source.tar.gz',
                'sha256': '0' * 64,
                'size': 1,
                'repository': 'https://example.invalid/source.git',
                'commit': '1' * 40,
                'tree': '2' * 40,
                'archive_prefix': 'git-source/',
            }
            destination = root / entry['filename']
            results = ['', '', entry['commit'], '3' * 40]

            with mock.patch.object(
                    sources.shutil, 'which', return_value='/git'), \
                    mock.patch.object(
                        sources, '_find_gzip', return_value='/gzip'), \
                    mock.patch.object(
                        sources, '_run_checked', side_effect=results):
                with self.assertRaisesRegex(
                        sources.SourceMaterialError, 'Git tree mismatch'):
                    sources._build_git_archive(
                        entry, destination, timeout=1)

            self.assertFalse(destination.exists())

    def test_store_profile_removes_only_pillow_heif_target_and_binds_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            archive = cache / 'source.tar.gz'
            digest = make_archive(archive)
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, archive.name, digest, blockers=[{
                'id': 'final-windows-lock-not-cross-checked',
                'resolved': False,
                'description': 'Check the exact release lock.',
            }])
            value = json.loads(manifest.read_text(encoding='utf-8'))
            value['target'].update({
                'pillow_heif_wheel': {
                    'package': 'pillow-heif',
                    'version': '1.0',
                    'filename': 'pillow_heif-1.0-py3-none-any.whl',
                    'sha256': '1' * 64,
                },
                'example_wheel': {
                    'package': 'example',
                    'version': '2.0',
                    'filename': 'example-2.0-py3-none-any.whl',
                    'sha256': '2' * 64,
                },
            })
            value['package_source_map'] = {
                'pillow-heif': ['component-1'],
                'example': ['component-1'],
            }
            manifest.write_text(json.dumps(value), encoding='utf-8')
            lock = root / 'requirements-windows-store.lock'
            lock.write_text(
                'example==2.0 --hash=sha256:' + '2' * 64 + '\n',
                encoding='utf-8')

            generated = sources.prepare(
                manifest, root / 'output', cache=cache, lock_path=lock,
                build_profile=sources.STORE_BUILD_PROFILE,
                allow_release_blockers=True)

            self.assertNotIn('pillow_heif_wheel', generated['target'])
            self.assertIn('example_wheel', generated['target'])
            self.assertEqual(
                generated['build_profile'], sources.STORE_BUILD_PROFILE)
            self.assertEqual(
                generated['dependency_lock_sha256'],
                sources.sha256_file(lock))
            self.assertEqual(generated['locked_package_count'], 1)
            self.assertTrue(generated['release_blockers'][0]['resolved'])

    def test_cached_git_source_is_verified_and_reused_offline(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            ordinary = cache / 'source.tar.gz'
            ordinary_digest = make_archive(ordinary)
            git_archive = cache / 'git-source.tar.gz'
            git_digest = make_archive(
                git_archive, member='git-source/LICENSE')
            manifest = root / 'manifest.json'
            write_manifest(manifest, ordinary.name, ordinary_digest)
            add_git_source(
                manifest, git_archive.name, git_digest,
                git_archive.stat().st_size)
            output = root / 'output'

            generated = sources.prepare(manifest, output, cache=cache)

            self.assertEqual(len(generated['git_sources']), 1)
            self.assertTrue(
                (output / 'licenses' / 'git-component' / 'LICENSE').is_file())
            with mock.patch.object(
                    sources, '_build_git_archive',
                    side_effect=AssertionError('Git must not run offline')):
                sources.prepare(manifest, output, verify_only=True)

            missing = output / 'licenses/git-component/LICENSE'
            missing.unlink()
            with self.assertRaisesRegex(sources.SourceMaterialError, 'LICENSE'):
                sources.prepare(manifest, output, verify_only=True)
            self.assertFalse(missing.exists())

    def test_cache_is_verified_copied_and_license_is_extracted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            archive = cache / 'source.tar.gz'
            digest = make_archive(archive)
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, archive.name, digest)
            output = root / 'output'

            generated = sources.prepare(manifest, output, cache=cache)

            copied = output / 'archives' / archive.name
            license_file = output / 'licenses' / 'component-1' / 'LICENSE'
            self.assertEqual(sources.sha256_file(copied), digest)
            self.assertEqual(license_file.read_bytes(), b'license terms\n')
            self.assertEqual(generated['sources'][0]['size'], copied.stat().st_size)
            self.assertTrue((output / 'manifest.json').is_file())

    def test_bad_cache_hash_is_rejected_without_publishing_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            archive = cache / 'source.tar.gz'
            archive.write_bytes(b'tampered')
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, archive.name, '0' * 64)
            output = root / 'output'

            with self.assertRaises(sources.SourceMaterialError):
                sources.prepare(manifest, output, cache=cache)

            self.assertFalse((output / 'archives' / archive.name).exists())

    def test_verified_download_is_saved_and_reused_from_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            template = root / 'template.tar.gz'
            digest = make_archive(template)
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, 'source.tar.gz', digest)
            cache = root / 'cache'
            first_output = root / 'first-output'

            def download(_entry, destination, _timeout):
                destination.write_bytes(template.read_bytes())

            with mock.patch.object(sources, '_download', side_effect=download):
                sources.prepare(manifest, first_output, cache=cache)

            cached = cache / 'source.tar.gz'
            self.assertEqual(sources.sha256_file(cached), digest)

            second_output = root / 'second-output'
            with mock.patch.object(
                    sources, '_download', side_effect=AssertionError(
                        'network should not be used')):
                sources.prepare(manifest, second_output, cache=cache)

            self.assertEqual(
                sources.sha256_file(
                    second_output / 'archives' / 'source.tar.gz'),
                digest)

    def test_verify_only_detects_tampering(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            archive = cache / 'source.tar.gz'
            digest = make_archive(archive)
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, archive.name, digest)
            output = root / 'output'
            sources.prepare(manifest, output, cache=cache)
            (output / 'archives' / archive.name).write_bytes(b'tampered')

            with self.assertRaises(sources.SourceMaterialError):
                sources.prepare(manifest, output, verify_only=True)

    def test_verify_only_leaves_evidence_intact_and_rejects_changed_license(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            archive = cache / 'source.tar.gz'
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, archive.name, make_archive(archive),
                           blockers=[{'id': 'audit', 'resolved': False,
                                      'description': 'Check attachments.'}])
            output = root / 'output'
            generated = sources.prepare(
                manifest, output, cache=cache, allow_release_blockers=True)
            generated['release_blockers'][0]['resolved'] = True
            retained = output / 'manifest.json'
            retained.write_text(json.dumps(generated), encoding='utf-8')
            original = retained.read_bytes()
            with self.assertRaisesRegex(sources.SourceMaterialError, 'audit'):
                sources.prepare(manifest, output, verify_only=True)
            self.assertEqual(retained.read_bytes(), original)

            license_file = output / 'licenses/component-1/LICENSE'
            license_file.write_bytes(b'changed')
            with self.assertRaisesRegex(sources.SourceMaterialError, 'LICENSE'):
                sources.prepare(manifest, output, verify_only=True,
                                allow_release_blockers=True)
            self.assertEqual(license_file.read_bytes(), b'changed')
            self.assertEqual(retained.read_bytes(), original)

    def test_verify_only_does_not_create_missing_output_or_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, 'source.tar.gz', '1' * 64)
            with self.assertRaises(sources.SourceMaterialError):
                sources.prepare(manifest, root / 'output', cache=root / 'cache',
                                verify_only=True)
            self.assertFalse((root / 'output').exists())
            self.assertFalse((root / 'cache').exists())

    def test_release_blocker_fails_after_materials_are_generated(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            archive = cache / 'source.tar.gz'
            digest = make_archive(archive)
            manifest = root / 'source-manifest.json'
            blockers = [{
                'id': 'audit-required',
                'resolved': False,
                'description': 'Complete the audit.',
            }]
            write_manifest(manifest, archive.name, digest, blockers=blockers)
            output = root / 'output'

            with self.assertRaisesRegex(
                    sources.SourceMaterialError, 'audit-required'):
                sources.prepare(manifest, output, cache=cache)

            self.assertTrue((output / 'manifest.json').is_file())
            result = sources.prepare(
                manifest, output, verify_only=True,
                allow_release_blockers=True)
            self.assertEqual(len(result['sources']), 1)

    def test_missing_required_license_member_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            archive = cache / 'source.tar.gz'
            digest = make_archive(archive, member='source/OTHER')
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, archive.name, digest)

            with self.assertRaisesRegex(
                    sources.SourceMaterialError, 'license material'):
                sources.prepare(manifest, root / 'output', cache=cache)

    @unittest.skipUnless(hasattr(os, 'symlink'), 'symlinks are unavailable')
    def test_symlinked_managed_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            archive = cache / 'source.tar.gz'
            digest = make_archive(archive)
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, archive.name, digest)
            output = root / 'output'
            outside = root / 'outside'
            output.mkdir()
            outside.mkdir()
            (output / 'archives').symlink_to(outside, target_is_directory=True)

            with self.assertRaisesRegex(
                    sources.SourceMaterialError, 'Unsafe source-material'):
                sources.prepare(manifest, output, cache=cache)

    def test_junctioned_managed_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / 'cache'
            cache.mkdir()
            archive = cache / 'source.tar.gz'
            digest = make_archive(archive)
            manifest = root / 'source-manifest.json'
            write_manifest(manifest, archive.name, digest)
            output = root / 'output'
            output.mkdir()
            (output / 'archives').mkdir()
            expected_archives = (output / 'archives').resolve()

            def fake_is_junction(path):
                return Path(path).resolve() == expected_archives

            with mock.patch.object(Path, 'is_junction', fake_is_junction, create=True):
                with self.assertRaisesRegex(
                        sources.SourceMaterialError,
                        'Unsafe source-material directory'):
                    sources.prepare(manifest, output, cache=cache)


if __name__ == '__main__':
    unittest.main()
