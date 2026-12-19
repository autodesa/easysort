# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from tools import prepare_pydantic_cargo_sources as cargo_sources


def create_crate(
        path: Path, *, name: str = 'demo', version: str = '1.0.0',
        license_file: bool = True, nested_license: bool = False,
        unsafe_link: bool = False,
        unsafe_windows_member: bool = False) -> None:
    root = f'{name}-{version}'
    cargo_toml = (
        '[package]\n'
        f'name = "{name}"\n'
        f'version = "{version}"\n'
        'license = "MIT"\n'
    ).encode()
    with tarfile.open(path, 'w:gz') as archive:
        info = tarfile.TarInfo(f'{root}/Cargo.toml')
        info.size = len(cargo_toml)
        archive.addfile(info, io.BytesIO(cargo_toml))
        if license_file:
            data = b'MIT license text\n'
            info = tarfile.TarInfo(f'{root}/LICENSE-MIT')
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if nested_license:
            data = b'Nested Unicode license text\n'
            info = tarfile.TarInfo(
                f'{root}/src/unicode_tables/LICENSE-UNICODE')
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if unsafe_link:
            info = tarfile.TarInfo(f'{root}/outside-link')
            info.type = tarfile.SYMTYPE
            info.linkname = '../../outside'
            archive.addfile(info)
        if unsafe_windows_member:
            data = b'must not escape on Windows\n'
            info = tarfile.TarInfo(
                f'{root}/LICENSE-safe\\..\\..\\escaped')
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def create_inputs(
        root: Path, *, license_file: bool = True,
        nested_license: bool = False, unsafe_link: bool = False,
        unsafe_windows_member: bool = False) -> tuple[Path, Path, Path]:
    crate = root / 'demo-1.0.0.crate'
    create_crate(
        crate, license_file=license_file, nested_license=nested_license,
        unsafe_link=unsafe_link,
        unsafe_windows_member=unsafe_windows_member)
    digest = cargo_sources.sha256_file(crate)
    lock = root / 'Cargo.lock'
    lock.write_text(
        'version = 4\n\n'
        '[[package]]\n'
        'name = "demo"\n'
        'version = "1.0.0"\n'
        f'source = "{cargo_sources.CRATES_SOURCE}"\n'
        f'checksum = "{digest}"\n',
        encoding='utf-8')
    config = root / 'config.json'
    config.write_text(json.dumps(cargo_sources.render_config(
        lock, parent_source_id='pydantic-core-2.50.4',
        parent_version='2.50.4') | {
            'parent_source_filename': 'pydantic_core-2.50.4.tar.gz',
            'parent_source_sha256': '0' * 64,
            'extracted_license_material_count': (
                int(license_file) + int(nested_license)),
        }), encoding='utf-8')
    cache = root / 'cache'
    cache.mkdir()
    crate.replace(cache / crate.name)
    return lock, config, cache


class ConfigTests(unittest.TestCase):
    def test_standard_windows_builds_attach_and_verify_the_cargo_bundle(self):
        batch = (cargo_sources.PROJECT_ROOT / 'build_windows.bat').read_text(
            encoding='utf-8')
        workflow = (
            cargo_sources.PROJECT_ROOT / '.github' / 'workflows'
            / 'build-windows.yml').read_text(encoding='utf-8')
        for text in (batch, workflow):
            self.assertIn('prepare_pydantic_cargo_sources.py', text)
            self.assertIn('pydantic-core-cargo', text)
            self.assertIn('pydantic_core_cargo_sources.json', text)
            self.assertIn('THIRD_PARTY_NOTICES.md', text)

    def test_repository_config_pins_every_cargo_lock_package(self):
        value = json.loads(cargo_sources.DEFAULT_CONFIG.read_text(
            encoding='utf-8'))
        self.assertEqual(value['schema_version'], 1)
        self.assertEqual(value['parent_version'], '2.50.4')
        self.assertEqual(len(value['packages']), 101)
        self.assertEqual(value['extracted_license_material_count'], 182)
        self.assertEqual(len({
            (item['name'], item['version']) for item in value['packages']}), 101)
        self.assertTrue(all(
            cargo_sources.HEX_SHA256.fullmatch(item['sha256'])
            for item in value['packages']))

    def test_parent_source_archive_yields_the_pinned_cargo_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, _cache = create_inputs(root)
            archive = root / 'pydantic_core-2.50.4.tar.gz'
            lock_data = lock.read_bytes()
            with tarfile.open(archive, 'w:gz') as source:
                info = tarfile.TarInfo('pydantic_core-2.50.4/Cargo.lock')
                info.size = len(lock_data)
                source.addfile(info, io.BytesIO(lock_data))
            value = json.loads(config.read_text(encoding='utf-8'))
            value['parent_source_sha256'] = cargo_sources.sha256_file(archive)
            config.write_text(json.dumps(value), encoding='utf-8')

            with cargo_sources.cargo_lock_input(
                    config, None, archive) as extracted:
                self.assertEqual(extracted.read_bytes(), lock_data)

    def test_config_must_match_cargo_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, _cache = create_inputs(root)
            value = json.loads(config.read_text(encoding='utf-8'))
            value['packages'][0]['sha256'] = '0' * 64
            config.write_text(json.dumps(value), encoding='utf-8')
            with self.assertRaises(cargo_sources.CargoSourceError):
                cargo_sources.load_config(config, lock)

    def test_unsupported_external_cargo_source_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, _config, _cache = create_inputs(root)
            with lock.open('a', encoding='utf-8') as stream:
                stream.write(
                    '\n[[package]]\n'
                    'name = "external"\n'
                    'version = "1.0.0"\n'
                    'source = "git+https://example.invalid/repository"\n')

            with self.assertRaisesRegex(
                    cargo_sources.CargoSourceError,
                    'unsupported external source'):
                cargo_sources.cargo_lock_packages(lock)


class PreparationTests(unittest.TestCase):
    def test_nested_bundle_resolves_and_verifies_main_attachment_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(root)
            config_value = json.loads(config.read_text(encoding='utf-8'))
            main = root / 'main-sources'
            main.mkdir()
            main_manifest = {
                'schema_version': 1,
                'sources': [{
                    'id': config_value['parent_source_id'],
                    'filename': config_value['parent_source_filename'],
                    'sha256': config_value['parent_source_sha256'],
                }],
                'supplemental_source_sets': [{
                    'id': config_value['id'],
                    'parent_source_id': config_value['parent_source_id'],
                    'manifest': config.name,
                    'source_archive_count': 1,
                    'extracted_license_material_count': 1,
                }],
                'release_blockers': [{
                    'id': 'pydantic-cargo-vendor-bundle-not-attached',
                    'resolved': False,
                    'description': 'Attach the exact Cargo bundle.',
                }],
            }
            (main / cargo_sources.OUTPUT_MANIFEST).write_text(
                json.dumps(main_manifest), encoding='utf-8')
            output = main / 'pydantic-core-cargo'
            result = cargo_sources.prepare(
                config, lock, output, cache=cache)

            cargo_sources.attach_to_main_bundle(
                config, main, output, result)
            cargo_sources.verify_main_attachment(
                config, main, output, result)
            recorded = json.loads((
                main / cargo_sources.OUTPUT_MANIFEST).read_text(
                    encoding='utf-8'))
            self.assertTrue(recorded['release_blockers'][0]['resolved'])

            recorded['supplemental_source_sets'][0][
                'source_archive_count'] = 2
            (main / cargo_sources.OUTPUT_MANIFEST).write_text(
                json.dumps(recorded), encoding='utf-8')
            with self.assertRaisesRegex(
                    cargo_sources.CargoSourceError,
                    'does not record the verified Cargo bundle'):
                cargo_sources.verify_main_attachment(
                    config, main, output, result)

    def test_cached_crate_is_prepared_and_verified_offline(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(root)
            output = root / 'output'
            result = cargo_sources.prepare(
                config, lock, output, cache=cache)

            self.assertEqual(len(result['packages']), 1)
            self.assertEqual(result['release_blockers'], [])
            self.assertTrue((output / 'archives' / 'demo-1.0.0.crate').is_file())
            self.assertTrue((
                output / 'licenses' / 'demo-1.0.0' / 'LICENSE-MIT').is_file())
            cargo_sources.verify_output(config, lock, output)

    def test_archive_link_is_rejected_and_partial_output_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(root, unsafe_link=True)
            output = root / 'output'
            with self.assertRaisesRegex(
                    cargo_sources.CargoSourceError,
                    'Unsupported crate archive member'):
                cargo_sources.prepare(config, lock, output, cache=cache)
            self.assertFalse(output.exists())

    def test_windows_separator_member_is_rejected_before_extraction(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(
                root, unsafe_windows_member=True)
            output = root / 'output'
            with self.assertRaisesRegex(
                    cargo_sources.CargoSourceError,
                    'Unsafe crate archive member'):
                cargo_sources.prepare(config, lock, output, cache=cache)
            self.assertFalse(output.exists())

    def test_nested_license_notice_is_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(root, nested_license=True)
            output = root / 'output'
            result = cargo_sources.prepare(
                config, lock, output, cache=cache)

            materials = result['packages'][0]['license_materials']
            self.assertEqual(len(materials), 2)
            self.assertTrue((
                output / 'licenses' / 'demo-1.0.0' / 'src'
                / 'unicode_tables' / 'LICENSE-UNICODE').is_file())
            cargo_sources.verify_output(config, lock, output)

    def test_dangling_cache_symlink_cannot_redirect_cache_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(root)
            cached = cache / 'demo-1.0.0.crate'
            cached.unlink()
            escaped = root / 'escaped-cache-write.crate'
            try:
                cached.symlink_to(escaped)
            except OSError as exc:
                self.skipTest(f'Symlinks are unavailable: {exc}')

            with self.assertRaisesRegex(
                    cargo_sources.CargoSourceError,
                    'Invalid cached crate source'):
                cargo_sources.prepare(
                    config, lock, root / 'output', cache=cache)
            self.assertFalse(escaped.exists())

    def test_missing_license_file_is_a_release_blocker(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(root, license_file=False)
            output = root / 'output'
            with self.assertRaisesRegex(
                    cargo_sources.CargoSourceError,
                    'without packaged license files'):
                cargo_sources.prepare(config, lock, output, cache=cache)

    def test_reviewed_license_material_count_is_enforced(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(root)
            value = json.loads(config.read_text(encoding='utf-8'))
            value['extracted_license_material_count'] += 1
            config.write_text(json.dumps(value), encoding='utf-8')
            output = root / 'output'

            with self.assertRaisesRegex(
                    cargo_sources.CargoSourceError,
                    'license material count changed'):
                cargo_sources.prepare(config, lock, output, cache=cache)
            self.assertFalse(output.exists())

    def test_tampered_preserved_source_fails_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(root)
            output = root / 'output'
            cargo_sources.prepare(config, lock, output, cache=cache)
            (output / 'archives' / 'demo-1.0.0.crate').write_bytes(b'bad')
            with self.assertRaisesRegex(
                    cargo_sources.CargoSourceError, 'missing or changed'):
                cargo_sources.verify_output(config, lock, output)

    def test_undeclared_nested_file_fails_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock, config, cache = create_inputs(root)
            output = root / 'output'
            cargo_sources.prepare(config, lock, output, cache=cache)
            (output / 'licenses' / 'unreviewed.txt').write_text(
                'not declared', encoding='utf-8')

            with self.assertRaisesRegex(
                    cargo_sources.CargoSourceError,
                    'file inventory changed'):
                cargo_sources.verify_output(config, lock, output)


if __name__ == '__main__':
    unittest.main()
