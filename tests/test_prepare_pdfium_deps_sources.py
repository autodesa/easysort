# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from tools import prepare_pdfium_deps_sources as pdfium_sources
from tools import prepare_pdfium_material_bundle as pdfium_bundle
from tools import run_pdfium_toolchained_pinned as pinned_build


ROOT_DEPS = b'''\
use_relative_paths = True
vars = {
  'base': 'https://example.invalid',
  'revision': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  'checkout_feature': 'checkout_configuration != "minimal"',
}
deps = {
  'kept': Var('base') + '/repo.git@' + Var('revision'),
  'skipped': {
    'url': Var('base') + '/unused.git@' + Var('revision'),
    'condition': 'checkout_feature',
  },
}
recursedeps = ['build', 'buildtools', 'third_party/instrumented_libs']
'''

EMPTY_DEPS = b'''\
use_relative_paths = True
deps = {}
'''


def write_archive(path: Path, member: str, data: bytes, *,
                  unsafe_link: bool = False) -> None:
    with tarfile.open(path, 'w:gz') as archive:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
        if unsafe_link:
            link = tarfile.TarInfo('pdfium-root/unsafe')
            link.type = tarfile.SYMTYPE
            link.linkname = '../../outside'
            archive.addfile(link)


def create_fixture(root: Path, *, unsafe_link: bool = False):
    config = json.loads(pdfium_sources.DEFAULT_CONFIG.read_text(
        encoding='utf-8'))
    config.update({
        'id': 'pdfium-test-deps',
        'parent_source_id': 'pdfium-test',
        'parent_commit': '1' * 40,
        'parent_tree': '2' * 40,
        'parent_source_filename': 'pdfium-test.tar.gz',
        'root_deps_member': 'pdfium-root/DEPS',
        'root_deps_sha256': pdfium_sources.sha256_bytes(ROOT_DEPS),
        'dependencies': [{
            'origin': 'pdfium/DEPS',
            'path': 'kept',
            'type': 'git',
            'repository': 'https://example.invalid/repo.git',
            'commit': 'a' * 40,
            'tree': 'b' * 40,
        }],
        'selected_hooks': [],
        'material_counts': {'git': 1, 'cipd': 0, 'gcs': 0, 'total': 1},
        'git_archive_inventory': {
            'filename': 'git-inventory.json',
            'sha256': '0' * 64,
            'size': 1,
            'archive_count': 1,
        },
    })
    recursive = root / 'recursive'
    recursive.mkdir()
    for entry in config['recursive_deps']:
        (recursive / entry['evidence_filename']).write_bytes(EMPTY_DEPS)
        entry['deps_sha256'] = pdfium_sources.sha256_bytes(EMPTY_DEPS)
        entry['selected_material_count'] = 0

    archive = root / config['parent_source_filename']
    write_archive(
        archive, config['root_deps_member'], ROOT_DEPS,
        unsafe_link=unsafe_link)
    config['parent_source_size'] = archive.stat().st_size
    config['parent_source_sha256'] = pdfium_sources.sha256_file(archive)
    config_path = root / 'config.json'
    config_path.write_text(json.dumps(config), encoding='utf-8')
    return config_path, archive, recursive


class ParserTests(unittest.TestCase):
    def test_data_only_parser_rejects_arbitrary_code(self):
        with self.assertRaisesRegex(
                pdfium_sources.PdfiumDepsError,
                'Unsupported DEPS expression'):
            pdfium_sources.parse_deps(
                "deps = __import__('os').system('echo unsafe')")

    def test_minimal_profile_resolves_expression_valued_variables(self):
        scope = pdfium_sources.parse_deps(
            ROOT_DEPS.decode('utf-8'),
            custom_vars={'checkout_configuration': 'minimal'})
        dependencies, _variables = pdfium_sources.selected_dependencies(
            scope, origin='pdfium/DEPS', profile={
                'custom_vars': {'checkout_configuration': 'minimal'}})
        self.assertEqual([item['path'] for item in dependencies], ['kept'])

    def test_non_boolean_condition_fails_closed(self):
        with self.assertRaisesRegex(
                pdfium_sources.PdfiumDepsError,
                'did not resolve to bool'):
            pdfium_sources.evaluate_condition('host_os', {'host_os': 'win'})


class RepositoryConfigTests(unittest.TestCase):
    def test_manifest_pins_selected_windows_materials_but_is_incomplete(self):
        config = pdfium_sources.load_config(pdfium_sources.DEFAULT_CONFIG)
        counts = {
            kind: sum(item['type'] == kind for item in config['dependencies'])
            for kind in ('git', 'cipd', 'gcs')
        }
        self.assertEqual(counts, {'git': 29, 'cipd': 7, 'gcs': 3})
        self.assertTrue(all(
            pdfium_sources.HEX40.fullmatch(item['tree'])
            for item in config['dependencies'] if item['type'] == 'git'))
        self.assertEqual(config['material_counts']['total'], 39)
        self.assertEqual(config['observed_auxiliary_material_count'], 3)
        self.assertEqual(config['git_archive_inventory']['archive_count'], 29)
        self.assertTrue(all(
            pdfium_sources.HEX64.fullmatch(item['sha256'])
            and item['size'] > 0
            and item['archive_filename']
            for item in config['dependencies']
            if item['type'] in ('cipd', 'gcs')))
        self.assertTrue(all(
            pdfium_sources.HEX64.fullmatch(item['sha256'])
            and item['size'] > 0
            and item['archive_filename']
            for item in config['observed_auxiliary_materials']))
        self.assertEqual(len(config['selected_hooks']), 6)
        self.assertFalse(config['complete'])
        self.assertEqual(
            config['bootstrap_depot_tools']['revision'], 'UNPINNED_HEAD')
        self.assertTrue(all(
            blocker['resolved'] is False
            for blocker in config['release_blockers']))

    def test_main_repository_manifest_keeps_pdfium_fail_closed(self):
        config = pdfium_sources.load_config(pdfium_sources.DEFAULT_CONFIG)
        pdfium_sources.verify_main_fail_closed(
            config, pdfium_sources.DEFAULT_MAIN_MANIFEST)

    def test_recursive_pins_cover_each_root_recursedeps_entry(self):
        config = pdfium_sources.load_config(pdfium_sources.DEFAULT_CONFIG)
        self.assertEqual(
            [entry['path'] for entry in config['recursive_deps']],
            ['build', 'buildtools', 'third_party/instrumented_libs'])
        self.assertEqual(
            [entry['selected_material_count']
             for entry in config['recursive_deps']], [0, 1, 0])

    def test_binary_material_audit_covers_every_archive_but_stays_incomplete(self):
        config = pdfium_sources.load_config(pdfium_sources.DEFAULT_CONFIG)
        audit = pdfium_sources.load_binary_material_audit(
            pdfium_sources.DEFAULT_BINARY_AUDIT, config)
        expected = {
            material_id for material_id, _record
            in pdfium_sources._binary_material_records(config)}
        self.assertEqual(
            {item['id'] for item in audit['materials']}, expected)
        self.assertEqual(audit['material_count'], 13)
        self.assertEqual(audit['candidate_source_archive_count'], 11)
        self.assertFalse(audit['complete'])
        self.assertFalse(audit['source_mapping_complete'])
        self.assertFalse(audit['license_mapping_complete'])
        self.assertTrue(any(
            item['source_mapping']['status'] ==
            'exact_embedded_main_source_archived_cipd_label_unresolved'
            for item in audit['materials']))
        self.assertEqual(sum(
            len(pdfium_sources._verified_candidate_sources(
                item['source_mapping']))
            for item in audit['materials']), 11)

    def test_binary_material_audit_rejects_duplicate_evidence_paths(self):
        config = pdfium_sources.load_config(pdfium_sources.DEFAULT_CONFIG)
        audit = json.loads(pdfium_sources.DEFAULT_BINARY_AUDIT.read_text(
            encoding='utf-8'))
        external_material = next(
            item for item in audit['materials']
            if item.get('external_git_evidence'))
        external_material['external_git_evidence'].append(
            dict(external_material['external_git_evidence'][0]))
        with tempfile.TemporaryDirectory() as temporary:
            audit_path = Path(temporary) / 'audit.json'
            audit_path.write_text(json.dumps(audit), encoding='utf-8')
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'Invalid external Git evidence record'):
                pdfium_sources.load_binary_material_audit(audit_path, config)

    def test_binary_material_audit_rejects_duplicate_license_paths(self):
        config = pdfium_sources.load_config(pdfium_sources.DEFAULT_CONFIG)
        audit = json.loads(pdfium_sources.DEFAULT_BINARY_AUDIT.read_text(
            encoding='utf-8'))
        candidate = next(
            pdfium_sources._verified_candidate_sources(
                item['source_mapping'])[0]
            for item in audit['materials']
            if pdfium_sources._verified_candidate_sources(
                item['source_mapping']))
        candidate['license_materials'].append(
            dict(candidate['license_materials'][0]))
        with tempfile.TemporaryDirectory() as temporary:
            audit_path = Path(temporary) / 'audit.json'
            audit_path.write_text(json.dumps(audit), encoding='utf-8')
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'Invalid candidate-source license material'):
                pdfium_sources.load_binary_material_audit(audit_path, config)


class PreparationTests(unittest.TestCase):
    def test_prepare_and_offline_verify_preserve_fail_closed_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, archive, recursive = create_fixture(root)
            output = root / 'output'
            result = pdfium_sources.prepare(
                config, archive, output, recursive_deps=recursive,
                main_manifest=None, allow_incomplete=True)
            self.assertTrue(result['verification']['root_deps_verified'])
            self.assertTrue(result['verification']['recursive_deps_verified'])
            self.assertEqual(
                result['verification']['selected_root_material_count'], 1)
            self.assertEqual(
                result['verification']['selected_recursive_material_count'], 0)
            pdfium_sources.verify_output(
                config, output, main_manifest=None, allow_incomplete=True)
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError, 'explicitly incomplete'):
                pdfium_sources.verify_output(
                    config, output, main_manifest=None,
                    allow_incomplete=False)

    def test_prepare_default_fails_even_after_validating_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, archive, _recursive = create_fixture(root)
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'Incomplete PDFium corresponding-source set'):
                pdfium_sources.prepare(
                    config, archive, root / 'output',
                    main_manifest=None)

    def test_archive_link_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, archive, _recursive = create_fixture(
                root, unsafe_link=True)
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'Unsupported PDFium archive member'):
                pdfium_sources.prepare(
                    config, archive, root / 'output',
                    main_manifest=None, allow_incomplete=True)

    def test_changed_root_dependency_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, archive, _recursive = create_fixture(root)
            config = json.loads(config_path.read_text(encoding='utf-8'))
            config['dependencies'][0]['commit'] = 'b' * 40
            config_path.write_text(json.dumps(config), encoding='utf-8')
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'root dependencies do not match'):
                pdfium_sources.prepare(
                    config_path, archive, root / 'output',
                    main_manifest=None, allow_incomplete=True)

    def test_main_manifest_cannot_resolve_incomplete_pdfium_graph(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, _archive, _recursive = create_fixture(root)
            config = pdfium_sources.load_config(config_path)
            main = root / 'main.json'
            main.write_text(json.dumps({
                'git_sources': [{
                    'id': config['parent_source_id'],
                    'filename': config['parent_source_filename'],
                    'sha256': config['parent_source_sha256'],
                    'commit': config['parent_commit'],
                    'tree': config['parent_tree'],
                }],
                'release_blockers': [{
                    'id': 'pdfium-deps-source-bundle-incomplete',
                    'resolved': True,
                }],
            }), encoding='utf-8')
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'must keep.*unresolved'):
                pdfium_sources.verify_main_fail_closed(config, main)


class MaterialArchiveTests(unittest.TestCase):
    def test_git_archive_inventory_is_verified_offline_and_exact(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, _archive, _recursive = create_fixture(root)
            config = json.loads(config_path.read_text(encoding='utf-8'))
            inventory_root = root / 'git-materials'
            inventory_root.mkdir()
            item = config['dependencies'][0]
            filename, prefix = pdfium_sources._git_archive_names(item)
            archive = inventory_root / filename
            archive.write_bytes(b'canonical git archive fixture')
            inventory = {
                'schema_version': 1,
                'parent_source_id': config['parent_source_id'],
                'archive_count': 1,
                'archives': [{
                    'path': item['path'],
                    'repository': item['repository'],
                    'commit': item['commit'],
                    'tree': item['tree'],
                    'archive_filename': filename,
                    'archive_prefix': prefix,
                    'archive_sha256': pdfium_sources.sha256_file(archive),
                    'archive_size': archive.stat().st_size,
                }],
            }
            inventory_path = inventory_root / 'git-inventory.json'
            inventory_path.write_text(
                json.dumps(inventory, indent=2, sort_keys=True) + '\n',
                encoding='utf-8')
            config['git_archive_inventory'].update({
                'sha256': pdfium_sources.sha256_file(inventory_path),
                'size': inventory_path.stat().st_size,
            })
            pdfium_sources.verify_git_archive_inventory(
                config, inventory_root)
            (inventory_root / 'unexpected.txt').write_text(
                'extra', encoding='utf-8')
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError, 'inventory is not exact'):
                pdfium_sources.verify_git_archive_inventory(
                    config, inventory_root)

    def test_binary_material_archives_are_hash_and_size_bound(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            records = [
                ('cipd', 'tool.cipd', b'cipd fixture'),
                ('gcs', 'tool.tar.xz', b'gcs fixture'),
            ]
            dependencies = []
            for kind, filename, data in records:
                path = root / filename
                path.write_bytes(data)
                common = {
                    'origin': 'fixture/DEPS',
                    'path': filename,
                    'type': kind,
                    'archive_filename': filename,
                    'sha256': pdfium_sources.sha256_file(path),
                    'size': path.stat().st_size,
                }
                if kind == 'cipd':
                    common.update(package='fixture/tool', version='version:1')
                else:
                    common.update(bucket='fixture', object_name='tool')
                dependencies.append(common)
            auxiliary_path = root / 'aux-material.bin'
            auxiliary_path.write_bytes(b'auxiliary fixture')
            config = {
                'dependencies': dependencies,
                'observed_auxiliary_materials': [{
                    'id': 'aux',
                    'archive_filename': auxiliary_path.name,
                    'sha256': pdfium_sources.sha256_file(auxiliary_path),
                    'size': auxiliary_path.stat().st_size,
                }],
            }
            result = pdfium_sources.verify_binary_material_archives(
                config, root)
            self.assertEqual(result['archive_count'], 3)
            self.assertFalse(result['corresponding_source_complete'])
            auxiliary_path.write_bytes(b'changed')
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'binary material does not match'):
                pdfium_sources.verify_binary_material_archives(config, root)

    def test_embedded_license_and_go_build_info_are_verified(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            license_bytes = b'reviewed license\n'
            module = (
                pdfium_sources.GO_MODULE_INFO_START
                + b'path\texample.invalid/tool\n'
                + b'mod\texample.invalid/module\t(devel)\t\n'
                + pdfium_sources.GO_MODULE_INFO_END)

            def uvarint(value):
                encoded = bytearray()
                while value >= 0x80:
                    encoded.append((value & 0x7f) | 0x80)
                    value >>= 7
                encoded.append(value)
                return bytes(encoded)

            runtime = b'go1.25.1'
            go_binary = (
                pdfium_sources.GO_BUILD_INFO_MAGIC + bytes((8, 2))
                + bytes(16) + uvarint(len(runtime)) + runtime
                + uvarint(len(module)) + module)
            archive = root / 'tool.cipd'
            with zipfile.ZipFile(archive, 'w') as package:
                package.writestr('LICENSE', license_bytes)
                package.writestr('tool.exe', go_binary)
            config = {
                'dependencies': [{
                    'origin': 'fixture/DEPS',
                    'path': 'tool',
                    'type': 'cipd',
                    'package': 'fixture/tool',
                    'version': 'version:1',
                    'archive_filename': archive.name,
                    'sha256': pdfium_sources.sha256_file(archive),
                    'size': archive.stat().st_size,
                }],
                'observed_auxiliary_materials': [],
            }
            audit = {'materials': [{
                'id': 'cipd:tool',
                'archive_filename': archive.name,
                'format': 'zip',
                'embedded_evidence': [{
                    'path': 'LICENSE',
                    'purpose': 'principal_license',
                    'sha256': pdfium_sources.sha256_bytes(license_bytes),
                    'size': len(license_bytes),
                }],
                'go_build_info': {
                    'member': 'tool.exe',
                    'runtime_version': runtime.decode(),
                    'path': 'example.invalid/tool',
                    'main_module': 'example.invalid/module',
                    'main_version': '(devel)',
                },
            }]}
            result = pdfium_sources.verify_binary_material_archives(
                config, root, audit=audit)
            self.assertEqual(result['embedded_evidence_count'], 1)
            self.assertEqual(result['go_build_info_count'], 1)
            audit['materials'][0]['embedded_evidence'][0]['sha256'] = '0' * 64
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'embedded evidence changed'):
                pdfium_sources.verify_binary_material_archives(
                    config, root, audit=audit)

    def test_external_git_license_evidence_is_verified(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            license_bytes = b'font license mapping\n'
            archive = root / 'fonts.tar.gz'
            write_archive(archive, 'fonts-revision/LICENSE', license_bytes)
            inventory = {'archives': [{
                'path': 'third_party/test_fonts',
                'archive_filename': archive.name,
                'archive_prefix': 'fonts-revision/',
            }]}
            evidence = {
                'git_dependency_path': 'third_party/test_fonts',
                'path': 'LICENSE',
                'purpose': 'font_license_mapping',
                'sha256': pdfium_sources.sha256_bytes(license_bytes),
                'size': len(license_bytes),
            }
            audit = {'materials': [{
                'external_git_evidence': [evidence],
            }]}
            self.assertEqual(
                pdfium_sources.verify_external_git_evidence(
                    audit, root, inventory), 1)
            evidence['size'] += 1
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'external Git evidence is missing'):
                pdfium_sources.verify_external_git_evidence(
                    audit, root, inventory)

    def test_candidate_source_archive_and_license_are_verified(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            license_bytes = b'candidate source license\n'
            archive = root / 'candidate.tar.gz'
            write_archive(
                archive, 'candidate-revision/LICENSE', license_bytes)
            candidate = {
                'archive_filename': archive.name,
                'archive_prefix': 'candidate-revision/',
                'archive_sha256': pdfium_sources.sha256_file(archive),
                'archive_size': archive.stat().st_size,
                'license_materials': [{
                    'path': 'LICENSE',
                    'sha256': pdfium_sources.sha256_bytes(license_bytes),
                    'size': len(license_bytes),
                }],
            }
            audit = {'materials': [{
                'source_mapping': {
                    'verified_candidate_source': candidate,
                },
            }]}
            result = pdfium_sources.verify_candidate_source_archives(
                audit, root)
            self.assertEqual(result['archive_count'], 1)
            self.assertEqual(result['license_material_count'], 1)
            self.assertFalse(result['bound_to_binary'])
            candidate['archive_sha256'] = '0' * 64
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError,
                    'candidate source does not match'):
                pdfium_sources.verify_candidate_source_archives(audit, root)


class MaterialBundleTests(unittest.TestCase):
    def test_prepare_cli_accepts_each_material_directory_once(self):
        args = pdfium_bundle.parse_args([
            'prepare',
            '--main-source-bundle', 'main',
            '--recursive-deps', 'recursive',
            '--git-archives', 'git',
            '--binary-materials', 'binary',
        ])
        self.assertEqual(args.command, 'prepare')
        self.assertEqual(args.git_archives, Path('git'))
        self.assertEqual(args.binary_materials, Path('binary'))

    def _fixture(self, root: Path):
        config_path, archive, recursive = create_fixture(root)
        config = json.loads(config_path.read_text(encoding='utf-8'))

        git_root = root / 'git-materials'
        git_root.mkdir()
        git_item = config['dependencies'][0]
        filename, prefix = pdfium_sources._git_archive_names(git_item)
        git_archive = git_root / filename
        git_archive.write_bytes(b'canonical Git source fixture')
        inventory = {
            'schema_version': 1,
            'parent_source_id': config['parent_source_id'],
            'archive_count': 1,
            'archives': [{
                'path': git_item['path'],
                'repository': git_item['repository'],
                'commit': git_item['commit'],
                'tree': git_item['tree'],
                'archive_filename': filename,
                'archive_prefix': prefix,
                'archive_sha256': pdfium_sources.sha256_file(git_archive),
                'archive_size': git_archive.stat().st_size,
            }],
        }
        inventory_path = git_root / 'git-inventory.json'
        inventory_path.write_text(
            json.dumps(inventory, indent=2, sort_keys=True) + '\n',
            encoding='utf-8')
        config['git_archive_inventory'].update({
            'sha256': pdfium_sources.sha256_file(inventory_path),
            'size': inventory_path.stat().st_size,
        })

        binary_root = root / 'binary-materials'
        binary_root.mkdir()
        auxiliary = binary_root / 'bootstrap.bin'
        auxiliary.write_bytes(b'exact bootstrap material')
        config['observed_auxiliary_materials'] = [{
            'id': 'bootstrap-fixture',
            'archive_filename': auxiliary.name,
            'sha256': pdfium_sources.sha256_file(auxiliary),
            'size': auxiliary.stat().st_size,
        }]
        config['observed_auxiliary_material_count'] = 1
        config_path.write_text(json.dumps(config), encoding='utf-8')
        binary_audit = root / 'binary-audit.json'
        binary_audit.write_text(json.dumps({
            'schema_version': 1,
            'id': 'pdfium-test-binary-material-audit',
            'pdfium_source_id': config['parent_source_id'],
            'material_count': 1,
            'candidate_source_archive_count': 0,
            'complete': False,
            'source_mapping_complete': False,
            'license_mapping_complete': False,
            'materials': [{
                'id': 'auxiliary:bootstrap-fixture',
                'archive_filename': auxiliary.name,
                'sha256': pdfium_sources.sha256_file(auxiliary),
                'size': auxiliary.stat().st_size,
                'format': 'pe',
                'embedded_evidence': [],
                'source_mapping': {
                    'status': 'unmapped',
                    'remaining_gap': 'Fixture source is intentionally absent.',
                },
                'license_mapping': {
                    'status': 'unmapped',
                    'remaining_gap': 'Fixture license is intentionally absent.',
                },
            }],
        }), encoding='utf-8')

        main = root / 'main-sources'
        (main / 'archives').mkdir(parents=True)
        shutil_archive = main / 'archives' / archive.name
        shutil_archive.write_bytes(archive.read_bytes())
        (main / 'manifest.json').write_text(json.dumps({
            'git_sources': [{
                'id': config['parent_source_id'],
                'filename': config['parent_source_filename'],
                'sha256': config['parent_source_sha256'],
                'commit': config['parent_commit'],
                'tree': config['parent_tree'],
            }],
            'supplemental_source_sets': [{
                'id': config['id'],
                'parent_source_id': config['parent_source_id'],
                'manifest': pdfium_bundle.CONFIG_NAME,
                'binary_material_audit': pdfium_bundle.BINARY_AUDIT_NAME,
                'attachment': pdfium_bundle.ATTACHMENT_DIR,
                'git_archive_count': 1,
                'binary_material_archive_count': 1,
                'deps_evidence_count': 4,
            }],
            'release_blockers': [{
                'id': 'pdfium-deps-source-bundle-incomplete',
                'resolved': False,
            }, {
                'id': pdfium_bundle.ATTACHMENT_BLOCKER_ID,
                'resolved': False,
                'description': 'Attach exact PDFium material fixtures.',
            }],
        }), encoding='utf-8')
        return (
            config_path, binary_audit, recursive, git_root, binary_root, main)

    def test_prepare_and_verify_attachment_preserves_all_exact_materials(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, binary_audit, recursive, git_root, binary_root, main = (
                self._fixture(root))
            result = pdfium_bundle.prepare_attachment(
                config, main, recursive, git_root, binary_root,
                binary_audit=binary_audit)
            self.assertEqual(result['git_archive_count'], 1)
            self.assertEqual(result['binary_material_archive_count'], 1)
            self.assertFalse(result['corresponding_source_complete'])
            generated = json.loads(
                (main / 'manifest.json').read_text(encoding='utf-8'))
            attachment_blocker = next(
                item for item in generated['release_blockers']
                if item['id'] == pdfium_bundle.ATTACHMENT_BLOCKER_ID)
            self.assertTrue(attachment_blocker['resolved'])
            pdfium_bundle.verify_attachment(
                config, main, binary_audit=binary_audit)
            self.assertEqual(
                (main / pdfium_bundle.CONFIG_NAME).read_bytes(),
                config.read_bytes())

    def _prepare_unresolved_attachment(self, root: Path):
        config, binary_audit, recursive, git_root, binary_root, main = (
            self._fixture(root))
        pdfium_bundle.prepare_attachment(
            config, main, recursive, git_root, binary_root,
            binary_audit=binary_audit)
        return config, binary_audit, main

    def _prepare_resolved_attachment(self, root: Path):
        config, binary_audit, main = self._prepare_unresolved_attachment(root)
        manifest = main / 'manifest.json'
        generated = json.loads(manifest.read_text(encoding='utf-8'))
        blockers = generated['release_blockers']
        deps = next(item for item in blockers
                    if item['id'] == 'pdfium-deps-source-bundle-incomplete')
        deps['resolved'] = True
        blockers.append({
            'id': 'pdfium-rebuilt-binary-not-integrated',
            'resolved': True,
            'description': 'Verified the packaged PDFium rebuild.',
        })
        manifest.write_text(json.dumps(generated), encoding='utf-8')
        return config, binary_audit, main

    def test_attachment_accepts_jointly_resolved_pdfium_blockers(self):
        with tempfile.TemporaryDirectory() as temporary:
            config, binary_audit, main = self._prepare_resolved_attachment(
                Path(temporary))
            pdfium_bundle.verify_attachment(
                config, main, binary_audit=binary_audit)
            with self.assertRaisesRegex(
                    pdfium_sources.PdfiumDepsError, 'must keep.*unresolved'):
                pdfium_sources.verify_main_fail_closed(
                    pdfium_sources.load_config(config), main / 'manifest.json')

    def test_attachment_rejects_invalid_pdfium_blockers(self):
        with tempfile.TemporaryDirectory() as temporary:
            config, binary_audit, main = self._prepare_resolved_attachment(
                Path(temporary))
            manifest = main / 'manifest.json'
            original = manifest.read_text(encoding='utf-8')
            deps_id = 'pdfium-deps-source-bundle-incomplete'
            rebuild_id = 'pdfium-rebuilt-binary-not-integrated'
            for blocker_id, states in (
                    (rebuild_id, [False]), (rebuild_id, []),
                    (rebuild_id, [True, True]), (rebuild_id, [1]),
                    (deps_id, []), (deps_id, [False, True]), (deps_id, [0])):
                with self.subTest(blocker_id=blocker_id, states=states):
                    generated = json.loads(original)
                    blockers = generated['release_blockers']
                    entry = next(item for item in blockers
                                 if item['id'] == blocker_id)
                    blockers.remove(entry)
                    blockers.extend(dict(entry, resolved=state)
                                    for state in states)
                    manifest.write_text(
                        json.dumps(generated), encoding='utf-8')
                    with self.assertRaises(pdfium_bundle.PdfiumBundleError):
                        pdfium_bundle.verify_attachment(
                            config, main, binary_audit=binary_audit)

    def test_attachment_rejects_invalid_rebuild_with_unresolved_deps(self):
        with tempfile.TemporaryDirectory() as temporary:
            config, binary_audit, main = self._prepare_unresolved_attachment(
                Path(temporary))
            manifest = main / 'manifest.json'
            original = manifest.read_text(encoding='utf-8')
            for states in ([True], [True, True], [1], [False, False], [0]):
                with self.subTest(states=states):
                    generated = json.loads(original)
                    generated['release_blockers'].extend({
                        'id': pdfium_bundle.REBUILD_BLOCKER_ID,
                        'resolved': state,
                    } for state in states)
                    manifest.write_text(
                        json.dumps(generated), encoding='utf-8')
                    with self.assertRaises(pdfium_bundle.PdfiumBundleError):
                        pdfium_bundle.verify_attachment(
                            config, main, binary_audit=binary_audit)

    def test_attachment_accepts_jointly_unresolved_pdfium_blockers(self):
        with tempfile.TemporaryDirectory() as temporary:
            config, binary_audit, main = self._prepare_unresolved_attachment(
                Path(temporary))
            manifest = main / 'manifest.json'
            generated = json.loads(manifest.read_text(encoding='utf-8'))
            generated['release_blockers'].append({
                'id': pdfium_bundle.REBUILD_BLOCKER_ID,
                'resolved': False,
            })
            manifest.write_text(json.dumps(generated), encoding='utf-8')
            pdfium_bundle.verify_attachment(
                config, main, binary_audit=binary_audit)

    def test_resolved_attachment_still_requires_the_parent_pin(self):
        with tempfile.TemporaryDirectory() as temporary:
            config, binary_audit, main = self._prepare_resolved_attachment(
                Path(temporary))
            manifest = main / 'manifest.json'
            generated = json.loads(manifest.read_text(encoding='utf-8'))
            generated['git_sources'][0]['commit'] = 'f' * 40
            manifest.write_text(json.dumps(generated), encoding='utf-8')
            with self.assertRaisesRegex(
                    pdfium_bundle.PdfiumBundleError, 'does not pin'):
                pdfium_bundle.verify_attachment(
                    config, main, binary_audit=binary_audit)

    def test_attachment_rejects_changed_or_unexpected_materials(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, binary_audit, recursive, git_root, binary_root, main = (
                self._fixture(root))
            pdfium_bundle.prepare_attachment(
                config, main, recursive, git_root, binary_root,
                binary_audit=binary_audit)
            attachment = main / pdfium_bundle.ATTACHMENT_DIR
            (attachment / 'unexpected.txt').write_text(
                'unexpected', encoding='utf-8')
            with self.assertRaisesRegex(
                    pdfium_bundle.PdfiumBundleError,
                    'inventory is not exact'):
                pdfium_bundle.verify_attachment(
                    config, main, binary_audit=binary_audit)


class PinnedBuildWrapperTests(unittest.TestCase):
    def test_reconstruction_candidate_requires_explicit_acceptance(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, _archive, _recursive = create_fixture(root)
            with self.assertRaisesRegex(
                    pinned_build.PinnedBuildError,
                    'only a reconstruction candidate'):
                pinned_build.run_build(
                    root, config, [],
                    accept_reconstructed_bootstrap=False,
                    prepare_only=True)

    def test_update_flag_is_rejected_before_checkout(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, _archive, _recursive = create_fixture(root)
            with self.assertRaisesRegex(
                    pinned_build.PinnedBuildError, 'would mutate'):
                pinned_build.run_build(
                    root, config, ['--update'],
                    accept_reconstructed_bootstrap=True,
                    prepare_only=True)

    def test_recipe_hash_verification_rejects_changed_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, _archive, _recursive = create_fixture(root)
            config = pdfium_sources.load_config(config_path)
            config['build_recipe_files'] = {
                'setupsrc/build_toolchained.py': '0' * 64,
            }
            (root / 'setupsrc').mkdir()
            (root / 'setupsrc' / 'build_toolchained.py').write_text(
                'changed\n', encoding='utf-8')
            with self.assertRaisesRegex(
                    pinned_build.PinnedBuildError,
                    'does not match 5.15.2'):
                pinned_build.verify_build_recipe(root, config)


if __name__ == '__main__':
    unittest.main()
