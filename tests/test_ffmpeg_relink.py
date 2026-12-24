# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import io
import json
import os
import struct
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock
from pathlib import Path

from tools import ffmpeg_relink


def fake_pe(path: Path, exports: tuple[str, ...], machine: int = 0x8664):
    data = bytearray(512)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<H', data, 0x84, machine)
    data.extend(b'\0'.join(item.encode('ascii') for item in exports))
    path.write_bytes(data)


def toolchain_report(
        profile: dict,
        container_image_id: str = 'sha256:' + '2' * 64,
        inventory: str | None = None) -> tuple[str, dict]:
    environment = profile['build_environment']
    if inventory is None:
        inventory_path = (
            ffmpeg_relink.PROJECT_ROOT / environment['package_inventory_file'])
        inventory = inventory_path.read_text(encoding='utf-8')
    lines = [
        ffmpeg_relink.TOOLCHAIN_REPORT_HEADER,
        f'platform={environment["platform"]}',
        f'dpkg_architecture={environment["dpkg_architecture"]}',
        f'kernel_machine={environment["kernel_machine"]}',
        f'base_image_reference={environment["base_image"]["reference"]}',
        f'container_image_id={container_image_id}',
        f'network_mode={environment["network_policy"]["toolchain_report"]}',
        f'inventory_scope={environment["inventory_scope"]}',
    ]
    lines.extend(
        f'tool:{name}={version}'
        for name, version in environment['reviewed_tools'].items())
    lines.extend(inventory.splitlines())
    text = '\n'.join(lines) + '\n'
    return text, ffmpeg_relink.verify_toolchain_report(text, profile)


class ProfileTests(unittest.TestCase):
    def test_docker_build_runs_the_upstream_recipe_from_app(self):
        script = (ffmpeg_relink.PROJECT_ROOT / 'tools'
                  / 'build_ffmpeg_relink.sh').read_text(encoding='utf-8')
        self.assertIn('--workdir /app', script)
        self.assertIn('--platform "$build_platform"', script)
        self.assertIn('verify-toolchain', script)
        self.assertEqual(script.count('  "$image_id" \\'), 3)
        self.assertIn('collect_ffmpeg_toolchain_archive.sh', script)
        self.assertEqual(script.count('--network none'), 2)
        compile_block = script.split(
            'collect_ffmpeg_toolchain_archive.sh', 1)[1].split(
                'python3 "$project_root/tools/ffmpeg_relink.py" '
                'record-build', 1)[0]
        self.assertIn('--network none', compile_block)

    def test_repository_profile_matches_trusted_source_manifest(self):
        profile = ffmpeg_relink.load_profile()
        ffmpeg_relink.verify_profile_against_manifest(
            profile, ffmpeg_relink.DEFAULT_SOURCE_MANIFEST)
        self.assertEqual(
            profile['target']['distributed_binary_sha256'],
            '7aabff029d1fa47cf56ede4dbbe05dc62da3208f07cd16471d4c966a33f9aa31')
        environment = profile['build_environment']
        self.assertRegex(
            environment['base_image']['reference'],
            r'^docker\.io/library/ubuntu:24\.04@sha256:[0-9a-f]{64}$')
        self.assertTrue(
            environment['package_archive_policy'][
                'offline_verification_required'])
        self.assertEqual(
            environment['package_archive_policy'][
                'expected_source_package_count'], 190)
        self.assertEqual(
            environment['apt_snapshot']['id'], '20261114T180000Z')
        bundle = environment['apt_snapshot']['ca_bundle']
        self.assertEqual(bundle['deb_size'], 159378)
        self.assertEqual(
            bundle['deb_sha256'],
            '641de77d8f142cfd62a1a6f964ba67b20754d3337c480efb529d086075a06c9a')
        self.assertEqual(
            bundle['path'], 'release/ubuntu-snapshot-ca-certificates.crt')
        self.assertEqual(bundle['size'], 219342)
        self.assertEqual(
            bundle['sha256'],
            '6d84ab71cb726c0641b0af84303c316e3fa50db941dc8507d09045eb2fa5d238')
        docker_replacement = profile['recipe']['replacements'][0]['new']
        self.assertIn(environment['apt_snapshot']['uri'], docker_replacement)
        self.assertIn('APT::Update::Error-Mode', docker_replacement)
        self.assertNotIn('archive.ubuntu.com', docker_replacement)
        self.assertNotIn('security.ubuntu.com', docker_replacement)
        inventory_path = (
            ffmpeg_relink.PROJECT_ROOT / environment['package_inventory_file'])
        inventory = inventory_path.read_bytes()
        self.assertEqual(
            len(inventory.decode('utf-8').splitlines()),
            environment['package_inventory_count'] * 2)
        self.assertEqual(
            hashlib.sha256(inventory).hexdigest(),
            environment['package_inventory_sha256'])

    def test_toolchain_report_rejects_unreviewed_versions(self):
        profile = ffmpeg_relink.load_profile()
        report, summary = toolchain_report(profile)
        self.assertEqual(
            summary['reviewed_package_count'],
            len(profile['build_environment']['reviewed_packages']))
        self.assertEqual(
            summary['installed_package_count'],
            profile['build_environment']['package_inventory_count'])
        changed = report.replace(
            'tool:cmake=3.28.3', 'tool:cmake=unexpected')
        with self.assertRaisesRegex(
                ffmpeg_relink.RelinkError, 'does not match reviewed'):
            ffmpeg_relink.verify_toolchain_report(changed, profile)

        missing_package = report.replace(
            'package:adduser=3.137ubuntu1\n', '')
        with self.assertRaisesRegex(
                ffmpeg_relink.RelinkError, 'complete package inventory'):
            ffmpeg_relink.verify_toolchain_report(missing_package, profile)

    def test_profile_load_binds_exact_inventory_and_ca_bundle_bytes(self):
        source_profile = json.loads(
            ffmpeg_relink.DEFAULT_PROFILE.read_text(encoding='utf-8'))
        environment = source_profile['build_environment']
        bundle_file = environment['apt_snapshot']['ca_bundle']['path']
        bundle = (ffmpeg_relink.PROJECT_ROOT / bundle_file).read_bytes()
        inventory_file = environment['package_inventory_file']
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            profile_path = repository / 'release' / 'profile.json'
            inventory_path = repository / inventory_file
            bundle_path = repository / bundle_file
            profile_path.parent.mkdir(parents=True)
            inventory_path.write_bytes(
                (ffmpeg_relink.PROJECT_ROOT / inventory_file).read_bytes())
            profile_path.write_text(
                json.dumps(source_profile), encoding='utf-8')
            with mock.patch.object(
                    ffmpeg_relink, 'PROJECT_ROOT', repository):
                with self.assertRaisesRegex(
                        ffmpeg_relink.RelinkError,
                        'CA bundle is missing or unsafe'):
                    ffmpeg_relink.load_profile(profile_path)
                for changed in (bundle[:-1], b'!' + bundle[1:]):
                    bundle_path.write_bytes(changed)
                    with self.assertRaisesRegex(
                            ffmpeg_relink.RelinkError,
                            'CA bundle size or SHA-256'):
                        ffmpeg_relink.load_profile(profile_path)
                bundle_path.write_bytes(bundle)
                ffmpeg_relink.load_profile(profile_path)
                original_link_check = (
                    ffmpeg_relink._is_link_or_reparse_point)

                def simulated_parent_reparse(path):
                    return (Path(path) == inventory_path.parent
                            or original_link_check(Path(path)))

                with (mock.patch.object(
                        ffmpeg_relink, '_is_link_or_reparse_point',
                        side_effect=simulated_parent_reparse),
                      self.assertRaisesRegex(
                          ffmpeg_relink.RelinkError,
                          'inventory is missing or unsafe')):
                    ffmpeg_relink.load_profile(profile_path)
                inventory_path.write_bytes(
                    inventory_path.read_bytes() + b'package:tampered=1\n')
                with self.assertRaisesRegex(
                        ffmpeg_relink.RelinkError,
                        'inventory count, order, or SHA-256'):
                    ffmpeg_relink.load_profile(profile_path)
                inventory_path.unlink()
                with self.assertRaisesRegex(
                        ffmpeg_relink.RelinkError,
                        'inventory is missing or unsafe'):
                    ffmpeg_relink.load_profile(profile_path)

    def test_profile_rejects_invalid_ca_bundle_pins(self):
        profile = ffmpeg_relink.load_profile()
        snapshot = profile['build_environment']['apt_snapshot']
        bundle = snapshot.pop('ca_bundle')
        with tempfile.TemporaryDirectory() as temporary:
            profile_path = Path(temporary) / 'profile.json'
            profile_path.write_text(json.dumps(profile), encoding='utf-8')
            with self.assertRaisesRegex(ffmpeg_relink.RelinkError, 'CA bundle'):
                ffmpeg_relink.load_profile(profile_path)
            for key, value in (
                    ('package', 'other'), ('version', '20240204'),
                    ('deb_filename', 'other.deb'), ('deb_sha256', 'g' * 64),
                    ('sha256', 'a' * 63), ('deb_size', True),
                    ('deb_size', 0), ('size', -1), ('size', 219342.0),
                    ('path', '/release/bundle.crt'),
                    ('path', 'other/bundle.crt'),
                    ('path', 'release/../bundle.crt'),
                    ('path', 'release/C:/bundle.crt'),
                    ('path', r'release/..\bundle.crt')):
                with self.subTest(key=key, value=value):
                    snapshot['ca_bundle'] = {**bundle, key: value}
                    profile_path.write_text(
                        json.dumps(profile), encoding='utf-8')
                    with self.assertRaisesRegex(
                            ffmpeg_relink.RelinkError, 'CA bundle (pin|path)'):
                        ffmpeg_relink.load_profile(profile_path)

    def test_profile_source_hash_mismatch_is_rejected(self):
        profile = ffmpeg_relink.load_profile()
        with tempfile.TemporaryDirectory() as temporary:
            manifest_path = Path(temporary) / 'manifest.json'
            manifest = json.loads(
                ffmpeg_relink.DEFAULT_SOURCE_MANIFEST.read_text(encoding='utf-8'))
            source_id = profile['sources'][0]['id']
            next(item for item in manifest['sources']
                 if item['id'] == source_id)['sha256'] = '0' * 64
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.verify_profile_against_manifest(
                    profile, manifest_path)

    def test_source_selection_ignores_unrelated_manifest_additions(self):
        profile = ffmpeg_relink.load_profile()
        expected = ffmpeg_relink.source_selection_sha256(
            profile, ffmpeg_relink.DEFAULT_SOURCE_MANIFEST)
        with tempfile.TemporaryDirectory() as temporary:
            manifest_path = Path(temporary) / 'manifest.json'
            manifest = json.loads(
                ffmpeg_relink.DEFAULT_SOURCE_MANIFEST.read_text(
                    encoding='utf-8'))
            manifest['sources'].append({
                'id': 'unrelated-source',
                'filename': 'unrelated.tar.gz',
                'sha256': '1' * 64,
                'required_for_release': True,
            })
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
            self.assertEqual(
                ffmpeg_relink.source_selection_sha256(
                    profile, manifest_path),
                expected)

            selected = next(
                item for item in manifest['sources']
                if item['id'] == profile['sources'][0]['id'])
            selected['sha256'] = '2' * 64
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.source_selection_sha256(
                    profile, manifest_path)

    def test_recipe_replacement_requires_exact_reviewed_count(self):
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary)
            script = app / 'build.sh'
            script.write_text('old path\nold path\n', encoding='utf-8')
            recipe = {'replacements': [{
                'path': 'build.sh',
                'old': 'old path',
                'new': 'new path',
                'expected_count': 2,
                'reason': 'Upstream layout changed.',
            }]}
            applied = ffmpeg_relink.apply_recipe_replacements(app, recipe)
            self.assertEqual(script.read_text(encoding='utf-8'),
                             'new path\nnew path\n')
            self.assertEqual(applied[0]['replacement_count'], 2)

            script.write_text('old path\n', encoding='utf-8')
            with self.assertRaisesRegex(
                    ffmpeg_relink.RelinkError, 'count changed'):
                ffmpeg_relink.apply_recipe_replacements(app, recipe)


class ExtractionTests(unittest.TestCase):
    def test_tar_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'unsafe.tar.gz'
            with tarfile.open(archive, 'w:gz') as stream:
                info = tarfile.TarInfo('../escape')
                info.size = 1
                stream.addfile(info, io.BytesIO(b'x'))
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.extract_source_archive(
                    archive, root / 'destination')
            self.assertFalse((root / 'escape').exists())

    def test_single_archive_root_is_stripped_and_mode_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'source.tar.gz'
            with tarfile.open(archive, 'w:gz') as stream:
                top = tarfile.TarInfo('source')
                top.type = tarfile.DIRTYPE
                stream.addfile(top)
                directory = tarfile.TarInfo('source/scripts')
                directory.type = tarfile.DIRTYPE
                stream.addfile(directory)
                info = tarfile.TarInfo('source/scripts/build.sh')
                info.size = 4
                info.mode = 0o755
                stream.addfile(info, io.BytesIO(b'exit'))
            destination = root / 'destination'
            ffmpeg_relink.extract_source_archive(archive, destination)
            result = destination / 'scripts' / 'build.sh'
            self.assertEqual(result.read_bytes(), b'exit')
            if os.name != 'nt':
                self.assertTrue(result.stat().st_mode & 0o100)


class BinaryTests(unittest.TestCase):
    def test_pe_machine_and_exports_are_required(self):
        profile = ffmpeg_relink.load_profile()
        exports = tuple(profile['target']['required_exports'])
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'plugin.dll'
            fake_pe(path, exports)
            result = ffmpeg_relink.inspect_pe_plugin(path, profile)
            self.assertEqual(result['pe_machine'], 0x8664)

            fake_pe(path, exports, machine=0x14C)
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.inspect_pe_plugin(path, profile)

            fake_pe(path, exports[:1])
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.inspect_pe_plugin(path, profile)

    def test_wheel_and_embedded_dll_hashes_are_both_enforced(self):
        profile = ffmpeg_relink.load_profile()
        exports = tuple(profile['target']['required_exports'])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / 'binary.dll'
            fake_pe(binary, exports)
            payload = binary.read_bytes()
            wheel = root / profile['target']['wheel_filename']
            with zipfile.ZipFile(wheel, 'w') as archive:
                archive.writestr(profile['target']['wheel_member'], payload)
            custom = json.loads(json.dumps(profile))
            custom['target']['wheel_sha256'] = hashlib.sha256(
                wheel.read_bytes()).hexdigest()
            custom['target']['distributed_binary_sha256'] = hashlib.sha256(
                payload).hexdigest()
            profile_path = root / 'profile.json'
            profile_path.write_text(json.dumps(custom), encoding='utf-8')
            output = root / 'out.dll'
            ffmpeg_relink.extract_distributed_binary(
                wheel, output, profile_path)
            self.assertEqual(output.read_bytes(), payload)

            output.unlink()
            with zipfile.ZipFile(wheel, 'w') as archive:
                archive.writestr(profile['target']['wheel_member'], payload + b'x')
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.extract_distributed_binary(
                    wheel, output, profile_path)


class EvidenceTests(unittest.TestCase):
    def test_prepare_workspace_bootstraps_snapshot_ca_before_apt(self):
        profile = ffmpeg_relink.load_profile()
        environment = profile['build_environment']
        bundle = environment['apt_snapshot']['ca_bundle']
        recipe = profile['recipe']
        source = next(item for item in profile['sources']
                      if item['id'] == recipe['source_id'])
        profile['sources'] = [source]
        recipe['required_files'] = ['docker/Dockerfile']
        recipe['replacements'] = [
            item for item in recipe['replacements']
            if item['path'] == 'docker/Dockerfile']
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'archives' / source['filename']
            archive.parent.mkdir()
            with tarfile.open(archive, 'w:gz') as stream:
                original = b'FROM ubuntu:24.04\nRUN apt-get update\n'
                info = tarfile.TarInfo(
                    f'upstream/{recipe["subdirectory"]}/docker/Dockerfile')
                info.size = len(original)
                stream.addfile(info, io.BytesIO(original))
            source['sha256'] = ffmpeg_relink.sha256_file(archive)
            manifest = root / 'manifest.json'
            manifest.write_text(json.dumps({
                'schema_version': 1,
                'sources': [{**source, 'required_for_release': True}],
            }), encoding='utf-8')
            profile_path = root / 'profile.json'
            profile_path.write_text(json.dumps(profile), encoding='utf-8')
            workspace = root / 'workspace'
            inputs = ffmpeg_relink.prepare_workspace(
                root, workspace, profile_path=profile_path,
                source_manifest_path=manifest)
            docker = workspace / 'app' / 'docker'
            ca_path = docker / 'ca-certificates.crt'
            self.assertEqual(
                ffmpeg_relink.sha256_file(ca_path), bundle['sha256'])
            self.assertIn({
                'path': 'docker/ca-certificates.crt',
                'sha256': bundle['sha256'],
                'size': bundle['size'],
            }, inputs['recipe_files'])
            dockerfile = (docker / 'Dockerfile').read_text(encoding='utf-8')
            copy = 'COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt'
            self.assertTrue(dockerfile.startswith(
                f'FROM {environment["base_image"]["reference"]}\n{copy}\n'))
            self.assertLess(dockerfile.index(copy), dockerfile.index('apt-get'))
            ffmpeg_relink.verify_prepared_workspace(
                workspace, inputs, profile, profile_path)
            ca_path.write_bytes(b'tampered')
            with self.assertRaisesRegex(
                    ffmpeg_relink.RelinkError, 'ca-certificates.crt'):
                ffmpeg_relink.verify_prepared_workspace(
                    workspace, inputs, profile, profile_path)

    def test_prepared_workspace_recipe_is_rechecked_before_recording(self):
        profile = ffmpeg_relink.load_profile()
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            app = workspace / 'app'
            recipe_files = []
            for index, relative_text in enumerate(
                    profile['recipe']['required_files']):
                path = app.joinpath(*Path(relative_text).parts)
                path.parent.mkdir(parents=True, exist_ok=True)
                payload = f'recipe-{index}'.encode('ascii')
                path.write_bytes(payload)
                recipe_files.append({
                    'path': Path(relative_text).as_posix(),
                    'sha256': hashlib.sha256(payload).hexdigest(),
                    'size': len(payload),
                })
            inputs = {
                'schema_version': 1,
                'status': 'prepared',
                'profile_id': profile['id'],
                'profile_sha256': ffmpeg_relink.sha256_file(
                    ffmpeg_relink.DEFAULT_PROFILE),
                'sources': [
                    {
                        'id': item['id'],
                        'filename': item['filename'],
                        'sha256': item['sha256'],
                        'size': 1,
                    }
                    for item in profile['sources']
                ],
                'recipe_replacements': [
                    {
                        'path': item['path'],
                        'before_sha256': '1' * 64,
                        'after_sha256': '2' * 64,
                        'replacement_count': item['expected_count'],
                        'reason': item['reason'],
                    }
                    for item in profile['recipe']['replacements']
                ],
                'recipe_files': recipe_files,
            }
            ffmpeg_relink.verify_prepared_workspace(
                workspace, inputs, profile, ffmpeg_relink.DEFAULT_PROFILE)

            first = app.joinpath(*Path(recipe_files[0]['path']).parts)
            first.write_bytes(b'tampered')
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.verify_prepared_workspace(
                    workspace, inputs, profile,
                    ffmpeg_relink.DEFAULT_PROFILE)

    def test_finalize_requires_matching_passed_windows_smoke(self):
        profile = ffmpeg_relink.load_profile()
        profile_hash = ffmpeg_relink.sha256_file(
            ffmpeg_relink.DEFAULT_PROFILE)
        expected_distributed = profile['target'][
            'distributed_binary_sha256']
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            build_path = root / 'build.json'
            smoke_path = root / 'smoke.json'
            inputs_path = root / 'inputs.json'
            output = root / 'final.json'
            rebuilt_path = root / 'rebuilt.dll'
            fake_pe(
                rebuilt_path,
                tuple(profile['target']['required_exports']))
            rebuilt_hash = hashlib.sha256(
                rebuilt_path.read_bytes()).hexdigest()
            selection = ffmpeg_relink.source_selection_sha256(
                profile, ffmpeg_relink.DEFAULT_SOURCE_MANIFEST)
            inputs = {
                'schema_version': 1,
                'status': 'prepared',
                'profile_id': profile['id'],
                'profile_sha256': profile_hash,
                'trusted_source_manifest_sha256': ffmpeg_relink.sha256_file(
                    ffmpeg_relink.DEFAULT_SOURCE_MANIFEST),
                'trusted_source_selection_sha256': selection,
                'sources': [{
                    'id': item['id'],
                    'filename': item['filename'],
                    'sha256': item['sha256'],
                    'size': 1,
                } for item in profile['sources']],
                'recipe_replacements': [{
                    'path': item['path'],
                    'before_sha256': '3' * 64,
                    'after_sha256': '4' * 64,
                    'replacement_count': item['expected_count'],
                    'reason': item['reason'],
                } for item in profile['recipe']['replacements']],
                'recipe_files': [{
                    'path': 'build-script.txt',
                    'sha256': '5' * 64,
                    'size': 1,
                }],
            }
            inputs_path.write_text(json.dumps(inputs), encoding='utf-8')
            toolchain_text, toolchain_summary = toolchain_report(profile)
            build = {
                'schema_version': 1,
                'status': 'structurally_verified',
                'profile_id': profile['id'],
                'profile_sha256': profile_hash,
                'trusted_source_manifest_sha256': ffmpeg_relink.sha256_file(
                    ffmpeg_relink.DEFAULT_SOURCE_MANIFEST),
                'trusted_source_selection_sha256': selection,
                'input_evidence_sha256':
                    ffmpeg_relink.sha256_file(inputs_path),
                'container_image_id': 'sha256:' + '2' * 64,
                'network_policy':
                    profile['build_environment']['network_policy'],
                'toolchain_report': {
                    'text': toolchain_text,
                    'sha256': hashlib.sha256(
                        toolchain_text.encode('utf-8')).hexdigest(),
                    'summary': toolchain_summary,
                },
                'toolchain_archive': {
                    'id': 'ffmpeg-ubuntu-toolchain-offline-archive',
                    'status': 'complete-and-offline-verifiable',
                    'manifest_sha256': '6' * 64,
                    'payload_tree_sha256': '7' * 64,
                    'container_image_id': 'sha256:' + '2' * 64,
                    'snapshot_id':
                        profile['build_environment']['apt_snapshot']['id'],
                    'binary_package_count':
                        profile['build_environment'][
                            'package_inventory_count'],
                    'source_package_count':
                        profile['build_environment'][
                            'package_archive_policy'][
                                'expected_source_package_count'],
                },
                'rebuilt_binary': {
                    'sha256': rebuilt_hash,
                    'size': rebuilt_path.stat().st_size,
                    'pe_machine': profile['target']['pe_machine'],
                    'required_exports':
                        list(profile['target']['required_exports']),
                },
                'distributed_binary': {
                    'sha256': expected_distributed,
                    'size': 1,
                    'pe_machine': profile['target']['pe_machine'],
                    'required_exports':
                        list(profile['target']['required_exports']),
                },
            }
            smoke = {
                'schema_version': 1,
                'status': 'failed',
                'profile_id': profile['id'],
                'rebuilt_binary_sha256': rebuilt_hash,
                'distributed_binary_sha256': expected_distributed,
                'test': ffmpeg_relink.SMOKE_TEST_ID,
            }
            build_path.write_text(json.dumps(build), encoding='utf-8')
            smoke_path.write_text(json.dumps(smoke), encoding='utf-8')
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.finalize_evidence(
                    build_path, smoke_path, output,
                    ffmpeg_relink.DEFAULT_PROFILE,
                    input_evidence_path=inputs_path)

            smoke['status'] = 'passed'
            smoke_path.write_text(json.dumps(smoke), encoding='utf-8')
            value = ffmpeg_relink.finalize_evidence(
                build_path, smoke_path, output,
                ffmpeg_relink.DEFAULT_PROFILE,
                input_evidence_path=inputs_path)
            self.assertEqual(
                value['status'], 'reproduced-and-windows-smoke-tested')
            verified = ffmpeg_relink.verify_final_evidence(
                output, build_path, smoke_path, rebuilt_path,
                profile_path=ffmpeg_relink.DEFAULT_PROFILE,
                source_manifest_path=ffmpeg_relink.DEFAULT_SOURCE_MANIFEST,
                input_evidence_path=inputs_path)
            self.assertEqual(verified, value)

            rebuilt_path.write_bytes(rebuilt_path.read_bytes() + b'tampered')
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.verify_final_evidence(
                    output, build_path, smoke_path, rebuilt_path,
                    profile_path=ffmpeg_relink.DEFAULT_PROFILE,
                    source_manifest_path=ffmpeg_relink.DEFAULT_SOURCE_MANIFEST,
                    input_evidence_path=inputs_path)


class AttachmentTests(unittest.TestCase):
    def _fixture(self, root: Path) -> dict[str, Path]:
        archive = root / 'main' / 'archives' / 'test-source.tar.gz'
        archive.parent.mkdir(parents=True)
        archive.write_bytes(b'exact source archive')
        archive_hash = hashlib.sha256(archive.read_bytes()).hexdigest()

        rebuilt = root / 'rebuilt.dll'
        fake_pe(rebuilt, ('capture_export', 'writer_export'))
        rebuilt_hash = hashlib.sha256(rebuilt.read_bytes()).hexdigest()
        distributed_hash = 'd' * 64
        environment = json.loads(json.dumps(
            ffmpeg_relink.load_profile()['build_environment']))
        test_inventory = (
            'package-meta:test-package=amd64|test-source|1\n'
            'package:test-package=1\n')
        environment['reviewed_packages'] = {'test-package': '1'}
        environment['reviewed_tools'] = {'test-tool': '1'}
        environment['package_inventory_file'] = (
            'tests/fixtures/ffmpeg_toolchain_packages.txt')
        environment['package_inventory_count'] = 1
        environment['package_archive_policy'][
            'expected_source_package_count'] = 1
        environment['package_inventory_sha256'] = hashlib.sha256(
            test_inventory.encode('utf-8')).hexdigest()
        base_replacement = json.loads(json.dumps(
            ffmpeg_relink.load_profile()['recipe']['replacements'][0]))
        profile = {
            'schema_version': 1,
            'id': 'opencv-ffmpeg-x64-relink',
            'target': {
                'wheel_filename': 'test.whl',
                'wheel_sha256': 'a' * 64,
                'wheel_member': 'cv2/plugin.dll',
                'distributed_binary_sha256': distributed_hash,
                'rebuilt_binary_name': 'plugin.dll',
                'pe_machine': 0x8664,
                'required_exports': ['capture_export', 'writer_export'],
            },
            'build_environment': environment,
            'sources': [{
                'id': 'test-source',
                'filename': archive.name,
                'sha256': archive_hash,
                'workspace_path': 'build/test-source',
            }],
            'recipe': {
                'source_id': 'test-source',
                'subdirectory': 'recipe',
                'required_files': [],
                'remove_prebuilt_files': ['plugin.dll'],
                'replacements': [base_replacement],
            },
        }
        profile_path = root / 'profile.json'
        profile_path.write_text(json.dumps(profile), encoding='utf-8')
        source_manifest = {
            'schema_version': 1,
            'sources': [{
                'id': 'test-source',
                'filename': archive.name,
                'sha256': archive_hash,
                'required_for_release': True,
            }],
            'git_sources': [],
            'release_blockers': [{
                'id': ffmpeg_relink.RELINK_BLOCKER_ID,
                'resolved': False,
                'description': 'Rebuild and test the exact FFmpeg plugin.',
            }, {
                'id': ffmpeg_relink.TOOLCHAIN_ARCHIVE_BLOCKER_ID,
                'resolved': False,
                'description': 'Retain the exact Ubuntu build toolchain.',
            }],
        }
        trusted_manifest = root / 'trusted-sources.json'
        trusted_manifest.write_text(
            json.dumps(source_manifest), encoding='utf-8')
        main_manifest = root / 'main' / 'manifest.json'
        main_manifest.write_text(
            json.dumps(source_manifest), encoding='utf-8')
        document = root / 'FFMPEG_RELINKING.md'
        document.write_text('# Exact relinking instructions\n', encoding='utf-8')

        selection = ffmpeg_relink.source_selection_sha256(
            profile, trusted_manifest)
        inputs = {
            'schema_version': 1,
            'status': 'prepared',
            'profile_id': profile['id'],
            'profile_sha256': ffmpeg_relink.sha256_file(profile_path),
            'trusted_source_manifest_sha256':
                ffmpeg_relink.sha256_file(trusted_manifest),
            'trusted_source_selection_sha256': selection,
            'sources': [{
                'id': 'test-source',
                'filename': archive.name,
                'sha256': archive_hash,
                'size': archive.stat().st_size,
            }],
            'recipe_replacements': [{
                'path': item['path'],
                'before_sha256': '1' * 64,
                'after_sha256': '2' * 64,
                'replacement_count': item['expected_count'],
                'reason': item['reason'],
            } for item in profile['recipe']['replacements']],
            'recipe_files': [{
                'path': 'build-script.txt',
                'sha256': '3' * 64,
                'size': 1,
            }],
        }
        inputs_path = root / 'inputs.json'
        inputs_path.write_text(json.dumps(inputs), encoding='utf-8')
        toolchain_text, toolchain_summary = toolchain_report(
            profile, 'sha256:' + '4' * 64, test_inventory)
        build = {
            'schema_version': 1,
            'status': 'structurally_verified',
            'profile_id': profile['id'],
            'profile_sha256': ffmpeg_relink.sha256_file(profile_path),
            'trusted_source_manifest_sha256':
                ffmpeg_relink.sha256_file(trusted_manifest),
            'trusted_source_selection_sha256': selection,
            'input_evidence_sha256':
                ffmpeg_relink.sha256_file(inputs_path),
            'container_image_id': 'sha256:' + '4' * 64,
            'network_policy': environment['network_policy'],
            'toolchain_report': {
                'text': toolchain_text,
                'sha256': hashlib.sha256(
                    toolchain_text.encode('utf-8')).hexdigest(),
                'summary': toolchain_summary,
            },
            'toolchain_archive': {
                'id': 'ffmpeg-ubuntu-toolchain-offline-archive',
                'status': 'complete-and-offline-verifiable',
                'manifest_sha256': '5' * 64,
                'payload_tree_sha256': '6' * 64,
                'container_image_id': 'sha256:' + '4' * 64,
                'snapshot_id': environment['apt_snapshot']['id'],
                'binary_package_count': 1,
                'source_package_count': 1,
            },
            'rebuilt_binary': {
                'sha256': rebuilt_hash,
                'size': rebuilt.stat().st_size,
                'pe_machine': profile['target']['pe_machine'],
                'required_exports':
                    list(profile['target']['required_exports']),
            },
            'distributed_binary': {
                'sha256': distributed_hash,
                'size': 1,
                'pe_machine': profile['target']['pe_machine'],
                'required_exports':
                    list(profile['target']['required_exports']),
            },
        }
        build_path = root / 'build.json'
        build_path.write_text(json.dumps(build), encoding='utf-8')
        smoke = {
            'schema_version': 1,
            'status': 'passed',
            'profile_id': profile['id'],
            'rebuilt_binary_sha256': rebuilt_hash,
            'distributed_binary_sha256': distributed_hash,
            'test': ffmpeg_relink.SMOKE_TEST_ID,
        }
        smoke_path = root / 'smoke.json'
        smoke_path.write_text(json.dumps(smoke), encoding='utf-8')
        final_path = root / 'final.json'
        ffmpeg_relink.finalize_evidence(
            build_path, smoke_path, final_path,
            profile_path, trusted_manifest,
            input_evidence_path=inputs_path)
        toolchain = root / 'toolchain'
        toolchain.mkdir()
        (toolchain / 'manifest.json').write_bytes(b'test archive manifest')
        return {
            'main': root / 'main',
            'profile': profile_path,
            'trusted': trusted_manifest,
            'document': document,
            'build': build_path,
            'inputs': inputs_path,
            'smoke': smoke_path,
            'final': final_path,
            'rebuilt': rebuilt,
            'toolchain': toolchain,
        }

    def test_final_evidence_resolves_only_generated_source_blocker(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._fixture(Path(temporary))
            fake_toolchain = {
                'container_image_id': 'sha256:' + '4' * 64,
                'snapshot': {'id': '20261114T180000Z'},
                'payload_tree_sha256': '6' * 64,
                'binary_packages': [{}],
                'source_packages': [{}],
            }
            with mock.patch.object(
                    ffmpeg_relink, '_verify_attachment_toolchain_archive',
                    return_value=fake_toolchain):
                result = ffmpeg_relink.attach_to_main_bundle(
                    paths['main'], paths['final'], paths['build'],
                    paths['inputs'], paths['smoke'], paths['rebuilt'],
                    paths['toolchain'], profile_path=paths['profile'],
                    trusted_source_manifest_path=paths['trusted'],
                    document_path=paths['document'])
                self.assertEqual(result['id'], ffmpeg_relink.ATTACHMENT_ID)
                trusted = json.loads(
                    paths['trusted'].read_text(encoding='utf-8'))
                generated = json.loads(
                    (paths['main'] / 'manifest.json').read_text(
                        encoding='utf-8'))
                self.assertFalse(trusted['release_blockers'][0]['resolved'])
                self.assertFalse(trusted['release_blockers'][1]['resolved'])
                self.assertTrue(generated['release_blockers'][0]['resolved'])
                self.assertTrue(generated['release_blockers'][1]['resolved'])
                retained_manifest = ffmpeg_relink.verify_main_attachment(
                    paths['main'], trusted_profile_path=paths['profile'],
                    trusted_document_path=paths['document'])
                self.assertEqual(
                    {item['role'] for item in retained_manifest['files']},
                    set(ffmpeg_relink.ATTACHMENT_FILENAMES))

                retained = (
                    paths['main'] / ffmpeg_relink.ATTACHMENT_DIR_NAME
                    / ffmpeg_relink.ATTACHMENT_FILENAMES['inputs'])
                retained.write_text('{}', encoding='utf-8')
                with self.assertRaises(ffmpeg_relink.RelinkError):
                    ffmpeg_relink.verify_main_attachment(
                        paths['main'], trusted_profile_path=paths['profile'],
                        trusted_document_path=paths['document'])

    def test_failed_final_evidence_never_publishes_attachment(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._fixture(Path(temporary))
            smoke = json.loads(paths['smoke'].read_text(encoding='utf-8'))
            smoke['status'] = 'failed'
            paths['smoke'].write_text(json.dumps(smoke), encoding='utf-8')
            with self.assertRaises(ffmpeg_relink.RelinkError):
                ffmpeg_relink.attach_to_main_bundle(
                    paths['main'], paths['final'], paths['build'],
                    paths['inputs'], paths['smoke'], paths['rebuilt'],
                    paths['toolchain'],
                    profile_path=paths['profile'],
                    trusted_source_manifest_path=paths['trusted'],
                    document_path=paths['document'])
            self.assertFalse(
                (paths['main'] / ffmpeg_relink.ATTACHMENT_DIR_NAME).exists())
            generated = json.loads(
                (paths['main'] / 'manifest.json').read_text(encoding='utf-8'))
            self.assertFalse(generated['release_blockers'][0]['resolved'])

    def test_invalid_toolchain_archive_never_resolves_generated_blockers(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._fixture(Path(temporary))
            with self.assertRaisesRegex(
                    ffmpeg_relink.RelinkError,
                    'toolchain archive is invalid'):
                ffmpeg_relink.attach_to_main_bundle(
                    paths['main'], paths['final'], paths['build'],
                    paths['inputs'], paths['smoke'], paths['rebuilt'],
                    paths['toolchain'],
                    profile_path=paths['profile'],
                    trusted_source_manifest_path=paths['trusted'],
                    document_path=paths['document'])
            self.assertFalse(
                (paths['main'] / ffmpeg_relink.ATTACHMENT_DIR_NAME).exists())
            generated = json.loads(
                (paths['main'] / 'manifest.json').read_text(encoding='utf-8'))
            self.assertFalse(generated['release_blockers'][0]['resolved'])
            self.assertFalse(generated['release_blockers'][1]['resolved'])


if __name__ == '__main__':
    unittest.main()
