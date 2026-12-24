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
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tools import prepare_pdfium_deps_sources as deps
from tools import prepare_pdfium_material_bundle as material_bundle
from tools import prepare_third_party_sources as main_sources
from tools import rebuild_pdfium_pinned as rebuild


def fake_pe(marker: bytes) -> bytes:
    value = bytearray(512 + len(marker))
    value[:2] = b'MZ'
    struct.pack_into('<I', value, 0x3c, 0x80)
    value[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<H', value, 0x84, 0x8664)
    struct.pack_into('<H', value, 0x80 + 22, 0x2000)
    value[-len(marker):] = marker
    return bytes(value)


def write_json(path: Path, value: dict) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def fixture_profile(root: Path, old_dll: bytes) -> Path:
    profile = json.loads(rebuild.DEFAULT_PROFILE.read_text(encoding='utf-8'))
    profile['reference_wheel'].update({
        'dll_sha256': hashlib.sha256(old_dll).hexdigest(),
        'dll_size': len(old_dll),
    })
    path = root / 'profile.json'
    write_json(path, profile)
    return path


def fixture_artifact(root: Path, profile_path: Path, dll: bytes) -> Path:
    config = deps.load_config(deps.DEFAULT_CONFIG)
    profile = rebuild.load_profile(profile_path)
    artifact = root / 'artifact'
    artifact.mkdir()
    dll_path = artifact / rebuild.BUILT_DLL
    dll_path.write_bytes(dll)
    tool_hashes = {
        'gn.exe': '4' * 64,
        'ninja.exe': '5' * 64,
        'clang-cl.exe': '6' * 64,
        'lld-link.exe': '7' * 64,
    }
    source_files = [{
        'path': 'pdfium/BUILD.gn',
        'sha256': hashlib.sha256(b'fixture source').hexdigest(),
        'size': len(b'fixture source'),
    }]
    source_files.extend({
        'path': rebuild.TOOL_SOURCE_PATHS[name],
        'sha256': digest,
        'size': 1,
    } for name, digest in tool_hashes.items())
    source_tree = {
        'schema_version': 1,
        'file_count': len(source_files),
        'files': source_files,
        'tree_sha256': rebuild.canonical_digest(source_files),
    }
    prepared = {
        'schema_version': 1,
        'profile_id': profile['id'],
        'profile_sha256': rebuild.canonical_digest(profile),
        'dependency_config_id': config['id'],
        'dependency_semantic_sha256':
            rebuild.semantic_dependency_digest(config),
        'material_manifest_sha256': rebuild.canonical_digest(
            rebuild._acquisition_value(config, profile)),
        'source_tree_sha256': source_tree['tree_sha256'],
        'source_file_count': len(source_files),
        'patches': [{'type': 'fixture'}],
        'gn_args': config['build_profile']['gn_args'],
        'mutable_depot_tools_used': False,
        'network_required_for_build': False,
        'release_authorized': False,
    }
    prepared['input_sha256'] = rebuild.canonical_digest(prepared)
    pe = rebuild._pe_info(dll_path)
    reference = profile['reference_wheel']
    runtime = json.loads(
        rebuild.DEFAULT_RUNTIME_MANIFEST.read_text(encoding='utf-8'))
    python_pin = rebuild._runtime_python_record(runtime)
    toolchain = {
        'runner_image': profile['external_toolchain']['runner_image'],
        'runner_image_version':
            profile['external_toolchain']['runner_image_version'],
        'visual_studio_version':
            profile['external_toolchain']['visual_studio_version'],
        'windows_sdk': profile['external_toolchain']['windows_sdk'],
        'msvc_tools_version':
            profile['external_toolchain']['msvc_tools_version'],
        'python_version': '3.14.10',
        'python_executable_sha256': python_pin['sha256'],
        'python_runtime_manifest_sha256':
            deps.sha256_file(rebuild.DEFAULT_RUNTIME_MANIFEST),
        'python_runtime_manifest_id':
            'cpython-3.14.10-win_amd64-normal-gil',
        'windows_sdk_path': 'C:/sdk',
        'sdk_bin': 'C:/sdk/bin',
        'visual_studio_path': 'C:/vs',
        'msvc_root': (
            'C:/vs/VC/Tools/MSVC/'
            + profile['external_toolchain']['msvc_tools_version']),
        'tools': tool_hashes,
    }
    evidence = {
        'schema_version': 1,
        'profile_id': profile['id'],
        'profile_sha256': rebuild.canonical_digest(profile),
        'dependency_config_id': config['id'],
        'dependency_semantic_sha256':
            rebuild.semantic_dependency_digest(config),
        'prepared_input_sha256': prepared['input_sha256'],
        'source_tree_sha256': source_tree['tree_sha256'],
        'gn_args_sha256': hashlib.sha256(rebuild._serialize_gn_args(
            rebuild._effective_gn_args(config, toolchain)).encode()
        ).hexdigest(),
        'toolchain': toolchain,
        'output': pe,
        'reference': {
            'wheel_sha256': reference['sha256'],
            'dll_sha256': reference['dll_sha256'],
            'dll_size': reference['dll_size'],
            'matches_reference': pe['sha256'] == reference['dll_sha256'],
        },
        'smoke_test': {
            'passed': True,
            'page_count': 1,
            'pdf_sha256': profile['smoke_pdf']['sha256'],
            'pdf_size': profile['smoke_pdf']['size'],
        },
        'mutable_depot_tools_used': False,
        'network_isolation_enforced': False,
        'release_authorized': False,
    }
    evidence['binding_sha256'] = rebuild.canonical_digest(evidence)
    write_json(artifact / rebuild.PREPARED_INPUTS, prepared)
    write_json(artifact / rebuild.SOURCE_TREE_MANIFEST, source_tree)
    write_json(artifact / rebuild.BUILD_EVIDENCE, evidence)
    (artifact / 'gn-gen.log').write_text('fixture\n', encoding='utf-8')
    (artifact / 'ninja-build.log').write_text('fixture\n', encoding='utf-8')
    return artifact


class ProfileTests(unittest.TestCase):
    def test_material_bundle_uses_the_same_rebuild_blocker_id(self):
        self.assertEqual(
            material_bundle.REBUILD_BLOCKER_ID, rebuild.REBUILD_BLOCKER_ID)

    def test_checked_in_profile_is_fail_closed_and_avoids_mutable_bootstrap(self):
        profile = rebuild.load_profile()
        config = deps.load_config(deps.DEFAULT_CONFIG)
        self.assertFalse(profile['release_authorized'])
        self.assertEqual(profile['dependency_config_id'], config['id'])
        self.assertEqual(profile['target']['pe_machine'], 0x8664)
        self.assertEqual(
            set(profile['recipe_archive']['files']), {
                '.github/workflows/sbuild_one.yaml',
                'patches/win/build.patch',
                'patches/win/resources.rc',
                'patches/win/use_resources_rc.patch',
                'setupsrc/_build_helpers.py',
                'setupsrc/base.py',
                'setupsrc/build_toolchained.py',
            })
        self.assertRegex(rebuild.semantic_dependency_digest(config), r'^[0-9a-f]{64}$')


class ExtractionTests(unittest.TestCase):
    def test_tar_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'unsafe.tar.gz'
            with tarfile.open(archive, 'w:gz') as output:
                info = tarfile.TarInfo('prefix/../outside')
                info.size = 1
                output.addfile(info, io.BytesIO(b'x'))
            with self.assertRaisesRegex(
                    rebuild.PdfiumRebuildError, 'Unsafe archive member'):
                rebuild._extract_tar(
                    archive, root / 'output', prefix='prefix/')

    def test_git_symlink_is_materialized_as_text_not_indirection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'source.tar.gz'
            with tarfile.open(archive, 'w:gz') as output:
                directory = tarfile.TarInfo('prefix')
                directory.type = tarfile.DIRTYPE
                output.addfile(directory)
                link = tarfile.TarInfo('prefix/link')
                link.type = tarfile.SYMTYPE
                link.linkname = 'target'
                output.addfile(link)
            destination = root / 'output'
            rebuild._extract_tar(
                archive, destination, prefix='prefix/',
                symlinks_as_text=True)
            self.assertFalse((destination / 'link').is_symlink())
            self.assertEqual((destination / 'link').read_text(), 'target')

    def test_runtime_dirs_patch_requires_exactly_one_list_assignment(self):
        with tempfile.TemporaryDirectory() as temporary:
            pdfium = Path(temporary)
            relative = 'build/config/win/visual_studio_version.gni'
            path = pdfium / relative
            path.parent.mkdir(parents=True)
            assignment = '  visual_studio_runtime_dirs = []\n'
            for count in (0, 2):
                with self.subTest(count=count):
                    path.write_text(assignment * count, encoding='utf-8')
                    with self.assertRaisesRegex(
                            rebuild.PdfiumRebuildError, 'patch preimage'):
                        rebuild._patch_windows_runtime_dirs(pdfium)

            path.write_text(assignment, encoding='utf-8')
            patch = rebuild._patch_windows_runtime_dirs(pdfium)
            self.assertEqual(patch['path'], relative)
            patched = path.read_text(encoding='utf-8')
            self.assertNotIn(assignment, patched)
            self.assertIn('exec_script("../../vs_toolchain.py", '
                          '[ "get_toolchain_dir" ], "scope")', patched)
            self.assertIn(
                'visual_studio_runtime_dirs = _runtime_data.runtime_dirs', patched)


class BuildWorkspaceTests(unittest.TestCase):
    def test_relative_workspace_uses_same_args_for_gn_and_ninja(self):
        with tempfile.TemporaryDirectory(dir='.') as temporary:
            root = Path(os.path.relpath(temporary))
            workspace = root / 'build/pdfium-workspace'
            pdfium = workspace.resolve() / 'pdfium'
            for relative in rebuild.TOOL_SOURCE_PATHS.values():
                tool = workspace / relative
                tool.parent.mkdir(parents=True, exist_ok=True)
                tool.touch()

            profile = rebuild.load_profile()
            toolchain = dict(profile['external_toolchain'],
                             visual_studio_path='C:/Program Files/VS',
                             windows_sdk_path='C:/SDK', sdk_bin='C:/SDK/bin')
            # Keep the host's pathlib semantics when simulating the Windows gate.
            host = SimpleNamespace(name='nt', environ=os.environ,
                                   devnull=os.devnull, pathsep=os.pathsep)
            with (
                mock.patch.object(rebuild, 'os', host),
                mock.patch.object(rebuild, 'verify_workspace'),
                mock.patch.object(rebuild, '_toolchain_environment',
                                  return_value=toolchain),
                mock.patch.object(rebuild, '_reference_info'),
                mock.patch.object(rebuild, '_run') as run,
                self.assertRaisesRegex(rebuild.PdfiumRebuildError,
                                       'did not produce its DLL'),
            ):
                rebuild.build_workspace(
                    deps.DEFAULT_CONFIG, rebuild.DEFAULT_PROFILE, workspace,
                    root / 'artifact', root / 'reference.whl',
                    rebuild.PROJECT_ROOT / profile['smoke_pdf']['relative_path'],
                    root / 'python.exe', rebuild.DEFAULT_RUNTIME_MANIFEST)

            gn, ninja = run.call_args_list
            out = pdfium / 'out' / 'Default'
            self.assertEqual(gn.args[0][1:], ['gen', str(out)])
            self.assertEqual(ninja.args[0][1:], ['-v', '-C', str(out), 'pdfium'])
            for call in (gn, ninja):
                self.assertEqual(call.kwargs['cwd'], pdfium)
                self.assertTrue(Path(call.args[0][0]).is_absolute())
                env = call.kwargs['env']
                self.assertEqual(env['PATH'].split(os.pathsep)[0],
                                 str(workspace.resolve() / 'python-shims'))
                self.assertEqual(env['DEPOT_TOOLS_WIN_TOOLCHAIN'], '0')
            args = (out / 'args.gn').read_text(encoding='utf-8').splitlines()
            self.assertIn('pdf_enable_v8 = false', args)
            self.assertIn('visual_studio_path = "C:/Program Files/VS"', args)


class EvidenceAndReplacementTests(unittest.TestCase):
    def setUp(self):
        # The fixture DLL is only a structurally valid PE, not loadable code.
        # Windows production verification still performs the real ctypes
        # smoke; unit tests substitute the already pinned smoke record.
        smoke = rebuild.load_profile()['smoke_pdf']
        patcher = mock.patch.object(rebuild, '_smoke_pdf', return_value={
            'passed': True,
            'page_count': 1,
            'pdf_sha256': smoke['sha256'],
            'pdf_size': smoke['size'],
        })
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_artifact_verifier_and_bundle_replacement_bind_exact_dll(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old_dll = fake_pe(b'locked-wheel')
            new_dll = fake_pe(b'immutable-rebuild')
            profile = fixture_profile(root, old_dll)
            artifact = fixture_artifact(root, profile, new_dll)
            evidence = rebuild.verify_rebuild_artifact(
                deps.DEFAULT_CONFIG, profile, artifact)
            self.assertEqual(
                evidence['output']['sha256'],
                hashlib.sha256(new_dll).hexdigest())

            bundle = root / 'bundle'
            target = bundle.joinpath(*rebuild.BUNDLE_DLL_PATH.parts)
            target.parent.mkdir(parents=True)
            target.write_bytes(old_dll)
            (bundle / 'Third-Party Sources').mkdir()
            rebuild.replace_bundle_pdfium(
                deps.DEFAULT_CONFIG, profile, bundle, artifact)
            self.assertEqual(target.read_bytes(), new_dll)
            rebuild.verify_packaged_rebuild(
                deps.DEFAULT_CONFIG, profile, bundle)

            target.write_bytes(fake_pe(b'tampered'))
            with self.assertRaisesRegex(
                    rebuild.PdfiumRebuildError,
                    'not the verified rebuild'):
                rebuild.verify_packaged_rebuild(
                    deps.DEFAULT_CONFIG, profile, bundle)

    def test_evidence_mutation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old_dll = fake_pe(b'locked-wheel')
            profile = fixture_profile(root, old_dll)
            artifact = fixture_artifact(
                root, profile, fake_pe(b'immutable-rebuild'))
            evidence_path = artifact / rebuild.BUILD_EVIDENCE
            evidence = json.loads(evidence_path.read_text(encoding='utf-8'))
            evidence['network_isolation_enforced'] = True
            write_json(evidence_path, evidence)
            with self.assertRaisesRegex(
                    rebuild.PdfiumRebuildError, 'binding is invalid'):
                rebuild.verify_rebuild_artifact(
                    deps.DEFAULT_CONFIG, profile, artifact)

    def test_semantically_wrong_material_digest_is_rejected_after_rebinding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old_dll = fake_pe(b'locked-wheel')
            profile = fixture_profile(root, old_dll)
            artifact = fixture_artifact(
                root, profile, fake_pe(b'immutable-rebuild'))
            prepared_path = artifact / rebuild.PREPARED_INPUTS
            prepared = json.loads(prepared_path.read_text(encoding='utf-8'))
            prepared['material_manifest_sha256'] = 'f' * 64
            prepared_without_digest = dict(prepared)
            prepared_without_digest.pop('input_sha256')
            prepared['input_sha256'] = rebuild.canonical_digest(
                prepared_without_digest)
            write_json(prepared_path, prepared)
            evidence_path = artifact / rebuild.BUILD_EVIDENCE
            evidence = json.loads(evidence_path.read_text(encoding='utf-8'))
            evidence['prepared_input_sha256'] = prepared['input_sha256']
            evidence_without_binding = dict(evidence)
            evidence_without_binding.pop('binding_sha256')
            evidence['binding_sha256'] = rebuild.canonical_digest(
                evidence_without_binding)
            write_json(evidence_path, evidence)
            with self.assertRaisesRegex(
                    rebuild.PdfiumRebuildError, 'identity changed'):
                rebuild.verify_rebuild_artifact(
                    deps.DEFAULT_CONFIG, profile, artifact)

    def test_failed_replacement_rolls_back_and_can_be_retried(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old_dll = fake_pe(b'locked-wheel')
            new_dll = fake_pe(b'immutable-rebuild')
            profile = fixture_profile(root, old_dll)
            artifact = fixture_artifact(root, profile, new_dll)
            bundle = root / 'bundle'
            target = bundle.joinpath(*rebuild.BUNDLE_DLL_PATH.parts)
            target.parent.mkdir(parents=True)
            target.write_bytes(old_dll)
            source_root = bundle / 'Third-Party Sources'
            source_root.mkdir()

            with mock.patch.object(
                    rebuild, 'verify_packaged_rebuild',
                    side_effect=rebuild.PdfiumRebuildError('injected failure')):
                with self.assertRaisesRegex(
                        rebuild.PdfiumRebuildError, 'injected failure'):
                    rebuild.replace_bundle_pdfium(
                        deps.DEFAULT_CONFIG, profile, bundle, artifact)
            self.assertEqual(target.read_bytes(), old_dll)
            self.assertFalse(
                (source_root / rebuild.ARTIFACT_DIR).exists())
            self.assertFalse(
                (source_root / rebuild.PACKAGED_PROFILE_NAME).exists())

            rebuild.replace_bundle_pdfium(
                deps.DEFAULT_CONFIG, profile, bundle, artifact)
            self.assertEqual(target.read_bytes(), new_dll)
            # A completed operation is itself a safe idempotent retry.
            rebuild.replace_bundle_pdfium(
                deps.DEFAULT_CONFIG, profile, bundle, artifact)

    def test_failed_backup_copy_never_replaces_the_original_dll(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old_dll = fake_pe(b'locked-wheel')
            profile = fixture_profile(root, old_dll)
            artifact = fixture_artifact(
                root, profile, fake_pe(b'immutable-rebuild'))
            bundle = root / 'bundle'
            target = bundle.joinpath(*rebuild.BUNDLE_DLL_PATH.parts)
            target.parent.mkdir(parents=True)
            target.write_bytes(old_dll)
            source_root = bundle / 'Third-Party Sources'
            source_root.mkdir()

            with mock.patch.object(
                    rebuild.shutil, 'copyfileobj',
                    side_effect=OSError('injected disk-full failure')):
                with self.assertRaisesRegex(OSError, 'disk-full'):
                    rebuild.replace_bundle_pdfium(
                        deps.DEFAULT_CONFIG, profile, bundle, artifact)
            self.assertEqual(target.read_bytes(), old_dll)
            self.assertFalse(
                (source_root / rebuild.ARTIFACT_DIR).exists())
            self.assertFalse(
                (source_root / rebuild.PACKAGED_PROFILE_NAME).exists())

    def test_generated_manifest_structure_rejects_untrusted_changes(self):
        trusted = {
            'schema_version': 1,
            'package_source_map': {'example': ['source']},
            'supplemental_source_sets': [],
            'sources': [{'id': 'source', 'filename': 'source.tar.gz'}],
            'git_sources': [],
            'release_blockers': [{
                'id': rebuild.REBUILD_BLOCKER_ID,
                'resolved': False,
                'description': 'trusted description',
            }],
        }
        generated = json.loads(json.dumps(trusted))
        generated['build_profile'] = 'store-no-heif'
        generated['sources'][0]['license_files'] = []
        rebuild._verify_generated_manifest_structure(generated, trusted)
        generated['package_source_map']['example'] = ['changed']
        with self.assertRaisesRegex(
                rebuild.PdfiumRebuildError, 'trusted field'):
            rebuild._verify_generated_manifest_structure(generated, trusted)

    def test_store_lock_transformation_is_a_trusted_generated_manifest(self):
        trusted = main_sources.load_manifest(deps.DEFAULT_MAIN_MANIFEST)
        generated = main_sources._resolve_lock_blocker(
            trusted, rebuild.PROJECT_ROOT / 'requirements-windows-store.lock',
            build_profile=main_sources.STORE_BUILD_PROFILE)
        rebuild._verify_generated_manifest_structure(generated, generated)
        with self.assertRaisesRegex(
                rebuild.PdfiumRebuildError, 'trusted field: target'):
            rebuild._verify_generated_manifest_structure(generated, trusted)

    def test_resolver_accepts_the_genuine_store_manifest_transformation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            trusted = main_sources.load_manifest(deps.DEFAULT_MAIN_MANIFEST)
            generated = main_sources._resolve_lock_blocker(
                trusted,
                rebuild.PROJECT_ROOT / 'requirements-windows-store.lock',
                build_profile=main_sources.STORE_BUILD_PROFILE)
            manifest_path = root / 'manifest.json'
            write_json(manifest_path, generated)
            evidence = {'output': {'sha256': 'a' * 64}}
            with mock.patch.object(
                    rebuild, 'verify_packaged_rebuild',
                    return_value=evidence), mock.patch.object(
                        rebuild.material_bundle, 'verify_attachment',
                        return_value={}):
                rebuild.resolve_rebuild_blocker(
                    manifest_path, deps.DEFAULT_CONFIG,
                    rebuild.DEFAULT_PROFILE, root / 'bundle')
            resolved = json.loads(manifest_path.read_text(encoding='utf-8'))
            states = {
                item['id']: item['resolved']
                for item in resolved['release_blockers']}
            self.assertTrue(states[rebuild.REBUILD_BLOCKER_ID])
            self.assertTrue(states[rebuild.LEGACY_TECHNICAL_BLOCKER_ID])


if __name__ == '__main__':
    unittest.main()
