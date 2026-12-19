# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tools import audit_local_network_policy as audit
from tools import build_msix


PROJECT_ROOT = Path(__file__).resolve().parents[1]
POLICY = PROJECT_ROOT / 'release' / 'local_only_network_policy.json'
LOCK = PROJECT_ROOT / 'requirements-windows-store.lock'
COMMIT = '1' * 40


class LocalNetworkAuditTests(unittest.TestCase):
    def _fixture(self, temporary: str) -> tuple[Path, Path, Path, dict]:
        root = Path(temporary) / 'source'
        root.mkdir()
        policy_value = json.loads(POLICY.read_text(encoding='utf-8'))
        paths = {
            *policy_value['runtime_source_files'],
            *policy_value['build_binding_files'],
            *policy_value['non_runtime_python_files'],
        }
        for directory in policy_value['non_runtime_python_directories']:
            for source in (PROJECT_ROOT / directory).rglob('*.py'):
                if '__pycache__' not in source.parts:
                    paths.add(source.relative_to(PROJECT_ROOT).as_posix())
        for relative in sorted(paths, key=str.casefold):
            source = PROJECT_ROOT / relative
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        policy = Path(temporary) / POLICY.name
        lock = Path(temporary) / LOCK.name
        shutil.copy2(POLICY, policy)
        shutil.copy2(LOCK, lock)
        return root, policy, lock, policy_value

    def _archive(self, root: Path, archive: Path) -> None:
        with zipfile.ZipFile(archive, 'w') as output:
            for source in sorted(root.rglob('*')):
                if source.is_file():
                    output.write(source, source.relative_to(root).as_posix())

    def _create(self, root: Path, policy: Path, lock: Path) -> dict:
        return audit.create_evidence(
            policy_path=policy,
            lock_path=lock,
            source_commit=COMMIT,
            source_root=root)

    def test_real_store_sources_have_one_loopback_client(self):
        evidence = audit.create_evidence(
            policy_path=POLICY,
            lock_path=LOCK,
            source_commit=COMMIT,
            source_root=PROJECT_ROOT)
        self.assertTrue(evidence['complete'])
        self.assertEqual([], evidence['errors'])
        self.assertEqual(
            'http://127.0.0.1:11434',
            evidence['allowed_endpoint']['url'])
        self.assertEqual(1, len(evidence['network_observations']))
        self.assertEqual(
            sorted(json.loads(POLICY.read_text(encoding='utf-8'))[
                'runtime_source_files'], key=str.casefold),
            evidence['runtime_import_closure'])
        self.assertEqual(
            {
                'pyinstaller_runtime.py',
                'pyinstaller_store_runtime.py',
                'sort_photos_ai_gui.py',
                'sort_photos_ai_worker.py',
            },
            set(evidence['runtime_entrypoints']))
        inventory = {
            item['path']: item['classification']
            for item in evidence['first_party_python_inventory']
        }
        self.assertEqual(
            'reviewed_build_or_setup_file', inventory['setup_app.py'])
        self.assertEqual(
            'reviewed_test_or_tool_file', inventory['tools/__init__.py'])
        self.assertEqual(
            [], evidence['dependency_review']['prohibited_name_token_matches'])

    def test_evidence_roundtrip_recomputes_every_field(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            output = Path(temporary) / 'LOCAL-NETWORK-AUDIT.json'
            expected = self._create(root, policy, lock)
            audit._atomic_json(output, expected)
            actual = audit.verify_evidence(
                output,
                policy_path=policy,
                lock_path=lock,
                source_commit=COMMIT,
                source_root=root)
            self.assertEqual(expected, actual)
            actual['complete'] = False
            output.write_text(
                json.dumps(actual), encoding='utf-8')
            with self.assertRaises(audit.LocalNetworkAuditError):
                audit.verify_evidence(
                    output,
                    policy_path=policy,
                    lock_path=lock,
                    source_commit=COMMIT,
                    source_root=root)

    def test_outbound_url_literal_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            path = root / 'sort_photos_ai_gui.py'
            path.write_text(
                path.read_text(encoding='utf-8')
                + '\nUNREVIEWED = "https://example.invalid/collect"\n',
                encoding='utf-8')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError, 'Outbound URL literal'):
                self._create(root, policy, lock)

    def test_forbidden_first_party_network_import_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            path = root / 'sort_photos_ai_gui.py'
            path.write_text(
                path.read_text(encoding='utf-8') + '\nimport requests\n',
                encoding='utf-8')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError, 'Forbidden first-party'):
                self._create(root, policy, lock)

    def test_imported_local_module_must_be_in_runtime_audit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            (root / 'network_helper.py').write_text(
                'import urllib.request\n', encoding='utf-8')
            path = root / 'sort_photos_ai_gui.py'
            path.write_text(
                path.read_text(encoding='utf-8')
                + '\nimport network_helper\n', encoding='utf-8')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError,
                    'Runtime import closure contains unaudited local modules'):
                self._create(root, policy, lock)

    def test_nested_and_relative_local_imports_join_runtime_closure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, value = self._fixture(temporary)
            package = root / 'runtime_helpers'
            package.mkdir()
            (package / '__init__.py').write_text(
                'from . import labels\n', encoding='utf-8')
            (package / 'labels.py').write_text(
                'LABEL = "local"\n', encoding='utf-8')
            path = root / 'sort_photos_ai_gui.py'
            path.write_text(
                path.read_text(encoding='utf-8')
                + '\nimport runtime_helpers\n', encoding='utf-8')
            value['runtime_source_files'].extend([
                'runtime_helpers/__init__.py',
                'runtime_helpers/labels.py',
            ])
            value['runtime_source_files'].sort(key=str.casefold)
            policy.write_text(
                json.dumps(value, ensure_ascii=False, indent=2) + '\n',
                encoding='utf-8')
            evidence = self._create(root, policy, lock)
            self.assertIn(
                'runtime_helpers/__init__.py',
                evidence['runtime_import_closure'])
            self.assertIn(
                'runtime_helpers/labels.py',
                evidence['runtime_import_closure'])

    def test_unclassified_local_python_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            (root / 'unused_helper.py').write_text(
                'VALUE = 1\n', encoding='utf-8')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError,
                    'outside the runtime closure'):
                self._create(root, policy, lock)

    def test_known_generated_root_is_ignored_but_unknown_root_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            generated = root / '.build-store-venv' / 'Lib' / 'site-packages'
            generated.mkdir(parents=True)
            (generated / 'generated_dependency.py').write_text(
                'VALUE = 1\n', encoding='utf-8')
            evidence = self._create(root, policy, lock)
            self.assertNotIn(
                '.build-store-venv/Lib/site-packages/'
                'generated_dependency.py',
                {item['path'] for item in
                 evidence['first_party_python_inventory']})

            unknown = root / '.unknown-generated-root'
            unknown.mkdir()
            (unknown / 'unexpected.py').write_text(
                'VALUE = 1\n', encoding='utf-8')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError,
                    'outside the runtime closure'):
                self._create(root, policy, lock)

    def test_non_runtime_tool_cannot_be_imported_by_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            path = root / 'sort_photos_ai_gui.py'
            path.write_text(
                path.read_text(encoding='utf-8')
                + '\nimport tools.audit_local_network_policy\n',
                encoding='utf-8')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError,
                    'Runtime import closure contains unaudited local modules'):
                self._create(root, policy, lock)

    def test_declared_runtime_source_must_be_reachable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, value = self._fixture(temporary)
            (root / 'unused_runtime.py').write_text(
                'VALUE = 1\n', encoding='utf-8')
            value['runtime_source_files'].append('unused_runtime.py')
            value['runtime_source_files'].sort(key=str.casefold)
            policy.write_text(
                json.dumps(value, ensure_ascii=False, indent=2) + '\n',
                encoding='utf-8')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError,
                    'not reachable from the reviewed entrypoints'):
                self._create(root, policy, lock)

    def test_ollama_client_host_cannot_be_redirected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            path = root / 'sort_photos_ai_v2.py'
            text = path.read_text(encoding='utf-8').replace(
                "OLLAMA_HOST = 'http://127.0.0.1:11434'",
                "OLLAMA_HOST = 'https://ollama.example.invalid'")
            path.write_text(text, encoding='utf-8')
            with self.assertRaises(audit.LocalNetworkAuditError):
                self._create(root, policy, lock)

    def test_ollama_client_disables_redirects_and_proxy_environment(self):
        for keyword in ('follow_redirects', 'trust_env'):
            with self.subTest(keyword=keyword), tempfile.TemporaryDirectory() as temporary:
                root, policy, lock, _value = self._fixture(temporary)
                path = root / 'sort_photos_ai_v2.py'
                text = path.read_text(encoding='utf-8').replace(
                    f'{keyword}=False', f'{keyword}=True')
                path.write_text(text, encoding='utf-8')
                with self.assertRaisesRegex(
                        audit.LocalNetworkAuditError, keyword):
                    self._create(root, policy, lock)

    def test_review_token_match_in_locked_dependencies_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, value = self._fixture(temporary)
            value['prohibited_dependency_name_tokens'].append('ollama')
            value['prohibited_dependency_name_tokens'].sort(key=str.casefold)
            policy.write_text(
                json.dumps(value, ensure_ascii=False, indent=2) + '\n',
                encoding='utf-8')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError, 'require.*review'):
                self._create(root, policy, lock)

    def test_source_archive_is_independently_reaudited(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, value = self._fixture(temporary)
            archive = Path(temporary) / 'EasySort-Source.zip'
            self._archive(root, archive)
            evidence = audit.create_evidence(
                policy_path=policy,
                lock_path=lock,
                source_commit=COMMIT,
                source_archive=archive)
            output = Path(temporary) / 'evidence.json'
            audit._atomic_json(output, evidence)
            verified = audit.verify_evidence(
                output,
                policy_path=policy,
                lock_path=lock,
                source_commit=COMMIT,
                source_archive=archive)
            self.assertEqual(evidence, verified)

    def test_source_archive_rejects_unclassified_python_member(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            archive = Path(temporary) / 'EasySort-Source.zip'
            self._archive(root, archive)
            with zipfile.ZipFile(archive, 'a') as output:
                output.writestr('stealth_helper.py', 'VALUE = 1\n')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError,
                    'outside the runtime closure'):
                audit.create_evidence(
                    policy_path=policy,
                    lock_path=lock,
                    source_commit=COMMIT,
                    source_archive=archive)

    def test_unsafe_policy_source_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, value = self._fixture(temporary)
            value['runtime_source_files'][0] = '../outside.py'
            value['runtime_source_files'].sort(key=str.casefold)
            policy.write_text(
                json.dumps(value, ensure_ascii=False, indent=2) + '\n',
                encoding='utf-8')
            with self.assertRaisesRegex(
                    audit.LocalNetworkAuditError, 'Unsafe audited source path'):
                self._create(root, policy, lock)

    def test_source_commit_is_bound(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, policy, lock, _value = self._fixture(temporary)
            output = Path(temporary) / 'evidence.json'
            audit._atomic_json(output, self._create(root, policy, lock))
            with self.assertRaises(audit.LocalNetworkAuditError):
                audit.verify_evidence(
                    output,
                    policy_path=policy,
                    lock_path=lock,
                    source_commit='2' * 40,
                    source_root=root)

    def test_atomic_json_rejects_indirection_in_parent_chain(self):
        with tempfile.TemporaryDirectory() as temporary:
            ancestor = Path(temporary) / 'ancestor'
            parent = ancestor / 'output'
            parent.mkdir(parents=True)
            output = parent / 'evidence.json'
            original = audit._is_link_or_reparse
            visited: list[Path] = []

            def simulated_reparse(candidate: Path) -> bool:
                candidate = Path(candidate)
                visited.append(candidate)
                return candidate == ancestor or original(candidate)

            with (
                    mock.patch.object(
                        audit, '_is_link_or_reparse',
                        side_effect=simulated_reparse),
                    self.assertRaisesRegex(
                        audit.LocalNetworkAuditError,
                        'output directory is unsafe')):
                audit._atomic_json(output, {'complete': True})
            self.assertIn(ancestor, visited)
            self.assertFalse(output.exists())

    def test_msix_gate_reaudits_packaged_source_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _policy, _lock, value = self._fixture(temporary)
            bundle = Path(temporary) / 'bundle'
            bundle.mkdir()
            packaged_policy = bundle / build_msix.LOCAL_NETWORK_POLICY
            packaged_lock = bundle / build_msix.STORE_DEPENDENCY_LOCK
            shutil.copy2(POLICY, packaged_policy)
            shutil.copy2(LOCK, packaged_lock)
            archive = bundle / 'EasySort-Source.zip'
            self._archive(root, archive)
            (bundle / 'BUILD-INFO.txt').write_text(
                f'Source-Commit: {COMMIT}\n', encoding='utf-8')
            evidence = audit.create_evidence(
                policy_path=packaged_policy,
                lock_path=packaged_lock,
                source_commit=COMMIT,
                source_archive=archive)
            audit._atomic_json(
                bundle / build_msix.LOCAL_NETWORK_AUDIT, evidence)

            verified = build_msix.verify_local_network_evidence(bundle)
            self.assertTrue(verified['complete'])

            evidence['source_commit'] = '2' * 40
            (bundle / build_msix.LOCAL_NETWORK_AUDIT).write_text(
                json.dumps(evidence), encoding='utf-8')
            with self.assertRaises(build_msix.MsixBuildError):
                build_msix.verify_local_network_evidence(bundle)


if __name__ == '__main__':
    unittest.main()
