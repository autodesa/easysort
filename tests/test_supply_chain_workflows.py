# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from pathlib import Path
from unittest import mock


PROJECT_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_ROOT = PROJECT_ROOT / '.github' / 'workflows'
PINNED_ACTIONS = {
    'actions/checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1',
    'actions/setup-python': '6d4fd22b20465ccc0f7354476588e8df7c9ca0e0',
    'actions/cache': '55cc8345863c7cc4c66a329aec7e433d2d1c52a9',
    'actions/cache/save': '55cc8345863c7cc4c66a329aec7e433d2d1c52a9',
    'actions/cache/restore': '55cc8345863c7cc4c66a329aec7e433d2d1c52a9',
    'actions/upload-artifact': 'cf430e030ddbb5b0abf93d22962f4752f3646cd9',
    'ChristopheLav/windows-sdk-install': (
        'aceebd61475568479ce68465d0849f5de9a0bfe9'),
}
FFMPEG = 'verify-ffmpeg-relink.yml'
PDFIUM = 'verify-pdfium-rebuild.yml'
INTAKE = 'test-store-profile-windows.yml'
PROTECTED = 'protected-store-release.yml'
JOINED = 'prepare-store-review-candidate.yml'
DRAFT = 'prepare-evidence-draft'
STORE_WORKFLOWS = (FFMPEG, PDFIUM, INTAKE, PROTECTED, JOINED)
RUN_KEY = 'easysort-run-${{ github.run_id }}-${{ github.run_attempt }}-'
EXPORTERS = {
    FFMPEG: ('verified-ffmpeg-sources', 'export-ffmpeg-evidence', 'FFMPEG'),
    PDFIUM: ('verified-pdfium-rebuild', 'export-pdfium-evidence', 'PDFIUM'),
    INTAKE: ('unsigned-store-review-candidate', 'export-candidate-evidence',
             'INTAKE'),
}


def workflow_jobs(filename):
    text = (WORKFLOW_ROOT / filename).read_text(encoding='utf-8')
    jobs = text.split('\njobs:\n', 1)[1]
    return dict(re.findall(
        r'(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)', jobs))


class WorkflowSupplyChainTests(unittest.TestCase):
    def test_every_workflow_tool_supports_direct_script_execution(self):
        scripts: set[str] = set()
        for path in WORKFLOW_ROOT.glob('*.yml'):
            scripts.update(re.findall(
                r'tools/([A-Za-z0-9_]+\.py)',
                path.read_text(encoding='utf-8')))
        self.assertGreater(len(scripts), 0)
        for name in sorted(scripts):
            with self.subTest(script=name):
                completed = subprocess.run(
                    [sys.executable, f'tools/{name}', '--help'],
                    cwd=PROJECT_ROOT, capture_output=True, text=True,
                    check=False)
                self.assertEqual(0, completed.returncode, completed.stderr)

    def test_local_network_gates_run_for_every_python_source_change(self):
        for filename in (
                'test-store-profile-windows.yml',
                'test-msix-toolchain-windows.yml'):
            with self.subTest(filename=filename):
                text = (WORKFLOW_ROOT / filename).read_text(encoding='utf-8')
                self.assertIn('- "*.py"', text)
                self.assertIn('- "**/*.py"', text)

    def test_store_packaging_workflows_cover_every_broad_input_family(self):
        required = (
            '- "*.md"',
            '- "requirements*.txt"',
            '- "requirements*.lock"',
            '- "release/**"',
            '- "tools/**"',
            '- "tests/**"',
            '- ".github/workflows/**"',
        )
        for filename in (
                'test-store-profile-windows.yml',
                'test-msix-toolchain-windows.yml'):
            text = (WORKFLOW_ROOT / filename).read_text(encoding='utf-8')
            with self.subTest(filename=filename):
                for pattern in required:
                    self.assertIn(pattern, text)

    def test_every_external_action_is_pinned_to_reviewed_commit(self):
        found = 0
        pattern = re.compile(
            r'^\s*uses:\s*([^@\s#]+/[^@\s#]+)@([^\s#]+)', re.M)
        for path in sorted(WORKFLOW_ROOT.glob('*.yml')):
            text = path.read_text(encoding='utf-8')
            for name, revision in pattern.findall(text):
                found += 1
                self.assertIn(name, PINNED_ACTIONS, path)
                self.assertRegex(revision, r'^[0-9a-f]{40}$', path)
                self.assertEqual(revision, PINNED_ACTIONS[name], path)
        self.assertGreater(found, 0)

    def test_store_transfers_never_use_the_artifact_store(self):
        for filename in STORE_WORKFLOWS:
            with self.subTest(filename=filename):
                text = (WORKFLOW_ROOT / filename).read_text(encoding='utf-8')
                self.assertNotIn('actions/download-artifact', text)
                if filename == PROTECTED:
                    # Only the separate, final protected output is out of scope.
                    self.assertEqual(1, text.count('actions/upload-artifact'))
                    self.assertIn(
                        'Upload unsigned submission candidate and self-signed '
                        'test evidence\n        uses: actions/upload-artifact@'
                        + PINNED_ACTIONS['actions/upload-artifact'], text)
                    text = text.split(
                        '- name: Upload unsigned submission candidate', 1)[0]
                self.assertNotIn('actions/upload-artifact', text)

    def test_store_caches_pair_exact_keys_and_cross_os_paths(self):
        # One save and one export restore per set. Each former download
        # also has exactly one strict consumer. Two sets are export-only.
        log = 'build/pdfium-handoff/pdfium-rebuild/gn-gen.log'
        expected = {
            'ffmpeg-relink-build': (
                FFMPEG, FFMPEG, 'build/ffmpeg-relink-artifact'),
            'ffmpeg-relink-evidence': (
                FFMPEG, INTAKE, 'build/resolved-ffmpeg-evidence'),
            'pdfium-immutable-rebuild-evidence': (
                PDFIUM, INTAKE, 'build/resolved-pdfium-evidence'),
            'pdfium-gn-gen-failure-log': (PDFIUM, None, log),
            'EasySort-Store-profile-Windows-x64-wheelhouse': (
                INTAKE, PROTECTED, 'build/protected-wheelhouse'),
            'EasySort-Store-development-installed-smoke-evidence': (
                INTAKE, None, 'build/installed-smoke-evidence'),
            'EasySort-Store-development-candidate-do-not-submit': (
                INTAKE, PROTECTED, 'build/protected-candidate'),
        }
        saves, consumers, exports, lookups = [], [], [], []
        for filename in STORE_WORKFLOWS:
            for job, body in workflow_jobs(filename).items():
                steps = body.split('\n      - name: ')
                for index, step in enumerate(steps):
                    action = re.search(
                        r'uses: actions/cache/(save|restore)@', step)
                    if not action:
                        self.assertNotIn('key: easysort-run-', step)
                        continue
                    with self.subTest(filename=filename, job=job, step=index):
                        key = step.split('key: ', 1)[1].splitlines()[0]
                        path = step.split('path: ', 1)[1].splitlines()[0]
                        self.assertNotIn('restore-keys:', step)
                        self.assertIn('enableCrossOsArchive: true', step)
                        if action[1] == 'save':
                            self.assertRegex(steps[index - 1], r'throw |exit 1')
                            if key == RUN_KEY + 'pdfium-gn-gen-failure-log':
                                self.assertEqual(
                                    '${{ steps.gn_log.outputs.path }}', path)
                                self.assertIn(f"$log = '{log}'", body)
                                self.assertIn(
                                    "if: failure() && steps.rebuild.outcome "
                                    "== 'failure' && steps.gn_log.outputs.path "
                                    "!= ''", step)
                                path = log
                            saves.append((filename, key, path))
                        elif 'lookup-only: true' in step:
                            lookups.append((key, path))
                        elif filename == JOINED:
                            self.assertNotIn('fail-on-cache-miss:', step)
                            self.assertIn('continue-on-error: true', step)
                            step_id = step.split('id: ', 1)[1].splitlines()[0]
                            exports.append((job, key, path, step_id))
                        else:
                            self.assertIn('fail-on-cache-miss: true', step)
                            self.assertNotIn('continue-on-error:', step)
                            consumers.append((filename, key, path))
        self.assertCountEqual(saves, [
            (producer, RUN_KEY + name, path)
            for name, (producer, _, path) in expected.items()])
        self.assertCountEqual(consumers, [
            (consumer, RUN_KEY + name, path)
            for name, (_, consumer, path) in expected.items() if consumer])
        saved_pairs = [(key, path) for _, key, path in saves]
        self.assertCountEqual(
            [(key, path) for _, key, path, _ in exports], saved_pairs)
        for lookup in lookups:
            self.assertEqual(1, saved_pairs.count(lookup), lookup)

        jobs = workflow_jobs(JOINED)
        for job, key, path, step_id in exports:
            name = key.removeprefix(RUN_KEY)
            _, exporter, flag = EXPORTERS[expected[name][0]]
            self.assertEqual(exporter, job)
            required = f'env["{flag}_REQUIRED"]'
            if path == log:
                path = path.rsplit('/', 1)[0]
                required = '"false"'
            hit = '${{ steps.' + step_id + '.outputs.cache-hit }}'
            self.assertIn(f'            {name} {path} {hit}',
                          jobs[job].splitlines())
            self.assertIn(f'"{name}": {required},', jobs['export-run-evidence'])

    def assert_exact_cache_gate(self, restore, gate):
        self.assertIn('uses: actions/cache/restore@', restore)
        ids = re.findall(r'(?m)^        id: ([\w-]+)$', restore)
        self.assertEqual(1, len(ids), restore)
        condition = r'(?m)^        if: .+$'
        self.assertEqual(re.findall(condition, restore),
                         re.findall(condition, gate))
        lines = gate.splitlines()
        self.assertIn('        shell: pwsh', lines)
        self.assertIn('        env:', lines)
        self.assertIn(
            '          CACHE_HIT: ${{ steps.' + ids[0] + '.outputs.cache-hit }}',
            lines)
        self.assertIn(
            '        run: |\n'
            '          if ($env:CACHE_HIT -cne "true") {\n'
            '            throw ', gate)
        self.assertNotIn('continue-on-error:', gate)
        self.assertNotIn('startswith', gate.casefold())

    def test_strict_store_restores_require_immediate_exact_cache_hits(self):
        for filename, job, restores in (
                (PROTECTED, 'protected-package-sign-and-certify', (
                    'Download only the same-run resolved Store candidate',
                    'Download only the same-run reviewed runtime and Store '
                    'wheelhouse')),
                (INTAKE, 'verify-store-codec-profile', (
                    'Restore the same-run resolved FFmpeg evidence',
                    'Restore the same-run immutable PDFium rebuild')),
                (FFMPEG, 'windows-smoke', ('Restore rebuilt DLL and evidence',))):
            steps = workflow_jobs(filename)[job].split('\n      - name: ')[1:]
            names = [step.splitlines()[0] for step in steps]
            for name in restores:
                with self.subTest(filename=filename, restore=name):
                    index = names.index(name)
                    self.assert_exact_cache_gate(steps[index], steps[index + 1])

    def test_installed_smoke_save_is_confirmed_before_msix_removal(self):
        job = workflow_jobs(INTAKE)['verify-store-codec-profile']
        steps = job.split('\n      - name: ')[1:]
        names = [step.splitlines()[0] for step in steps]
        index = names.index('Save the development installed-smoke evidence')
        save, lookup, gate = steps[index:index + 3]
        self.assertIn('uses: actions/cache/save@', save)
        for step in (save, lookup):
            self.assertIn(
                '          key: ' + RUN_KEY +
                'EasySort-Store-development-installed-smoke-evidence',
                step.splitlines())
            self.assertIn('          path: build/installed-smoke-evidence',
                          step.splitlines())
        self.assertIn('          lookup-only: true', lookup.splitlines())
        self.assertNotIn('fail-on-cache-miss:', lookup)
        self.assertNotIn('        if:', lookup)
        self.assert_exact_cache_gate(lookup, gate)
        self.assertLess(index + 2, names.index(
            'Remove uploaded development MSIX copies'))

    def test_coordinator_evidence_directory_includes_run_attempt(self):
        path = PROJECT_ROOT / 'docs' / 'STORE_RELEASE_ORCHESTRATION.md'
        doc = path.read_text(encoding='utf-8')
        self.assertIn('store-candidate-$run_id-$attempt', doc)
        self.assertIn('store-candidate-<run_id>-<attempt>', doc)
        self.assertNotRegex(doc, r'store-candidate-\$run_id(?![-\w])')
        self.assertNotRegex(doc, r'store-candidate-<run_id>(?![-\w])')

    def test_only_joined_exports_have_write_permissions(self):
        exporters = {DRAFT, *(job for _, job, _ in EXPORTERS.values())}
        for filename in STORE_WORKFLOWS:
            text = (WORKFLOW_ROOT / filename).read_text(encoding='utf-8')
            with self.subTest(filename=filename):
                self.assertEqual(
                    ['  contents: read\n'],
                    re.findall(r'(?m)^permissions:\n((?:  .+\n)+)', text))
                for job, body in workflow_jobs(filename).items():
                    final = (filename, job) == (JOINED, 'export-run-evidence')
                    if filename == JOINED and not final:
                        self.assertNotIn('actions/caches', body)
                        self.assertNotIn('gh cache delete', body)
                        self.assertNotIn('DELETE', body)
                    if final or (filename == JOINED and job in exporters):
                        self.assertNotIn('actions/checkout', body)
                        expected = '      contents: write\n'
                        if final:
                            expected += '      actions: write\n'
                        self.assertEqual(
                            [expected],
                            re.findall(
                                r'(?m)^    permissions:\n((?:      .+\n)+)', body))
                    else:
                        self.assertNotIn('permissions:', body)
                        self.assertNotRegex(body, r'(contents|actions): write')

    def test_joined_exports_run_after_their_own_producers_even_on_failure(self):
        jobs = workflow_jobs(JOINED)
        final = jobs.pop('export-run-evidence')
        self.assertCountEqual(jobs.keys() - {DRAFT}, [
            name for producer, job, _ in EXPORTERS.values()
            for name in (producer, job)])
        self.assertIn('release_id: ${{ steps.draft.outputs.release_id }}',
                      jobs[DRAFT])
        needs = final.split('    needs:\n', 1)[1].split('    if:', 1)[0]
        self.assertCountEqual(jobs, re.findall(r'(?m)^      - ([\w-]+)$', needs))
        for producer, job, flag in EXPORTERS.values():
            with self.subTest(exporter=job):
                self.assertEqual([f'[{producer}, {DRAFT}]'], re.findall(
                    r'(?m)^    needs: (.+)$', jobs[job]))
                self.assertIn(f"needs.{job}.result == 'success'", final)
                self.assertIn(
                    flag + "_REQUIRED: ${{ needs." + producer +
                    ".result == 'success' }}", final)
                self.assertIn('SETS: |-', jobs[job])
                if job != 'export-ffmpeg-evidence':
                    self.assertIn('run: *package-sets', jobs[job])
                    self.assertIn('      - *draft-api\n      - *upload', jobs[job])
        for body in [final, *(jobs[j] for _, j, _ in EXPORTERS.values())]:
            self.assertRegex(body, r'(?m)^    if: always\(\)$')
            self.assertRegex(body, r'(?m)^    runs-on: ubuntu-latest$')
            self.assertNotIn('environment:', body)

    def test_joined_exports_share_streaming_zip_and_per_set_checksums(self):
        exporter = workflow_jobs(JOINED)['export-ffmpeg-evidence']
        for required in (
                'run: &package-sets |', 'while read -r name root hit',
                'package_set "$name" "$root" "$hit"', 'done <<< "$SETS"',
                '[[ $hit == true && -d $root && -n $(find "$root" -type f',
                'zip -0 -q -r -D -y -MM - .',
                'split -b 1900000000 -d -a 2 - "$archive.part"',
                'if [[ ! -f $archive.part01 ]]',
                'mv "$archive.part00" "$archive"',
                'cd assets && sha256sum "$name".zip* > "$name.sha256"'):
            self.assertIn(required, exporter)

    def test_joined_exports_append_only_to_a_single_draft(self):
        jobs = workflow_jobs(JOINED)
        first = jobs['export-ffmpeg-evidence']
        self.assertIn('concurrency: &native-exports', first)
        self.assertIn('group: store-evidence-run-${{ github.run_id }}-'
                      '${{ github.run_attempt }}', first)
        self.assertIn('cancel-in-progress: false', first)
        self.assertIn('concurrency: *native-exports',
                      jobs['export-pdfium-evidence'])
        self.assertIn('      - *draft-api\n      - &upload', first)
        for body in (first, jobs['export-run-evidence']):
            self.assertIn('GH_TOKEN: ${{ github.token }}', body)
            self.assertIn('PYTHONPATH: ${{ runner.temp }}', body)
            self.assertIn(
                'RELEASE_ID: ${{ needs.prepare-evidence-draft.outputs.release_id }}',
                body)
        joined = ''.join(jobs.values())
        for forbidden in ('--clobber', 'gh release delete', 'gh release edit',
                          'gh release upload', 'gh release create'):
            self.assertNotIn(forbidden, joined)
        self.assertEqual(1, joined.count('DELETE'))
        self.assertEqual(1, joined.count('api("--method", "POST", releases'))

    def test_final_export_requires_positive_verification_before_cleanup(self):
        final = workflow_jobs(JOINED)['export-run-evidence']
        self.assertNotIn('uses: actions/cache', final)
        self.assertNotIn('package_set', final)
        self.assertLess(final.index('      - *draft-api'), final.index('id: verify'))
        for required in (
                'Accept: application/octet-stream', 'SHA256SUMS.txt', 'notes.md',
                'GITHUB_STEP_SUMMARY', 'GITHUB_SHA', 'GH_TOKEN: ${{ github.token }}',
                "needs.prepare-evidence-draft.result == 'success'",
                "if: success() && !cancelled() && steps.verify.outputs.verified == 'true'",
                'VERIFIED: ${{ steps.verify.outputs.verified }}'):
            self.assertIn(required, final)
        self.assertNotIn('continue-on-error:', final)

    def test_checkout_never_persists_credentials(self):
        checkout_pattern = re.compile(
            r'^\s*uses:\s*actions/checkout@', re.M)
        for path in sorted(WORKFLOW_ROOT.glob('*.yml')):
            text = path.read_text(encoding='utf-8')
            checkout_count = len(checkout_pattern.findall(text))
            with self.subTest(path=path):
                self.assertEqual(
                    checkout_count,
                    text.count('persist-credentials: false'))

    def test_pr_windows_workflows_cancel_only_superseded_pr_runs(self):
        for filename in (
                'test-msix-toolchain-windows.yml',
                'test-store-profile-windows.yml'):
            text = (WORKFLOW_ROOT / filename).read_text(encoding='utf-8')
            with self.subTest(filename=filename):
                self.assertIn('concurrency:', text)
                self.assertIn(
                    'github.event.pull_request.number || github.ref', text)
                self.assertIn(
                    "cancel-in-progress: "
                    "${{ github.event_name == 'pull_request' }}", text)

    def test_dependabot_checks_for_github_action_updates(self):
        text = (PROJECT_ROOT / '.github' / 'dependabot.yml').read_text(
            encoding='utf-8')
        self.assertIn('package-ecosystem: "github-actions"', text)
        self.assertIn('directory: "/"', text)
        self.assertIn('interval: "weekly"', text)

    def test_windows_workflows_install_only_from_verified_wheelhouse(self):
        for filename, wheelhouse in (
                ('build-windows.yml', '.windows-wheelhouse'),
                ('test-store-profile-windows.yml',
                 '.windows-store-wheelhouse')):
            with self.subTest(filename=filename):
                text = (WORKFLOW_ROOT / filename).read_text(encoding='utf-8')
                self.assertIn('tools/prepare_windows_wheelhouse.py', text)
                self.assertIn('--verify-only', text)
                self.assertIn('--no-index', text)
                self.assertIn(f'--find-links {wheelhouse}', text)
                self.assertIn('--require-hashes', text)
                self.assertIn('wheelhouse.zip.sha256', text)

    def test_windows_batch_builds_bind_source_urls_to_origin_and_head(self):
        for filename in ('build_windows.bat', 'test_store_profile_windows.bat'):
            with self.subTest(filename=filename):
                text = (PROJECT_ROOT / filename).read_text(encoding='utf-8')
                self.assertIn('set "SOURCE_REPOSITORY="', text)
                self.assertIn(
                    r'git remote get-url origin ^| py.exe -3 tools\source_repository.py',
                    text)
                self.assertIn(
                    'if not defined SOURCE_REPOSITORY goto source_metadata_missing',
                    text)
                self.assertIn('Source-Repository: %SOURCE_REPOSITORY%', text)
                self.assertIn(
                    'Source-Tree: %SOURCE_REPOSITORY%/tree/%SOURCE_COMMIT%', text)
                self.assertIn(
                    'Source-Archive-URL: %SOURCE_REPOSITORY%/archive/%SOURCE_COMMIT%.zip',
                    text)

    def test_batch_origin_filter_only_outputs_valid_github_urls(self):
        expected = 'https://github.com/Example-Org/My_Repo'
        for origin, result in (
                ('git@github.com:Example-Org/My_Repo.git', expected),
                ('git@github.com:Example-Org/My_Repo.git/', expected),
                (expected, expected),
                (expected + '.git/', expected),
                ('', None),
                ('git@example.org:owner/repo.git', None),
                ('https://example.org/owner/repo', None),
                (expected + '.git.git', None),
                (expected + '\n' + expected, None),
                (expected + '/tree/main', None)):
            with self.subTest(origin=origin):
                completed = subprocess.run(
                    [sys.executable, 'tools/source_repository.py'],
                    cwd=PROJECT_ROOT, input=origin + '\n' if origin else '',
                    text=True, capture_output=True)
                if result is None:
                    self.assertNotEqual(completed.returncode, 0)
                    self.assertEqual(completed.stdout, '')
                else:
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(completed.stdout, result + '\n')

    def test_windows_batch_builds_use_local_verified_wheelhouses(self):
        for filename in ('build_windows.bat', 'test_store_profile_windows.bat'):
            with self.subTest(filename=filename):
                text = (PROJECT_ROOT / filename).read_text(encoding='utf-8')
                self.assertIn('prepare_windows_wheelhouse.py', text)
                self.assertIn('--verify-only', text)
                self.assertIn('--no-index', text)
                self.assertIn('--find-links "%WHEELHOUSE%"', text)
                self.assertIn('--require-hashes', text)

    def test_windows_batch_builds_use_the_reviewed_python_runtime(self):
        for filename in ('build_windows.bat', 'test_store_profile_windows.bat'):
            with self.subTest(filename=filename):
                text = (PROJECT_ROOT / filename).read_text(encoding='utf-8')
                self.assertIn('prepare_windows_python_runtime.py', text)
                self.assertIn('.python-runtime\\python.exe', text)
                self.assertIn('(3, 14, 10)', text)
                self.assertIn('--python-version 3.14', text)
                self.assertIn('--abi cp314', text)
                self.assertIn('--runtime-manifest', text)
                self.assertIn(
                    'WINDOWS-PYTHON-RUNTIME-MANIFEST.json', text)
                self.assertIn('PYTHON-RUNTIME-LICENSE.txt', text)
                self.assertIn('PYTHONDONTWRITEBYTECODE=1', text)
                self.assertIn('-m venv --clear "%BUILD_ENV%"', text)
                self.assertIn('Scripts\\python.exe', text)
                self.assertIn('--verify-only', text)
                self.assertNotRegex(
                    text, r'"%BASE_PYTHON%"\s+-m\s+pip(?:\s|$)')
                self.assertNotIn('3.12.14', text)
                self.assertNotIn('cp312', text)

    def test_windows_builds_keep_the_verified_runtime_immutable(self):
        for filename in (
                'build-windows.yml', 'test-msix-toolchain-windows.yml',
                'test-store-profile-windows.yml',
                'verify-ffmpeg-relink.yml'):
            with self.subTest(filename=filename):
                text = (WORKFLOW_ROOT / filename).read_text(encoding='utf-8')
                self.assertIn('PYTHONDONTWRITEBYTECODE: "1"', text)
                self.assertIn('-m venv --clear .build-', text)
                self.assertIn('Scripts/python.exe', text)
                self.assertIn('sys.prefix != sys.base_prefix', text)
                self.assertIn('Reverify the immutable Python runtime', text)
                self.assertNotRegex(
                    text, r'\$basePython\s+-m\s+pip(?:\s|`)')

    def test_store_candidate_uses_only_store_profile_evidence(self):
        workflow = (
            WORKFLOW_ROOT / 'test-store-profile-windows.yml').read_text(
                encoding='utf-8')
        batch = (PROJECT_ROOT / 'test_store_profile_windows.bat').read_text(
            encoding='utf-8')
        for label, text in (('workflow', workflow), ('batch', batch)):
            with self.subTest(path=label):
                self.assertIn('requirements-windows-store.lock', text)
                self.assertIn(
                    'WINDOWS-STORE-WHEELHOUSE-MANIFEST.json', text)
                self.assertIn('Build-Profile: store-no-heif', text)
                self.assertIn('prepare_pydantic_cargo_sources.py', text)
                self.assertIn('audit_windows_binaries.py', text)
                self.assertIn('audit_local_network_policy.py', text)
                self.assertIn('LOCAL-NETWORK-POLICY.json', text)
                self.assertIn('LOCAL-NETWORK-AUDIT.json', text)
                self.assertIn('EasySort-Source.zip', text)
                self.assertIn('--source-commit', text)
                self.assertIn('build_msix.py', text)
                self.assertIn('verify_msix_roundtrip.py', text)
                self.assertIn('--profile store-no-heif', text)
                self.assertIn('--development-candidate', text)
                self.assertNotIn('-r requirements-windows.lock', text)
                self.assertNotIn('--lock requirements-windows.lock', text)
                self.assertNotIn(
                    'dist/EasySort/WINDOWS-WHEELHOUSE-MANIFEST.json', text)
                self.assertNotIn(
                    'dist\\EasySort\\WINDOWS-WHEELHOUSE-MANIFEST.json', text)

    def test_standard_source_build_declares_standard_profile(self):
        workflow = (WORKFLOW_ROOT / 'build-windows.yml').read_text(
            encoding='utf-8')
        batch = (PROJECT_ROOT / 'build_windows.bat').read_text(
            encoding='utf-8')
        for label, text in (('workflow', workflow), ('batch', batch)):
            with self.subTest(path=label):
                self.assertIn('Build-Profile: standard', text)
                self.assertIn('--profile standard', text)

    def test_standard_build_checks_the_exact_pdfium_license_directory(self):
        workflow = (WORKFLOW_ROOT / 'build-windows.yml').read_text(
            encoding='utf-8')
        self.assertIn(
            'Third-Party Licenses/python/pypdfium2-5.15.2', workflow)
        self.assertIn(
            'Test-Path -LiteralPath $pdfiumLicenseRoot -PathType Container',
            workflow)

    def test_ffmpeg_release_evidence_is_attached_to_store_source_bundle(self):
        workflow = (WORKFLOW_ROOT / 'verify-ffmpeg-relink.yml').read_text(
            encoding='utf-8')
        self.assertIn('--lock "requirements-windows-store.lock"', workflow)
        self.assertIn('--profile store-no-heif', workflow)
        self.assertIn('ffmpeg-store-source-bundle', workflow)
        self.assertIn('--input-evidence', workflow)
        self.assertIn('ffmpeg_relink.py attach', workflow)
        self.assertIn('ffmpeg_relink.py verify-attachment', workflow)
        self.assertIn('ffmpeg_toolchain_archive.py verify', workflow)
        self.assertIn('--toolchain-archive', workflow)
        self.assertIn('ubuntu-toolchain-archive', workflow)
        verify_final_block = workflow.split(
            'ffmpeg_relink.py verify-final', 1)[1].split(
                'if ($LASTEXITCODE', 1)[0]
        attach_block = workflow.split(
            'ffmpeg_relink.py attach', 1)[1].split(
                'if ($LASTEXITCODE', 1)[0]
        self.assertNotIn('--toolchain-archive', verify_final_block)
        self.assertIn('--toolchain-archive', attach_block)
        self.assertEqual(workflow.count('--toolchain-archive'), 1)
        self.assertIn('python-version: "3.14.10"', workflow)
        self.assertIn('prepare_windows_python_runtime.py', workflow)
        self.assertIn('prepare_windows_wheelhouse.py', workflow)
        self.assertIn('store_candidate_handoff.py create', workflow)
        self.assertIn('store_candidate_handoff.py verify', workflow)
        self.assertIn('STORE-CANDIDATE-HANDOFF.json', workflow)
        self.assertIn('--verify-only', workflow)
        self.assertIn('--no-index', workflow)
        self.assertIn('--find-links .windows-store-wheelhouse', workflow)
        self.assertIn('EASYSORT_RELEASE_PYTHON', workflow)
        self.assertNotIn('-r requirements-windows.lock', workflow)
        self.assertNotIn('python-version: "3.12.14"', workflow)

    def test_store_review_candidate_consumes_only_same_run_native_evidence(self):
        caller = (
            WORKFLOW_ROOT / 'prepare-store-review-candidate.yml').read_text(
                encoding='utf-8')
        consumer = (
            WORKFLOW_ROOT / 'test-store-profile-windows.yml').read_text(
                encoding='utf-8')
        self.assertIn('workflow_dispatch:', caller)
        self.assertNotIn('pull_request:', caller)
        self.assertIn(
            'needs: [verified-ffmpeg-sources, verified-pdfium-rebuild, '
            'export-ffmpeg-evidence, export-pdfium-evidence]',
            workflow_jobs(JOINED)['unsigned-store-review-candidate'])
        self.assertIn(
            'use_resolved_ffmpeg_evidence: true', caller)
        self.assertIn('workflow_call:', consumer)
        self.assertIn('use_resolved_ffmpeg_evidence:', consumer)
        self.assertIn('use_resolved_pdfium_evidence: true', caller)
        self.assertIn('use_resolved_pdfium_evidence:', consumer)
        for producer in ('ffmpeg', 'pdfium'):
            self.assertIn(
                'if: ${{ inputs.use_resolved_' + producer + '_evidence }}\n'
                '        uses: actions/cache/restore@', consumer)
        self.assertIn('key: ' + RUN_KEY + 'ffmpeg-relink-evidence', consumer)
        self.assertIn('path: build/resolved-ffmpeg-evidence', consumer)
        self.assertIn(
            'key: ' + RUN_KEY + 'pdfium-immutable-rebuild-evidence', consumer)
        self.assertIn(
            'path: build/resolved-pdfium-evidence', consumer)
        self.assertNotIn('\n          run-id:', consumer)
        self.assertNotIn('\n          repository:', consumer)
        self.assertNotIn('\n          github-token:', consumer)
        self.assertIn('store_candidate_handoff.py verify', consumer)
        self.assertIn('--repository $env:GITHUB_REPOSITORY', consumer)
        self.assertIn('--source-commit $env:GITHUB_SHA', consumer)
        self.assertIn('--run-id $env:GITHUB_RUN_ID', consumer)
        self.assertIn('--run-attempt $env:GITHUB_RUN_ATTEMPT', consumer)
        self.assertIn('tools/ffmpeg_relink.py verify-attachment', consumer)
        self.assertIn('rebuild_pdfium_pinned.py', consumer)
        self.assertIn('prepare_pdfium_material_bundle.py prepare', consumer)
        self.assertIn('replace-bundle', consumer)
        self.assertIn('verify-bundle', consumer)
        self.assertIn('tools/finalize_compiled_sources.py', consumer)
        self.assertIn(
            'dist/EasySort/STORE-CANDIDATE-HANDOFF.json', consumer)
        self.assertIn(
            'store-development-staging/STORE-CANDIDATE-HANDOFF.json',
            consumer)
        self.assertIn(
            'store-development-staging/PDFIUM-REBUILD-HANDOFF.json',
            consumer)

    def test_store_review_candidate_never_signs_or_submits(self):
        caller = (
            WORKFLOW_ROOT / 'prepare-store-review-candidate.yml').read_text(
                encoding='utf-8').casefold()
        for forbidden in (
                'signtool', 'sign_msix.py', 'partner center api',
                'client_secret', 'certificate_password'):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, caller)

    def test_store_candidate_runs_strict_smoke_in_installed_package_context(self):
        workflow = (
            WORKFLOW_ROOT / 'test-store-profile-windows.yml').read_text(
                encoding='utf-8')
        live_tool = (
            PROJECT_ROOT / 'tools' / 'store_vclibs_installed_smoke.py'
        ).read_text(encoding='utf-8')
        worker = (PROJECT_ROOT / 'sort_photos_ai_worker.py').read_text(
            encoding='utf-8')
        for required in (
                'New-SelfSignedCertificate',
                '-KeyExportPolicy NonExportable',
                '2.5.29.19={text}',
                '$parsedBasicConstraints.CertificateAuthority',
                'must have basic constraints',
                'must be an end entity',
                'Cert:\\CurrentUser\\TrustedPeople',
                'Cert:\\CurrentUser\\Root',
                'The ephemeral development certificate must remain untrusted.',
                'The ephemeral development certificate remains untrusted.',
                'Signing the development-only installed-smoke MSIX.',
                'verify-development-signature',
                '$signedSizeBeforeVerify',
                '$signedHashBeforeVerify',
                'The signed development MSIX changed during verification.',
                'The signed development MSIX changed during registration.',
                'AllowDevelopmentWithoutDevLicense',
                'Registering the roundtrip-verified loose development package.',
                'Running the Worker in the installed package context.',
                'signtool.exe',
                'Add-AppxPackage -Path $framework',
                'Add-AppxPackage -Register $looseManifest',
                '$frameworkAddAttempted = $true',
                'if ($frameworkAddAttempted)',
                'Get-CompatibleVclibsFrameworks',
                '$frameworkMinimumVersion',
                '$_.PublisherId -eq $frameworkPublisherId',
                '$_.PackageFamilyName -eq $frameworkFamilyName',
                '"$($_.Architecture)" -eq "X64"',
                '([version]"$($_.Version)") -ge',
                '-and $_.IsDevelopmentMode -is [bool]',
                '-and $_.IsDevelopmentMode -eq $false',
                '"$($_.SignatureKind)" -eq "Store"',
                '$resolvedFrameworkFullName',
                '--framework-package-full-name',
                'Installing the pinned Microsoft-signed VCLibs fallback.',
                'More than one compatible x64 VCLibs framework is registered.',
                '--loose-layout $loose',
                'System32\\icacls.exe',
                '*S-1-15-2-1:(OI)(CI)(RX)',
                '/T /C /Q',
                'tools/store_vclibs_installed_smoke.py record',
                'tools/store_vclibs_installed_smoke.py verify',
                'tools/store_vclibs_installed_smoke.py resolve-blocker',
                'tools/store_vclibs_installed_smoke.py verify-resolution',
                'Remove-AppxPackage -Package $item.PackageFullName',
                'foreach ($certificatePath in $certificatePaths)',
                'Remove-Item -LiteralPath $certificatePath',
                'Microsoft.VCLibs.x64.14.00.Desktop.appx',
                'INSTALLED-MSIX-VCLIBS-SMOKE.json'):
            with self.subTest(required=required):
                self.assertIn(required, workflow)
        self.assertIn('} finally {', workflow)
        self.assertEqual(workflow.count('Cert:\\CurrentUser\\Root'), 3)
        self.assertIn('Public-Release-Ready: false', workflow)
        self.assertNotIn('tools/sign_msix.py', workflow)
        self.assertNotIn('certutil.exe', workflow)
        self.assertNotIn('certificate_password', workflow.casefold())
        self.assertNotIn('client_secret', workflow.casefold())
        self.assertNotIn('Cert:\\LocalMachine', workflow)
        self.assertNotIn('Export-PfxCertificate', workflow)
        self.assertNotIn('Export-Certificate', workflow)
        self.assertNotIn('Import-Certificate', workflow)
        self.assertNotIn('-AllowUnsigned', workflow)
        self.assertNotIn('Set-ItemProperty', workflow)
        self.assertNotIn('New-ItemProperty', workflow)
        self.assertNotIn(
            'Add-AppxPackage -Path $signed -DependencyPath $framework',
            workflow)
        self.assertNotIn(
            '-CertStoreLocation "Cert:\\CurrentUser\\Root"', workflow)
        certificate_cleanup = workflow.split(
            '$certificatePaths = @(', 1)[1].split(
                'foreach ($certificatePath', 1)[0]
        self.assertIn('Cert:\\CurrentUser\\TrustedPeople', certificate_cleanup)
        self.assertIn('Cert:\\CurrentUser\\Root', certificate_cleanup)
        self.assertIn('Cert:\\CurrentUser\\My', certificate_cleanup)
        development_step_header = workflow.split(
            '- name: Register the development package and prove the Store-signed '
            'VCLibs runtime', 1)[1].split('run: |', 1)[0]
        self.assertIn('timeout-minutes: 30', development_step_header)
        self.assertNotRegex(workflow, r'(?i)signtool(?:\.exe)?\s+sign[^\n]*/tr')
        for live_required in (
                'Get-AppxPackage', 'Invoke-CommandInDesktopPackage',
                '-PreventBreakaway',
                '--numpy-vclibs-smoke-test', '--require-store-framework',
                'record_live_evidence'):
            with self.subTest(live_required=live_required):
                self.assertIn(live_required, live_tool)
        for authenticity_marker in (
                'framework.IsDevelopmentMode',
                'framework.SignatureKind',
                'framework_is_development_mode',
                'framework_signature_kind',
                'Loaded msvcp140.dll bytes:',
                'Loaded reference VCLibs runtime bytes differ from policy',
                'Loaded VCLibs runtime path differs from live Appx state'):
            with self.subTest(authenticity_marker=authenticity_marker):
                self.assertIn(authenticity_marker, live_tool)
        self.assertIn('def _sha256_and_size', worker)
        self.assertIn('Loaded msvcp140.dll bytes:', worker)
        for removed_claim in (
                '--package-full-name', '--package-family-name'):
            self.assertNotIn(removed_claim, workflow)
        protected = (
            WORKFLOW_ROOT / 'protected-store-release.yml').read_text(
                encoding='utf-8')
        self.assertNotIn('Cert:\\CurrentUser\\Root', protected)
        self.assertNotIn('certutil.exe', protected)
        self.assertNotIn('New-SelfSignedCertificate', protected)
        self.assertNotIn('verify-development-signature', protected)

    def test_appx_steps_use_native_windows_powershell(self):
        candidate = (
            WORKFLOW_ROOT / 'test-store-profile-windows.yml').read_text(
                encoding='utf-8')
        protected = (
            WORKFLOW_ROOT / 'protected-store-release.yml').read_text(
                encoding='utf-8')
        cases = (
            (candidate,
             '- name: Register the development package and prove the Store-signed '
             'VCLibs runtime'),
            (protected,
             '- name: Remove only managed outputs from an earlier runner job'),
            (protected,
             '- name: Install the self-signed test MSIX and prove its Store-signed VCLibs '
             'runtime'),
            (protected,
             '- name: Recheck protected-runner package cleanup'),
        )
        for workflow, step_name in cases:
            with self.subTest(step=step_name):
                header = workflow.split(step_name, 1)[1].split('run: |', 1)[0]
                self.assertIn('shell: powershell', header)
                self.assertNotIn('shell: pwsh', header)

    def test_expected_missing_heif_package_does_not_leak_failure_exit_code(self):
        workflow = (
            WORKFLOW_ROOT / 'test-store-profile-windows.yml').read_text(
                encoding='utf-8')
        step = workflow.split(
            '- name: Confirm pillow-heif was not installed', 1)[1].split(
                '- name: Reverify the immutable Python runtime', 1)[0]
        self.assertIn('$LASTEXITCODE -eq 0', step)
        self.assertRegex(step, r'(?m)^\s+exit 0\s*$')

    def test_store_smoke_evidence_is_retained_without_private_key(self):
        workflow = (
            WORKFLOW_ROOT / 'test-store-profile-windows.yml').read_text(
                encoding='utf-8')
        smoke = workflow.split(
            '- name: Stage the development installed-smoke evidence', 1)[1]
        smoke = smoke.split(
            '- name: Remove uploaded development MSIX copies', 1)[0]
        self.assertIn('uses: actions/cache/save@', smoke)
        self.assertIn(
            'EasySort-Store-development-installed-smoke.msix', smoke)
        self.assertIn('installed-msix-vclibs-smoke.log', smoke)
        self.assertIn('vclibs-installed-source-resolution/manifest.json', smoke)
        self.assertIn(
            'artifacts/Microsoft.VCLibs.x64.14.00.Desktop.appx',
            smoke)
        self.assertNotIn('.release-cache/vclibs/', smoke)
        self.assertNotIn('.pfx', smoke.casefold())
        self.assertNotIn(
            'easysort-development-msix-smoke.cer', smoke.casefold())

    def test_protected_release_automates_strict_signing_but_not_submission(self):
        workflow = (
            WORKFLOW_ROOT / 'protected-store-release.yml').read_text(
                encoding='utf-8')
        for required in (
                'workflow_dispatch:',
                'environment: microsoft-store-production',
                'runs-on: [self-hosted, Windows, X64]',
                'uses: ./.github/workflows/verify-ffmpeg-relink.yml',
                'uses: ./.github/workflows/test-store-profile-windows.yml',
                'key: ' + RUN_KEY + 'EasySort-Store-development-candidate-do-not-submit',
                'tools/promote_store_release_bundle.py promote',
                'tools/promote_store_release_bundle.py verify',
                'tools/build_msix.py',
                'tools/verify_msix_roundtrip.py package',
                '--strict-release',
                'tools/sign_msix.py',
                'tools/run_wack.py test',
                'Add-AppxPackage -Path $signed -ForceApplicationShutdown',
                'Add-AppxPackage -Path $framework',
                '--framework-package-full-name',
                'Get-CompatibleVclibsFrameworks',
                'schema_version = 3',
                'framework_added = $frameworkAddAttempted',
                '$frameworkMinimumVersion',
                '$_.PublisherId -eq $frameworkPublisherId',
                '$_.PackageFamilyName -eq $frameworkFamilyName',
                '"$($_.Architecture)" -eq "X64"',
                '([version]"$($_.Version)") -ge',
                '-and $_.IsDevelopmentMode -is [bool]',
                '-and $_.IsDevelopmentMode -eq $false',
                '"$($_.SignatureKind)" -eq "Store"',
                '$frameworkAddedFullName',
                '$resolvedFrameworkFullName',
                'if ($frameworkAddAttempted)',
                'tools/store_signed_install_smoke.py record',
                'tools/store_signed_install_smoke.py verify',
                'SIGNED-MSIX-INSTALLED-VCLIBS-SMOKE.json',
                'Remove-AppxPackage -Package $item.PackageFullName',
                'tools/release_readiness.py',
                '--require-automated',
                'ready_for_public_store_release -ne $false',
                'manual_approval_required -ne $true',
                'manual-submission-required',
        ):
            with self.subTest(required=required):
                self.assertIn(required, workflow)
        self.assertNotIn('pull_request:', workflow)
        self.assertNotIn('--report-only', workflow)
        self.assertNotIn(
            'Add-AppxPackage -Path $signed -DependencyPath $framework',
            workflow)
        download = workflow.split(
            '- name: Download only the same-run resolved Store candidate',
            1)[1].split('- name: Validate protected environment inputs', 1)[0]
        for forbidden in ('run-id:', 'repository:', 'github-token:'):
            self.assertNotIn(forbidden, download)
        folded = workflow.casefold()
        for forbidden in (
                'client_secret', 'certificate_password',
                'uses: microsoft/store', 'invoke-restmethod',
                'gh release create', 'azure/login'):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, folded)
        for removed_claim in (
                '--package-full-name', '--package-family-name'):
            self.assertNotIn(removed_claim, workflow)

    def test_protected_release_uses_same_run_reviewed_python_environment(self):
        workflow = (
            WORKFLOW_ROOT / 'protected-store-release.yml').read_text(
                encoding='utf-8')
        provision = workflow.split(
            '- name: Provision the reviewed protected-release Python '
            'environment', 1)[1].split(
                '- name: Validate protected environment inputs', 1)[0]
        remainder = workflow.split(
            '- name: Validate protected environment inputs', 1)[1]
        self.assertIn(
            'key: ' + RUN_KEY + 'EasySort-Store-profile-Windows-x64-wheelhouse',
            workflow)
        self.assertIn('path: build/protected-wheelhouse', workflow)
        self.assertIn('EasySort-Store-profile-Windows-x64-wheelhouse.zip',
                      provision)
        self.assertIn('python-3.14.10-amd64.zip.sha256', provision)
        self.assertIn('Assert-Sha256Sidecar', provision)
        self.assertIn('The Store wheelhouse ZIP contains a non-flat entry',
                      provision)
        self.assertIn('$hasher.ComputeHash($stream)', provision)
        self.assertIn('The Store wheelhouse ZIP entry set is not exact',
                      provision)
        self.assertIn('tools/prepare_windows_python_runtime.py', provision)
        self.assertIn('--no-index', provision)
        self.assertIn('--find-links .windows-store-wheelhouse', provision)
        self.assertIn('--require-hashes', provision)
        self.assertIn('--only-binary=:all:', provision)
        self.assertIn('tools/windows_lock.py verify', provision)
        self.assertIn('tools/prepare_windows_wheelhouse.py', provision)
        self.assertIn('--verify-only', provision)
        self.assertLess(
            provision.index('--require-hashes'),
            provision.index('tools/windows_lock.py verify'))
        self.assertIn('EASYSORT_RELEASE_PYTHON=$releasePython', provision)
        self.assertNotRegex(remainder, r'(?m)^\s+python\s+tools/')
        for tool in (
                'promote_store_release_bundle.py', 'store_disk_budget.py',
                'build_msix.py', 'verify_msix_roundtrip.py', 'sign_msix.py',
                'run_wack.py', 'store_signed_install_smoke.py',
                'release_readiness.py'):
            with self.subTest(tool=tool):
                invocation = remainder.split(f'tools/{tool}', 1)[0]
                self.assertIn(
                    '$env:EASYSORT_RELEASE_PYTHON', invocation[-100:])
        cleanup = workflow.split(
            '- name: Remove only managed outputs from an earlier runner job',
            1)[1].split(
                '- name: Download only the same-run resolved Store candidate',
                1)[0]
        for managed in (
                'build/protected-wheelhouse', '.protected-release-venv',
                '.windows-store-wheelhouse', '.python-runtime',
                '.release-cache/python'):
            self.assertIn(f'"{managed}"', cleanup)

    def test_protected_release_candidate_cache_retains_the_complete_bundle(self):
        workflow = (
            WORKFLOW_ROOT / 'test-store-profile-windows.yml').read_text(
                encoding='utf-8')
        candidate = workflow.split(
            '- name: Stage the complete development candidate for protected '
            'review', 1)[1]
        self.assertIn(
            'Copy-Item -LiteralPath "dist/EasySort" -Destination "$target/dist" '
            '-Recurse', candidate)
        self.assertNotIn('development-unsigned.msix', candidate)
        self.assertNotIn('development-installed-smoke.msix', candidate)

    def test_store_workflows_budget_and_remove_large_intermediates(self):
        candidate = (
            WORKFLOW_ROOT / 'test-store-profile-windows.yml').read_text(
                encoding='utf-8')
        protected = (
            WORKFLOW_ROOT / 'protected-store-release.yml').read_text(
                encoding='utf-8')
        for required in (
                'tools/store_disk_budget.py',
                'store-source-copy-disk-budget.json',
                'store-msix-roundtrip-disk-budget.json',
                'Remove-Item -LiteralPath $path -Recurse -Force',
                'build/resolved-ffmpeg-evidence',
                'build/resolved-pdfium-evidence',
                'build/msix/store-development-staging',
                'build/msix/store-development-unpacked',
                'EasySort-Store-development-installed-smoke-evidence'):
            with self.subTest(scope='candidate', required=required):
                self.assertIn(required, candidate)
        for required in (
                'tools/store_disk_budget.py',
                'protected-store-disk-budget.json',
                'build/msix/protected-release-staging',
                'build/msix/protected-release-unpacked'):
            with self.subTest(scope='protected', required=required):
                self.assertIn(required, protected)

    def test_ffmpeg_workflow_passes_toolchain_archive_to_attachment_only(self):
        workflow = (WORKFLOW_ROOT / 'verify-ffmpeg-relink.yml').read_text(
            encoding='utf-8')
        first_verify = workflow.split(
            'tools/ffmpeg_relink.py verify-final', 1)[1].split(
                'if ($LASTEXITCODE', 1)[0]
        attach = workflow.split(
            'tools/ffmpeg_relink.py attach', 1)[1].split(
                'if ($LASTEXITCODE', 1)[0]
        self.assertNotIn('--toolchain-archive', first_verify)
        self.assertIn('--toolchain-archive $toolchainArchive', attach)

    def test_protected_release_uses_nonhidden_retained_vclibs_appx(self):
        workflow = (
            WORKFLOW_ROOT / 'protected-store-release.yml').read_text(
                encoding='utf-8')
        self.assertIn(
            'build/protected-candidate/artifacts/'
            'Microsoft.VCLibs.x64.14.00.Desktop.appx', workflow)
        self.assertNotIn(
            'build/protected-candidate/.release-cache/vclibs/', workflow)

    def test_protected_runner_recovers_install_state_outside_checkout(self):
        workflow = (
            WORKFLOW_ROOT / 'protected-store-release.yml').read_text(
                encoding='utf-8')
        cleanup = workflow.split(
            '- name: Remove only managed outputs from an earlier runner job',
            1)[1].split(
                '- name: Download only the same-run resolved Store candidate',
                1)[0]
        self.assertIn('.easysort-protected-state', cleanup)
        self.assertIn('EASYSORT_PERSISTENT_CLEANUP_STATE', cleanup)
        self.assertIn('Prior protected-run cleanup state is invalid', cleanup)
        self.assertIn('Remove-AppxPackage', cleanup)
        self.assertLess(
            cleanup.index('Prior protected-run cleanup state is invalid'),
            cleanup.index('$managed = @('))
        self.assertNotIn(
            'artifacts/signed-msix-install-cleanup-state.json', workflow)
        self.assertIn('schema_version = 3', workflow)
        self.assertIn('$state.framework_added', workflow)
        self.assertIn('$stateFrameworkAdded', cleanup)


class DraftEvidenceTests(unittest.TestCase):
    build = 'ffmpeg-relink-build'
    smoke = 'ffmpeg-relink-evidence'
    pdfium = 'pdfium-immutable-rebuild-evidence'
    gn_log = 'pdfium-gn-gen-failure-log'

    @staticmethod
    def checksum(filename, content):
        return f'{hashlib.sha256(content).hexdigest()}  {filename}\n'.encode()

    def evidence(self, name, *suffixes):
        files = {name + '.zip' + suffix: b'archive' + suffix.encode()
                 for suffix in suffixes or ('',)}
        files[name + '.sha256'] = b''.join(
            self.checksum(key, value) for key, value in files.items())
        return files

    def complete_evidence(self):
        files = self.evidence(self.build, '.part00', '.part01')
        for name in (self.smoke, self.pdfium,
                     'EasySort-Store-profile-Windows-x64-wheelhouse',
                     'EasySort-Store-development-installed-smoke-evidence',
                     'EasySort-Store-development-candidate-do-not-submit'):
            files.update(self.evidence(name))
        return files

    releases = 'repos/example/project/releases'
    caches = 'repos/example/project/actions/caches'
    endpoint = f'https://uploads.github.com/{releases}/42/assets'
    tag = 'store-evidence-run-123-2'
    alias = 'untagged-dfe7376ba558a7c4c1b3'
    all_producers = ('FFMPEG', 'PDFIUM', 'INTAKE')

    def prepare(self, files, required=all_producers):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.output = self.root / 'output'
        self.env = {
            'GITHUB_WORKSPACE': directory.name, 'GITHUB_RUN_ID': '123',
            'GITHUB_RUN_ATTEMPT': '2', 'GITHUB_SHA': 'a' * 40,
            'GITHUB_REPOSITORY': 'example/project', 'GH_TOKEN': 'test',
            'RELEASE_ID': '42', 'EXPORTS_SUCCEEDED': 'true',
            'GITHUB_OUTPUT': str(self.output),
            'GITHUB_STEP_SUMMARY': str(self.root / 'summary'),
        }
        for _, _, flag in EXPORTERS.values():
            self.env[flag + '_REQUIRED'] = str(flag in required).lower()
        self.release = {
            'name': self.tag, 'tag_name': self.tag, 'target_commitish': 'a' * 40,
            'id': 42, 'draft': True, 'upload_url': self.endpoint + '{?name,label}'}
        self.listed = [self.release.copy()]
        self.files = files.copy()
        self.assets = {name: self.asset(name, data, i)
                       for i, (name, data) in enumerate(files.items(), 1)}
        self.unavailable = None
        self.writes = []
        self.cache_calls = []

    @staticmethod
    def asset(name, data, asset_id):
        return {'name': name, 'id': asset_id, 'state': 'uploaded',
                'size': 1900000000 if name.endswith('.part00') else len(data),
                'digest': 'sha256:' + hashlib.sha256(data).hexdigest()}

    def github(self, command, *, input=None):
        # Only mock the API boundary. Paginate releases, assets and caches and
        # keep the results of actual upload commands visible to later reads.
        if command[0] == 'curl':
            self.writes.append('upload')
            path = Path(command[command.index('--upload-file') + 1])
            self.assertEqual(self.endpoint + '?name=' + path.name, command[-1])
            self.assertEqual('POST', command[command.index('--request') + 1])
            self.assertEqual(b'Authorization: Bearer test\n', input)
            self.assertNotIn(path.name, self.files)
            self.files[path.name] = data = path.read_bytes()
            asset = self.asset(path.name, data, len(self.assets) + 1)
            self.assets[path.name] = asset
            return json.dumps(asset).encode()

        self.assertEqual(['gh', 'api'], command[:2])
        if '--method' in command:
            method, url = command[3:5]
            if method == 'DELETE':
                self.cache_calls.append(url)
                return b''
            self.writes.append(method)
            if method == 'POST':
                self.assertEqual(self.releases, url)
                for arg in ('draft=true', 'name=' + self.tag,
                            'tag_name=' + self.tag, 'target_commitish=' + 'a' * 40):
                    self.assertIn(arg, command)
                self.listed.append(self.release.copy())
            else:
                self.assertEqual('PATCH', method)
                self.assertEqual(self.releases + '/42', url)
                self.assertEqual('body=' + self.files['notes.md'].decode(), command[-1])
                self.release['body'] = command[-1][5:]
            return json.dumps(self.release).encode()

        url = command[-1]
        if '--paginate' in command:
            self.assertIn('--slurp', command)
            if url == self.caches + '?per_page=100':
                self.cache_calls.append(url)
                keys = ['easysort-run-123-1-build', 'easysort-run-123-2-build',
                        'easysort-run-123-20-build', 'easysort-run-1234-2-build',
                        'easysort-run-123-2-evidence', 'material-cache']
                caches = [{'key': key, 'id': i} for i, key in enumerate(keys, 1)]
                return json.dumps([{'actions_caches': page}
                                   for page in (caches[:3], caches[3:])]).encode()
            if url == self.releases + '?per_page=100':
                records = self.listed
            else:
                self.assertEqual(self.releases + '/42/assets?per_page=100', url)
                records = list(self.assets.values())
            return json.dumps([records[:1], records[1:]]).encode()
        if url == self.releases + '/42':
            return json.dumps(self.release).encode()
        self.assertIn('Accept: application/octet-stream', command)
        self.assertTrue(url.startswith(self.releases + '/assets/'))
        asset_id = int(url.rsplit('/', 1)[1])
        name = next(n for n, a in self.assets.items() if a['id'] == asset_id)
        self.assertTrue(name.endswith('.sha256'))
        if name == f'{self.unavailable}.sha256':
            raise subprocess.CalledProcessError(1, command)
        return self.files[name]

    def run_step(self, step):
        jobs = workflow_jobs(JOINED)
        final = jobs['export-run-evidence']
        job, marker = {
            'pin': (jobs[DRAFT], 'id: draft'),
            'upload': (jobs['export-ffmpeg-evidence'], '- &upload'),
            'verify': (final, 'id: verify'),
            'cleanup': (final, '- name: Remove only this attempt'),
        }[step]
        script = job.split(marker, 1)[1].split('        run: |\n', 1)[1]
        script = re.split(r'\n {0,9}\S', script, maxsplit=1)[0]
        helper = jobs[DRAFT].split("<<'PY'\n", 1)[1].split('\n          PY\n', 1)[0]
        module = types.ModuleType('store_draft')
        with (mock.patch.dict(os.environ, self.env, clear=True),
              mock.patch.dict(sys.modules, store_draft=module),
              mock.patch.object(subprocess, 'check_output', side_effect=self.github)):
            exec(compile(textwrap.dedent(helper), 'store_draft.py', 'exec'),
                 module.__dict__)
            exec(compile(textwrap.dedent(script), JOINED, 'exec'), {})

    def check_cleanup(self, allowed):
        # Exercise even the normally skipped cleanup script with the real
        # verifier output. Missing output (including interruption) must be safe.
        output = self.output.read_text() if self.output.exists() else ''
        self.env['VERIFIED'] = dict(line.split('=', 1) for line in
                                    output.splitlines()).get('verified', '')
        if allowed:
            self.run_step('cleanup')
            self.assertEqual([self.caches + '?per_page=100', self.caches + '/2',
                              self.caches + '/5'], self.cache_calls)
        else:
            with self.assertRaisesRegex(SystemExit, 'Refusing cleanup'):
                self.run_step('cleanup')
            self.assertEqual([], self.cache_calls)

    def verify(self, files, required, *, failed, unavailable=None, digests=None):
        self.prepare(files, required)
        self.unavailable = unavailable
        for name, digest in (digests or {}).items():
            if digest is mock.sentinel.missing:
                del self.assets[name]['digest']
            else:
                self.assets[name]['digest'] = digest
        if failed:
            with self.assertRaisesRegex(SystemExit, 'verification failed'):
                self.run_step('verify')
            self.assertEqual([], self.writes)
        else:
            self.run_step('verify')
            self.assertEqual(['upload', 'upload', 'PATCH'], self.writes)
        self.check_cleanup(not failed and required == self.all_producers)
        notes = (self.root / 'assets/notes.md').read_bytes()
        self.assertEqual(notes.decode(), (self.root / 'summary').read_text())
        sums = (self.root / 'assets/SHA256SUMS.txt').read_bytes().splitlines()
        expected = [self.checksum('notes.md', notes).strip()]
        for key, value in files.items():
            name = key.partition('.')[0]
            if not failed or f'| {name} | present |' in notes.decode():
                expected.append(self.checksum(key, value).strip())
        self.assertCountEqual(sums, expected)
        return notes.decode()

    def test_complete_export_covers_split_and_unsplit_assets_and_metadata(self):
        files = self.complete_evidence()
        notes = self.verify(files, self.all_producers, failed=False)
        self.assertIn(f'| {self.build} | present | true | 1900000014 |', notes)
        self.assertEqual(6, notes.count(' | present | true | '))
        self.assertIn(f'| {self.gn_log} | missing | false | 0 |', notes)

    def test_all_null_api_digests_fail_all_six_sets_without_cleanup(self):
        files = self.complete_evidence()
        notes = self.verify(files, self.all_producers, failed=True,
                            digests=dict.fromkeys(files))
        self.assertEqual(6, notes.count(' | uncovered | true | '))
        self.assertNotIn(' | present | ', notes)

    def test_every_zip_part_and_sidecar_needs_its_exact_api_digest(self):
        files = self.complete_evidence()
        for name in (self.build + '.zip.part01', self.pdfium + '.zip',
                     self.smoke + '.sha256'):
            for digest in (None, mock.sentinel.missing, '', 'sha256:xyz',
                           'sha256:' + '0' * 64):
                with self.subTest(name=name, digest=digest):
                    notes = self.verify(files, self.all_producers, failed=True,
                                        digests={name: digest})
                    self.assertEqual(1, notes.count(' | uncovered | true | '))

    def test_wrong_published_or_duplicate_release_stops_before_any_write(self):
        for change in ({'target_commitish': 'b' * 40}, {'target_commitish': None},
                       {'draft': False}, {'tag_name': 'store-evidence-run-123-1'},
                       {'tag_name': self.alias},
                       {'name': 'store-evidence-run-321-2'}, {'id': None}, None):
            with self.subTest(change=change):
                self.prepare({})
                if change is None:
                    self.listed.append(dict(self.release, id=43))
                else:
                    self.listed[0].update(change)
                for step in ('pin', 'upload', 'verify'):
                    with self.assertRaises((ValueError, SystemExit)):
                        self.run_step(step)
                self.assertFalse(self.output.exists())
                self.assertEqual([], self.writes)
                self.check_cleanup(False)

    def test_create_pins_returned_id_and_refuses_replacement(self):
        for replace in (False, True):
            with self.subTest(replace=replace):
                self.prepare({})
                self.listed.clear()
                del self.env['RELEASE_ID']
                api = self.github

                def create(command):
                    response = api(command)
                    if replace and 'POST' in command:
                        self.listed[0]['id'] = 43
                    return response

                with mock.patch.object(self, 'github', create):
                    if replace:
                        with self.assertRaisesRegex(ValueError, 'identity'):
                            self.run_step('pin')
                        self.assertFalse(self.output.exists())
                    else:
                        self.run_step('pin')
                        self.assertEqual('release_id=42\n', self.output.read_text())
                self.assertEqual(['POST'], self.writes)

    def test_export_and_final_verifier_reject_stale_pin_or_changed_draft(self):
        for change in ({'RELEASE_ID': ''}, {'RELEASE_ID': '43'},
                       {'GITHUB_RUN_ID': '124'}, {'GITHUB_RUN_ATTEMPT': '3'},
                       {'GITHUB_SHA': 'b' * 40}, {'id': 43}, {'draft': False},
                       {'tag_name': self.alias}, {'target_commitish': 'b' * 40}):
            with self.subTest(change=change):
                self.prepare(self.complete_evidence())
                # Change either the job inputs or just the by-ID response,
                # leaving the paginated listing intact.
                if change.keys() <= self.env.keys():
                    self.env.update(change)
                else:
                    self.release.update(change)
                for step in ('upload', 'verify'):
                    with self.assertRaisesRegex(ValueError, 'identity'):
                        self.run_step(step)
                self.assertEqual([], self.writes)
                self.check_cleanup(False)

    def test_export_uses_pinned_upload_url_and_rerun_never_overwrites(self):
        self.prepare({})
        self.run_step('pin')
        self.assertEqual('release_id=42\n', self.output.read_text())
        directory = self.root / 'assets'
        directory.mkdir()
        files = self.evidence(self.pdfium)
        for name, data in files.items():
            (directory / name).write_bytes(data)
        url = self.release['upload_url']
        self.release['upload_url'] = url.replace('/42/', '/43/')
        with self.assertRaisesRegex(ValueError, 'upload URL'):
            self.run_step('upload')
        self.assertEqual([], self.writes)
        self.release['upload_url'] = url
        self.run_step('upload')
        (directory / (self.pdfium + '.zip')).write_bytes(b'replacement')
        (directory / 'another.zip').write_bytes(b'new asset')
        with self.assertRaisesRegex(ValueError, 'overwrite'):
            self.run_step('upload')
        self.assertEqual(['upload', 'upload'], self.writes)
        self.assertEqual(files, self.files)

    def verify_with_tags(self, patch_tag, get_tag):
        api = self.github
        reads = []

        def set_tag(value):
            if value is mock.sentinel.missing:
                self.release.pop('tag_name', None)
            else:
                self.release['tag_name'] = value

        def tagged(command, **kwargs):
            if 'PATCH' in command:
                set_tag(patch_tag)
            elif 'PATCH' in self.writes:
                reads.append(command[-1])
                if command[-1] == self.releases + '/42':
                    set_tag(get_tag)
                    self.listed[0] = self.release.copy()
            return api(command, **kwargs)

        with mock.patch.object(self, 'github', tagged):
            self.run_step('verify')
        return reads

    def test_post_patch_allowed_tag_transitions(self):
        for patch_tag, get_tag in ((self.tag, self.tag), (self.alias, self.tag),
                                   (self.alias, self.alias)):
            with self.subTest(patch_tag=patch_tag, get_tag=get_tag):
                self.prepare(self.complete_evidence())
                reads = self.verify_with_tags(patch_tag, get_tag)
                self.assertEqual(['upload', 'upload', 'PATCH'], self.writes)
                self.assertEqual([self.releases + '/42',
                                  self.releases + '?per_page=100',
                                  self.releases + '/42/assets?per_page=100'], reads)
                self.assertEqual('verified=true\n', self.output.read_text())
                self.check_cleanup(True)

    def test_post_patch_invalid_tag_transitions_prevent_cleanup(self):
        missing = mock.sentinel.missing
        for patch_tag, get_tag in (
                ('other', 'other'), ('other', self.tag), (self.tag, 'other'),
                (missing, self.tag), (self.tag, missing), (missing, missing),
                (None, self.tag), (self.tag, None), (None, None),
                (self.alias, 'untagged-0123456789abcdef0123'),
                (self.tag, self.alias), (self.alias[:-1], self.tag),
                (self.alias + '0', self.tag), (self.alias[:-1] + 'g', self.tag),
                (123, self.tag)):
            with self.subTest(patch_tag=patch_tag, get_tag=get_tag):
                self.prepare(self.complete_evidence())
                with self.assertRaisesRegex(ValueError, 'identity'):
                    self.verify_with_tags(patch_tag, get_tag)
                self.assertEqual(['upload', 'upload', 'PATCH'], self.writes)
                self.assertFalse(self.output.exists())
                self.check_cleanup(False)

    def test_post_patch_duplicate_name_or_tag_prevents_cleanup(self):
        for field in ('name', 'tag_name'):
            with self.subTest(field=field):
                self.prepare(self.complete_evidence())
                api = self.github

                def duplicate(command, **kwargs):
                    if 'PATCH' in command:
                        other = dict(self.release, id=43, name='other', tag_name='other')
                        other[field] = self.tag
                        self.listed.append(other)
                    return api(command, **kwargs)

                with mock.patch.object(self, 'github', duplicate):
                    with self.assertRaisesRegex(ValueError, 'Ambiguous release'):
                        self.run_step('verify')
                self.assertEqual(['upload', 'upload', 'PATCH'], self.writes)
                self.assertFalse(self.output.exists())
                self.check_cleanup(False)

    def test_post_patch_api_failure_prevents_cleanup(self):
        for path in ('/42', '?per_page=100', '/42/assets?per_page=100'):
            with self.subTest(path=path):
                self.prepare(self.complete_evidence())
                api = self.github

                def unavailable(command, **kwargs):
                    if 'PATCH' in self.writes and command[-1] == self.releases + path:
                        raise subprocess.CalledProcessError(1, command)
                    return api(command, **kwargs)

                with mock.patch.object(self, 'github', unavailable):
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.run_step('verify')
                self.assertEqual(['upload', 'upload', 'PATCH'], self.writes)
                self.assertFalse(self.output.exists())
                self.check_cleanup(False)

    def test_post_patch_wrong_release_identity_prevents_cleanup(self):
        for source in ('PATCH', 'GET'):
            for change in ({'id': 43}, {'id': '42'}, {'draft': False},
                           {'target_commitish': 'b' * 40}, {'name': 'other'}):
                with self.subTest(source=source, change=change):
                    self.prepare(self.complete_evidence())
                    api = self.github

                    def changed_draft(command, **kwargs):
                        response = api(command, **kwargs)
                        if 'PATCH' in command:
                            if source == 'PATCH':
                                return json.dumps({**self.release, **change}).encode()
                            # Only the subsequent by-ID read sees the change.
                            self.release.update(change)
                        return response

                    with mock.patch.object(self, 'github', changed_draft):
                        with self.assertRaisesRegex(ValueError, 'identity'):
                            self.run_step('verify')
                    self.assertEqual(['upload', 'upload', 'PATCH'], self.writes)
                    self.check_cleanup(False)

    def test_post_patch_asset_mismatch_prevents_cleanup(self):
        for change in ({'id': 999}, {'state': 'starter'}, {'size': 1},
                       {'digest': 'sha256:' + '0' * 64}):
            with self.subTest(change=change):
                self.prepare(self.complete_evidence())
                api = self.github

                def changed_asset(command, **kwargs):
                    response = api(command, **kwargs)
                    if 'PATCH' in command:
                        self.assets[self.smoke + '.zip'].update(change)
                    return response

                with mock.patch.object(self, 'github', changed_asset):
                    with self.assertRaisesRegex(SystemExit, 'Draft assets changed'):
                        self.run_step('verify')
                self.check_cleanup(False)

    def test_unverified_metadata_or_changed_inventory_prevents_cleanup(self):
        for target in ('notes.md', 'SHA256SUMS.txt', self.smoke + '.zip',
                       'body', 'interrupted'):
            with self.subTest(target=target):
                self.prepare(self.complete_evidence())
                api = self.github

                def after_patch(command, **kwargs):
                    response = api(command, **kwargs)
                    if 'PATCH' in command:
                        if target == 'interrupted':
                            raise subprocess.CalledProcessError(1, command)
                        if target == 'body':
                            self.release['body'] = ''
                        else:
                            self.assets[target]['digest'] = None
                    return response

                with mock.patch.object(self, 'github', after_patch):
                    with self.assertRaises((SystemExit, subprocess.CalledProcessError)):
                        self.run_step('verify')
                self.assertEqual(['upload', 'upload', 'PATCH'], self.writes)
                self.check_cleanup(False)

    def test_cleanup_only_for_verified_attempt_and_successful_exporters(self):
        for succeeded in (True, False):
            with self.subTest(exporters_succeeded=succeeded):
                self.prepare(self.complete_evidence())
                self.env['EXPORTS_SUCCEEDED'] = str(succeeded).lower()
                self.run_step('verify')
                self.check_cleanup(succeeded)

    def test_failed_producers_can_export_partial_sets_and_optional_gn_log(self):
        files = {**self.evidence(self.build), **self.evidence(self.gn_log)}
        notes = self.verify(files, (), failed=False)
        self.assertIn(f'| {self.smoke} | missing | false | 0 |', notes)
        self.assertIn(f'| {self.gn_log} | present | false | 7 |', notes)
        notes = self.verify(files, ('FFMPEG',), failed=True)
        self.assertIn(f'| {self.smoke} | missing | true | 0 |', notes)

    def test_empty_draft_still_checks_each_successful_producer(self):
        for flag in ('FFMPEG', 'PDFIUM', 'INTAKE'):
            with self.subTest(flag=flag):
                self.verify({}, (flag,), failed=True)
        self.verify({}, (), failed=False)

    def test_failed_checksum_download_still_reports_other_sets(self):
        files = {**self.evidence(self.build), **self.evidence(self.smoke)}
        notes = self.verify(files, ('FFMPEG',), failed=True,
                            unavailable=self.build)
        self.assertIn(f'| {self.build} | uncovered | true | 7 |', notes)
        self.assertIn(f'| {self.smoke} | present | true | 7 |', notes)

    def test_required_set_needs_exact_checksums_and_contiguous_parts(self):
        name = self.pdfium
        sidecar = name + '.sha256'
        split = self.evidence(name, '.part00', '.part01')
        first = split[sidecar].splitlines(keepends=True)[0]
        for case, files in (
                ('no checksum', {name + '.zip': b'archive'}),
                ('no payload', {sidecar: first}),
                ('missing part', self.evidence(name, '.part00', '.part02')),
                ('only one part', self.evidence(name, '.part00')),
                ('mixed archive formats', self.evidence(name, '', '.part00')),
                ('uncovered part', {**split, sidecar: first}),
                ('extra checksum', {**split, sidecar: split[sidecar] +
                                    self.checksum('other.zip', b'other')}),
                ('duplicate checksum', {**split, sidecar: first + split[sidecar]}),
                ('invalid checksum', {**split, sidecar: b'bad\n'}),
                ('digest mismatch', {**split, name + '.zip.part01': b'changed'})):
            with self.subTest(case=case):
                notes = self.verify(files, ('PDFIUM',), failed=True)
                self.assertIn(f'| {name} | uncovered | true |', notes)


if __name__ == '__main__':
    unittest.main()
