# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import re
import subprocess
import sys
import unittest
from pathlib import Path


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
STORE_WORKFLOWS = (FFMPEG, PDFIUM, INTAKE, PROTECTED, JOINED)
RUN_KEY = 'easysort-run-${{ github.run_id }}-${{ github.run_attempt }}-'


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
                        elif (filename, job) == (JOINED, 'export-run-evidence'):
                            self.assertNotIn('fail-on-cache-miss:', step)
                            step_id = step.split('id: ', 1)[1].splitlines()[0]
                            exports.append((key, path, step_id))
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
            [(key, path) for key, path, _ in exports], saved_pairs)
        for lookup in lookups:
            self.assertEqual(1, saved_pairs.count(lookup), lookup)

        export = workflow_jobs(JOINED)['export-run-evidence']
        commands = ' '.join(export.replace('\\\n', ' ').split())
        required_flags = {
            FFMPEG: '"$FFMPEG_REQUIRED"',
            PDFIUM: '"$PDFIUM_REQUIRED"',
            INTAKE: '"$INTAKE_REQUIRED"',
        }
        for key, path, step_id in exports:
            name = key.removeprefix(RUN_KEY)
            required = required_flags[expected[name][0]]
            if path == log:
                path = path.rsplit('/', 1)[0]
                required = 'false'
            hit = '${{ steps.' + step_id + '.outputs.cache-hit }}'
            self.assertIn(
                f'package_set {name} {path} "{hit}" {required}', commands)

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

    def test_only_joined_export_has_write_permissions(self):
        for filename in STORE_WORKFLOWS:
            text = (WORKFLOW_ROOT / filename).read_text(encoding='utf-8')
            with self.subTest(filename=filename):
                self.assertEqual(
                    ['  contents: read\n'],
                    re.findall(r'(?m)^permissions:\n((?:  .+\n)+)', text))
                for job, body in workflow_jobs(filename).items():
                    if (filename, job) == (JOINED, 'export-run-evidence'):
                        self.assertEqual(
                            ['      contents: write\n      actions: write\n'],
                            re.findall(
                                r'(?m)^    permissions:\n((?:      .+\n)+)', body))
                    else:
                        self.assertNotIn('permissions:', body)
                        self.assertNotRegex(body, r'(contents|actions): write')

    def test_joined_export_collects_partial_evidence_before_failing(self):
        jobs = workflow_jobs(JOINED)
        export = jobs.pop('export-run-evidence')
        self.assertCountEqual(jobs, (
            'verified-ffmpeg-sources', 'verified-pdfium-rebuild',
            'unsigned-store-review-candidate'))
        self.assertIn('needs: [' + ', '.join(jobs) + ']', export)
        self.assertRegex(export, r'(?m)^    if: always\(\)$')
        self.assertRegex(export, r'(?m)^    runs-on: ubuntu-latest$')
        self.assertNotIn('environment:', export)
        for producer, job in (
                ('FFMPEG', 'verified-ffmpeg-sources'),
                ('PDFIUM', 'verified-pdfium-rebuild'),
                ('INTAKE', 'unsigned-store-review-candidate')):
            self.assertIn(
                producer + "_REQUIRED: ${{ needs." + job + ".result == 'success' }}",
                export)
        for required in (
                'split -b 1900000000', 'sha256sum "$file"', 'SHA256SUMS.txt',
                'GITHUB_STEP_SUMMARY', 'GITHUB_SHA', 'GH_TOKEN: ${{ github.token }}',
                'store-evidence-run-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT',
                '.draft == true and .tag_name == $tag', '--draft',
                '--notes-file notes.md', 'prefix="easysort-run-$GITHUB_RUN_ID-"',
                'gh api --paginate', 'startswith($prefix)'):
            self.assertIn(required, export)
        self.assertLess(export.index('.draft == true'),
                        export.index('gh api --method DELETE "$releases/$id"'))
        upload = export.index('gh release create')
        cleanup = export.index('if ! gh api --method DELETE "$caches/$id"')
        self.assertLess(upload, cleanup)
        self.assertLess(cleanup, export.index(
            "if: steps.package.outputs.missing_required == 'true'"))
        self.assertTrue(export.rstrip().endswith('run: exit 1'))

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
            'needs: [verified-ffmpeg-sources, verified-pdfium-rebuild]',
            caller)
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


if __name__ == '__main__':
    unittest.main()
