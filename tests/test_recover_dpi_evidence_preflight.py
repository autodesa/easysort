# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests: python -m unittest discover -s tests -p test_recover_dpi_evidence_preflight.py"""

import copy
import io
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'recovery', ROOT / 'scripts' / 'recover_dpi_evidence_preflight.py')
r = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(r)
REPO = r.REPO
REV = 'a' * 40


def sidecar(name, values):
    return ''.join(f'{value}  {file}\n' for file, value in zip(r.payloads(name), values)).encode()


class FakeAPI:
    repo = REPO

    def __init__(self):
        self.run = dict(id=r.RUN, run_attempt=1, head_sha=r.SHA, head_branch='main',
                        event='workflow_dispatch', status='completed', conclusion='failure',
                        name='Prepare Store automated review candidate', workflow_id=460354603,
                        path='.github/workflows/prepare-store-review-candidate.yml',
                        repository={'full_name': REPO}, head_repository={'full_name': REPO})
        self.attempt = copy.deepcopy(self.run)
        self.jobs = [dict(id=i, run_id=r.RUN, run_attempt=1, head_sha=r.SHA,
                          status='completed', conclusion=result) for i, result in r.JOBS.items()]
        self.release = dict(id=r.RELEASE, name=r.TAG, tag_name=r.TAG, draft=True,
                            target_commitish=r.SHA, body='Original draft body')
        self.releases = [self.release.copy()]
        self.caches = [dict(id=i, key=r.PREFIX + name, ref=r.REF, version=version,
                            size_in_bytes=size) for name, (i, size, version) in r.CACHES.items()]
        self.assets = {}
        self.raw = {}
        self.downloads = []
        for name in r.SETS[:-1]:
            files = r.payloads(name)
            values = r.SMOKE_HASHES if name == r.SMOKE else [r.digest(f.encode()) for f in files]
            self.set_sidecar(name, sidecar(name, values))
            if name != r.SMOKE:
                for index, (filename, value) in enumerate(zip(files, values)):
                    self.assets[filename] = dict(name=filename, id=r.IDS[filename],
                        size=r.LIMIT if index < len(files) - 1 else 17,
                        state='uploaded', digest='sha256:' + value)
        self.pins = {str(a['id']): a['size'] for a in self.assets.values()}

    def set_sidecar(self, name, raw):
        filename = name + '.sha256'
        asset_id = r.IDS[filename]
        self.raw[asset_id] = raw
        self.assets[filename] = dict(name=filename, id=asset_id, size=len(raw),
                                    state='uploaded', digest='sha256:' + r.digest(raw))

    def get(self, path, pages=False):
        base = f'actions/runs/{r.RUN}'
        if not pages:
            return {base: self.run, base + '/attempts/1': self.attempt,
                    f'releases/{r.RELEASE}': self.release}[path]
        if path == base + '/attempts/1/jobs?per_page=100':
            return [dict(total_count=len(self.jobs), jobs=self.jobs)]
        if path == f'actions/caches?key={r.PREFIX}&per_page=100':
            return [dict(total_count=len(self.caches), actions_caches=self.caches)]
        if path == 'releases?per_page=100':
            return [self.releases]
        if path == f'releases/{r.RELEASE}/assets?per_page=100':
            rows = list(self.assets.values())
            return [rows[:5], rows[5:]]
        raise AssertionError(f'Unexpected endpoint {path}')

    def sidecar(self, asset_id, size):
        if asset_id not in r.SIDECAR_IDS:
            raise AssertionError('Attempt to download a payload')
        self.downloads.append(asset_id)
        return self.raw[asset_id]


def environment(api):
    return dict(TRUSTED_WORKFLOW_SHA=REV, VERIFIED_DRAFT_SNAPSHOT='f' * 64,
                GITHUB_REPOSITORY=REPO,
                GITHUB_REF=r.REF, GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_SHA=REV,
                GITHUB_WORKFLOW_SHA=REV, GITHUB_WORKFLOW_REF=f'{REPO}/{r.WORKFLOW}@{r.REF}',
                MODE='preflight')


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeAPI()

    def inspect(self):
        return r.inspect_remote(self.api, self.api.pins)

    def test_exact_remote_and_bounded_downloads(self):
        assets, first = self.inspect()
        self.assertEqual(len(assets), 12)
        self.assertEqual(set(assets), set(r.IDS))
        self.assertCountEqual(self.api.downloads, r.SIDECAR_IDS)
        self.assertEqual(first, self.inspect()[1])
        self.api.release['body'] = self.api.releases[0]['body'] = 'Changed'
        self.assertNotEqual(first, self.inspect()[1])

    def test_authorization_fails_closed(self):
        env = environment(self.api)
        self.assertEqual(r.authorize(env), REPO)
        for key, value in {
            'MODE': 'append', 'GITHUB_REF': 'refs/heads/other',
            'GITHUB_REPOSITORY': 'other/EasySort',
            'GITHUB_EVENT_NAME': 'push', 'GITHUB_SHA': r.SHA,
            'GITHUB_WORKFLOW_SHA': 'b' * 40, 'GITHUB_WORKFLOW_REF': 'other',
            'TRUSTED_WORKFLOW_SHA': '', 'VERIFIED_DRAFT_SNAPSHOT': '',
        }.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.authorize({**env, key: value})
        with self.assertRaises(ValueError):
            r.authorize({**env, 'TRUSTED_WORKFLOW_SHA': r.SHA,
                         'GITHUB_SHA': r.SHA, 'GITHUB_WORKFLOW_SHA': r.SHA})
        with self.assertRaises(ValueError):
            r.authorize({**env, 'VERIFIED_DRAFT_SNAPSHOT': 'invalid'})

    def test_authorization_os_environ(self):
        with patch.dict(os.environ, environment(self.api), clear=True):
            self.assertEqual(r.authorize(os.environ), REPO)

    def test_coordinator_postflight_snapshot(self):
        good = 'a' * 64
        with (patch.object(r.sys, 'argv', ['test', 'remote-after']),
              patch.object(r, 'verify_pinned_remote', return_value=good)):
            for invalid in ('', 'invalid', 'b' * 64):
                with patch.dict(os.environ, {'EXPECTED_DRAFT_SNAPSHOT': invalid}, clear=True):
                    with self.assertRaises(ValueError):
                        r.main()
            with patch.dict(os.environ, {'EXPECTED_DRAFT_SNAPSHOT': good}, clear=True):
                r.main()
            with patch.dict(os.environ, {'EXPECTED_DRAFT_SNAPSHOT': good, 'GITHUB_ACTIONS': 'true'}, clear=True):
                with self.assertRaises(ValueError):
                    r.main()

    def test_production_pin_covers_exact_original_metadata(self):
        self.assertEqual(len(r.PINNED_METADATA), 12)
        self.assertEqual(set(r.PINNED_ASSETS), set(r.IDS))
        self.assertEqual(r.PINNED_ASSETS[r.SMOKE + '.sha256']['size'], 516)
        self.assertEqual(r.PINNED_ASSETS[r.SMOKE + '.sha256']['digest'],
                         'sha256:' + r.digest(sidecar(r.SMOKE, r.SMOKE_HASHES)))
        with self.assertRaises(ValueError):
            r.verify_pinned_remote(self.api)

    def test_wrong_run_job_release_and_cache_metadata(self):
        for target, key, value in [
            ('run', 'id', 1), ('run', 'run_attempt', 2), ('run', 'head_sha', REV),
            ('run', 'conclusion', 'success'), ('run', 'status', 'in_progress'),
            ('run', 'repository', {'full_name': 'other/EasySort'}),
            ('attempt', 'head_branch', 'other'), ('attempt', 'run_attempt', 2),
            ('job', 'conclusion', 'failure'), ('job', 'id', 9), ('job', 'run_id', 9),
            ('job', 'run_attempt', 2), ('job', 'head_sha', REV),
            ('release', 'id', 1), ('release', 'draft', False), ('release', 'name', 'wrong'),
            ('release', 'tag_name', 'wrong'), ('release', 'target_commitish', REV),
            ('cache', 'ref', 'refs/heads/other'), ('cache', 'version', 'bad'),
            ('cache', 'size_in_bytes', 1), ('cache', 'key', 'wrong'), ('cache', 'id', 1),
        ]:
            with self.subTest(target=target, key=key):
                self.api = FakeAPI()
                objects = dict(run=self.api.run, attempt=self.api.attempt, job=self.api.jobs[0],
                               release=self.api.release, cache=self.api.caches[0])
                objects[target][key] = value
                with self.assertRaises(ValueError):
                    self.inspect()
        for index in range(3):
            self.api = FakeAPI()
            self.api.caches[index]['version'] = '0' * 64
            with self.assertRaises(ValueError):
                self.inspect()
        self.api = FakeAPI()
        self.api.jobs[-1]['conclusion'] = 'success'
        with self.assertRaises(ValueError):
            self.inspect()

    def test_missing_or_duplicate_identity(self):
        for collection in ('jobs', 'caches', 'releases'):
            for duplicate in (False, True):
                self.api = FakeAPI()
                rows = getattr(self.api, collection)
                if duplicate:
                    rows.append(rows[0].copy())
                else:
                    rows.pop()
                with self.subTest(collection=collection, duplicate=duplicate), self.assertRaises(ValueError):
                    self.inspect()

    def test_unexpected_asset_and_immutable_metadata(self):
        filename = r.payloads(r.CANDIDATE)[1]
        for key, value in [('id', 7), ('size', 18), ('state', 'starter'),
                           ('name', 'other.zip'), ('digest', 'sha256:' + '0' * 64),
                           ('digest', None)]:
            self.api = FakeAPI()
            self.api.assets[filename][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.inspect()
        self.api = FakeAPI()
        self.api.assets['extra'] = dict(name='extra')
        with self.assertRaises(ValueError):
            self.inspect()
        self.api = FakeAPI()
        del self.api.assets[filename]
        with self.assertRaises(ValueError):
            self.inspect()

    def test_invalid_part_size_even_if_pinned(self):
        filename = r.payloads(r.BUILD)[0]
        self.api.assets[filename]['size'] = 99
        self.api.pins[str(r.IDS[filename])] = 99
        with self.assertRaises(ValueError):
            self.inspect()

    def test_sidecar_digest_and_size(self):
        asset_id = r.IDS[r.SMOKE + '.sha256']
        raw = self.api.raw[asset_id]
        self.api.raw[asset_id] = b'0' + raw[1:]
        with self.assertRaises(ValueError):
            self.inspect()
        self.api.raw[asset_id] = raw[:-1]
        with self.assertRaises(ValueError):
            self.inspect()
        self.api = FakeAPI()
        self.api.assets[r.SMOKE + '.sha256']['size'] = 5000
        self.api.pins[str(asset_id)] = 5000
        with self.assertRaises(ValueError):
            self.inspect()
        self.assertNotIn(asset_id, self.api.downloads)

    def test_known_starter_excluded_from_proof_and_pinned(self):
        self.api.assets[r.STARTER_NAME] = r.STARTER.copy()
        assets, snapshot = r.inspect_remote(self.api, self.api.pins, require_starter=True)
        self.assertNotIn(r.STARTER_NAME, assets)
        self.assertEqual(len(assets), 12)
        self.assertTrue(r.HEX.fullmatch(snapshot))
        with self.assertRaises(ValueError):
            self.inspect()
        for key, value in [('id', 7), ('size', 1), ('digest', 'sha256:' + 'a' * 64),
                           ('state', 'uploaded'), ('name', 'other.zip')]:
            self.api.assets[r.STARTER_NAME] = {**r.STARTER, key: value}
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.inspect_remote(self.api, self.api.pins, require_starter=True)
        self.api.assets.pop(r.STARTER_NAME)
        with self.assertRaises(ValueError):
            r.inspect_remote(self.api, self.api.pins, require_starter=True)

    def test_bad_checksums_even_with_consistent_api_digest(self):
        raw = sidecar(r.SMOKE, r.SMOKE_HASHES)
        lines = raw.splitlines(keepends=True)
        for bad in [raw[:-1], raw + lines[0], b''.join(lines[:-1]),
                    lines[0] + lines[0] + b''.join(lines[2:]),
                    raw.replace(b'part01', b'part05'), raw.replace(b'  ', b' '),
                    raw.replace(b'part00', b'../bad'), b'g' + raw[1:], b'0' + raw[1:],
                    b''.join(reversed(lines)), raw + b'\n']:
            self.api = FakeAPI()
            self.api.set_sidecar(r.SMOKE, bad)
            self.api.pins[str(r.IDS[r.SMOKE + '.sha256'])] = len(bad)
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                self.inspect()

    def test_read_only_transport(self):
        api = r.GitHub(REPO)
        with patch.object(r.subprocess, 'check_output', return_value=b'{}') as command:
            api.get('releases/499577347')
            args = command.call_args.args[0]
            self.assertEqual(args[args.index('--method') + 1], 'GET')
        with patch.object(r.subprocess, 'Popen') as process:
            with self.assertRaises(ValueError):
                api.sidecar(r.IDS[r.payloads(r.BUILD)[0]], 1)
            with self.assertRaises(ValueError):
                api.sidecar(952742042, r.MAX_SIDECAR + 1)
            process.assert_not_called()

    def test_sidecar_transport_bounded_read_with_deadline(self):
        api = r.GitHub(REPO)
        with (patch.object(r.subprocess, 'Popen') as popen,
              patch.object(r.threading, 'Timer') as timer):
            process = popen.return_value.__enter__.return_value
            process.stdout.read.return_value = b'abc'
            process.wait.return_value = 0
            process.poll.return_value = 0
            self.assertEqual(api.sidecar(952742042, 3), b'abc')
            process.stdout.read.assert_called_once_with(4)
            timer.assert_called_once()
            self.assertEqual(timer.call_args.args[0], 30)
            timer.return_value.start.assert_called_once()
            timer.return_value.cancel.assert_called_once()
            process.stdout.read.return_value = b'abcd'
            with self.assertRaises(ValueError):
                api.sidecar(952742042, 3)

    def test_workflow_is_read_only_and_exact(self):
        text = (ROOT / r.WORKFLOW).read_text(encoding='utf-8')
        self.assertIn('permissions:\n  contents: read\n  actions: read', text)
        self.assertIn('default: preflight', text)
        self.assertIn('inputs.expected_revision', text)
        self.assertIn('available >= 24000000000', text)
        self.assertLess(text.index('available >= 24000000000'), text.index('id: installed_smoke'))
        self.assertIn('inputs.verified_draft_snapshot', text)
        self.assertNotIn('vars.', text)
        self.assertNotIn('.py remote', text)
        self.assertNotIn('contents: write', text)
        self.assertIn('workflow_dispatch:', text)
        self.assertIn('runs-on: ubuntu-latest', text)
        self.assertEqual(text.count('actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9'), 2)
        self.assertEqual(text.count('fail-on-cache-miss: true'), 2)
        self.assertEqual(text.count('enableCrossOsArchive: true'), 2)
        for name, path in [(r.SMOKE, 'build/installed-smoke-evidence'),
                           (r.WHEEL, 'build/protected-wheelhouse')]:
            self.assertIn('key: ' + r.PREFIX + name + '\n          path: ' + path, text)
        for forbidden in ('write:', ': write', 'restore-keys:', 'actions/cache/save',
                          'actions/upload-artifact', 'continue-on-error:', 'gh workflow',
                          'gh release', 'PATCH', 'DELETE', 'POST', 'rm -',
                          r.PREFIX + r.CANDIDATE, 'build/protected-candidate'):
            self.assertNotIn(forbidden, text)
        self.assertIn('zip -0 -q -r -D -y -MM - .', text)
        self.assertIn('split -b 1900000000 -d -a 2 -', text)
        self.assertLess(text.index('.py before'), text.index('actions/cache/restore@'))
        self.assertGreater(text.index('.py after'), text.rindex('actions/cache/restore@'))


class LocalPlanTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.assets, _ = r.inspect_remote(FakeAPI(), FakeAPI().pins)
        self.smoke = [b'0000', b'1111', b'2222', b'33']
        hashes = tuple(r.digest(data) for data in self.smoke)
        for name, value in [('LIMIT', 4), ('SMOKE_HASHES', hashes)]:
            override = patch.object(r, name, value)
            override.start()
            self.addCleanup(override.stop)
        for filename, data in zip(r.payloads(r.SMOKE), self.smoke):
            (self.directory / filename).write_bytes(data)
        raw = sidecar(r.SMOKE, hashes)
        (self.directory / (r.SMOKE + '.sha256')).write_bytes(raw)
        self.assets[r.SMOKE + '.sha256'].update(size=len(raw), digest='sha256:' + r.digest(raw))
        (self.directory / (r.WHEEL + '.zip')).write_bytes(b'zip')
        (self.directory / (r.WHEEL + '.sha256')).write_bytes(sidecar(r.WHEEL, [r.digest(b'zip')]))

    def plan(self):
        return r.plan(self.directory, self.assets)

    def test_final_digest_coverage_and_order(self):
        inventory, notes, manifest = self.plan()
        self.assertEqual(len(inventory), 18)
        self.assertEqual(set(inventory), r.EXPECTED)
        self.assertEqual(r.PLANNED, r.payloads(r.SMOKE) + [r.WHEEL + '.zip', r.WHEEL + '.sha256'])
        self.assertIn('Original conclusion: failure', notes)
        self.assertIn('on hold', notes)
        lines = manifest.splitlines()
        self.assertEqual(len(lines), 19)
        sums = {line[66:]: line[:64] for line in lines}
        self.assertEqual(set(sums), r.EXPECTED | {'notes.md'})
        self.assertEqual(sums['notes.md'], r.digest(notes.encode()))
        for filename, (_, value) in inventory.items():
            self.assertEqual(sums[filename], value)
        self.assertEqual(sums[r.WHEEL + '.zip'], r.digest(b'zip'))
        self.assertNotIn('SHA256SUMS.txt', sums)

    def test_part_hash_mismatch(self):
        (self.directory / r.payloads(r.SMOKE)[1]).write_bytes(b'xxxx')
        with self.assertRaises(ValueError):
            self.plan()

    def test_gap_and_extra_asset(self):
        path = self.directory / r.payloads(r.SMOKE)[1]
        other = self.directory / 'unexpected.zip'
        path.rename(other)
        with self.assertRaises(ValueError):
            self.plan()
        path.write_bytes(b'1111')
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_wheelhouse_and_original_smoke_digest(self):
        wheel = self.directory / (r.WHEEL + '.zip')
        wheel.write_bytes(b'bad')
        with self.assertRaises(ValueError):
            self.plan()
        wheel.write_bytes(b'zip')
        self.assets[r.SMOKE + '.sha256']['digest'] = 'sha256:' + 'f' * 64
        with self.assertRaises(ValueError):
            self.plan()


class StreamTests(unittest.TestCase):
    def test_stream_boundaries(self):
        chunks = r.split_digest(io.BytesIO(b'abcdefghij'), limit=4, read_size=3)
        self.assertEqual(chunks, [(4, r.digest(b'abcd')), (4, r.digest(b'efgh')),
                                  (2, r.digest(b'ij'))])
        self.assertEqual(r.split_digest(io.BytesIO(b'abcd'), limit=4, read_size=7),
                         [(4, r.digest(b'abcd'))])
        with self.assertRaises(ValueError):
            r.split_digest(io.BytesIO(b''), limit=4)

    def test_stream_plan_matches_file_plan(self):
        fixture = LocalPlanTests('test_final_digest_coverage_and_order')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        def simulated(name, root):
            self.assertEqual(root, Path('build/installed-smoke-evidence' if name == r.SMOKE
                                         else 'build/protected-wheelhouse'))
            return {f: ((fixture.directory / f).stat().st_size,
                        r.file_digest(fixture.directory / f)) for f in r.payloads(name)}
        self.assertEqual(r.preview_streams(fixture.assets, simulated), fixture.plan())
        def broken(name, root):
            parts = simulated(name, root)
            if name == r.SMOKE:
                parts[r.payloads(name)[0]] = (4, '0' * 64)
            return parts
        with self.assertRaises(ValueError):
            r.preview_streams(fixture.assets, broken)


class ReconcileTests(unittest.TestCase):
    def test_504_exact_absent_incomplete_conflict_and_bounds(self):
        expected = dict(name=r.PLANNED[0], size=r.LIMIT, digest='sha256:' + r.SMOKE_HASHES[0])
        exact = dict(expected, id=123, state='uploaded')
        decide = lambda observations, retries=0: r.reconcile_504(expected, observations, retries)
        self.assertEqual(decide([[exact]]), 'confirmed')
        self.assertEqual(decide([[], [exact]]), 'confirmed')
        self.assertEqual(decide([[], []]), 'retry')
        self.assertEqual(decide([[], []], 1), 'retry')
        self.assertEqual(decide([[], []], 2), 'stop')
        for observations in ([], [[]], [None], [[], None], [[exact, exact]], [[exact], []],
                             [[exact], [dict(exact, id=124)]]):
            self.assertEqual(decide(observations), 'stop')
        for key, value in [('state', 'starter'), ('size', 0), ('digest', None),
                           ('digest', 'sha256:' + 'f' * 64), ('id', 952742042),
                           ('name', 'unexpected.zip')]:
            self.assertEqual(decide([[{**exact, key: value}]]), 'stop')


if __name__ == '__main__':
    unittest.main()
