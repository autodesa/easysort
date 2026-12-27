# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only preflight for the original failed DPI evidence export.

Local coordinators run `remote` with the existing authorized gh login before
and after the separately approved hosted preflight. The runner never requests
a draft with a contents:read token (draft visibility may require push access).
The original pinned assets are independently verified locally; the hosted
preflight only reads run/cache metadata and reproduces archive checksums.
No remote mutation is implemented. The final manifest and notes are previews.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

REPO = 'autodesa/easysort'
SHA = 'b6e9ce9c4b60b7ce963f92bc353608c93a42e0db'
RUN = 52114954855
ATTEMPT = 1
RELEASE = 499577347
REF = 'refs/heads/main'
TAG = 'store-evidence-run-52114954855-1'
PREFIX = 'easysort-run-52114954855-1-'
LIMIT = 1900000000
MAX_SIDECAR = 4096
WORKFLOW = '.github/workflows/recover-dpi-evidence-preflight.yml'
JOBS = {
    161146312248: 'success', 161146312499: 'success',
    161146312718: 'success', 161155862095: 'success',
    161157254411: 'success', 161157583207: 'success',
    161159270450: 'success', 161174886007: 'failure',
    161178863595: 'failure',
}
BUILD = 'ffmpeg-relink-build'
FFMPEG = 'ffmpeg-relink-evidence'
PDFIUM = 'pdfium-immutable-rebuild-evidence'
CANDIDATE = 'EasySort-Store-development-candidate-do-not-submit'
SMOKE = 'EasySort-Store-development-installed-smoke-evidence'
WHEEL = 'EasySort-Store-profile-Windows-x64-wheelhouse'
SETS = (BUILD, FFMPEG, PDFIUM, CANDIDATE, SMOKE, WHEEL)
COUNTS = dict(zip(SETS, (2, 2, 1, 2, 4, 1)))
SMOKE_HASHES = (
    'b0f6c80431b47e9d89c0645f591126f27d54486529c4b7ed98a5c4b513d39f3f',
    '55ae8a2075386e23f94cb1935fd5343427b247a7a6e1065832fefc53aa64fac0',
    'c199010eb5b07a5ba2a56f8cfa9ec6f4059dc605fde93f25aab9be5135ee342d',
    '0799033f28f60f86b5b6d70255781159046f81dd23680578509d146751b9154e',
)
CACHES = {
    CANDIDATE: (12823880727, 3235644710, '80e9dfd25056c1af0f9ea241aec6be2cba9d14b1ee27a13037ea89ff4f000a2b'),
    SMOKE: (12823859674, 6486630956, '235feeab89c6d6b51628b6b1e01cabd680aaf375651be6b087bf27e613e046db'),
    WHEEL: (12823819183, 106623328, '7ec3ad53184bdd6c4213b5aee55cbbf94c67ceb26e1fdc24b1ad67ecb6c9428a'),
}


def payloads(name):
    archive = name + '.zip'
    count = COUNTS[name]
    return [archive] if count == 1 else [f'{archive}.part{i:02}' for i in range(count)]


IDS = {}
for _name, _ids in {
    BUILD: (952504427, 952504611, 952510352),
    FFMPEG: (952512023, 952512195, 952517103),
    PDFIUM: (952521025, 952521161),
    CANDIDATE: (952730346, 952730566, 952736094),
    SMOKE: (952742042,),
}.items():
    IDS[_name + '.sha256'] = _ids[0]
    IDS.update(zip(payloads(_name), _ids[1:]))
PINNED_METADATA = {
    952504427: (194, '34805b89950cd55183ac5dd861423ad6c2a2c8eba91b4a807b8142dd4446ee25'),
    952504611: (1900000000, '7602f8b539d01d069e3653be2cdbfa117c60b0444fb58365d0c9127adac3307f'),
    952510352: (410565874, '969bb606ad778f32b2d8b5cd9acea6ae036295c3f53f66659d3a2fb9937f740f'),
    952512023: (200, '448a89830606e71b5cc64de6cd9497caa3a95454ba56a59467739c4bdea8217e'),
    952512195: (1900000000, '502deb7b64bb1f689b4329f9ad8f1aaf53bfb7f458ef22bd4319be4b6a044f44'),
    952517103: (442066800, '32b86d59f97e9c1b3b6ef25763d5ea14f32b1ed8746e5201a8dd0e93aaad2b38'),
    952521025: (104, 'ede0263073088ec8202db432c8034ed6f7eecd6b81fd77e60670314d3a317fd9'),
    952521161: (909174744, '978b97071f1e0989c33ebc10b10450cb8cd7e2ecbba550c9905689ada511e9b2'),
    952730346: (256, '02b35c09e61ea58f02590d380aa3f05bf260a5b28f4c5d9632d3dce72e26f05b'),
    952730566: (1900000000, '22e50e8e655baf88fabf4246a90ae126848eb3b636fb725bb87f015ffc52f784'),
    952736094: (1542325896, '44c924e8e4aa50b4eaea27ec9c4e2693e03550ac9d545c2def8c7a807bdcab38'),
    952742042: (516, 'baab9ca9437fb111df345b2386345264f4e0c520891999c1a094a20b9abcb43a'),
}
PINNED_SIZES = {str(i): n for i, (n, _) in PINNED_METADATA.items()}
PINNED_ASSETS = {name: {'id': asset_id, 'size': PINNED_METADATA[asset_id][0],
                        'state': 'uploaded', 'digest': 'sha256:' + PINNED_METADATA[asset_id][1]}
                 for name, asset_id in IDS.items()}
STARTER_NAME = SMOKE + '.zip.part00'
STARTER = {'id': 952742313, 'name': STARTER_NAME, 'size': 1900000000,
           'state': 'starter', 'digest': None}
SIDECAR_IDS = {v for k, v in IDS.items() if k.endswith('.sha256')}
EXPECTED = {file for name in SETS for file in [*payloads(name), name + '.sha256']}
PLANNED = [*payloads(SMOKE), *payloads(WHEEL), WHEEL + '.sha256']
HEX = re.compile(r'[0-9a-f]{64}')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(row, **expected):
    require(isinstance(row, dict), 'Expected a metadata object')
    for key, value in expected.items():
        require(key in row and type(row[key]) is type(value) and row[key] == value,
                f'Unexpected or missing {key}')


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON key')
        result[key] = value
    return result


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def authorize(env):
    revision = env.get('TRUSTED_WORKFLOW_SHA', '')
    require(re.fullmatch(r'[0-9a-f]{40}', revision) and revision != SHA,
            'A distinct trusted recovery revision is required')
    fields(dict(env), GITHUB_REPOSITORY=REPO, GITHUB_REF=REF,
           GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_SHA=revision,
           GITHUB_WORKFLOW_SHA=revision,
           GITHUB_WORKFLOW_REF=f'{REPO}/{WORKFLOW}@{REF}', MODE='preflight')
    require(HEX.fullmatch(env.get('VERIFIED_DRAFT_SNAPSHOT', '')),
            'Require the locally verified draft snapshot digest')
    return REPO


class GitHub:
    """Only constant repository-relative GET endpoints and pinned sidecar IDs."""

    def __init__(self, repo):
        self.repo = repo
        self.base = f'repos/{repo}/'

    def get(self, path, pages=False):
        args = ['gh', 'api', '--hostname', 'github.com', '--method', 'GET']
        if pages:
            args.extend(['--paginate', '--slurp'])
        raw = subprocess.check_output([*args, self.base + path], timeout=120)
        return json.loads(raw, object_pairs_hook=unique_object)

    def sidecar(self, asset_id, size):
        require(asset_id in SIDECAR_IDS and 0 < size <= MAX_SIDECAR,
                'Refusing unrecognized or oversized checksum download')
        args = ['gh', 'api', '--hostname', 'github.com', '--method', 'GET',
                '-H', 'Accept: application/octet-stream',
                self.base + f'releases/assets/{asset_id}']
        with subprocess.Popen(args, stdout=subprocess.PIPE) as process:
            def expire():
                if process.poll() is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
            timer = threading.Timer(30, expire)
            timer.daemon = True
            timer.start()
            try:
                raw = process.stdout.read(size + 1)
                require(len(raw) == size, 'Checksum response size mismatch')
                require(process.wait(timeout=30) == 0, 'Checksum request failed')
            finally:
                timer.cancel()
                expire()
        return raw


def listing(api, path, key=None):
    pages = api.get(path + ('&' if '?' in path else '?') + 'per_page=100', pages=True)
    require(isinstance(pages, list) and pages, 'Missing listing pages')
    rows = []
    for page in pages:
        items = page[key] if key else page
        require(isinstance(items, list) and all(isinstance(x, dict) for x in items),
                'Malformed listing')
        rows.extend(items)
    if key:
        for page in pages:
            fields(page, total_count=len(rows))
    return rows


def verify_run(api):
    path = f'actions/runs/{RUN}'
    for endpoint in (path, f'{path}/attempts/{ATTEMPT}'):
        run = api.get(endpoint)
        fields(run, id=RUN, run_attempt=ATTEMPT, head_sha=SHA, head_branch='main',
               event='workflow_dispatch', status='completed', conclusion='failure',
               name='Prepare Store automated review candidate', workflow_id=460354603,
               path='.github/workflows/prepare-store-review-candidate.yml')
        fields(run['repository'], full_name=api.repo)
        fields(run['head_repository'], full_name=api.repo)
    jobs = listing(api, f'{path}/attempts/{ATTEMPT}/jobs', 'jobs')
    require(len(jobs) == len(JOBS) and {j['id'] for j in jobs} == set(JOBS),
            'Wrong original job inventory')
    for job in jobs:
        fields(job, id=int(job['id']), run_id=RUN, run_attempt=ATTEMPT,
               head_sha=SHA, status='completed', conclusion=JOBS[job['id']])


def verify_caches(api):
    rows = listing(api, f'actions/caches?key={PREFIX}', 'actions_caches')
    require(len(rows) == len(CACHES), 'Unexpected original-prefix cache inventory')
    for name, (cache_id, size, version) in CACHES.items():
        key = PREFIX + name
        matches = [r for r in rows if r.get('key') == key or r.get('id') == cache_id]
        require(len(matches) == 1, f'Missing or ambiguous cache for {name}')
        fields(matches[0], id=cache_id, key=key, ref=REF, version=version, size_in_bytes=size)


def parse_sidecar(raw, name):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_SIDECAR,
            'Invalid checksum file size')
    files = payloads(name)
    lines = raw.decode('ascii').split('\n')
    require(len(lines) == len(files) + 1 and lines[-1] == '',
            f'Incorrect checksum count or terminator for {name}')
    sums = {}
    for filename, line in zip(files, lines):
        require(HEX.fullmatch(line[:64]) and line[64:] == '  ' + filename,
                f'Malformed, duplicate or unexpected checksum for {name}')
        sums[filename] = line[:64]
    if name == SMOKE:
        require(tuple(sums.values()) == SMOKE_HASHES, 'Original smoke checksums changed')
    return sums


def verify_sizes(name, sizes):
    files = payloads(name)
    require(all(sizes[f] == LIMIT for f in files[:-1])
            and 0 < sizes[files[-1]] <= LIMIT, f'Invalid ZIP sizes for {name}')


def inspect_remote(api, pins, *, require_starter=False):
    verify_run(api)
    verify_caches(api)
    matches = [r for r in listing(api, 'releases')
               if r.get('name') == TAG or r.get('tag_name') == TAG or r.get('id') == RELEASE]
    require(len(matches) == 1, 'Missing or ambiguous original draft')
    release = api.get(f'releases/{RELEASE}')
    for row in (matches[0], release):
        fields(row, id=RELEASE, name=TAG, tag_name=TAG, draft=True, target_commitish=SHA)
    require('body' in release and matches[0].get('body') == release['body'],
            'Draft body changed during inspection')
    rows = listing(api, f'releases/{RELEASE}/assets')
    starter = None
    if require_starter:
        matches = [r for r in rows if r.get('name') == STARTER_NAME or r.get('id') == STARTER['id']]
        require(len(matches) == 1, 'Original failed-upload starter changed or disappeared')
        fields(matches[0], **STARTER)
        require('digest' in matches[0] and matches[0]['digest'] is None, 'Starter digest is not explicitly null')
        starter = STARTER.copy()
        rows = [row for row in rows if row is not matches[0]]
    require(len(rows) == len(IDS) and {a['name'] for a in rows} == set(IDS),
            'Unexpected, missing or duplicate draft asset')
    assets = {}
    for row in rows:
        filename = row['name']
        asset_id = IDS[filename]
        fields(row, id=asset_id, state='uploaded', size=pins[str(asset_id)])
        require(isinstance(row.get('digest'), str)
                and re.fullmatch(r'sha256:[0-9a-f]{64}', row['digest']),
                f'Missing or invalid digest for {filename}')
        assets[filename] = {k: row[k] for k in ('id', 'size', 'state', 'digest')}
    sizes = {k: v['size'] for k, v in assets.items()}
    for name in SETS[:-1]:
        side = name + '.sha256'
        meta = assets[side]
        require(0 < meta['size'] <= MAX_SIDECAR, 'Oversized original checksum file')
        raw = api.sidecar(meta['id'], meta['size'])
        require(len(raw) == meta['size'] and 'sha256:' + digest(raw) == meta['digest'],
                f'Original sidecar digest or size mismatch for {name}')
        sums = parse_sidecar(raw, name)
        if name != SMOKE:
            verify_sizes(name, sizes)
            for filename, value in sums.items():
                fields(assets[filename], digest='sha256:' + value)
    final_release = api.get(f'releases/{RELEASE}')
    fields(final_release, id=RELEASE, name=TAG, tag_name=TAG, draft=True,
           target_commitish=SHA, body=release['body'])
    final_rows = listing(api, f'releases/{RELEASE}/assets')
    final_expected = dict(assets)
    if starter:
        final_expected[STARTER_NAME] = {k: starter[k] for k in ('id', 'size', 'state', 'digest')}
    require(len(final_rows) == len(final_expected) and
            {row['name'] for row in final_rows} == set(final_expected),
            'Draft inventory changed during local verification')
    for row in final_rows:
        fields(row, **final_expected[row['name']])
    snapshot = digest(json.dumps([assets, starter, release['body']], sort_keys=True,
                                 separators=(',', ':')).encode())
    return assets, snapshot


def file_digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def plan(directory, assets):
    require(set(assets) == set(IDS), 'Incomplete original inventory')
    require(directory.is_dir() and not directory.is_symlink(), 'Invalid output directory')
    files = {p.name: p for p in directory.iterdir()}
    require(set(files) == set(PLANNED) | {SMOKE + '.sha256'},
            'Unexpected local asset, missing ZIP or part gap')
    require(all(p.is_file() and not p.is_symlink() for p in files.values()),
            'Only regular local output files are permitted')
    sizes = {k: p.stat().st_size for k, p in files.items()}
    inventory = {k: (v['size'], v['digest'][7:]) for k, v in assets.items()}
    for name in (SMOKE, WHEEL):
        verify_sizes(name, sizes)
        side = name + '.sha256'
        require(0 < sizes[side] <= MAX_SIDECAR, 'Invalid generated sidecar size')
        raw = files[side].read_bytes()
        sums = parse_sidecar(raw, name)
        if name == SMOKE:
            require(inventory[side] == (len(raw), digest(raw)),
                    'Generated smoke sidecar differs from original bytes')
        else:
            inventory[side] = (len(raw), digest(raw))
        for filename, value in sums.items():
            require(file_digest(files[filename]) == value, f'ZIP hash mismatch for {filename}')
            inventory[filename] = (sizes[filename], value)
    return finalize_preview(inventory, assets)


def finalize_preview(inventory, assets):
    require(set(inventory) == EXPECTED and set(inventory) - set(assets) == set(PLANNED),
            'Incomplete six-set digest coverage')
    notes = (f'Read-only export preflight for original run {RUN}, attempt {ATTEMPT}\n'
             f'Original source {SHA}\nOriginal conclusion: failure. Both exporters failed.\n'
             'Six-set inventory preview only. No recovery or publication is claimed.\n'
             'An incomplete starter for the first smoke part is retained; append is blocked.\n'
             'Draft body equality requires coordinator postflight verification. Strict release-body\n'
             'matching and consumer intake remain on hold pending independent review and separate approval.\n')
    sums = {f: value for f, (_, value) in inventory.items()}
    sums['notes.md'] = digest(notes.encode())
    manifest = ''.join(f'{value}  {f}\n' for f, value in sorted(sums.items()))
    return inventory, notes, manifest


def split_digest(stream, limit=LIMIT, read_size=1024 * 1024):
    """Hash the exact byte boundaries produced by GNU split without storing a ZIP."""
    require(type(limit) is int and limit > 0 and type(read_size) is int and read_size > 0,
            'Invalid streaming split parameters')
    parts = []
    h = hashlib.sha256()
    size = 0
    while chunk := stream.read(read_size):
        view = memoryview(chunk)
        while view:
            n = min(len(view), limit - size)
            h.update(view[:n])
            size += n
            view = view[n:]
            if size == limit:
                parts.append((size, h.hexdigest()))
                require(len(parts) <= 100, 'Too many ZIP parts')
                h = hashlib.sha256()
                size = 0
    if size:
        parts.append((size, h.hexdigest()))
    require(parts, 'Empty ZIP stream')
    return parts


def zip_stream(name, root):
    require(root.is_dir() and not root.is_symlink(), 'Missing/unsafe cached evidence root')
    require(any(p.is_file() for p in root.rglob('*')), 'Empty cached evidence root')
    cmd = ['zip', '-0', '-q', '-r', '-D', '-y', '-MM', '-', '.']
    with subprocess.Popen(cmd, cwd=root, stdout=subprocess.PIPE) as process:
        try:
            parts = split_digest(process.stdout)
            require(process.wait() == 0, f'Original ZIP command failed: {name}')
        finally:
            if process.poll() is None:
                process.kill()
    files = payloads(name)
    require(len(parts) == len(files), f'Incorrect ZIP part count for {name}')
    return dict(zip(files, parts))


def preview_streams(assets, stream_zip=zip_stream):
    """Read-only proof of both missing sets. Does not create archives or sidecars."""
    require(set(assets) == set(IDS), 'Incomplete original inventory')
    inventory = {k: (v['size'], v['digest'][7:]) for k, v in assets.items()}
    for name, root in ((SMOKE, Path('build/installed-smoke-evidence')),
                       (WHEEL, Path('build/protected-wheelhouse'))):
        parts = stream_zip(name, root)
        require(list(parts) == payloads(name), f'Unexpected ZIP part names for {name}')
        verify_sizes(name, {k: x[0] for k, x in parts.items()})
        raw = ''.join(f'{value}  {filename}\n' for filename, (_, value) in parts.items()).encode('ascii')
        sums = parse_sidecar(raw, name)
        side = name + '.sha256'
        if name == SMOKE:
            require(inventory[side] == (len(raw), digest(raw)),
                    'Generated smoke sidecar differs from original bytes')
        else:
            inventory[side] = (len(raw), digest(raw))
        for filename, value in sums.items():
            require(parts[filename][1] == value, 'ZIP hash mismatch')
            inventory[filename] = parts[filename]
    return finalize_preview(inventory, assets)


def reconcile_504(expected, observations, retries=0):
    """Pure future policy. Each observation is a fresh complete listing of
    matching names, or None for an unconfirmed lookup. No request is made.
    A caller must also revalidate the draft and all previously pinned assets.
    """
    if (not isinstance(expected, dict) or expected.get('name') not in PLANNED
            or type(expected.get('size')) is not int or not 0 < expected['size'] <= LIMIT
            or not isinstance(expected.get('digest'), str)
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', expected['digest'])
            or type(retries) is not int or retries < 0):
        return 'stop'
    absent = 0
    found = None
    for rows in observations:
        if not isinstance(rows, list) or len(rows) > 1:
            return 'stop'
        if not rows:
            if found is not None:
                return 'stop'
            absent += 1
            continue
        row = rows[0]
        if (not isinstance(row, dict) or type(row.get('id')) is not int
                or row['id'] <= 0 or row['id'] in IDS.values()
                or row.get('state') != 'uploaded' or type(row.get('size')) is not int
                or any(row.get(k) != expected[k] for k in ('name', 'size', 'digest'))
                or (found is not None and found != row['id'])):
            return 'stop'
        found = row['id']
    if found is not None:
        return 'confirmed'
    return 'retry' if absent >= 2 and retries < 2 else 'stop'


def verify_pinned_remote(api):
    assets, snapshot = inspect_remote(api, PINNED_SIZES, require_starter=True)
    require(assets == PINNED_ASSETS, 'Original release asset metadata differs from the independent pin')
    return snapshot


def main():
    require(sys.argv[1:] in (['remote'], ['remote-after'], ['before'], ['after']),
            'Expected remote, remote-after, before or after')
    env = os.environ
    if sys.argv[1] in ('remote', 'remote-after'):
        require(not env.get('GITHUB_ACTIONS'), 'Draft checks must run with coordinator authorization, not on hosted runner')
        expected = env.get('EXPECTED_DRAFT_SNAPSHOT', '')
        if sys.argv[1] == 'remote-after':
            require(HEX.fullmatch(expected), 'Missing original approved snapshot')
        snapshot = verify_pinned_remote(GitHub(REPO))
        if sys.argv[1] == 'remote-after':
            require(snapshot == expected, 'Draft changed during preflight')
            print('Coordinator postflight snapshot matched the original.')
        print('Verified original failed run, draft, twelve exact uploaded assets, five sidecars and three caches.')
        print('One pinned incomplete starter is retained, not accepted as evidence; append is blocked.')
        print('DRAFT_SNAPSHOT_SHA256=' + snapshot)
        return
    repo = authorize(env)
    api = GitHub(repo)
    verify_run(api)
    verify_caches(api)
    if sys.argv[1] == 'before':
        print('Original run failed. Verified nine job conclusions and three caches; draft check is local.')
        return
    inventory, notes, manifest = preview_streams(PINNED_ASSETS)
    report = ['## Read-only DPI evidence preflight', '', notes, '',
              f'Recovery workflow revision `{env["GITHUB_SHA"]}`',
              f'Pinned original draft `{RELEASE}` (12 uploaded assets and one incomplete starter, locally checked).',
              f'Incomplete starter `{STARTER["id"]}` is excluded from the proof; append requires separate resolution.',
              f'Coordinator preflight snapshot (provided input): `{env["VERIFIED_DRAFT_SNAPSHOT"]}`',
              'Runner did not query the unpublished draft. Coordinator must recheck it after this run.',
              'The candidate ZIP was pinned by the coordinator and was not restored.',
              'All four smoke parts reproduce the original hashes.',
              'Wheelhouse hashes describe the local reproduction only.', '',
              '### Proposed additions in order, subject to separate approval', '',
              '| File | Bytes | SHA-256 |', '| --- | ---: | --- |']
    for filename in PLANNED:
        size, value = inventory[filename]
        report.append(f'| `{filename}` | {size} | `{value}` |')
    report.extend(['', '### Six-set SHA256SUMS.txt preview including recovery notes',
                   '', '```text', manifest.rstrip(), '```', '',
                   f'Preview manifest SHA-256 `{digest(manifest.encode())}`', '',
                   '**No assets or notes were uploaded. Original run remains failed.**'])
    with open(env['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
        print('\n'.join(report), file=summary)
    print('Read-only preflight complete. Original run remains failed. No recovery claimed.')


if __name__ == '__main__':
    main()
