# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicitly dispatched transport-only recovery. No release promotion."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import zipfile

import recover_dpi_repack as r
import recover_dpi_evidence_preflight as pre

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = '.github/workflows/recover-dpi-evidence-repack.yml'
BASE = ROOT / 'build/dpi-repack'
SMOKE = ROOT / 'build/installed-smoke-evidence'
WHEEL = ROOT / 'build/protected-wheelhouse'
LOCK = ROOT / 'requirements-windows-store.lock'
RUNTIME_MANIFEST = ROOT / 'release/windows_python_runtime_manifest.json'
PINNED_FILES = (
    'dist/EasySort/EasySortWorker.exe',
    'dist/EasySort/windows_numpy_toolchain.json',
    'dist/EasySort/STORE-VCLIBS-EVIDENCE.json',
    'dist/EasySort/WINDOWS-BINARY-INVENTORY.json',
    'dist/EasySort/BUILD-INFO.txt',
    'dist/EasySort/Third-Party Sources/manifest.json',
    r.ORIGINAL + r.REPORT, r.ORIGINAL + r.LOG,
    'artifacts/' + r.FRAMEWORK,
    'artifacts/store-source-copy-disk-budget.json',
    'artifacts/store-msix-roundtrip-disk-budget.json',
)
BODY = ('Transport recovery only. Original build and preflight failed. '
        'Not for submission or production signing. No original assets replaced.')

def auth(env):
    rev = env.get('TRUSTED_WORKFLOW_SHA', '')
    pre.fields(dict(env), GITHUB_REPOSITORY=pre.REPO, GITHUB_REF=pre.REF,
               GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_SHA=rev,
               APPROVED_WORKFLOW_SHA=rev, GITHUB_WORKFLOW_SHA=rev, GITHUB_WORKFLOW_REF=f'{pre.REPO}/{WORKFLOW}@{pre.REF}',
               GITHUB_RUN_ATTEMPT='1', MODE='recover-transport',
               VERIFIED_DRAFT_SNAPSHOT=r.DRAFT_SHA256)
    recovery = r.Recovery(rev, env.get('GITHUB_RUN_ID', ''), '1')
    recovery.record()
    return recovery

def git(*args):
    return subprocess.check_output(['git', '-C', str(ROOT), *args], timeout=120)

def check_checkout(recovery):
    pre.require(git('rev-parse','HEAD').decode().strip() == recovery.revision, 'wrong checkout')
    # All original tracked source including verifiers, lock, policy, and manifests
    # must still match the producer; only approved recovery paths may differ.
    allowed = {'scripts/recover_dpi_evidence_preflight.py',
               '.github/workflows/recover-dpi-evidence-preflight.yml',
               'tests/test_recover_dpi_evidence_preflight.py',
               'scripts/recover_dpi_repack.py', 'scripts/recover_dpi_repack_delivery.py',
               'tests/test_recover_dpi_repack.py', 'tests/test_recover_dpi_repack_delivery.py',
               '.github/workflows/recover-dpi-evidence-repack.yml'}
    changed = set(git('diff','--name-only',pre.SHA,recovery.revision).decode().splitlines())
    pre.require(changed <= allowed and WORKFLOW in changed, 'producer source changed')
    pre.require(not git('diff','--name-only','HEAD'), 'tracked checkout dirty')
    pre.require(git('show',pre.SHA+':requirements-windows-store.lock') == LOCK.read_bytes()
                and git('show',pre.SHA+':release/windows_python_runtime_manifest.json') ==
                RUNTIME_MANIFEST.read_bytes(), 'original lock or runtime manifest differs')

def verify_current(api,recovery):
    row=api.get(f'actions/runs/{recovery.run}/attempts/1')
    pre.fields(row,id=int(recovery.run),run_attempt=1,head_sha=recovery.revision,
               head_branch='main',status='in_progress',event='workflow_dispatch',path=WORKFLOW)
    pre.fields(row['repository'],full_name=pre.REPO)
    pre.fields(row['head_repository'],full_name=pre.REPO)

def verify_original(api):
    pre.require(pre.verify_pinned_remote(api) == r.DRAFT_SHA256, 'original draft changed')
    run=api.get(f'actions/runs/{r.PREFLIGHT_RUN}/attempts/1')
    pre.fields(run,id=int(r.PREFLIGHT_RUN),run_attempt=1,head_sha=r.PREFLIGHT_SHA,
               status='completed',conclusion='failure',event='workflow_dispatch',
               path=pre.WORKFLOW)
    pre.fields(run['repository'],full_name=pre.REPO)

def tag(recovery):
    return f'store-evidence-recovery-{recovery.run}-{recovery.attempt}'

_HISTORY_ID=500284289
_HISTORY_TAG='store-evidence-recovery-52213282152-1'
_HISTORY_SHA='3957eac8a4334a4d63b2d42a9498906ea7455f5f'
_RECOVERY_PREFIX='store-evidence-recovery-'
_POLL_DELAYS=(2,4,8,8,8)


def _poll(pause):
    yield None
    for delay in _POLL_DELAYS:
        pause(delay)
        yield None


def _direct(api,path):
    # Only newly written objects may be temporarily absent. The ordinary
    # preflight GET does not expose a structured HTTP status on failure.
    reader=getattr(api,'get_optional',None)
    if reader is not None:
        return reader(path)
    pre.require(isinstance(api,pre.GitHub) and api.repo==pre.REPO,'unexpected delivery API')
    response=subprocess.run(['gh','api','--hostname','github.com','--method','GET',
                             '--include',f'repos/{pre.REPO}/{path}'],
                            check=False,capture_output=True,timeout=120)
    raw=response.stdout.replace(b'\r\n',b'\n')
    headers,separator,body=raw.partition(b'\n\n')
    status=headers.split(b'\n',1)[0].split()
    pre.require(separator and len(status)>=2 and status[0] in
                (b'HTTP/1.0',b'HTTP/1.1',b'HTTP/2',b'HTTP/2.0',b'HTTP/3',b'HTTP/3.0'),
                'missing or malformed direct GET status')
    if response.returncode==1 and status[1]==b'404':
        error=json.loads(body,object_pairs_hook=pre.unique_object)
        pre.fields(error,message='Not Found')
        return None
    pre.require(response.returncode==0 and status[1]==b'200','direct GET failed')
    row=json.loads(body,object_pairs_hook=pre.unique_object)
    pre.require(isinstance(row,dict),'malformed direct GET record')
    return row


def _draft_record(row,recovery,release_id=None,*,empty=False):
    name=tag(recovery)
    pre.fields(row,tag_name=name,name=name,draft=True,prerelease=True,
               target_commitish=recovery.revision,body=BODY,published_at=None)
    pre.require(type(row.get('id')) is int and row['id']>0 and
                row['id'] not in (pre.RELEASE,_HISTORY_ID),'wrong draft ID')
    if release_id is not None:
        pre.fields(row,id=release_id)
    if empty:
        pre.fields(row,assets=[])
    return row


def _history_record(row):
    pre.fields(row,id=_HISTORY_ID,tag_name=_HISTORY_TAG,name=_HISTORY_TAG,
               target_commitish=_HISTORY_SHA,body=BODY,draft=True,prerelease=True,
               published_at=None,assets=[])


def find_draft(api,recovery,*,release_id=None,empty=False):
    name=tag(recovery)
    pre.require(name!=_HISTORY_TAG,'historical recovery run cannot be reused')
    history=[]
    matches=[]
    for row in pre.listing(api,'releases'):
        labels=(row.get('name'),row.get('tag_name'))
        historical=row.get('id')==_HISTORY_ID or _HISTORY_TAG in labels
        current=name in labels or (release_id is not None and row.get('id')==release_id)
        reserved=any(isinstance(value,str) and value.casefold().startswith(_RECOVERY_PREFIX)
                     for value in labels)
        pre.require(not (historical and current),'recovery namespace collision')
        if historical:
            _history_record(row)
            history.append(row)
        elif current:
            matches.append(_draft_record(row,recovery,release_id,empty=empty))
        else:
            pre.require(not reserved,'unexpected recovery namespace entry')
    pre.require(len(history)==1,'missing or ambiguous historical recovery draft')
    pre.require(len(matches)<=1,'ambiguous recovery draft')
    _history_record(api.get(f'releases/{_HISTORY_ID}'))
    pre.require(not pre.listing(api,f'releases/{_HISTORY_ID}/assets'),
                'historical recovery draft is no longer empty')
    return matches[0] if matches else None


def extract_pins(parts,dest):
    # Check every part by independently pinned SHA before opening.
    components=[]
    for name in r._candidate_names():
        path=parts[name]
        stamp=r._stamp(r._plain(path))
        pin=pre.PINNED_ASSETS[name]
        pre.require(stamp[3]==pin['size'] and 'sha256:'+r._read_file(path,stamp)['sha256']==pin['digest'],
                    'original archive part mismatch')
        components.append((path,stamp))
    dest.mkdir(exist_ok=False)
    with r._Joined(components) as joined,zipfile.ZipFile(joined) as z:
        entries=r._zip_index(z)
        for name in PINNED_FILES:
            info=entries[name]
            pre.require(not info.is_dir() and info.compress_type==zipfile.ZIP_STORED
                        and 0<info.file_size<=256*1024*1024,'unsafe retained member')
            path=dest/name
            path.parent.mkdir(parents=True,exist_ok=True)
            with z.open(info) as src,path.open('xb') as out:
                shutil.copyfileobj(src,out,1024*1024)
            pre.require(path.stat().st_size==info.file_size,'short extraction')
    for path,stamp in components:
        pre.require(r._stamp(r._plain(path))==stamp,'original archive changed')

def pinned_digest(data):
    return hashlib.sha256(data).hexdigest()

def bind_original(smoke_root,report,log,roundtrip):
    workflow=report['workflow']
    pre.fields(workflow,repository=pre.REPO,source_commit=pre.SHA,
               workflow_run_id=pre.RUN,workflow_run_attempt=pre.ATTEMPT)
    pre.fields(report,schema_version=5,evidence_type='installed-msix-vclibs-smoke',
               development_only=True,official_release_signature=False,public_release_ready=False)
    pre.require(set(workflow)=={'repository','source_commit','workflow_run_id','workflow_run_attempt'},
                'invalid original workflow schema')
    pkg=report['package']
    pre.fields(pkg,source_commit=pre.SHA)
    pre.fields(report['smoke_test'],exit_code=0,numpy_matrix_fft_passed=True,
               strict_framework_required=True)
    log_record=report['smoke_test']['log']
    r._record(r.LOG,{'size':len(log),'sha256':pinned_digest(log)},log_record)
    record=pkg['roundtrip_evidence']
    r._record(r.ROUNDTRIP, {'sha256':pre.file_digest(smoke_root/r.ROUNDTRIP),
                           'size':(smoke_root/r.ROUNDTRIP).stat().st_size}, record)
    pre.require(roundtrip['identity']==pkg['identity'] and roundtrip['unsigned'] is True,
                'original identity or roundtrip mismatch')
    return {'source':workflow['source_commit'],'run':str(workflow['workflow_run_id']),
            'attempt':str(workflow['workflow_run_attempt']),
            'framework':report['framework']['reference']['appx'],'identity':pkg['identity']}

def adapter(parts,work,smoke_root=SMOKE):
    # Imports pinned original source only, never executable content from archives.
    sys.path.insert(0,str(ROOT))
    from tools import store_vclibs_installed_smoke as vs
    from tools import prepare_windows_wheelhouse as wh
    from tools import prepare_windows_python_runtime as rt
    dest=work/'retained'
    extract_pins(parts,dest)
    bundle=dest/'dist/EasySort'
    def binding(report,log,roundtrip):
        return bind_original(smoke_root,report,log,roundtrip)
    def attachment(smoke,raw,log):
        report=r._json(raw)
        pre.require((bundle/'Third-Party Sources/vclibs-installed-smoke'/r.REPORT).read_bytes()==raw
                    and (bundle/'Third-Party Sources/vclibs-installed-smoke'/r.LOG).read_bytes()==log,
                    'retained original report mismatch')
        pre.require(vs.verify_attachment(bundle)==report,'candidate attachment mismatch')
        pre.require(vs.verify_attachment(bundle,source_manifest=smoke/r.RESOLUTION/'manifest.json',
                        attachment_dir=smoke/r.ATTACHED)==report,'cached attachment mismatch')
        for name in (r.FRAMEWORK,'store-source-copy-disk-budget.json','store-msix-roundtrip-disk-budget.json'):
            pre.require(pre.file_digest(dest/'artifacts'/name)==pre.file_digest(smoke/name),
                        'original candidate evidence mismatch: '+name)
        package,_,_=vs._inspect_package(smoke/r.UNSIGNED,smoke/r.SIGNED,
                                        bundle/'windows_numpy_toolchain.json')
        pre.require(all(report['package'].get(k)==v for k,v in package.items()),
                    'original package derivation mismatch')
        return True
    def wheelhouse(archive,lock_bytes):
        pre.require(LOCK.read_bytes()==lock_bytes,'lock changed')
        directory=work/'verified-wheels'
        directory.mkdir(exist_ok=False)
        locked={x.filename:x.sha256 for x in wh.parse_lock(LOCK)}
        with zipfile.ZipFile(archive) as z:
            entries=r._zip_index(z)
            pre.require(set(entries)==set(locked)|{wh.MANIFEST_NAME},'wheel archive inventory mismatch')
            for name,info in entries.items():
                pre.require(not info.is_dir() and '/' not in name and 0<info.file_size<=256*1024*1024,
                            'wheel archive member not safe')
                if name==wh.MANIFEST_NAME:pre.require(info.file_size<=1048576,'oversized wheel manifest')
                path=directory/name
                with z.open(info) as src,path.open('xb') as out:shutil.copyfileobj(src,out,1024*1024)
                if name in locked:pre.require(pre.file_digest(path)==locked[name],'wheel digest mismatch')
        return wh.prepare(LOCK,directory,verify_only=True)==len(locked)
    def runtime(path,manifest_bytes):
        pre.require(RUNTIME_MANIFEST.read_bytes()==manifest_bytes,'runtime manifest changed')
        manifest=rt.load_manifest(RUNTIME_MANIFEST)
        rt.verify_archive(path,manifest)
        rt.verify_official_metadata(manifest,path.parent,timeout=5,allow_download=False)
        return True
    return r.Trust(pre.SHA,LOCK.read_bytes(),RUNTIME_MANIFEST.read_bytes(),
                   binding,attachment,wheelhouse,runtime)

def gh_command(*args,**kw):
    return subprocess.run(['gh','api','--hostname','github.com',*args],
                          check=False,capture_output=True,timeout=900,**kw)

def download_original(partsdir):
    partsdir.mkdir(exist_ok=False)
    parts={}
    for name in r._candidate_names():
        pin=pre.PINNED_ASSETS[name]
        path=partsdir/name
        with path.open('xb') as out:
            cmd=['gh','api','--hostname','github.com','--method','GET','-H','Accept: application/octet-stream',
                 f'repos/{pre.REPO}/releases/assets/{pin["id"]}']
            subprocess.run(cmd,stdout=out,check=True,timeout=900)
        pre.require(path.stat().st_size==pin['size']
                    and 'sha256:'+pre.file_digest(path)==pin['digest'],'downloaded original mismatch')
        parts[name]=path
    return parts

def _asset_record(row,name,expected,asset_id=None):
    pre.require(name in expected,'unexpected new asset')
    pin=expected[name]
    pre.require(type(pin.get('size')) is int and pin['size']>0 and
                isinstance(pin.get('digest'),str) and pin['digest'].startswith('sha256:') and
                pre.HEX.fullmatch(pin['digest'][7:]),'invalid expected asset metadata')
    pre.fields(row,name=name,state='uploaded',size=pin['size'],digest=pin['digest'])
    pre.require(type(row.get('id')) is int and row['id']>0 and row['id'] not in
                {pre.STARTER['id'],*[p['id'] for p in pre.PINNED_ASSETS.values()]},
                'unexpected asset ID')
    if asset_id is not None:
        pre.fields(row,id=asset_id)
    return row['id']


def _asset_rows(rows,expected):
    found={}
    for row in rows:
        name=row.get('name')
        pre.require(isinstance(name,str) and name in expected and name not in found,
                    'unexpected or duplicate new asset')
        found[name]=_asset_record(row,name,expected)
    pre.require(len(found)==len(set(found.values())),'duplicate asset IDs')
    return found


def inventory(api,draft,recovery,expected,*,with_visibility=False):
    release_id=_draft_record(draft,recovery)['id']
    current=find_draft(api,recovery,release_id=release_id)

    # The collection may lag a successful creation. Any visible
    # conflicting row or namespace violation remains fatal.
    _draft_record(api.get(f'releases/{release_id}'),recovery,release_id)
    observed=_asset_rows(
        pre.listing(api,f'releases/{release_id}/assets'),expected)

    if with_visibility:
        return observed,current is not None
    return observed

def create_draft(api,recovery,pause=time.sleep):
    pre.require(find_draft(api,recovery) is None,
                'existing recovery draft; stop')
    payload={'tag_name':tag(recovery),'name':tag(recovery),
             'target_commitish':recovery.revision,
             'draft':True,'prerelease':True,'body':BODY}
    response=gh_command('--method','POST',
                        f'repos/{pre.REPO}/releases','--input','-',
                        input=json.dumps(payload).encode())
    pre.require(response.returncode==0,
                'draft creation not confirmed; no retry')
    record=json.loads(response.stdout,object_pairs_hook=pre.unique_object)
    release_id=_draft_record(record,recovery,empty=True)['id']

    for _ in _poll(pause):
        direct=_direct(api,f'releases/{release_id}')
        if direct is not None:
            _draft_record(direct,recovery,release_id,empty=True)

        find_draft(api,recovery,release_id=release_id,empty=True)

        if direct is None:
            continue

        pre.require(not pre.listing(api,f'releases/{release_id}/assets'),
                    'new draft not empty')
        return direct

    raise ValueError('draft readback did not converge; no retry')

def _confirm_upload(api,draft,recovery,expected,confirmed,name,asset_id,pause):
    direct_seen=False
    listed_seen=False
    for _ in _poll(pause):
        observed=inventory(api,draft,recovery,expected)
        pre.require(all(observed.get(k)==v for k,v in confirmed.items()) and
                    set(observed)<=set(confirmed)|{name},'upload inventory conflict')
        if name in observed:
            if asset_id is None:
                asset_id=observed[name]
            pre.require(observed[name]==asset_id,'uploaded asset ID changed')
            listed_seen=True
        else:
            pre.require(not listed_seen,'uploaded asset disappeared from listing')
        if asset_id is None:
            continue
        pre.require(asset_id not in confirmed.values(),'reused confirmed asset ID')
        direct=_direct(api,f'releases/assets/{asset_id}')
        if direct is None:
            pre.require(not direct_seen,'uploaded asset disappeared from direct GET')
            continue
        _asset_record(direct,name,expected,asset_id)
        direct_seen=True
        if listed_seen:
            return observed
    raise ValueError('upload readback did not converge; no resend')


def _final_inventory(api,draft,recovery,expected,confirmed,pause):
    for _ in _poll(pause):
        observed,visible=inventory(
            api,draft,recovery,expected,with_visibility=True)
        pre.require(observed==confirmed,
                    'recovered draft inventory changed during final verification')
        if visible:
            return
    raise ValueError('final release listing did not converge; no resend')

def _upload_response(response):
    raw=response.stdout.replace(b'\r\n',b'\n')
    headers,separator,body=raw.partition(b'\n\n')
    status=headers.split(b'\n',1)[0].split()
    pre.require(separator and len(status)>=2 and status[0] in
                (b'HTTP/1.0',b'HTTP/1.1',b'HTTP/2',b'HTTP/2.0',
                 b'HTTP/3',b'HTTP/3.0'),
                'missing or malformed upload HTTP status')
    if response.returncode==1 and status[1]==b'504':
        return None
    pre.require(response.returncode==0 and status[1]==b'201',
                'upload failed or unexpected HTTP status; hold')
    row=json.loads(body,object_pairs_hook=pre.unique_object)
    pre.require(isinstance(row,dict),'malformed upload response')
    return row

def upload(api,draft,recovery,output,expected,order,send=None,pause=time.sleep):
    order=list(order)
    pre.require(order and order[-1]==r.MANIFEST and len(order)==len(expected) and
                set(order)==set(expected),'invalid upload order or manifest position')
    if send is None:
        def send(name,path):
            # gh handles credentials; token is never in the command arguments.
            return gh_command('--method','POST','--include',
                '-H','Content-Type: application/octet-stream',
                f'https://uploads.github.com/repos/{pre.REPO}/releases/{draft["id"]}/assets?name={name}',
                '--input',str(path))
    confirmed={}
    for name in order:
        pre.require(inventory(api,draft,recovery,expected)==confirmed,'unexpected pre-upload inventory')
        path=output/name
        record=expected[name]
        stamp=r._stamp(r._plain(path))
        pre.require(stamp[3]==record['size'] and
                    'sha256:'+pre.file_digest(path)==record['digest'],'local asset changed')
        pre.require(inventory(api,draft,recovery,expected)==confirmed,
                    'inventory changed while hashing')
        pre.require(r._stamp(r._plain(path))==stamp,'local asset changed while hashing')
        response=send(name,path)
        row=_upload_response(response)
        if row is None:
            asset_id=None
        else:
            asset_id=_asset_record(row,name,expected)
            pre.require(asset_id not in confirmed.values(),
                        'reused confirmed asset ID')
        confirmed=_confirm_upload(
            api,draft,recovery,expected,confirmed,name,asset_id,pause)
    pre.require(set(confirmed)==set(expected) and
                inventory(api,draft,recovery,expected)==confirmed,
                'incomplete recovered draft inventory')

    for name,asset_id in confirmed.items():
        _asset_record(api.get(f'releases/assets/{asset_id}'),
                      name,expected,asset_id)

    _final_inventory(api,draft,recovery,expected,confirmed,pause)
    return confirmed


def verify_composite(original_dir, recovered_dir, work, recovery, manifest_digest):
    # Offline and non-promoting. The caller must obtain the manifest digest from
    # the separately verified successful recovery workflow log (not this draft).
    # The old starter is history only, and is deliberately not a local file.
    original_dir=Path(original_dir).absolute()
    recovered_dir=Path(recovered_dir).absolute()
    work=Path(work).absolute()
    original_stamps=r._tree(original_dir,pre.PINNED_ASSETS)
    for name,stamp in original_stamps.items():
        pin=pre.PINNED_ASSETS[name]
        pre.require(stamp[3]==pin['size'] and
                    'sha256:'+r._read_file(original_dir/name,stamp)['sha256']==pin['digest'],
                    'original downloaded asset mismatch: '+name)
    manifest=r.verify_repack(recovered_dir,recovery,manifest_digest)
    pre.require(not work.exists() and not work.is_symlink(),'intake workspace exists')
    pre.require(original_dir not in work.parents and recovered_dir not in work.parents,
                'intake workspace inside evidence')
    work.mkdir(exist_ok=False)
    roots={group:work/group for group in r.GROUPS}
    for group,root in roots.items():
        root.mkdir()
        archive=manifest['archives'][group]
        components=[(recovered_dir/x['name'],r._stamp(r._plain(recovered_dir/x['name'])))
                    for x in archive['parts']]
        with r._Joined(components) as stream,zipfile.ZipFile(stream) as z:
            entries=r._zip_index(z)
            pre.require(set(entries)==set(r.GROUPS[group]),'wrong recovered member inventory')
            for member in archive['members']:
                name=member['name']
                path=root/name
                path.parent.mkdir(parents=True,exist_ok=True)
                with z.open(entries[name]) as src,path.open('xb') as dst:
                    shutil.copyfileobj(src,dst,1024*1024)
                r._record(name,r._read_file(path,r._stamp(r._plain(path))),member)
    parts={name:original_dir/name for name in r._candidate_names()}
    trust=adapter(parts,work,roots['smoke'])
    stamps={group:r._tree(roots[group],names) for group,names in r.GROUPS.items()}
    records,bindings=r._validate(roots['smoke'],roots['wheel'],parts,trust,stamps)
    pre.require(bindings==manifest['bindings'],'independent source bindings differ')
    for group,archive in manifest['archives'].items():
        pre.require(records[group]=={m['name']:{'size':m['size'],'sha256':m['sha256']}
                                      for m in archive['members']},'independent member records differ')
    pre.require(r._tree(original_dir,pre.PINNED_ASSETS)==original_stamps,'original evidence changed')
    r.verify_repack(recovered_dir,recovery,manifest_digest)
    return {'original_sets':list(pre.SETS[:4]),'recovered_sets':[pre.SMOKE,pre.WHEEL],
            'manifest_sha256':manifest_digest, 'transport_verified':True,
            'full_evidence_verified':False,'original_run_conclusion':'failure',
            'preflight_conclusion':'failure','promotion_authorized':False}

def main():
    if len(sys.argv)==9 and sys.argv[1]=='intake':
        pre.require(not os.environ.get('GITHUB_ACTIONS'),'offline coordinator only')
        recovery=r.Recovery(*sys.argv[5:8])
        pre.require(recovery.attempt=='1','unexpected recovery attempt')
        check_checkout(recovery)
        report=verify_composite(*map(Path,sys.argv[2:5]),recovery,sys.argv[8])
        print(json.dumps(report,sort_keys=True))
        return
    pre.require(sys.argv[1:] in (['before'],['prepare'],['transfer']),'invalid action')
    recovery=auth(os.environ)
    check_checkout(recovery)
    api=pre.GitHub(pre.REPO)
    verify_current(api,recovery)
    verify_original(api)
    pre.require(find_draft(api,recovery) is None,'recovery draft already exists')
    if sys.argv[1]=='before':
        pre.require(not BASE.exists() and not BASE.is_symlink(),'unexpected previous recovery state')
        return
    if sys.argv[1]=='prepare':
        pre.require(shutil.disk_usage(ROOT).free>=20000000000,'insufficient space')
        BASE.mkdir(exist_ok=False)
        parts=download_original(BASE/'original-parts')
        trust=adapter(parts,BASE)
        value=r.repack(SMOKE,WHEEL,parts,BASE/'output',recovery,trust)
        (BASE/'manifest-digest').write_text(value+'\n',encoding='ascii')
        print('Prepared transport-only recovery manifest SHA256:',value)
        return
    output=BASE/'output'
    value=(BASE/'manifest-digest').read_text(encoding='ascii').strip()
    manifest=r.verify_repack(output,recovery,value)
    parts=[part for group in r.GROUPS for part in manifest['archives'][group]['parts']]
    expected={x['name']:{'size':x['size'],'digest':'sha256:'+x['sha256']} for x in parts}
    expected[r.MANIFEST]={'size':(output/r.MANIFEST).stat().st_size,'digest':'sha256:'+value}
    order=[x['name'] for x in parts]+[r.MANIFEST]
    verify_current(api,recovery)
    verify_original(api)
    draft=create_draft(api,recovery)
    uploaded=upload(api,draft,recovery,output,expected,order)
    verify_original(api)
    print('Verified unpublished recovery draft',draft['id'],'manifest',value,
          'assets',len(uploaded),'Original remains failed. Composite evidence intake still required.')

if __name__=='__main__':
    main()
