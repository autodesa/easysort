# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import recover_dpi_repack_delivery as d
import recover_dpi_repack as r
import recover_dpi_evidence_preflight as p

class Fake:
    def __init__(self,recovery):
        self.recovery=recovery
        self.draft={'id':900000001,'name':d.tag(recovery),'tag_name':d.tag(recovery),
                    'draft':True,'prerelease':True,'target_commitish':recovery.revision,'body':d.BODY}
        self.rows=[]
    def get(self,path,pages=False):
        if path.startswith('releases?'):return [[self.draft]]
        if path.startswith('releases/900000001/assets?'):return [list(self.rows)]
        raise AssertionError(path)

class Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)
        self.recovery=r.Recovery('c'*40,'52199999999','1')
        self.api=Fake(self.recovery)
        self.names=['smoke.recovery.zip.part000001','wheel.recovery.zip.part000001',r.MANIFEST]
        self.expected={}
        for x in self.names:
            (self.path/x).write_bytes(x.encode())
            self.expected[x]={'size':len(x),'digest':'sha256:'+p.digest(x.encode())}
    def response(self,err=b'',code=0):
        return subprocess.CompletedProcess([],code,b'',err)
    def put(self,name,**kw):
        self.api.rows.append({'name':name,'id':800000000+len(self.api.rows),'state':'uploaded',
                              **self.expected[name],**kw})
    def call(self,sender):
        return d.upload(self.api,self.api.draft,self.recovery,self.path,self.expected,self.names,
                        send=sender,pause=lambda _:None)
    def test_success_manifest_last(self):
        seen=[]
        def send(n,path):
            seen.append(n)
            self.put(n)
            return self.response()
        self.assertEqual(set(self.call(send)),set(self.names))
        self.assertEqual(seen,self.names)
    def test_504_exact_uploaded_no_duplicate(self):
        seen=[]
        def send(n,path):
            seen.append(n)
            self.put(n)
            return self.response(b'HTTP 504',1)
        self.call(send)
        self.assertEqual(seen,self.names)
    def test_504_absent_one_retry(self):
        seen=[]
        def send(n,path):
            seen.append(n)
            if len(seen)==1:return self.response(b'HTTP 504',1)
            self.put(n)
            return self.response()
        self.call(send)
        self.assertEqual(seen,[self.names[0],*self.names])
    def test_504_delayed_uploaded(self):
        seen=[]
        def send(n,path):
            seen.append(n)
            if len(seen)==1:return self.response(b'HTTP 504',1)
            self.put(n)
            return self.response()
        d.upload(self.api,self.api.draft,self.recovery,self.path,self.expected,self.names,
                 send=send,pause=lambda _:self.put(self.names[0]))
        self.assertEqual(seen,self.names)
    def test_non_504_matching_asset_still_holds(self):
        def send(n,path):
            self.put(n)
            return self.response(b'HTTP 403',1)
        with self.assertRaises(ValueError):self.call(send)
    def test_non_prerelease_holds(self):
        self.api.draft['prerelease']=False
        with self.assertRaises(ValueError):self.call(lambda *a:self.fail('sent'))
    def test_wrong_current_api_identity(self):
        value={'id':int(self.recovery.run),'run_attempt':1,'head_sha':self.recovery.revision,
               'head_branch':'main','status':'in_progress','event':'workflow_dispatch',
               'path':d.WORKFLOW,'repository':{'full_name':p.REPO},'head_repository':{'full_name':p.REPO}}
        with patch.object(self.api,'get',return_value=value):
            d.verify_current(self.api,self.recovery)
            value['head_sha']='f'*40
            with self.assertRaises(ValueError):d.verify_current(self.api,self.recovery)
    def test_stop_after_two_504(self):
        seen=[]
        def send(n,path):
            seen.append(n)
            return self.response(b'HTTP 504',1)
        with self.assertRaises(ValueError):self.call(send)
        self.assertEqual(seen,[self.names[0]]*2)
    def test_starter_holds_no_retry(self):
        seen=[]
        def send(n,path):
            seen.append(n)
            self.api.rows.append({'name':n,'id':900,'state':'starter','size':1,'digest':None})
            return self.response(b'HTTP 504',1)
        with self.assertRaises(ValueError):self.call(send)
        self.assertEqual(seen,self.names[:1])
    def test_preexisting_asset_held(self):
        self.put(self.names[0])
        with self.assertRaises(ValueError):self.call(lambda *a:self.fail('sent'))
    def test_draft_public_or_wrong_identity_held(self):
        self.api.draft['draft']=False
        with self.assertRaises(ValueError):self.call(lambda *a:self.fail('sent'))
    def test_corrupt_asset_held(self):
        (self.path/self.names[0]).write_bytes(b'a')
        with self.assertRaises(ValueError):self.call(lambda *a:self.fail('sent'))
    def test_auth_requires_fixed_scope(self):
        env={'GITHUB_REPOSITORY':p.REPO,'GITHUB_REF':p.REF,'GITHUB_EVENT_NAME':'workflow_dispatch',
             'GITHUB_SHA':self.recovery.revision,'TRUSTED_WORKFLOW_SHA':self.recovery.revision,
             'APPROVED_WORKFLOW_SHA':self.recovery.revision,
             'GITHUB_WORKFLOW_SHA':self.recovery.revision,
             'GITHUB_WORKFLOW_REF':f'{p.REPO}/{d.WORKFLOW}@{p.REF}',
             'GITHUB_RUN_ATTEMPT':'1','MODE':'recover-transport','VERIFIED_DRAFT_SNAPSHOT':r.DRAFT_SHA256,
             'GITHUB_RUN_ID':self.recovery.run}
        self.assertEqual(d.auth(env),self.recovery)
        for key in env:
            wrong=dict(env);wrong[key]=''
            with self.assertRaises(ValueError):d.auth(wrong)
    def test_original_producer_schema_and_log_binding(self):
        log=b'NumPy VCLibs smoke test passed'
        identity={'Name':'fixture'}
        roundtrip={'identity':identity,'unsigned':True}
        raw=json.dumps(roundtrip).encode()
        (self.path/r.ROUNDTRIP).write_bytes(raw)
        report={'schema_version':5,'evidence_type':'installed-msix-vclibs-smoke',
                'development_only':True,'official_release_signature':False,'public_release_ready':False,
                'workflow':{'repository':p.REPO,'source_commit':p.SHA,
                            'workflow_run_id':p.RUN,'workflow_run_attempt':p.ATTEMPT},
                'package':{'source_commit':p.SHA,'identity':identity,'roundtrip_evidence':
                           {'name':r.ROUNDTRIP,'size':len(raw),'sha256':p.digest(raw)}},
                'framework':{'reference':{'appx':{'name':r.FRAMEWORK,'size':1,'sha256':'a'*64}}},
                'smoke_test':{'log':{'name':r.LOG,'sha256':p.digest(log),'size':len(log)},
                              'exit_code':0,'numpy_matrix_fft_passed':True,'strict_framework_required':True}}
        self.assertEqual(d.bind_original(self.path,report,log,roundtrip)['source'],p.SHA)
        with self.assertRaises(ValueError):d.bind_original(self.path,report,log+b'bad',roundtrip)
        report['workflow']['workflow_run_id']=p.RUN+1
        with self.assertRaises(ValueError):d.bind_original(self.path,report,log,roundtrip)
    def test_intake_requires_exact_original_inventory(self):
        original=self.path/'old';original.mkdir()
        with self.assertRaises(ValueError):
            d.verify_composite(original,self.path,self.path/'intake',self.recovery,'f'*64)
        self.assertFalse((self.path/'intake').exists())
    def test_create_draft_stops_if_exists(self):
        with patch.object(d,'gh_command',side_effect=AssertionError('remote write')):
            with self.assertRaises(ValueError):d.create_draft(self.api,self.recovery)

if __name__=='__main__':unittest.main()
