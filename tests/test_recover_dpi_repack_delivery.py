# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
import copy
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
        self.repo=p.REPO
        self.history={'id':500284289,'name':'store-evidence-recovery-52213282152-1',
                      'tag_name':'store-evidence-recovery-52213282152-1',
                      'target_commitish':'3957eac8a4334a4d63b2d42a9498906ea7455f5f',
                      'draft':True,'prerelease':True,'body':d.BODY,'published_at':None,'assets':[]}
        self.original={'id':p.RELEASE,'name':p.TAG,'tag_name':p.TAG,'draft':True}
        self.draft={'id':900000001,'name':d.tag(recovery),'tag_name':d.tag(recovery),
                    'draft':True,'prerelease':True,'target_commitish':recovery.revision,
                    'body':d.BODY,'published_at':None,'assets':[]}
        self.created=True
        self.history_visible=True
        self.history_rows=[]
        self.extra=[]
        self.rows=[]
        self.release_delay=0
        self.asset_delay=0
        self.missing={}
        self.overrides={}
        self.reads=[]
        self.asset_lists=0
        self.on_asset_list=None

    def get_optional(self,path):
        if self.missing.get(path,0):
            self.reads.append(path)
            self.missing[path]-=1
            return None
        return self.get(path)

    def get(self,path,pages=False):
        self.reads.append(path)
        if path in self.overrides:
            value=self.overrides[path]
            if isinstance(value,Exception):
                raise value
            return copy.deepcopy(value)
        if pages:
            if path=='releases?per_page=100':
                rows=[self.original]
                if self.history_visible:
                    rows.append(self.history)
                if self.created:
                    if self.release_delay:
                        self.release_delay-=1
                    else:
                        rows.append(dict(self.draft,assets=self.rows))
                return copy.deepcopy([rows,list(self.extra)])
            if path=='releases/500284289/assets?per_page=100':
                return copy.deepcopy([self.history_rows])
            if path=='releases/900000001/assets?per_page=100' and self.created:
                self.asset_lists+=1
                if self.on_asset_list is not None:
                    self.on_asset_list(self)
                rows=self.rows
                if self.asset_delay and rows:
                    self.asset_delay-=1
                    rows=rows[:-1]
                return copy.deepcopy([rows])
        elif path=='releases/500284289':
            return copy.deepcopy(self.history)
        elif path=='releases/900000001' and self.created:
            return copy.deepcopy(dict(self.draft,assets=self.rows))
        elif path.startswith('releases/assets/'):
            for row in self.rows:
                if path==f'releases/assets/{row["id"]}':
                    return copy.deepcopy(row)
        raise AssertionError((path,pages))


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
        self.waits=[]
        self.seen=[]

    def response(self,err=b'',code=0,row=None,*,creation=False):
        raw=b'' if row is None else json.dumps(row).encode()
        if not creation:
            status=(b'201 Created' if code==0 else
                    b'504 Gateway Timeout' if err==b'HTTP 504' else
                    b'403 Forbidden')
            raw=b'HTTP/2.0 '+status+b'\r\n\r\n'+raw
        return subprocess.CompletedProcess([],code,raw,err)

    def put(self,name,**kw):
        row={'name':name,'id':800000000+len(self.api.rows),'state':'uploaded',
             **self.expected[name],**kw}
        self.api.rows.append(row)
        return copy.deepcopy(row)

    def send(self,name,path):
        self.seen.append(name)
        self.assertEqual(path,self.path/name)
        return self.response(row=self.put(name))

    def call(self,sender=None,pause=None,order=None):
        return d.upload(self.api,self.api.draft,self.recovery,self.path,self.expected,
                        self.names if order is None else order,
                        send=self.send if sender is None else sender,
                        pause=self.waits.append if pause is None else pause)

    def create(self,mutate=None,code=0):
        self.api.created=False
        def post(*args,**kwargs):
            self.assertEqual(args,('--method','POST',f'repos/{p.REPO}/releases','--input','-'))
            self.assertEqual(json.loads(kwargs['input']),
                             {k:v for k,v in self.api.draft.items()
                              if k not in ('id','published_at','assets')})
            self.api.created=True
            row=copy.deepcopy(self.api.draft)
            if mutate is not None:
                mutate(row)
            return self.response(code=code,row=row,creation=True)
        with patch.object(d,'gh_command',side_effect=post) as command:
            try:
                return d.create_draft(self.api,self.recovery,pause=self.waits.append)
            finally:
                command.assert_called_once()

    def test_create_delayed_listing_independent_direct_get(self):
        self.api.release_delay=2
        draft=self.create()
        self.assertEqual(draft,self.api.draft)
        self.assertEqual(self.waits,[])
        self.assertEqual(self.api.reads.count('releases/900000001'),1)
        self.assertEqual(self.api.asset_lists,1)
        self.assertEqual(self.api.release_delay,1)

    def test_create_delayed_direct_get(self):
        self.api.missing['releases/900000001']=2
        self.assertEqual(self.create(),self.api.draft)
        self.assertEqual(self.waits,list(d._POLL_DELAYS[:2]))
        self.assertEqual(self.api.reads.count('releases?per_page=100'),4)

    def test_create_listing_absent_direct_verified_no_second_post(self):
        self.api.release_delay=100
        self.assertEqual(self.create(),self.api.draft)
        self.assertEqual(self.waits,[])
        self.assertEqual(self.api.reads.count('releases/900000001'),1)
        self.assertEqual(self.api.asset_lists,1)
        self.assertEqual(self.api.release_delay,99)

    def test_create_direct_absent_bounded_no_second_post(self):
        self.api.missing['releases/900000001']=100
        with self.assertRaises(ValueError):self.create()
        self.assertEqual(self.waits,list(d._POLL_DELAYS))

    def test_create_direct_mismatch_even_while_listing_delayed(self):
        self.api.release_delay=3
        self.api.overrides['releases/900000001']=dict(self.api.draft,id=900000002)
        with self.assertRaises(ValueError):self.create()
        self.assertEqual(self.waits,[])

    def test_create_direct_auth_or_network_failure_is_immediate(self):
        for error in (subprocess.CalledProcessError(1,['gh']),TimeoutError('network')):
            with self.subTest(error=error):
                self.api=Fake(self.recovery)
                self.api.overrides['releases/900000001']=error
                with self.assertRaises(type(error)):self.create()
                self.assertEqual(self.waits,[])

    def test_create_response_strict_metadata(self):
        for key,value in (('id',True),('id',0),('id',p.RELEASE),('id',500284289),
                          ('name','wrong'),('tag_name','wrong'),('draft',1),
                          ('prerelease',False),('target_commitish','f'*40),
                          ('body','wrong'),('published_at','now'),('assets',[{}])):
            with self.subTest(key=key,value=value):
                self.api=Fake(self.recovery)
                with self.assertRaises(ValueError):self.create(lambda row:row.update({key:value}))
                self.assertEqual(self.waits,[])
        for key in ('published_at','assets'):
            with self.subTest(missing=key):
                self.api=Fake(self.recovery)
                with self.assertRaises(ValueError):self.create(lambda row:row.pop(key))
        self.api=Fake(self.recovery)
        with self.assertRaises(ValueError):self.create(code=1)
        self.assertEqual(self.waits,[])

    def test_create_listing_wrong_id_or_renamed_returned_id(self):
        for change in ({'id':900000002},{'name':'other','tag_name':'other'}):
            with self.subTest(change=change):
                self.api=Fake(self.recovery)
                direct=copy.deepcopy(self.api.draft)
                self.api.overrides['releases/900000001']=direct
                with self.assertRaises(ValueError):
                    self.create(lambda row:self.api.draft.update(change))
                self.assertEqual(self.waits,[])

    def test_create_nonempty_asset_endpoint_held(self):
        self.api.overrides['releases/900000001/assets?per_page=100']=[[{'id':1}]]
        with self.assertRaises(ValueError):self.create()
        self.assertEqual(self.waits,[])

    def test_create_draft_stops_if_exists(self):
        with patch.object(d,'gh_command',side_effect=AssertionError('remote write')):
            with self.assertRaises(ValueError):d.create_draft(self.api,self.recovery)

    def test_history_verified_before_creation_and_at_each_stage(self):
        self.api.created=False
        self.assertIsNone(d.find_draft(self.api,self.recovery))
        self.assertIn('releases/500284289',self.api.reads)
        self.assertIn('releases/500284289/assets?per_page=100',self.api.reads)
        self.api.history_visible=False
        with patch.object(d,'gh_command',side_effect=AssertionError('remote write')):
            with self.assertRaises(ValueError):d.create_draft(self.api,self.recovery)
        for action in ('before','prepare','transfer'):
            with self.subTest(action=action),patch.object(sys,'argv',['delivery',action]), \
                    patch.object(d,'auth',return_value=self.recovery), \
                    patch.object(d,'check_checkout'),patch.object(d,'verify_current'), \
                    patch.object(d,'verify_original'),patch.object(p,'GitHub',return_value=self.api), \
                    patch.object(d,'gh_command',side_effect=AssertionError('remote write')):
                with self.assertRaisesRegex(ValueError,'historical'):d.main()

    def test_history_metadata_is_pinned_in_listing_and_direct_get(self):
        for key,value in (('id',500284290),('name','other'),('tag_name','other'),
                          ('draft',False),('prerelease',1),('body','edited'),
                          ('target_commitish','f'*40),('published_at','now'),('assets',[{}])):
            for direct in (False,True):
                with self.subTest(key=key,direct=direct):
                    api=Fake(self.recovery)
                    changed=dict(api.history,**{key:value})
                    if direct:
                        api.overrides['releases/500284289']=changed
                    else:
                        api.history=changed
                    with self.assertRaises(ValueError):d.find_draft(api,self.recovery)
        for key in ('published_at','assets'):
            api=Fake(self.recovery)
            del api.history[key]
            with self.assertRaises(ValueError):d.find_draft(api,self.recovery)
        self.api.history_rows.append({'id':1})
        with self.assertRaises(ValueError):d.find_draft(self.api,self.recovery)

    def test_namespace_collisions_duplicates_and_history_reuse(self):
        for extra in (self.api.history,self.api.draft,dict(self.api.draft,id=900000002),
                      dict(self.api.history,id=900000003,name='other'),
                      dict(self.api.draft,tag_name=self.api.history['tag_name']),
                      {'id':5,'name':'other','tag_name':'store-evidence-recovery-11111111111-1'},
                      {'id':6,'name':'STORE-EVIDENCE-RECOVERY-other','tag_name':'other'}):
            with self.subTest(extra=extra):
                api=Fake(self.recovery)
                api.extra.append(extra)
                with self.assertRaises(ValueError):d.find_draft(api,self.recovery)
        historical=r.Recovery('3957eac8a4334a4d63b2d42a9498906ea7455f5f','52213282152','1')
        with self.assertRaises(ValueError):d.find_draft(self.api,historical)

    def test_current_missing_published_at_held_in_each_view(self):
        for direct in (False,True):
            with self.subTest(direct=direct):
                api=Fake(self.recovery)
                row=copy.deepcopy(api.draft)
                del row['published_at']
                if direct:
                    api.overrides['releases/900000001']=row
                else:
                    api.draft=row
                with self.assertRaises(ValueError):
                    d.inventory(api,self.api.draft,self.recovery,self.expected)

    def test_strict_direct_http_status(self):
        api=p.GitHub(p.REPO)
        def read(code,raw,err=b''):
            result=subprocess.CompletedProcess([],code,raw,err)
            with patch.object(d.subprocess,'run',return_value=result) as run:
                value=d._direct(api,'releases/900000001')
                self.assertIn('--include',run.call_args.args[0])
                self.assertEqual(run.call_args.args[0][-1],f'repos/{p.REPO}/releases/900000001')
                return value
        self.assertEqual(read(0,b'HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"id":1}'),{'id':1})
        self.assertIsNone(read(1,b'HTTP/2.0 404 Not Found\n\n{"message":"Not Found"}'))
        for code,raw in ((1,b''),(1,b'HTTP/2.0 403 Forbidden\n\n{}'),
                         (1,b'HTTP/2.0 500 Error\n\n{}'),(1,b'HTTP/2.0 404 Not Found\n\n{}'),
                         (0,b'HTTP/2.0 404 Not Found\n\n{"message":"Not Found"}'),
                         (0,b'HTTP/2.0 200 OK\n\nnull'),(0,b'HTTP/2.0 200 OK\n\n{"id":1,"id":2}')):
            with self.subTest(code=code,raw=raw):
                with self.assertRaises(ValueError):read(code,raw,b'HTTP 404')
        with patch.object(d.subprocess,'run',side_effect=subprocess.TimeoutExpired(['gh'],120)):
            with self.assertRaises(subprocess.TimeoutExpired):d._direct(api,'releases/900000001')

    def test_success_manifest_last(self):
        confirmed=self.call()
        self.assertEqual(confirmed,{name:800000000+i for i,name in enumerate(self.names)})
        self.assertEqual(self.seen,self.names)
        self.assertEqual(self.waits,[])
        for asset_id in confirmed.values():
            self.assertGreaterEqual(self.api.reads.count(f'releases/assets/{asset_id}'),2)

    def test_manifest_must_be_last_and_order_exact(self):
        for order in ([],self.names[:-1],self.names[::-1],self.names+[r.MANIFEST],
                      [self.names[0],self.names[0],r.MANIFEST]):
            with self.subTest(order=order):
                with self.assertRaises(ValueError):self.call(order=order)
        self.assertEqual(self.seen,[])

    def test_success_delayed_listing_no_resend(self):
        def send(n,path):
            result=self.send(n,path)
            if n==self.names[0]:self.api.asset_delay=2
            return result
        self.assertEqual(set(self.call(send)),set(self.names))
        self.assertEqual(self.seen,self.names)
        self.assertEqual(self.waits,list(d._POLL_DELAYS[:2]))
        self.assertGreaterEqual(self.api.reads.count('releases/assets/800000000'),4)

    def test_success_delayed_direct_get_no_resend(self):
        self.api.missing['releases/assets/800000000']=2
        self.call()
        self.assertEqual(self.seen,self.names)
        self.assertEqual(self.waits,list(d._POLL_DELAYS[:2]))

    def test_success_absent_listing_or_direct_get_bounded(self):
        for listing in (True,False):
            with self.subTest(listing=listing):
                self.api=Fake(self.recovery)
                self.seen.clear()
                self.waits.clear()
                if listing:self.api.asset_delay=100
                else:self.api.missing['releases/assets/800000000']=100
                with self.assertRaises(ValueError):self.call()
                self.assertEqual(self.seen,self.names[:1])
                self.assertEqual(self.waits,list(d._POLL_DELAYS))

    def test_success_response_requires_exact_metadata(self):
        for key,value in (('id',True),('id',0),('id',p.STARTER['id']),
                          ('id',next(iter(p.IDS.values()))),('name','other'),
                          ('state','starter'),('digest',None),('digest','sha256:'+'0'*64),
                          ('size',True),('size',0)):
            with self.subTest(key=key,value=value):
                self.api=Fake(self.recovery)
                self.seen.clear()
                def send(n,path):
                    self.seen.append(n)
                    row=self.put(n)
                    row[key]=value
                    return self.response(row=row)
                with self.assertRaises(ValueError):self.call(send)
                self.assertEqual(self.seen,self.names[:1])
                self.assertEqual(self.waits,[])
        for key in ('id','name','state','digest','size'):
            with self.subTest(missing=key):
                self.api=Fake(self.recovery)
                def send(n,path):
                    row=self.put(n)
                    del row[key]
                    return self.response(row=row)
                with self.assertRaises(ValueError):self.call(send)
        for raw in (b'',b'null',b'{}',b'{"id":1,"id":2}'):
            with self.subTest(raw=raw):
                self.api=Fake(self.recovery)
                with self.assertRaises(ValueError):
                    self.call(lambda *args:subprocess.CompletedProcess(
                        [],0,b'HTTP/2.0 201 Created\r\n\r\n'+raw,b''))

    def test_success_direct_mismatch_or_error_immediate(self):
        for change in ({'id':800000009},{'name':'other'},{'state':'starter'},
                       {'size':1},{'digest':'sha256:'+'f'*64},TimeoutError('network')):
            with self.subTest(change=change):
                self.api=Fake(self.recovery)
                self.seen.clear()
                def send(n,path):
                    response=self.send(n,path)
                    self.api.asset_delay=2
                    self.api.overrides['releases/assets/800000000']=(
                        change if isinstance(change,Exception) else dict(self.api.rows[0],**change))
                    return response
                with self.assertRaises(TimeoutError if isinstance(change,Exception) else ValueError):
                    self.call(send)
                self.assertEqual(self.seen,self.names[:1])
                self.assertEqual(self.waits,[])

    def test_success_listing_id_mismatch_held(self):
        def send(n,path):
            result=self.send(n,path)
            self.api.rows[0]['id']+=10
            return result
        with self.assertRaises(ValueError):self.call(send)
        self.assertEqual(self.seen,self.names[:1])
        self.assertEqual(self.waits,[])

    def test_504_exact_uploaded_no_duplicate(self):
        def send(n,path):
            self.seen.append(n)
            self.put(n)
            return self.response(b'HTTP 504',1)
        self.call(send)
        self.assertEqual(self.seen,self.names)
        self.assertEqual(self.waits,[])

    def test_504_absent_bounded_no_retry(self):
        def send(n,path):
            self.seen.append(n)
            return self.response(b'HTTP 504',1)
        with self.assertRaises(ValueError):self.call(send)
        self.assertEqual(self.seen,self.names[:1])
        self.assertEqual(self.waits,list(d._POLL_DELAYS))
        self.assertEqual(self.api.asset_lists,2+len(d._POLL_DELAYS)+1)

    def test_504_delayed_uploaded(self):
        def send(n,path):
            if not self.seen:
                self.seen.append(n)
                return self.response(b'HTTP 504',1)
            return self.send(n,path)
        def pause(delay):
            self.waits.append(delay)
            if len(self.waits)==2:self.put(self.names[0])
        self.call(send,pause=pause)
        self.assertEqual(self.seen,self.names)
        self.assertEqual(self.waits,list(d._POLL_DELAYS[:2]))
        self.assertIn('releases/assets/800000000',self.api.reads)

    def test_504_direct_mismatch_held(self):
        def send(n,path):
            self.seen.append(n)
            row=self.put(n)
            self.api.overrides['releases/assets/800000000']=dict(row,state='starter')
            return self.response(b'HTTP 504',1)
        with self.assertRaises(ValueError):self.call(send)
        self.assertEqual(self.seen,self.names[:1])
        self.assertEqual(self.waits,[])

    def test_504_observed_asset_cannot_disappear_or_change_id(self):
        for disappear in (True,False):
            with self.subTest(disappear=disappear):
                self.api=Fake(self.recovery)
                self.seen.clear()
                self.waits.clear()
                def send(n,path):
                    self.seen.append(n)
                    self.put(n)
                    self.api.missing['releases/assets/800000000']=1
                    return self.response(b'HTTP 504',1)
                def pause(delay):
                    self.waits.append(delay)
                    if disappear:self.api.rows.clear()
                    else:self.api.rows[0]['id']+=10
                with self.assertRaises(ValueError):self.call(send,pause=pause)
                self.assertEqual(self.seen,self.names[:1])
                self.assertEqual(self.waits,list(d._POLL_DELAYS[:1]))

    def test_non_504_matching_asset_still_holds(self):
        def send(n,path):
            self.seen.append(n)
            self.put(n)
            return self.response(b'HTTP 403',1)
        with self.assertRaises(ValueError):self.call(send)
        self.assertEqual(self.seen,self.names[:1])
        self.assertEqual(self.waits,[])

    def test_starter_holds_no_retry(self):
        def send(n,path):
            self.seen.append(n)
            self.api.rows.append({'name':n,'id':900,'state':'starter','size':1,'digest':None})
            return self.response(b'HTTP 504',1)
        with self.assertRaises(ValueError):self.call(send)
        self.assertEqual(self.seen,self.names[:1])
        self.assertEqual(self.waits,[])

    def test_duplicate_unexpected_or_conflicting_asset_held(self):
        for conflict in ('duplicate','duplicate-id','future','unknown','starter','digest'):
            with self.subTest(conflict=conflict):
                self.api=Fake(self.recovery)
                self.seen.clear()
                def send(n,path):
                    result=self.send(n,path)
                    if conflict=='duplicate':self.put(n)
                    elif conflict=='duplicate-id':self.put(self.names[1],id=self.api.rows[0]['id'])
                    elif conflict=='future':self.put(self.names[1])
                    elif conflict=='unknown':self.api.rows.append({'name':'other'})
                    elif conflict=='starter':self.api.rows[0]['state']='starter'
                    else:self.api.rows[0]['digest']=None
                    return result
                with self.assertRaises(ValueError):self.call(send)
                self.assertEqual(self.seen,self.names[:1])
                self.assertEqual(self.waits,[])

    def test_prior_confirmed_asset_changed_or_missing_during_poll(self):
        for change in ('id','missing','digest'):
            with self.subTest(change=change):
                self.api=Fake(self.recovery)
                self.seen.clear()
                self.waits.clear()
                def send(n,path):
                    if n==self.names[1]:
                        self.seen.append(n)
                        return self.response(b'HTTP 504',1)
                    return self.send(n,path)
                def pause(delay):
                    self.waits.append(delay)
                    if change=='missing':self.api.rows.clear()
                    elif change=='id':self.api.rows[0]['id']+=10
                    else:self.api.rows[0]['digest']='sha256:'+'0'*64
                with self.assertRaises(ValueError):self.call(send,pause=pause)
                self.assertEqual(self.seen,self.names[:2])
                self.assertEqual(self.waits,list(d._POLL_DELAYS[:1]))

    def test_preexisting_asset_held(self):
        self.put(self.names[0])
        with self.assertRaises(ValueError):self.call(lambda *a:self.fail('sent'))

    def test_non_prerelease_holds(self):
        self.api.draft['prerelease']=False
        with self.assertRaises(ValueError):self.call(lambda *a:self.fail('sent'))

    def test_draft_public_or_wrong_identity_held(self):
        self.api.draft['draft']=False
        with self.assertRaises(ValueError):self.call(lambda *a:self.fail('sent'))

    def test_corrupt_asset_held(self):
        (self.path/self.names[0]).write_bytes(b'a')
        with self.assertRaises(ValueError):self.call(lambda *a:self.fail('sent'))

    def test_inventory_revalidated_after_hash_before_send(self):
        original=p.file_digest
        for change in ('asset','history','draft','file'):
            with self.subTest(change=change):
                self.api=Fake(self.recovery)
                def digest(path):
                    value=original(path)
                    if change=='asset':self.put(self.names[0])
                    elif change=='history':self.api.history_rows.append({'id':1})
                    elif change=='draft':self.api.draft['published_at']='now'
                    else:path.write_bytes(b'changed')
                    return value
                with patch.object(p,'file_digest',side_effect=digest):
                    with self.assertRaises(ValueError):self.call(lambda *a:self.fail('sent'))

    def test_final_direct_verification_detects_changed_prior(self):
        def send(n,path):
            result=self.send(n,path)
            if n==r.MANIFEST:
                self.api.overrides['releases/assets/800000000']=dict(self.api.rows[0],id=123)
            return result
        with self.assertRaises(ValueError):self.call(send)
        self.assertEqual(self.seen,self.names)

    def test_final_inventory_stable_across_direct_verification(self):
        def change(api):
            if api.reads.count('releases/assets/800000002')>=2:
                api.rows[0]['id']+=100
        self.api.on_asset_list=change
        with self.assertRaises(ValueError):self.call()
        self.assertEqual(self.seen,self.names)
        self.assertGreaterEqual(self.api.reads.count('releases/assets/800000002'),2)

    def test_wrong_current_api_identity(self):
        value={'id':int(self.recovery.run),'run_attempt':1,'head_sha':self.recovery.revision,
               'head_branch':'main','status':'in_progress','event':'workflow_dispatch',
               'path':d.WORKFLOW,'repository':{'full_name':p.REPO},'head_repository':{'full_name':p.REPO}}
        with patch.object(self.api,'get',return_value=value):
            d.verify_current(self.api,self.recovery)
            value['head_sha']='f'*40
            with self.assertRaises(ValueError):d.verify_current(self.api,self.recovery)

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


    def test_release_list_stale_through_first_asset_confirmation(self):
        self.api.release_delay=100
        draft=self.create()
        self.assertEqual(draft,self.api.draft)
        self.assertEqual(self.waits,[])

        def send(n,path):
            if n==self.names[1]:
                self.assertGreater(self.api.release_delay,0)
                self.assertIn('releases/assets/800000000',self.api.reads)
                self.assertEqual(len(self.api.rows),1)
                self.assertEqual(self.api.rows[0]['id'],800000000)
                self.assertEqual(self.api.rows[0]['name'],self.names[0])
                self.api.release_delay=0
            return self.send(n,path)

        confirmed=d.upload(
            self.api,draft,self.recovery,self.path,
            self.expected,self.names,send=send,pause=self.waits.append)

        self.assertEqual(confirmed,{
            name:800000000+i for i,name in enumerate(self.names)})
        self.assertEqual(self.seen,self.names)
        self.assertEqual(self.waits,[])

    def test_final_release_listing_converges_without_resend(self):
        def send(n,path):
            result=self.send(n,path)
            if n==r.MANIFEST:
                self.api.release_delay=4
            return result

        confirmed=self.call(send)
        self.assertEqual(set(confirmed),set(self.names))
        self.assertEqual(self.seen,self.names)
        self.assertEqual(self.waits,list(d._POLL_DELAYS[:2]))
        self.assertEqual(self.api.release_delay,0)

    def test_final_release_listing_absent_bounded_no_resend(self):
        self.api.release_delay=100
        with self.assertRaisesRegex(ValueError,'final release listing'):
            self.call()
        self.assertEqual(self.seen,self.names)
        self.assertEqual(self.waits,list(d._POLL_DELAYS))
        self.assertEqual(len(self.api.rows),len(self.names))

    def test_stale_release_listing_still_rejects_conflicts(self):
        for change in (
            {'id':900000002},
            {'name':'renamed','tag_name':'renamed'},
            {'id':900000003,
             'name':'store-evidence-recovery-unexpected',
             'tag_name':'other'},
        ):
            with self.subTest(change=change):
                self.api=Fake(self.recovery)
                self.api.release_delay=100
                self.seen.clear()
                self.waits.clear()

                def send(n,path):
                    result=self.send(n,path)
                    self.api.extra.append(dict(self.api.draft,**change))
                    return result

                with self.assertRaises(ValueError):
                    self.call(send)
                self.assertEqual(self.seen,self.names[:1])
                self.assertEqual(self.waits,[])

    def test_stale_release_listing_prior_id_change_holds(self):
        self.api.release_delay=100

        def send(n,path):
            result=self.send(n,path)
            if n==self.names[1]:
                self.api.rows[0]['id']+=100
            return result

        with self.assertRaisesRegex(ValueError,'inventory conflict'):
            self.call(send)
        self.assertEqual(self.seen,self.names[:2])
        self.assertEqual(self.waits,[])

    def test_stale_release_listing_requires_exact_direct_release(self):
        self.api.release_delay=100
        self.api.overrides['releases/900000001']=dict(
            self.api.draft,id=900000002)
        with self.assertRaises(ValueError):
            self.call()
        self.assertEqual(self.seen,[])
        self.assertEqual(self.waits,[])

    def test_upload_status_cannot_be_inferred_from_stderr(self):
        for code,status in (
            (1,b'403 Forbidden'),
            (1,b'500 Error'),
            (0,b'504 Gateway Timeout'),
            (1,b'5040 Invalid'),
        ):
            with self.subTest(code=code,status=status):
                self.api=Fake(self.recovery)
                self.seen.clear()

                def send(n,path):
                    self.seen.append(n)
                    self.put(n)
                    return subprocess.CompletedProcess(
                        [],code,b'HTTP/2.0 '+status+b'\r\n\r\n{}',
                        b'HTTP 504')

                with self.assertRaises(ValueError):
                    self.call(send)
                self.assertEqual(self.seen,self.names[:1])

if __name__=='__main__':unittest.main()
