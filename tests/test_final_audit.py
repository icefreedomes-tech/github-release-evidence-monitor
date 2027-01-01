import copy, itertools, json, tempfile, unittest
from pathlib import Path
from unittest.mock import Mock, patch
from datetime import datetime, timezone, timedelta
from release_monitor.domain import evaluate_run, identity, view, policy_hash, criterion
from release_monitor.github import GitHub, ApiError, observe
from release_monitor.storage import Store, changes
from release_monitor.__main__ import refresh
from test_evidence import POL, W, SHA, RUN, job, snapshot

def api_for(repo=None, release=None, assets=None):
    p=POL
    api=Mock()
    r={"id":1,"tag_name":"v1","draft":False,"prerelease":False,"published_at":"2027-01-01T10:00:00Z"}
    a=[{"id":5,"name":"file.tar","size":4,"digest":"sha256:"+"f"*64,"download_count":2}]
    api.one.side_effect=[repo if repo is not None else {"id":100,"private":False,"full_name":p["repo"]},{"sha":SHA},release if release is not None else r,{"object":{"type":"commit","sha":SHA}},release if release is not None else r,{"object":{"type":"commit","sha":SHA}},(assets if assets is not None else a)[0]]
    api.pages.side_effect=[assets if assets is not None else a,[RUN],[job("test"),job("build")],[RUN]]
    return api

class FinalAudit(unittest.TestCase):
    def test_exact_identity_matrix(self):
        states=['success','failure','skipped','cancelled']
        for branch,event,sha,a,b in itertools.product(['main','other'],['push','pull_request'],[SHA,'b'*40],states,states):
            run={**RUN,'head_branch':branch,'event':event,'head_sha':sha}
            js=[{**job('test'),'conclusion':a},{**job('build'),'conclusion':b}]
            expected='UNKNOWN' if (branch,event,sha)!=('main','push',SHA) else ('PASS' if a==b=='success' else 'FAIL')
            for ordered in (js,js[::-1]):
                self.assertEqual(evaluate_run(W,SHA,'v1',[run],lambda *_:ordered)['state'],expected)
    def test_api_missing_visibility_is_unknown(self):
        s=observe(api_for(repo={'id':100,'full_name':POL['repo']}),POL)
        self.assertEqual(view(s)['state'],'UNKNOWN')
        self.assertIsNone(s['release'])
    def test_api_missing_release_flags_is_unknown(self):
        s=observe(api_for(release={'id':1,'tag_name':'v1','published_at':'2027-01-01T10:00:00Z'}),POL)
        self.assertIsNone(s['release'])
    def test_malformed_repo_does_not_abort_refresh(self):
        bad=Mock();bad.one.return_value=[]
        expected={'repo':'example/other','branch':'main','workflows':[]}
        with tempfile.TemporaryDirectory() as d:
            store=Store(Path(d)/'db')
            try:s=observe(bad,POL)
            except Exception as e:self.fail(f"Malformed result escaped as {type(e).__name__}")
            self.assertEqual(view(s)['state'],'UNKNOWN')
            self.assertIsNone(s['release'])
    def test_malformed_page_is_apierror(self):
        a=GitHub();a.get=Mock(return_value=([None],''))
        try:a.pages('/x')
        except ApiError:pass
        except Exception as e:self.fail(f"Malformed page escaped as {type(e).__name__}")
        else:self.fail('Malformed page accepted')
    def test_missing_release_asset_metadata_unknown(self):
        s=observe(api_for(assets=[{'id':5,'name':'file.tar','digest':'sha256:'+'f'*64}]),POL)
        self.assertIsNone(s.get('selected_asset'))
    def test_history_gap_preserves_known_change(self):
        first=snapshot();first['release']['tag']='v1';first['assets']=[{'id':5,'name':'file.tar','size':4,'digest':'sha256:'+'f'*64,'download_count':2}]
        gap={**first,'release':None,'criteria':[criterion('Collection','UNKNOWN','quota')]}
        final=copy.deepcopy(first);final['assets'][0]['download_count']=5
        ev=changes([final,gap,first])
        self.assertEqual(len(ev),1);self.assertEqual(ev[0]['delta'],3)
    def test_history_gap_preserves_known_release_change(self):
        first=snapshot(); first['release']['tag']='v1'; gap={**first,'release':None,'criteria':[criterion('Collection','UNKNOWN','quota')]}
        final=copy.deepcopy(first);final['release'].update(id=2,tag='v2',sha='b'*40)
        ev=changes([final,gap,first]);self.assertEqual(len(ev),1);self.assertEqual((ev[0]['from'],ev[0]['to']),('v1','v2'))
    def test_report_single_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(Path(d)/'db');first=snapshot();st.save(first)
            newer=copy.deepcopy(first);newer['release']['tag']='v2';newer['release']['id']=2
            original=st.latest
            def after_read(repo):
                s=original(repo);st.save(newer);return s
            with patch.object(st,'latest',side_effect=after_read):r=st.report(first['repo'])
            self.assertEqual(r['release']['tag'],r['history'][0]['release'])
            newest=copy.deepcopy(newer);newest['release'].update(id=3,tag='v3')
            def before_read(repo):
                st.save(newest);return original(repo)
            with patch.object(st,'latest',side_effect=before_read):r=st.report(first['repo'])
            self.assertEqual(r['release']['tag'],r['history'][0]['release'])
    def test_refresh_continues_after_malformed_repo(self):
        second=copy.deepcopy(POL);second['repo']='example/other'
        api=Mock();api.requests=8
        api.one.side_effect=[[],{'id':200,'private':False,'full_name':second['repo']},{'sha':SHA},{'id':2,'draft':False,'prerelease':False,'tag_name':'v1','published_at':'2027-01-01T10:00:00Z'},{'object':{'type':'commit','sha':SHA}},{'id':2,'draft':False,'prerelease':False,'tag_name':'v1','published_at':'2027-01-01T10:00:00Z'},{'object':{'type':'commit','sha':SHA}},{'id':5,'name':'file.tar','size':4,'digest':'sha256:'+'f'*64,'download_count':2}]
        api.pages.side_effect=[[{'id':5,'name':'file.tar','size':4,'digest':'sha256:'+'f'*64}], [RUN], [job('test'),job('build')], [RUN]]
        with tempfile.TemporaryDirectory() as d:
            st=Store(Path(d)/'db')
            try:refresh([POL,second],st,api)
            except Exception as e:self.fail(f"One malformed response prevented refresh: {type(e).__name__}")
            self.assertEqual(st.report(POL['repo'])['state'],'UNKNOWN')
            s=st.latest(second['repo']);self.assertEqual(s['release']['tag'],'v1')
            st.proof(second['repo'],{'identity':identity(s),'verified_at':s['observed_at'],'verifier':'synthetic oracle','binding_version':2})
            self.assertEqual(st.report(second['repo'])['state'],'PASS')
    def test_incomplete_404_release_collection_is_unknown(self):
        api=Mock();api.one.side_effect=[{'id':100,'private':False,'full_name':POL['repo']},{'sha':SHA},ApiError(404,'not found')]
        api.pages.return_value=[{'id':2,'draft':True}]
        self.assertEqual(view(observe(api,POL))['state'],'UNKNOWN')
    def test_proof_identity_matrix(self):
        s=snapshot();p={'identity':identity(s),'verified_at':s['observed_at'],'verifier':'synthetic oracle','binding_version':2}
        self.assertEqual(view(s,p)['state'],'PASS')
        for path in [('repo_id',),('policy_hash',),('release','id'),('release','tag'),('release','sha'),('selected_asset','id'),('selected_asset','name'),('selected_asset','size'),('selected_asset','digest')]:
            changed=copy.deepcopy(s);target=changed
            for key in path[:-1]:target=target[key]
            target[path[-1]]='different'
            self.assertEqual(view(changed,p)['state'],'UNKNOWN',path)
    def test_freshness_boundary_oracle(self):
        t=datetime(2027,1,1,12,tzinfo=timezone.utc);s=snapshot();s['observed_at']=t.isoformat()
        p={'identity':identity(s),'verified_at':(t-timedelta(days=6)).isoformat(),'verifier':'gh','binding_version':2}
        for age in [-1,0,1,3599,3600,3601]:
            self.assertEqual(view(s,p,at=t+timedelta(seconds=age))['state'],'PASS' if 0<=age<=3600 else 'STALE')

if __name__=='__main__':unittest.main()
