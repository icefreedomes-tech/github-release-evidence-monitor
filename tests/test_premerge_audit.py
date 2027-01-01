import copy,itertools,json,unittest,tempfile
from pathlib import Path
from datetime import datetime,timezone,timedelta
from unittest.mock import Mock
from release_monitor.domain import criterion,identity,view,now
from release_monitor.github import GitHub,ApiError,observe
from release_monitor.storage import changes,Store
from test_evidence import POL,SHA,RUN,job
BASE='/repos/'+POL['repo']
REL={'id':1,'tag_name':'v1','draft':False,'prerelease':False,'published_at':'2027-01-01T10:00:00Z'}
ASSET={'id':5,'name':'file.tar','size':4,'digest':'sha256:'+'f'*64,'download_count':2}
class FixtureAPI(GitHub):
    """Ordinary fixture replies through actual GitHub.one/pages logic; no network."""
    def __init__(self,delta=None):
        super().__init__();self.delta=delta;self.paths=[];self.latest_reads=0;self.tag_reads=0;self.run_reads=0
    def get(self,path):
        self.requests+=1;self.paths.append(path);route=path.split('?')[0]
        if route==BASE:return {'id':100,'private':False,'full_name':POL['repo']},''
        if route==BASE+'/commits/main':return {'sha':SHA},''
        if route==BASE+'/releases/latest':
            self.latest_reads+=1
            if self.latest_reads>1 and self.delta=='quota':raise ApiError(403,'quota',{'kind':'rate_limited'})
            return ({**REL,'tag_name':'v2','id':2} if self.latest_reads>1 and self.delta=='release' else REL),''
        if route==BASE+'/git/ref/tags/v1':
            self.tag_reads+=1
            return {'object':{'type':'commit','sha':'b'*40 if self.tag_reads>1 and self.delta=='tag' else SHA}},''
        if route==BASE+'/releases/1/assets':return [ASSET],''
        if route==BASE+'/releases/assets/5':
            if self.delta=='asset':return {**ASSET,'digest':'sha256:'+'e'*64},''
            if self.delta=='download':return {**ASSET,'download_count':3},''
            return ASSET,''
        if route==BASE+'/actions/workflows/ci.yml/runs':
            self.run_reads+=1
            if self.run_reads>1 and self.delta=='ci_rerun':return {'total_count':1,'workflow_runs':[{**RUN,'run_attempt':3,'status':'in_progress','conclusion':None}]},''
            if self.run_reads>1 and self.delta=='ci_new':return {'total_count':2,'workflow_runs':[RUN,{**RUN,'id':8,'conclusion':'failure'}]},''
            return {'total_count':1,'workflow_runs':[RUN]},''
        if route==BASE+'/actions/runs/7/attempts/2/jobs':return {'total_count':2,'jobs':[job('test'),job('build')]},''
        raise AssertionError('Unexpected fixture request '+route)
def known_snapshot():
    s=observe(FixtureAPI(),POL)
    return s

def history_record():
    return {'repo':POL['repo'],'repo_id':100,'policy_hash':'p','observed_at':'2027-01-01T10:00:00Z','release':{'id':1,'tag':'v1','sha':SHA},'criteria':[criterion('Stable release','PASS','synthetic')],'assets':[copy.deepcopy(ASSET)]}
def next_record(s):
    t=copy.deepcopy(s);t['observed_at']='2027-01-01T11:00:00Z';return t
class PremergeTests(unittest.TestCase):
    def test_collection_contract_stable(self):
        a=FixtureAPI('download');s=observe(a,POL)
        self.assertEqual(s['release']['tag'],'v1')
        proof={'identity':identity(s),'verified_at':s['observed_at'],'verifier':'synthetic oracle','binding_version':2}
        self.assertEqual(view(s,proof)['state'],'PASS')
        self.assertLessEqual(a.requests,40)
        self.assertEqual(s['selected_asset']['download_count'],3)
    def test_current_identity_rechecked(self):
        # Prior proof established for exact old asset. Each interrupted observation
        # must not be presented as a fresh PASS with that prior proof.
        baseline=known_snapshot();proof={'identity':identity(baseline),'verified_at':baseline['observed_at'],'verifier':'synthetic oracle','binding_version':2}
        for transition in ('release','tag','asset','quota'):
            with self.subTest(transition=transition):
                s=observe(FixtureAPI(transition),POL)
                self.assertEqual(view(s,proof)['state'],'UNKNOWN')
                self.assertIsNone(s.get('selected_asset'))
    def test_newest_ci_does_not_change_while_collecting(self):
        baseline=known_snapshot();proof={'identity':identity(baseline),'verified_at':baseline['observed_at'],'verifier':'synthetic oracle','binding_version':2}
        for transition in ('ci_rerun','ci_new'):
            with self.subTest(transition=transition):
                s=observe(FixtureAPI(transition),POL)
                self.assertEqual(view(s,proof)['state'],'UNKNOWN')
                self.assertEqual(next(x for x in s['criteria'] if x['name']=='ci.yml')['state'],'UNKNOWN')
    def test_history_tag_changes_at_same_commit(self):
        s=history_record();t=next_record(s);t['release']['tag']='v1.1'
        self.assertEqual([(x['kind'],x['from'],x['to']) for x in changes([t,s])],[('release_changed','v1','v1.1')])
    def test_history_asset_identity_and_order_matrix(self):
        s=history_record();s['assets'].append({'id':6,'name':'other.zip','size':10,'digest':'sha256:'+'a'*64,'download_count':9})
        for transition in ('name','size','digest','new','removed','counter','same'):
            for reverse in (False,True):
                t=next_record(s);a=t['assets'][0]
                expected=[]
                if transition in ('name','size','digest'):
                    a[transition]={'name':'new-file.tar','size':5,'digest':'sha256:'+'e'*64}[transition];a['download_count']=3;expected=['asset_changed']
                elif transition=='new':t['assets'].append({'id':7,'name':'added.zip','size':10,'digest':'sha256:'+'b'*64,'download_count':1});expected=['asset_added']
                elif transition=='removed':t['assets']=t['assets'][1:];expected=['asset_removed']
                elif transition=='counter':a['download_count']=0;expected=['counter_decrease']
                if reverse:t['assets'].reverse()
                with self.subTest(transition=transition,reverse=reverse):
                    self.assertEqual(sorted(x['kind'] for x in changes([t,s])),expected)
    def test_history_repository_replacement_is_an_identity_change(self):
        s=history_record();t=next_record(s);t['repo_id']=200;t['assets'][0]['download_count']=3
        self.assertEqual([x['kind'] for x in changes([t,s])],['repository_changed'])
    def test_history_missing_identity_must_not_infer_counter_change(self):
        s=history_record();t=next_record(s);t['assets'][0]['size']=None;t['assets'][0]['download_count']=3
        self.assertEqual(changes([t,s]),[])
    def test_pre_upgrade_observation_requires_recollection(self):
        s=known_snapshot();s.pop('collection_version',None);s['criteria']=[c for c in s['criteria'] if c['name']!='Collection consistency']
        fresh_proof={'identity':identity(s),'verified_at':s['observed_at'],'verifier':'synthetic oracle','binding_version':2}
        self.assertEqual(view(s,fresh_proof)['state'],'STALE')
    def test_pagination_matrix(self):
        entries=[{'id':i} for i in range(1,7)]
        for cut1,cut2 in itertools.combinations(range(1,6),2):
            for reverse in (False,True):
                ordered=entries[::-1] if reverse else entries
                pages=[ordered[:cut1],ordered[cut1:cut2],ordered[cut2:]]
                a=GitHub();a.get=Mock(side_effect=[({'total_count':6,'items':items},f'<https://api.github.com/x?page={i+2}>; rel="next"' if i<2 else '') for i,items in enumerate(pages)])
                self.assertEqual(sorted(x['id'] for x in a.pages('/x','items')),list(range(1,7)))
        for payload in ({'total_count':True,'items':[{'id':1}]},{'total_count':2,'items':[{'id':1}]},{'total_count':1,'items':[{'id':'1'}]}):
            a=GitHub();a.get=Mock(return_value=(payload,''))
            with self.assertRaises(ApiError):a.pages('/x','items')
    def test_no_release_becomes_published_during_collection(self):
        a=Mock();a.one.side_effect=[{'id':100,'private':False,'full_name':POL['repo']},{'sha':SHA},ApiError(404,'missing'),REL];a.pages.return_value=[]
        self.assertEqual(view(observe(a,POL))['state'],'UNKNOWN')
    def test_pagination_bound_and_request_budget(self):
        a=GitHub();a.get=Mock(side_effect=[([{'id':i}],f'<https://api.github.com/x?page={i+1}>; rel="next"') for i in range(1,9)])
        with self.assertRaises(ApiError):a.pages('/x')
        self.assertEqual(a.get.call_count,8)
        a=GitHub(budget=2);a.opener=Mock();a.opener.open.return_value.__enter__=Mock(return_value=Mock(headers={},read=Mock(return_value=b'{}')));a.opener.open.return_value.__exit__=Mock(return_value=False)
        self.assertEqual(a.get('/x')[0],{});self.assertEqual(a.get('/x')[0],{})
        with self.assertRaises(ApiError):a.get('/x')
        self.assertEqual(a.requests,2);self.assertEqual(a.opener.open.call_count,2)
    def test_history_read_window_and_repeat(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(Path(d)/'db');s=history_record();s['observed_at']=now()
            for i in range(35):st.save(s)
            result=st.report(s['repo']);self.assertEqual(len(result['history']),30);self.assertEqual(result['changes'],[])
    def test_provenance_freshness_oracle(self):
        t=datetime(2027,1,1,12,tzinfo=timezone.utc);s=known_snapshot();s['observed_at']=t.isoformat()
        for age in (-1,0,1,604799,604800,604801):
            proof={'identity':identity(s),'verified_at':(t-timedelta(seconds=age)).isoformat(),'verifier':'synthetic oracle','binding_version':2}
            expected='PASS' if 0<=age<=604800 else 'STALE'
            self.assertEqual(view(s,proof,at=t)['state'],expected)
if __name__=='__main__':unittest.main()
