import copy
import hashlib
import itertools
import json
import random
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock
from release_monitor.domain import evaluate_run, criterion, aggregate, identity, view, now, policy_hash
from release_monitor.github import GitHub, ApiError, resolve_tag, observe
from release_monitor.storage import Store, changes
from release_monitor.verify import verify
from release_monitor.__main__ import reports, make_server
import threading
import urllib.request
import urllib.error
from unittest.mock import patch

SHA="a"*40
POL={"repo":"example/project","branch":"main","workflows":[{"file":"ci.yml","ref":"main","event":"push","jobs":["test","build"]}],"asset":"file.tar","signer":"ci.yml"}
W=POL["workflows"][0]
RUN={"id":7,"head_sha":SHA,"head_branch":"main","path":".github/workflows/ci.yml","event":"push","status":"completed","conclusion":"success","run_attempt":2,"created_at":"2026-12-30T12:00:00Z"}
def job(name):
    return {"id":1 if name=="test" else 2,"name":name,"run_id":7,"head_sha":SHA,"run_attempt":2,"status":"completed","conclusion":"success"}
def snapshot():
    return {"collection_version":2,"repo":"example/project","repo_id":100,"policy_hash":"x","observed_at":now(),"release":{"id":1,"tag":"v1","sha":SHA},"selected_asset":{"id":5,"name":"file.tar","digest":"sha256:"+"f"*64,"size":4},"criteria":[criterion("Release","PASS","published"),criterion("Collection consistency","PASS","synthetic recheck")],"assets":[]}
class DomainTests(unittest.TestCase):
    def state(self,runs,jobs,w=W):
        return evaluate_run(w,SHA,"v1",runs,lambda rid,attempt:jobs)["state"]
    def test_exact_attempt(self):
        self.assertEqual(self.state([RUN],[job("test"),job("build")]),"PASS")
    def test_wrong_identity(self):
        for key,value in [("head_sha","b"*40),("event","pull_request"),("head_branch","other"),("path",".github/workflows/other.yml")]:
            with self.subTest(key=key):
                self.assertEqual(self.state([{**RUN,key:value}],[job("test"),job("build")]),"UNKNOWN")
    def test_missing_and_duplicate(self):
        for jobs in [[job("test")],[job("test"),job("test"),job("build")],[]]:
            self.assertEqual(self.state([RUN],jobs),"UNKNOWN")
    def test_failed_combinations(self):
        # Independent oracle: two successful, completed required jobs only.
        states=["success","failure","skipped","neutral","cancelled","timed_out",None]
        for a,b in itertools.product(states,repeat=2):
            expected="PASS" if a==b=="success" else "FAIL"
            self.assertEqual(self.state([RUN],[{**job("test"),"conclusion":a},{**job("build"),"conclusion":b}]),expected)
    def test_attempt_not_mixed(self):
        for key,value in [("run_id",8),("run_attempt",1),("head_sha","b"*40)]:
            self.assertEqual(self.state([RUN],[job("test"),{**job("build"),key:value}]),"UNKNOWN")
    def test_latest_failed_not_old_success(self):
        self.assertEqual(self.state([RUN,{**RUN,"id":8,"conclusion":"failure"}],[job("test"),job("build")]),"FAIL")
    def test_permutation(self):
        for order in itertools.permutations([job("test"),job("build")]):
            self.assertEqual(self.state([RUN],list(order)),"PASS")
    def test_required_step(self):
        w={**W,"required_steps":{"test":["Audit"]}}
        for conclusion in ("success","skipped","failure"):
            t={**job("test"),"steps":[{"name":"Audit","status":"completed","conclusion":conclusion}]}
            self.assertEqual(self.state([RUN],[t,job("build")],w),"PASS" if conclusion=="success" else "FAIL")
        self.assertEqual(self.state([RUN],[job("test"),job("build")],w),"UNKNOWN")
    def test_proof_identity_freshness(self):
        s=snapshot();p={"identity":identity(s),"verified_at":now(),"verifier":"gh","binding_version":2}
        self.assertEqual(view(s,p)["state"],"PASS")
        for key in ("id","digest"):
            t=copy.deepcopy(s);t["selected_asset"][key]="changed"
            self.assertEqual(view(t,p)["state"],"UNKNOWN")
        t=copy.deepcopy(s);t["policy_hash"]="changed"
        self.assertEqual(view(t,p)["state"],"UNKNOWN")
        self.assertEqual(view(s,None)["state"],"UNKNOWN")
        self.assertEqual(view(s,p,at=datetime.now(timezone.utc)+timedelta(hours=2))["state"],"STALE")
    def test_not_published_and_failed(self):
        self.assertEqual(aggregate([criterion("release","NOT_PUBLISHED","none")]),"NOT_PUBLISHED")
        self.assertEqual(aggregate([criterion("ci","FAIL","failure"),criterion("proof","UNKNOWN","none")]),"FAIL")
class ApiTests(unittest.TestCase):
    def test_pagination_repartition(self):
        for cut in (1,2,3):
            api=GitHub()
            items=[{"id":i} for i in range(1,5)]
            api.get=Mock(side_effect=[({"total_count":4,"jobs":items[:cut]},'<https://api.github.com/x?page=2>; rel="next"'),({"total_count":4,"jobs":items[cut:]},"")])
            self.assertEqual(api.pages("/x","jobs"),items)
    def test_incomplete_duplicate(self):
        for response in [({"total_count":3,"jobs":[{"id":1}]},""),({"total_count":2,"jobs":[{"id":1},{"id":1}]},"")]:
            api=GitHub();api.get=Mock(return_value=response)
            with self.assertRaises(ApiError):api.pages("/x","jobs")
    def test_wrong_next_not_followed(self):
        api=GitHub();api.get=Mock(return_value=([{"id":1}],'<https://elsewhere.invalid/x?page=2>; rel="next"'))
        with self.assertRaises(ApiError):api.pages("/x")
        self.assertEqual(api.get.call_count,1)
    def test_tag_resolution(self):
        a=Mock();a.one.side_effect=[{"object":{"type":"tag","sha":"b"*40}},{"object":{"type":"commit","sha":SHA}}]
        self.assertEqual(resolve_tag(a,"/repos/example/project","v1"),SHA)
    def test_not_published_vs_unavailable(self):
        for code,expected in [(404,"NOT_PUBLISHED"),(403,"UNKNOWN"),(429,"UNKNOWN"),(500,"UNKNOWN")]:
            a=Mock();a.one.side_effect=[{"id":1,"private":False,"full_name":"example/project"},{"sha":SHA},ApiError(code,"error"),ApiError(code,"error")]
            a.pages.return_value=[]
            self.assertEqual(view(observe(a,POL))["state"],expected)
    def test_private_repo_unsupported(self):
        a=Mock();a.one.return_value={"id":1,"private":True,"full_name":"example/project"}
        self.assertEqual(view(observe(a,POL))["state"],"UNKNOWN")
        self.assertEqual(a.one.call_count,1)
class PersistenceTests(unittest.TestCase):
    def test_persistence_history_policy(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(Path(d)/"db.sqlite");s=snapshot();st.save(s);st.save(s)
            st.proof(s["repo"],{"identity":identity(s),"verified_at":now(),"verifier":"gh","binding_version":2})
            self.assertEqual(st.report(s["repo"])["state"],"PASS")
            self.assertEqual(len(st.report(s["repo"])["history"]),2)
            self.assertEqual(reports([POL],st)[0]["state"],"STALE")
    def test_verifier_contract(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"artifact";p.write_bytes(b"data");s=snapshot()
            s["selected_asset"]["digest"]="sha256:"+hashlib.sha256(b"data").hexdigest();s["policy_hash"]=policy_hash(POL)
            runner=Mock(side_effect=[Mock(returncode=0,stdout=json.dumps([{"verificationResult":{"signature":{"certificate":{"sourceRepositoryIdentifier":"100"}},"statement":{"predicateType":"https://slsa.dev/provenance/v1","subject":[{"digest":{"sha256":hashlib.sha256(b"data").hexdigest()}}]}}}])),Mock(stdout="gh version test")])
            proof=verify(s,POL,p,runner)
            self.assertEqual(proof["identity"],identity(s))
            args=runner.call_args_list[0].args[0]
            self.assertIn("--source-digest",args);self.assertIn(SHA,args);self.assertIn("refs/tags/v1",args)
            self.assertIn("example/project/.github/workflows/ci.yml",args)
            p.write_bytes(b"xxxx")
            with self.assertRaises(ValueError):verify(s,POL,p,Mock())
    def test_verifier_rejection(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"artifact";f.write_bytes(b"data");s=snapshot();s["selected_asset"]["digest"]="sha256:"+hashlib.sha256(b"data").hexdigest();s["policy_hash"]=policy_hash(POL)
            for rc,out in [(1,""),(0,"[]"),(0,"[{}]")]:
                with self.assertRaises(ValueError):verify(s,POL,f,Mock(return_value=Mock(returncode=rc,stdout=out)))


class MonitorTests(unittest.TestCase):
    def test_change_dedup_and_download_delta(self):
        old=snapshot();old["assets"]=[{"id":9,"name":"artifact","size":4,"digest":"sha256:"+"a"*64,"download_count":2}]
        same=copy.deepcopy(old)
        self.assertEqual(changes([same,old]),[])
        newer=copy.deepcopy(old);newer["assets"][0]["download_count"]=3
        self.assertEqual(changes([newer,same,old])[0]["delta"],1)
        self.assertEqual(len(changes([newer,same,old])),1)
        reset=copy.deepcopy(newer);reset["assets"][0]["download_count"]=0
        self.assertEqual(changes([reset,newer])[0]["kind"],"counter_decrease")
        reset["assets"][0]["digest"]="sha256:"+"b"*64
        self.assertEqual([x["kind"] for x in changes([reset,newer])],["asset_changed"])
    def test_proof_expiry_and_release_replacement(self):
        s=snapshot();s["observed_at"]=now()
        proof={"identity":identity(s),"verified_at":(datetime.now(timezone.utc)-timedelta(days=8)).isoformat(),"verifier":"gh","binding_version":2}
        self.assertEqual(view(s,proof)["state"],"STALE")
        proof["verified_at"]=now()
        new=copy.deepcopy(s);new["release"]["id"]=7
        self.assertEqual(view(new,proof)["state"],"UNKNOWN")
    def test_loopback_api_e2e(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(Path(d)/"db.sqlite")
            from release_monitor.domain import policy_hash
            s=snapshot();s["policy_hash"]=policy_hash(POL);st.save(s)
            with make_server([POL],st,0) as srv:
                th=threading.Thread(target=srv.serve_forever,daemon=True);th.start()
                url=f"http://127.0.0.1:{srv.server_port}"
                try:
                    with urllib.request.urlopen(url+"/",timeout=3) as r:
                        self.assertIn(b"Release Evidence Monitor",r.read());self.assertEqual(r.status,200)
                    with urllib.request.urlopen(url+"/api/report",timeout=3) as r:
                        current=json.load(r)
                        self.assertEqual(current[0]["state"],"UNKNOWN")
                    with urllib.request.urlopen(url+"/api/export",timeout=3) as r:
                        self.assertEqual(r.headers["Content-Disposition"],'attachment; filename="release-evidence.json"')
                        self.assertEqual(json.load(r),current)
                    request=urllib.request.Request(url+"/api/refresh",method="POST",data=b"",headers={"Origin":url,"X-Release-Monitor":"refresh"})
                    with patch("release_monitor.__main__.refresh",return_value=0) as mocked:
                        with urllib.request.urlopen(request,timeout=3) as r:self.assertEqual(json.load(r)["requests"],0)
                        mocked.assert_called_once()
                        with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(request,timeout=3)
                        with e.exception as err_resp:self.assertEqual(err_resp.code,429)
                finally:srv.shutdown();th.join(3)

if __name__=="__main__":unittest.main()
