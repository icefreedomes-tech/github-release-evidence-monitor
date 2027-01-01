"""Run controlled evidence and collection mutations in isolated copies."""
from concurrent.futures import ProcessPoolExecutor, as_completed
import os
from pathlib import Path
import tempfile, shutil, subprocess, sys, time
root=Path(__file__).resolve().parents[1]
mutants={
"ignore exact commit":('"head_sha": sha, "event": policy["event"]','"event": policy["event"]'),
"accept skipped required job":('j.get("conclusion")!="success"','j.get("conclusion") not in ("success","skipped")'),
"accept missing required job":('criterion(name,"UNKNOWN","Missing or ambiguous required job: "','criterion(name,"PASS","Missing or ambiguous required job: "'),
"ignore attempt identity":(' or j.get("run_attempt",run["run_attempt"])!=run["run_attempt"]',''),
"ignore artifact digest":('asset.get("digest"),snapshot.get("policy_hash")','snapshot.get("policy_hash")'),
"ignore required step conclusion":('if steps[0].get("conclusion")!="success":','if False:'),
"ignore stale observation":('if not 0<=age<=max_age:','if False:'),
}
additional={
"accept missing public flag":("github.py",'repo.get("private") is not False','repo.get("private") is True'),
"accept missing stable flags":("github.py",'r.get("draft") is not False or r.get("prerelease") is not False','r.get("draft") is True or r.get("prerelease") is True'),
"accept missing asset size":("domain.py",'or type(asset.get("size")) is not int or asset["size"]<0',''),
"ignore malformed page envelope item":("github.py",' or any(not isinstance(i,dict) for i in items)',''),
"forget change across collection gap":("storage.py",'complete=[s for s in newest_first if not any(c["name"]=="Collection" for c in s["criteria"])]','complete=newest_first'),
"mix report snapshot and history":("storage.py",'s=observations[0]','s=self.latest(repo)'),
"ignore repo identity":("domain.py",'snapshot.get("repo_id"),rel.get("id")','rel.get("id")'),
"skip latest release recheck":("github.py",'if stable_release_key(api.one(base+"/releases/latest"))!=stable_release_key(r):','if stable_release_key(api.one(base+"/releases/latest"))!=stable_release_key(r) and False:'),
"skip tag recheck":("github.py",'if resolve_tag(api,base,r["tag_name"])!=sha:','if resolve_tag(api,base,r["tag_name"])!=sha and False:'),
"skip required asset comparison":("github.py",'if asset_key(fresh)!=asset_key(selected):','if False:'),
"ignore tag in history":("storage.py",'tuple(a.get(k) for k in ("id","tag","sha"))!=tuple(b.get(k) for k in ("id","tag","sha"))','tuple(a.get(k) for k in ("id","sha"))!=tuple(b.get(k) for k in ("id","sha"))'),
"ignore repository change in history":("storage.py",'if old.get("repo_id")!=new.get("repo_id"):','if False:'),
"compare only digest in history":("storage.py",'if old_key!=new_key:','if old_key[3]!=new_key[3]:'),
"omit new asset":("storage.py",'for aid in sorted(after.keys()-before.keys()):','for aid in []:'),
"omit removed asset":("storage.py",'for aid in sorted(before.keys()-after.keys()):','for aid in []:'),
"omit stable certificate repository comparison":("verify.py",'if str(certificate["sourceRepositoryIdentifier"])!=str(snapshot["repo_id"]):','if False:'),
"omit subject digest comparison":("verify.py",'subject.get("digest",{}).get("sha256")==actual.split(":",1)[1]','True'),
"omit current policy comparison":("verify.py",'snapshot.get("policy_hash")!=policy_hash(policy)','False'),
"accept legacy proof binding":("domain.py",'if proof.get("binding_version")!=2:','if False:'),
"accept pre-upgrade collection":("domain.py",'not any(c["name"]=="Collection consistency" and c["state"]=="PASS" for c in criteria)','False'),

"ignore changed workflow attempt":("github.py",'if (not final or final.get("id")!=result["run_id"] or final.get("run_attempt")!=result["attempt"]\n                            or final.get("status")!="completed" or final.get("conclusion")!="success"):','if False:'),



}
# The gap mutant must retain the old behavior of skipping incomplete pairs.
additional["forget change across collection gap"]=("storage.py",'for old,new in zip(complete[1:],complete[:-1]):','for old,new in zip(newest_first[1:],newest_first[:-1]):\n        if any(c["name"]=="Collection" for c in old["criteria"]+new["criteria"]):continue')
def mutation_limits(os_name, cpu_count):
    # Windows hosted runs completed ordinary tests but individual mutants timed
    # out at 60s while four copies competed for CPU and local I/O. Bound
    # contention and allow a slower, still finite, execution window.
    cap, timeout = (2, 120) if os_name == "nt" else (4, 60)
    return max(1, min(cpu_count or 2, cap)), timeout

def _run_mutant(spec):
    name, module, before, after = spec
    _, timeout = mutation_limits(os.name, os.cpu_count())
    src=(root/"release_monitor"/module).read_text(encoding="utf-8")
    assert src.count(before)==1,(name,"mutation target not unique")
    started=time.monotonic()
    with tempfile.TemporaryDirectory(prefix="release-monitor-mutation-") as d:
        target=Path(d)
        for file in ("README.md","LICENSE","watchlist.json","start-monitor.ps1"):
            shutil.copy2(root/file,target/file)
        for folder in ("release_monitor","tests","web","scripts"):
            shutil.copytree(root/folder,target/folder,ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
        (target/"release_monitor"/module).write_text(src.replace(before,after,1),encoding="utf-8")
        try:
            run=subprocess.run([sys.executable,"-B","-m","unittest","discover","-s","tests"],cwd=target,capture_output=True,text=True,timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            tail=(exc.stderr or "")[-500:] if isinstance(exc.stderr,str) else ""
            return name, False, round(time.monotonic()-started,2), f"TIMEOUT after {timeout}s {tail}"
        elapsed=round(time.monotonic()-started,2)
        if run.returncode!=0 and "FAIL:" in run.stderr and "FAILED (failures=" in run.stderr and "errors=" not in run.stderr:
            return name, True, elapsed, ""
        return name, False, elapsed, run.stderr[-500:]

def main():
    survived=[]
    cases={name:("domain.py",before,after) for name,(before,after) in mutants.items()}
    cases.update(additional)
    specs=[(name,module,before,after) for name,(module,before,after) in cases.items()]
    workers, _ = mutation_limits(os.name, os.cpu_count())
    results={}
    started=time.monotonic()
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures=[pool.submit(_run_mutant,spec) for spec in specs]
        for fut in as_completed(futures):
            name, detected, elapsed, detail = fut.result()
            results[name]=(detected,elapsed,detail)
    for name in cases:
        detected, elapsed, detail = results[name]
        if detected:
            print(f"DETECTED {name} ({elapsed:.2f}s)")
        else:
            print(f"SURVIVED OR INVALID {name} ({elapsed:.2f}s) {detail}")
            survived.append(name)
    print(f"{len(cases)-len(survived)}/{len(cases)} controlled mutations detected in {time.monotonic()-started:.2f}s (workers={workers})")
    return bool(survived)
if __name__=="__main__":raise SystemExit(main())
