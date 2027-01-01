"""Run controlled evidence and collection mutations in isolated copies."""
from pathlib import Path
import tempfile, shutil, subprocess, sys
root=Path(__file__).resolve().parents[1]
mutants={
"ignore exact commit":('r.get("head_sha")==sha and ',''),
"accept skipped required job":('j.get("conclusion")!="success"','j.get("conclusion") not in ("success","skipped")'),
"accept missing required job":('criterion(name,"UNKNOWN","Missing or ambiguous required job: "','criterion(name,"PASS","Missing or ambiguous required job: "'),
"ignore attempt identity":(' or j.get("run_attempt",run["run_attempt"])!=run["run_attempt"]',''),
"ignore artifact digest":('asset.get("digest"),snapshot.get("policy_hash")','snapshot.get("policy_hash")'),
"ignore required step conclusion":(' or steps[0].get("conclusion")!="success"',''),
"ignore stale observation":('if not 0<=age<=max_age:','if False:'),
}
additional={
"accept missing public flag":("github.py",'repo.get("private") is not False','repo.get("private") is True'),
"accept missing stable flags":("github.py",'r.get("draft") is not False or r.get("prerelease") is not False','r.get("draft") is True or r.get("prerelease") is True'),
"accept missing asset size":("github.py",'or type(matches[0].get("size")) is not int or matches[0]["size"]<0',''),
"ignore malformed page envelope item":("github.py",' or any(not isinstance(i,dict) for i in items)',''),
"forget change across collection gap":("storage.py",'complete=[s for s in newest_first if not any(c["name"]=="Collection" for c in s["criteria"])]','complete=newest_first'),
"mix report snapshot and history":("storage.py",'s=observations[0]','s=self.latest(repo)'),
"ignore repo identity":("domain.py",'snapshot.get("repo_id"),rel.get("id")','rel.get("id")'),
}
# The gap mutant must retain the old behavior of skipping incomplete pairs.
additional["forget change across collection gap"]=("storage.py",'for old,new in zip(complete[1:],complete[:-1]):','for old,new in zip(newest_first[1:],newest_first[:-1]):\n        if any(c["name"]=="Collection" for c in old["criteria"]+new["criteria"]):continue')
def main():
    survived=[]
    cases={name:("domain.py",before,after) for name,(before,after) in mutants.items()}
    cases.update(additional)
    for name,(module,before,after) in cases.items():
        src=(root/"release_monitor"/module).read_text(encoding="utf-8")
        assert src.count(before)==1,(name,"mutation target not unique")
        with tempfile.TemporaryDirectory(prefix="release-monitor-mutation-") as d:
            target=Path(d)
            for file in ("README.md","LICENSE","watchlist.json","start-monitor.ps1"):
                shutil.copy2(root/file,target/file)
            for folder in ("release_monitor","tests","web","scripts"):
                shutil.copytree(root/folder,target/folder,ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
            (target/"release_monitor"/module).write_text(src.replace(before,after,1),encoding="utf-8")
            run=subprocess.run([sys.executable,"-B","-m","unittest","discover","-s","tests"],cwd=target,capture_output=True,text=True,timeout=60)
            if run.returncode!=0 and "FAIL:" in run.stderr and "FAILED (failures=" in run.stderr and "errors=" not in run.stderr:
                print("DETECTED",name)
            else:
                print("SURVIVED OR INVALID",name,run.stderr[-500:])
                survived.append(name)
    print(f"{len(cases)-len(survived)}/{len(cases)} controlled mutations detected")
    return bool(survived)
if __name__=="__main__":raise SystemExit(main())
