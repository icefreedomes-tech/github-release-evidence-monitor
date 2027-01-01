"""Run controlled mutations in isolated copies of our pure evaluator only."""
from pathlib import Path
import tempfile, shutil, subprocess, sys
root=Path(__file__).resolve().parents[1]
src=(root/"release_monitor/domain.py").read_text(encoding="utf-8")
mutants={
"ignore exact commit":('r.get("head_sha")==sha and ',''),
"accept skipped required job":('j.get("conclusion")!="success"','j.get("conclusion") not in ("success","skipped")'),
"accept missing required job":('criterion(name,"UNKNOWN","Missing or ambiguous required job: "','criterion(name,"PASS","Missing or ambiguous required job: "'),
"ignore attempt identity":(' or j.get("run_attempt",run["run_attempt"])!=run["run_attempt"]',''),
"ignore artifact digest":('asset.get("digest"),snapshot.get("policy_hash")','snapshot.get("policy_hash")'),
"ignore required step conclusion":(' or steps[0].get("conclusion")!="success"',''),
"ignore stale observation":('if not 0<=age<=max_age:','if False:'),
}
def main():
    survived=[]
    for name,(before,after) in mutants.items():
        assert src.count(before)==1,(name,"mutation target not unique")
        with tempfile.TemporaryDirectory(prefix="release-monitor-mutation-") as d:
            target=Path(d)
            for file in ("README.md","LICENSE","watchlist.json","start-monitor.ps1"):
                shutil.copy2(root/file,target/file)
            for folder in ("release_monitor","tests","web","scripts"):
                shutil.copytree(root/folder,target/folder,ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
            (target/"release_monitor/domain.py").write_text(src.replace(before,after,1),encoding="utf-8")
            run=subprocess.run([sys.executable,"-B","-m","unittest","discover","-s","tests"],cwd=target,capture_output=True,text=True,timeout=60)
            if run.returncode!=0 and "FAIL:" in run.stderr and "FAILED (failures=" in run.stderr and "errors=" not in run.stderr:
                print("DETECTED",name)
            else:
                print("SURVIVED OR INVALID",name,run.stderr[-500:])
                survived.append(name)
    print(f"{len(mutants)-len(survived)}/{len(mutants)} controlled mutations detected")
    return bool(survived)
if __name__=="__main__":raise SystemExit(main())
