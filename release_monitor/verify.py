"""Explicit local artifact verification; never downloads or executes release assets."""
import hashlib
import json
import subprocess
from pathlib import Path
from datetime import datetime, timezone
from .domain import identity, now

LIMIT=100*1024*1024
def verify(snapshot,policy,file,runner=subprocess.run):
    asset=snapshot.get("selected_asset")
    rel=snapshot.get("release")
    if not asset or not rel:raise ValueError("No matching release asset observed")
    age=(datetime.now(timezone.utc)-datetime.fromisoformat(snapshot["observed_at"])).total_seconds()
    if not 0<=age<=3600:raise ValueError("Refresh release evidence first")
    file=Path(file).resolve(strict=True)
    if not file.is_file() or file.stat().st_size!=asset["size"] or file.stat().st_size>LIMIT:
        raise ValueError("File size does not match published asset or exceeds 100 MiB")
    with file.open("rb") as f:actual="sha256:"+hashlib.file_digest(f,"sha256").hexdigest()
    if actual!=asset["digest"]:raise ValueError("SHA-256 mismatch; cannot verify")
    repo=policy["repo"]
    args=["gh","attestation","verify",str(file),"--repo",repo,"--source-digest",rel["sha"],
          "--source-ref","refs/tags/"+rel["tag"],"--signer-workflow",repo+"/.github/workflows/"+policy["signer"],"--format","json"]
    result=runner(args,capture_output=True,text=True,timeout=90,check=False)
    if result.returncode!=0:raise ValueError("GitHub CLI could not establish required provenance")
    verified=json.loads(result.stdout)
    if not isinstance(verified,list) or not verified or not all(isinstance(v,dict) and v.get("verificationResult") for v in verified):
        raise ValueError("No structured verified attestation")
    # Ensure inspected bytes did not change during native verification.
    with file.open("rb") as f:after="sha256:"+hashlib.file_digest(f,"sha256").hexdigest()
    if actual!=after:raise ValueError("Artifact changed during verification")
    version=runner(["gh","--version"],capture_output=True,text=True,timeout=10,check=True).stdout.splitlines()[0]
    return {"identity":identity(snapshot),"verified_at":now(),"verifier":version}
