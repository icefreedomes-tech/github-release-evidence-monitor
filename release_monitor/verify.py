"""Explicit local artifact verification; never downloads or executes release assets."""
import hashlib
import json
import subprocess
from pathlib import Path
from datetime import datetime, timezone
from .domain import identity, now, policy_hash, asset_key
from .budget import reserve

LIMIT=100*1024*1024
def verify(snapshot,policy,file,runner=subprocess.run,*,store=None):
    asset=snapshot.get("selected_asset")
    rel=snapshot.get("release")
    if snapshot.get("repo")!=policy["repo"] or snapshot.get("policy_hash")!=policy_hash(policy):
        raise ValueError("Refresh evidence under the current policy first")
    if not asset_key(asset) or not rel or type(snapshot.get("repo_id")) is not int or snapshot["repo_id"]<=0:
        raise ValueError("No matching release asset observed")
    age=(datetime.now(timezone.utc)-datetime.fromisoformat(snapshot["observed_at"])).total_seconds()
    if not 0<=age<=3600:raise ValueError("Refresh release evidence first")
    file=Path(file).resolve(strict=True)
    if not file.is_file() or file.stat().st_size!=asset["size"] or file.stat().st_size>LIMIT:
        raise ValueError("File size does not match published asset or exceeds 100 MiB")
    with file.open("rb") as f:actual="sha256:"+hashlib.file_digest(f,"sha256").hexdigest()
    if actual!=asset["digest"]:raise ValueError("SHA-256 mismatch; cannot verify")
    repo=policy["repo"]
    args=["gh","attestation","verify",str(file),"--hostname","github.com","--repo",repo,"--source-digest",rel["sha"],
          "--source-ref","refs/tags/"+rel["tag"],"--signer-workflow",repo+"/.github/workflows/"+policy["signer"],
          "--predicate-type","https://slsa.dev/provenance/v1","--deny-self-hosted-runners","--format","json"]
    if store is not None:
        reserve(store, "verify")
    result=runner(args,capture_output=True,text=True,timeout=90,check=False)
    if result.returncode!=0:raise ValueError("GitHub CLI could not establish required provenance")
    try:
        verified=json.loads(result.stdout)
    except ValueError:
        raise ValueError("Invalid structured verified attestation") from None
    if not isinstance(verified,list) or not verified:
        raise ValueError("No structured verified attestation")
    # Native gh verifies the signature, source commit, ref, signer workflow and hosted runner.
    # Confirm at least one verified SLSA v1 statement matches stable repository ID and subject digest.
    matched_slsa=0
    for item in verified:
        try:
            evidence=item["verificationResult"]
            certificate=evidence["signature"]["certificate"]
            statement=evidence["statement"]
            if statement["predicateType"]!="https://slsa.dev/provenance/v1":
                continue
            if str(certificate["sourceRepositoryIdentifier"])!=str(snapshot["repo_id"]):
                raise ValueError("Verified certificate repository ID does not match observation")
            if not any(
                    subject.get("digest",{}).get("sha256")==actual.split(":",1)[1]
                    for subject in statement["subject"]):
                raise ValueError("Verified statement does not match the observed artifact and provenance type")
            matched_slsa+=1
        except (KeyError,TypeError,AttributeError):
            raise ValueError("Verified attestation fields unavailable") from None
    if matched_slsa==0:
        raise ValueError("Verified statement does not match the observed artifact and provenance type")
    # Ensure inspected bytes did not change during native verification.
    with file.open("rb") as f:after="sha256:"+hashlib.file_digest(f,"sha256").hexdigest()
    if actual!=after:raise ValueError("Artifact changed during verification")
    lines=runner(["gh","--version"],capture_output=True,text=True,timeout=10,check=True).stdout.splitlines()
    if not lines:raise ValueError("GitHub CLI version unavailable")
    version=lines[0]
    return {"identity":identity(snapshot),"verified_at":now(),"verifier":version,"binding_version":2}
