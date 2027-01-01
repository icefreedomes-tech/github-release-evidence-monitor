"""Pure release evidence decision rules; never infer readiness from branch HEAD."""
from datetime import datetime, timezone
import hashlib
import json
import re

SHA = re.compile(r"[0-9a-f]{40}")
COLLECTION_VERSION = 2
MAX_SANE_PAUSE = 86400
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
def now():
    return datetime.now(timezone.utc).isoformat()

def policy_hash(policy):
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def positive_id(value):
    return type(value) is int and value > 0

def _nonempty_str(value):
    return isinstance(value, str) and bool(value)

def validate_policy(p):
    if not isinstance(p, dict):
        raise ValueError("Policy must be a JSON object")
    if not _nonempty_str(p.get("repo")) or not REPO.fullmatch(p["repo"]) or any(x in (".","..") for x in p["repo"].split("/")):
        raise ValueError("Invalid repository")
    if not _nonempty_str(p.get("branch")):
        raise ValueError("Invalid branch")
    if not isinstance(p.get("workflows"), list):
        raise ValueError("Invalid workflows list")
    if p.get("asset") is not None and not _nonempty_str(p["asset"]):
        raise ValueError("Invalid asset name")
    seen=set()
    for w in p["workflows"]:
        if not isinstance(w, dict):
            raise ValueError("Invalid workflow entry")
        if not _nonempty_str(w.get("file")) or not re.fullmatch(r"[A-Za-z0-9_.-]+\.ya?ml", w["file"]) or w["file"] in seen:
            raise ValueError("Invalid or duplicate workflow")
        jobs=w.get("jobs")
        if not isinstance(jobs, list) or not jobs or any(not _nonempty_str(j) for j in jobs) or len(set(jobs)) != len(jobs):
            raise ValueError("Expected jobs must be unique and nonempty")
        if not _nonempty_str(w.get("ref")) or not _nonempty_str(w.get("event")):
            raise ValueError("Explicit workflow ref/event required")
        seen.add(w["file"])
        req_steps=w.get("required_steps",{})
        if not isinstance(req_steps, dict):
            raise ValueError("Invalid required steps")
        for job_name, steps in req_steps.items():
            if job_name not in jobs or not isinstance(steps,list) or not steps or any(not _nonempty_str(step) for step in steps) or len(set(steps))!=len(steps):
                raise ValueError("Invalid required steps")
    if p.get("asset") and p.get("signer") not in seen:
        raise ValueError("Artifact policy requires a configured signer workflow")
    return p

def criterion(name, state, reason, **evidence):
    return {"name":name,"state":state,"reason":reason,**evidence}

def run_order(run):
    created = datetime.fromisoformat(run["created_at"])
    if created.tzinfo is None:
        raise ValueError("Missing timezone")
    return created, run["id"]


def matching_run(policy,sha,tag,runs):
    ref=policy["ref"].replace("{tag}",tag)
    expected_path=".github/workflows/"+policy["file"]
    required = {"head_sha": sha, "event": policy["event"], "head_branch": ref, "path": expected_path}
    candidates = []
    for row in runs:
        # A known different scope is irrelevant. An unidentified possible match is not.
        if any(isinstance(row.get(k), str) and row[k] and row[k] != v for k, v in required.items()):
            continue
        if any(row.get(k) != v for k, v in required.items()):
            return None
        if any(type(row.get(k)) is not int or row[k] < 1 for k in ("id", "run_attempt")):
            return None
        candidates.append(row)
    try:
        return max(candidates, key=run_order, default=None)
    except (ValueError, KeyError, TypeError, OverflowError):
        return None

def evaluate_run(policy, sha, tag, runs, jobs_for):
    name=policy["file"]
    run=matching_run(policy,sha,tag,runs)
    if not run:return criterion(name,"UNKNOWN","No exact commit/ref/event workflow run")
    info={"run_id":run["id"],"attempt":run.get("run_attempt"),"url":run.get("html_url"),"commit":sha}
    if run.get("status")!="completed":
        return criterion(name,"UNKNOWN","Latest matching run is not complete",**info)
    if run.get("conclusion")!="success":
        return criterion(name,"FAIL","Latest exact run did not succeed",**info)
    jobs=jobs_for(run["id"],run["run_attempt"])
    by_name={}
    for j in jobs:
        by_name.setdefault(j.get("name"),[]).append(j)
    def _safe_steps(job_item):
        raw=job_item.get("steps",[])
        return [st for st in raw if isinstance(st,dict)] if isinstance(raw,list) else None
    detail=[{"name":j.get("name"),"status":j.get("status"),"conclusion":j.get("conclusion"),"required_steps":[{"name":st.get("name"),"status":st.get("status"),"conclusion":st.get("conclusion")} for st in (_safe_steps(j) or []) if st.get("name") in policy.get("required_steps",{}).get(j.get("name"),[])]} for j in jobs]
    info["jobs"]=detail
    first_unknown=None
    for required in policy["jobs"]:
        matches=by_name.get(required,[])
        if len(matches)!=1:
            if first_unknown is None:first_unknown=criterion(name,"UNKNOWN","Missing or ambiguous required job: "+required,**info)
            continue
        j=matches[0]
        # The attempt-specific endpoint binds jobs with no repeated attempt field.
        if (type(j.get("run_id")) is not int or type(j.get("run_attempt", run["run_attempt"])) is not int
                or j.get("run_id")!=run["id"] or j.get("head_sha")!=sha
                or j.get("run_attempt",run["run_attempt"])!=run["run_attempt"]):
            if first_unknown is None:first_unknown=criterion(name,"UNKNOWN","Job belongs to a different run, commit or attempt",**info)
            continue
        if j.get("status")!="completed":
            if first_unknown is None:first_unknown=criterion(name,"UNKNOWN","Required job is incomplete: "+required,**info)
            continue
        if j.get("conclusion")!="success":
            return criterion(name,"FAIL","Required job did not succeed: "+required,**info)
        req_steps=policy.get("required_steps",{}).get(required,[])
        step_items=_safe_steps(j)
        if req_steps and step_items is None:
            if first_unknown is None:first_unknown=criterion(name,"UNKNOWN","Required steps unavailable: "+required,**info)
            continue
        for step_name in req_steps:
            steps=[st for st in step_items if st.get("name")==step_name]
            if len(steps)!=1:
                if first_unknown is None:first_unknown=criterion(name,"UNKNOWN","Missing or ambiguous required step: "+step_name,**info)
                continue
            if steps[0].get("status")!="completed":
                if first_unknown is None:first_unknown=criterion(name,"UNKNOWN","Required step is incomplete: "+step_name,**info)
                continue
            if steps[0].get("conclusion")!="success":
                return criterion(name,"FAIL","Required step did not succeed: "+step_name,**info)
    if first_unknown is not None:
        return first_unknown
    return criterion(name,"PASS","All configured jobs and required steps succeeded in this exact attempt",**info)

def asset_key(asset):
    """Identity for comparison, never infer equality from incomplete metadata."""
    if (not isinstance(asset,dict) or not positive_id(asset.get("id"))
            or not isinstance(asset.get("name"),str) or not asset["name"]
            or type(asset.get("size")) is not int or asset["size"]<0
            or not isinstance(asset.get("digest"),str) or not DIGEST.fullmatch(asset["digest"])):
        return None
    return tuple(asset[k] for k in ("id","name","size","digest"))

def identity(snapshot):
    rel=snapshot.get("release") or {}
    asset=snapshot.get("selected_asset") or {}
    return [snapshot.get("repo_id"),rel.get("id"),rel.get("tag"),rel.get("sha"),asset.get("id"),asset.get("name"),asset.get("size"),asset.get("digest"),snapshot.get("policy_hash")]

def aggregate(criteria):
    states=[c["state"] for c in criteria]
    if "NOT_PUBLISHED" in states:return "NOT_PUBLISHED"
    if "FAIL" in states:return "FAIL"
    if "STALE" in states:return "STALE"
    if states and all(s=="PASS" for s in states):return "PASS"
    return "UNKNOWN"

def view(snapshot, proof=None, max_age=3600, at=None, proof_max_age=7*86400):
    s=json.loads(json.dumps(snapshot))
    criteria=s["criteria"]
    if s.get("selected_asset"):
        if proof and proof.get("identity")==identity(s):
            try:
                age=((at or datetime.now(timezone.utc))-datetime.fromisoformat(proof["verified_at"])).total_seconds()
            except (TypeError,ValueError,KeyError):
                age=-1
            if proof.get("binding_version")!=2:
                criteria.append(criterion("Artifact provenance","STALE","Repeat verification to bind the returned certificate repository ID and artifact digest"))
            elif 0<=age<=proof_max_age:
                criteria.append(criterion("Artifact provenance","PASS","Actual bytes, expected SHA-256, GitHub CLI source/ref/signer, certificate repository ID and subject digest verified",verified_at=proof["verified_at"],verifier=proof["verifier"]))
            else:
                criteria.append(criterion("Artifact provenance","STALE","Previous proof is no longer fresh"))
        else:
            criteria.append(criterion("Artifact provenance","UNKNOWN","No fresh independent verification of these bytes and identity"))
    try:
        age=((at or datetime.now(timezone.utc))-datetime.fromisoformat(s["observed_at"])).total_seconds()
    except (ValueError,TypeError,KeyError):
        age=-1
    if (s.get("release") and aggregate(criteria)=="PASS"
            and (s.get("collection_version") != COLLECTION_VERSION
                 or not any(c["name"]=="Collection consistency" and c["state"]=="PASS" for c in criteria))):
        criteria.append(criterion("Collection consistency","STALE","Refresh observations under current consistency rules"))
    s["state"]=aggregate(criteria)
    if not 0<=age<=max_age:
        s["state"]="STALE"
    return s
