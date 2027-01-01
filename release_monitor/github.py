"""Bounded public GitHub REST reads. No mutation, execution or crawling."""
import json
import os
import time
import urllib.request
import urllib.error
from urllib.parse import quote, urlsplit, parse_qs
from .domain import SHA, asset_key, now, criterion, policy_hash, evaluate_run, matching_run

BASE="https://api.github.com"
class ApiError(Exception):
    def __init__(self,status,reason,details=None):
        self.status=status
        self.details=details or {}
        super().__init__(reason)

def rate_headers(headers):
    """Report only numeric quota metadata, never raw bodies or credentials."""
    fields={"X-RateLimit-Limit":"limit","X-RateLimit-Remaining":"remaining",
            "X-RateLimit-Reset":"reset","Retry-After":"retry_after"}
    out={}
    for header,key in fields.items():
        value=headers.get(header,"")
        if isinstance(value,str) and value.isascii() and value.isdigit() and len(value)<=12:
            out[key]=int(value)
    return out

def error_kind(status,rate):
    if status==429 or (status==403 and (rate.get("remaining")==0 or "retry_after" in rate)):
        return "rate_limited"
    if status==401:return "authentication_required"
    if status==403:return "access_denied_or_unclassified_limit"
    if status==404:return "not_found"
    if status>=500:return "upstream_unavailable"
    return "http_error"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

class GitHub:
    def __init__(self, budget=40):
        self.budget=budget
        self.requests=0
        self.defer_until=0
        self.opener=urllib.request.build_opener(NoRedirect())
    def begin_refresh(self):
        self.requests=0
    def _quota(self,rate,limited=False):
        if not limited and rate.get("remaining")!=0:return
        t=time.time()
        delay=max(rate.get("retry_after",0),rate.get("reset",0)-t,60)
        self.defer_until=max(self.defer_until,t+delay)
    def get(self,path):
        if not path.startswith("/") or path.startswith("//") or self.requests>=self.budget:
            raise ApiError(0,"Request budget or path rejected")
        if time.time()<self.defer_until:
            raise ApiError(0,"GitHub quota pause; retry after indicated time",{"kind":"rate_limited","retry_at":int(self.defer_until),"endpoint":path.split("?")[0]})
        headers={"Accept":"application/vnd.github+json","User-Agent":"ReleaseEvidenceMonitor/0.1",
                 "X-GitHub-Api-Version":"2022-11-28"}
        token=os.environ.get("RELEASE_MONITOR_GITHUB_TOKEN")
        if token: headers["Authorization"]="Bearer "+token
        self.requests+=1
        try:
            with self.opener.open(urllib.request.Request(BASE+path,headers=headers),timeout=15) as result:
                self._quota(rate_headers(result.headers))
                data=result.read(4_000_001)
                if len(data)>4_000_000: raise ApiError(0,"Response exceeds bound")
                return json.loads(data),result.headers.get("Link","")
        except urllib.error.HTTPError as e:
            rate=rate_headers(e.headers or {})
            kind=error_kind(e.code,rate)
            if kind=="rate_limited":self._quota(rate,True)
            details={"kind":kind,"endpoint":path.split("?")[0],"rate":rate}
            if kind=="rate_limited":details["retry_at"]=int(self.defer_until)
            e.close()
            raise ApiError(e.code,f"GitHub HTTP {e.code}: {kind.replace('_',' ')}",details) from None
        except (urllib.error.URLError,TimeoutError,ValueError) as e:
            raise ApiError(0,"GitHub request or response unavailable") from None
    def one(self,path):
        return self.get(path)[0]
    def pages(self,path,key=None):
        data=[]
        total=None
        root=path.split("?")[0]
        page=1
        while page<=8:
            body,link=self.get(path+("&" if "?" in path else "?")+f"per_page=100&page={page}")
            if key and (not isinstance(body,dict) or key not in body):
                raise ApiError(0,"Invalid page envelope")
            items=body[key] if key else body
            if not isinstance(items,list) or any(not isinstance(i,dict) for i in items):
                raise ApiError(0,"Invalid page items")
            if key:
                count=body.get("total_count")
                if type(count) is not int or count<0 or (total is not None and count!=total):raise ApiError(0,"Collection count changed")
                total=count
            data.extend(items)
            nxt=[v for v in link.split(",") if 'rel="next"' in v]
            if not nxt:
                if total is not None and len(data)!=total:raise ApiError(0,"Incomplete collection")
                ids=[i.get("id") for i in data]
                if any(type(i) is not int or i<0 for i in ids) or len(ids)!=len(set(ids)):raise ApiError(0,"Missing or duplicate page identity")
                return data
            # Reconstruct the next request ourselves; never follow arbitrary links.
            try:
                u=urlsplit(nxt[0].split("<",1)[1].split(">",1)[0])
            except (IndexError,ValueError):
                raise ApiError(0,"Malformed pagination link") from None
            if u.scheme!="https" or u.netloc!="api.github.com" or u.path!=root or parse_qs(u.query).get("page")!=[str(page+1)]:
                raise ApiError(0,"Unexpected pagination link")
            page+=1
        raise ApiError(0,"Page limit reached; collection incomplete")

def q(s):return quote(s,safe="")
def resolve_tag(api,base,tag):
    obj=api.one(base+"/git/ref/tags/"+q(tag))["object"]
    seen=set()
    for _ in range(8):
        sha=obj.get("sha","")
        if not SHA.fullmatch(sha) or sha in seen:raise ApiError(0,"Invalid tag chain")
        if obj["type"]=="commit":return sha
        if obj["type"]!="tag":break
        seen.add(sha)
        obj=api.one(base+"/git/tags/"+sha)["object"]
    raise ApiError(0,"Tag does not resolve to a commit")

def stable_release_key(r):
    if (not isinstance(r,dict) or r.get("draft") is not False or r.get("prerelease") is not False
            or not isinstance(r.get("published_at"),str) or not r["published_at"]
            or not isinstance(r.get("tag_name"),str) or not r["tag_name"]
            or type(r.get("id")) is not int or r["id"]<=0):
        raise ApiError(0,"Latest release is not confirmed stable")
    return (r["id"],r["tag_name"],r["published_at"])

def confirm_release(api,base,r,sha,selected):
    """Re-read the release identity and required asset after collection.

    This is two-point consistency evidence, not an atomic GitHub transaction.
    A counter change is allowed; metadata drift or unavailable evidence is not.
    """
    if stable_release_key(api.one(base+"/releases/latest"))!=stable_release_key(r):
        raise ApiError(0,"Release identity changed during collection")
    if resolve_tag(api,base,r["tag_name"])!=sha:
        raise ApiError(0,"Tag commit changed during collection")
    if selected:
        fresh=api.one(base+f"/releases/assets/{selected['id']}")
        if asset_key(fresh)!=asset_key(selected):
            raise ApiError(0,"Required asset identity changed during collection")
        return fresh.get("download_count")
    return None

def observe(api,p):
    base="/repos/"+p["repo"]
    s={"repo":p["repo"],"policy_hash":policy_hash(p),"observed_at":now(),"release":None,"criteria":[],"assets":[]}
    c=s["criteria"]
    try:
        repo=api.one(base)
        if (not isinstance(repo,dict) or repo.get("private") is not False
                or not isinstance(repo.get("full_name"),str)
                or repo["full_name"].lower()!=p["repo"].lower()
                or type(repo.get("id")) is not int or repo["id"]<=0):
            raise ApiError(0,"MVP supports exact public repositories only")
        s["repo_id"]=repo["id"]
        try:
            branch=api.one(base+"/commits/"+q(p["branch"]))["sha"]
            s["branch_head"]=branch if isinstance(branch,str) and SHA.fullmatch(branch) else None
        except (ApiError,KeyError,TypeError):s["branch_head"]=None
        try:r=api.one(base+"/releases/latest")
        except ApiError as e:
            if e.status!=404:raise
            releases=api.pages(base+"/releases")
            if any(type(x.get("draft")) is not bool or type(x.get("prerelease")) is not bool for x in releases):
                raise ApiError(0,"Release collection missing status flags")
            if any(not x["draft"] and not x["prerelease"] for x in releases):
                raise ApiError(0,"Latest release inconsistent with collection")
            try:api.one(base+"/releases/latest")
            except ApiError as final:
                if final.status!=404:raise
            else:raise ApiError(0,"Latest release changed during collection")
            c.append(criterion("Stable release","NOT_PUBLISHED","No published stable release in complete collection"))
            s["observed_at"]=now()
            return s
        stable_release_key(r)
        tag=r["tag_name"]
        sha=resolve_tag(api,base,tag)
        s["release"]={"id":r["id"],"tag":tag,"sha":sha,"published_at":r["published_at"],"url":"https://github.com/"+p["repo"]+"/releases/tag/"+q(tag)}
        c.append(criterion("Stable release","PASS","Published stable release resolves to commit",commit=sha))
        assets=api.pages(base+f"/releases/{r['id']}/assets")
        s["assets"]=[{k:a.get(k) for k in ("id","name","size","digest","download_count")} for a in assets]
        if not p["workflows"]:c.append(criterion("CI policy","NOT_CONFIGURED","Required workflows and jobs not configured"))
        for w in p["workflows"]:
            try:
                endpoint=base+"/actions/workflows/"+q(w["file"])+"/runs?head_sha="+sha
                runs=api.pages(endpoint,"workflow_runs")
                result=evaluate_run(w,sha,tag,runs,lambda rid,attempt:api.pages(base+f"/actions/runs/{rid}/attempts/{attempt}/jobs","jobs"))
                if result["state"]=="PASS":
                    final=matching_run(w,sha,tag,api.pages(endpoint,"workflow_runs"))
                    if (not final or final.get("id")!=result["run_id"] or final.get("run_attempt")!=result["attempt"]
                            or final.get("status")!="completed" or final.get("conclusion")!="success"):
                        result=criterion(w["file"],"UNKNOWN","Latest matching workflow attempt changed during collection")
                c.append(result)
            except ApiError as e:
                c.append(criterion(w["file"],"UNKNOWN",str(e),diagnostic=e.details))
            except (AttributeError,KeyError,ValueError,TypeError):
                c.append(criterion(w["file"],"UNKNOWN","Workflow evidence unavailable or incomplete"))
        matches=[a for a in s["assets"] if a["name"]==p.get("asset")]
        if not p.get("asset"):
            c.append(criterion("Asset policy","NOT_CONFIGURED","No required asset configured"))
        elif len(matches)!=1 or asset_key(matches[0]) is None:
            c.append(criterion("Asset identity","UNKNOWN","Required asset or GitHub digest missing/ambiguous"))
        else:
            s["selected_asset"]=matches[0]
            c.append(criterion("Asset metadata","PASS","Published asset ID and SHA-256 present (not cryptographic proof)"))
        selected=s.get("selected_asset")
        try:
            count=confirm_release(api,base,r,sha,selected)
        except (ApiError,AttributeError,KeyError,TypeError,ValueError):
            # Never present a partially collected prior identity as a new release.
            s.pop("selected_asset",None);s["release"]=None;s["assets"]=[];c.clear()
            raise
        if selected:
            selected["download_count"]=count if type(count) is int and count>=0 else None
        c.append(criterion("Collection consistency","PASS","Release, tag and configured asset rechecked after collection"))
    except ApiError as e:
        c.append(criterion("Collection","UNKNOWN",str(e),diagnostic=e.details))
    except (AttributeError,KeyError,TypeError,ValueError):
        c.append(criterion("Collection","UNKNOWN","GitHub evidence incomplete or unavailable"))
    s["observed_at"]=now()
    return s
