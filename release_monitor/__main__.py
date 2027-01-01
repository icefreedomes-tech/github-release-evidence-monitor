"""Local-only CLI and dashboard. Standard library runtime, no package install."""
import argparse
import json
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import threading
import time
from .domain import validate_policy, policy_hash, criterion, now
from .github import GitHub,observe
from .storage import Store
from .verify import verify

ROOT=Path(__file__).resolve().parent.parent
def policies(path):
    data=json.loads(Path(path).read_text(encoding="utf-8-sig"))
    result=[validate_policy(p) for p in data]
    if not result or len(result)>10 or len({p["repo"] for p in result})!=len(result):raise ValueError("Watchlist must have 1–10 unique repositories")
    return result
def refresh(ps,store,api=None):
    if api is None:api=GitHub(budget=40)
    api.begin_refresh()
    for p in ps:store.save(observe(api,p))
    return api.requests
def reports(ps,store):
    out=[]
    for p in ps:
        r=store.report(p["repo"])
        if not r:r={"repo":p["repo"],"state":"UNKNOWN","criteria":[criterion("Refresh","UNKNOWN","No observation yet")]}
        elif r.get("policy_hash")!=policy_hash(p):
            r["state"]="STALE"
            r["criteria"].append(criterion("Policy","STALE","Policy changed; refresh required"))
        out.append(r)
    return out

def make_server(ps,store,port,interval=0):
    lock=threading.Lock()
    last_refresh=[-1e9]
    api=GitHub(budget=40)
    def run_refresh():
        last_refresh[0]=time.monotonic()
        return refresh(ps,store,api)
    def timed():
        while True:
            time.sleep(interval)
            if time.monotonic()-last_refresh[0]<interval or not lock.acquire(False):continue
            try:run_refresh()
            except Exception:print("Scheduled refresh failed",flush=True)
            finally:lock.release()
    class Handler(BaseHTTPRequestHandler):
        def allowed_host(self):return self.headers.get("Host") in (f"127.0.0.1:{self.server.server_port}",f"localhost:{self.server.server_port}")
        def send_bytes(self,data,kind,code=200,download=False):
            self.send_response(code)
            self.send_header("Content-Type",kind)
            self.send_header("Content-Length",str(len(data)))
            if download:self.send_header("Content-Disposition",'attachment; filename="release-evidence.json"')
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers();self.wfile.write(data)
        def json(self,obj,code=200): self.send_bytes(json.dumps(obj).encode(),"application/json; charset=utf-8",code)
        def do_GET(self):
            if not self.allowed_host():return self.json({"error":"Local host required"},403)
            static={"/":"index.html","/app.js":"app.js","/style.css":"style.css"}
            if self.path in static:
                f=static[self.path]
                kind={"html":"text/html","js":"text/javascript","css":"text/css"}[f.split(".")[-1]]
                return self.send_bytes((ROOT/"web"/f).read_bytes(),kind+"; charset=utf-8")
            if self.path=="/api/report":return self.json(reports(ps,store))
            if self.path=="/api/export":
                return self.send_bytes(json.dumps(reports(ps,store),indent=2).encode("utf-8"),"application/json; charset=utf-8",download=True)
            return self.json({"error":"Not found"},404)
        def do_POST(self):
            origin=self.headers.get("Origin")
            if not self.allowed_host() or origin!=f"http://{self.headers.get('Host')}" or self.headers.get("X-Release-Monitor")!="refresh" or self.headers.get("Content-Length","0")!="0":
                return self.json({"error":"Local dashboard refresh only"},403)
            if self.path!="/api/refresh":return self.json({"error":"Not found"},404)
            if not lock.acquire(False):return self.json({"error":"Refresh already running"},409)
            try:
                if time.monotonic()-last_refresh[0]<60:
                    return self.json({"error":"Wait at least 60 seconds between refreshes"},429)
                return self.json({"requests":run_refresh(),"report":reports(ps,store)})
            finally:lock.release()
    if interval and interval<1800:raise ValueError("Minimum automatic refresh interval is 1800 seconds")
    srv=ThreadingHTTPServer(("127.0.0.1",port),Handler)
    if interval:
        threading.Thread(target=timed,daemon=True).start()
    return srv

def server(ps,store,port,interval=0):
    with make_server(ps,store,port,interval) as srv:srv.serve_forever()

def main():
    parser=argparse.ArgumentParser(description="GitHub Release Evidence Monitor")
    parser.add_argument("--config",default=str(ROOT/"watchlist.json"))
    parser.add_argument("--db",default=str(ROOT/"data"/"evidence.sqlite3"))
    sub=parser.add_subparsers(dest="action",required=True)
    sub.add_parser("refresh");sub.add_parser("report")
    serve=sub.add_parser("serve");serve.add_argument("--port",type=int,default=8765);serve.add_argument("--interval",type=int,default=0,help="Automatic refresh interval in seconds; 0=manual, minimum 1800")
    v=sub.add_parser("verify");v.add_argument("repo");v.add_argument("file")
    a=parser.parse_args();ps=policies(a.config);store=Store(a.db)
    if a.action=="refresh":print(f"GitHub requests: {refresh(ps,store)}")
    elif a.action=="report":print(json.dumps(reports(ps,store),indent=2))
    elif a.action=="serve":server(ps,store,a.port,a.interval)
    elif a.action=="verify":
        p=next(p for p in ps if p["repo"]==a.repo)
        s=store.latest(a.repo)
        if not s or s["policy_hash"]!=policy_hash(p):raise SystemExit("Refresh first")
        store.proof(a.repo,verify(s,p,a.file))
        print("Verified actual artifact provenance under configured policy")
if __name__=="__main__":main()
