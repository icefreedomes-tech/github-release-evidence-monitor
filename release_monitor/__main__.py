"""Local-only CLI and dashboard. Standard library runtime, no package install."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import threading
import time
from .domain import validate_policy, policy_hash, criterion
from .github import GitHub,observe
from .storage import Store
from .verify import verify
from .budget import BudgetLimit

ROOT=Path(__file__).resolve().parent.parent
def policies(path):
    data=json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data,list):
        raise ValueError("Watchlist must be a JSON array")
    result=[validate_policy(p) for p in data]
    if not result or len(result)>10 or len({p["repo"].lower() for p in result})!=len(result):
        raise ValueError("Watchlist must have 1 to 10 unique repositories")
    return result
def refresh(ps,store,api=None):
    if api is None:api=GitHub()
    api.begin_refresh(store)
    start = store.state("next_start") % len(ps) if len(ps) > 1 else 0
    api.next_start = (start + 1) % len(ps) if len(ps) > 1 else None
    for p in ps[start:] + ps[:start]:
        store.save(observe(api,p))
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

class PolicyUnavailable(Exception):
    pass


class RefreshGate:
    """Serialize admission only. A refusal or a slow reply is never an active refresh."""

    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.last_start = None

    def run(self, minimum, collect, prepare=None):
        with self.lock:
            if self.running:
                return {"error": "Refresh already running"}, 409
            start = time.monotonic()
            if self.last_start is not None and start - self.last_start < minimum:
                return {"error": f"Wait at least {minimum} seconds between refreshes"}, 429
            prepared = prepare() if prepare is not None else None
            self.last_start = start
            self.running = True
        try:
            return (collect(prepared) if prepare is not None else collect()), 200
        finally:
            with self.lock:
                self.running = False


def make_server(ps,store,port,interval=0):
    def current():
        try:
            return ps() if callable(ps) else ps
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            raise PolicyUnavailable from exc
    gate = RefreshGate()
    api=GitHub()
    def run_refresh(active_policies):
        return refresh(active_policies,store,api)
    def refresh_report(active_policies):
        return {"requests": run_refresh(active_policies), "report": reports(current(), store)}
    def timed():
        while True:
            time.sleep(interval)
            try:gate.run(interval, run_refresh, prepare=current)
            except Exception:print("Scheduled refresh failed",flush=True)
    class Handler(BaseHTTPRequestHandler):
        def handle_one_request(self):
            try:
                super().handle_one_request()
            except PolicyUnavailable:
                self.json({"error": "Watchlist unavailable or invalid"}, 503)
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
            if self.path=="/api/report":return self.json(reports(current(),store))
            if self.path=="/api/export":
                return self.send_bytes(json.dumps(reports(current(),store),indent=2).encode("utf-8"),"application/json; charset=utf-8",download=True)
            return self.json({"error":"Not found"},404)
        def do_POST(self):
            origin=self.headers.get("Origin")
            if (not self.allowed_host() or origin!=f"http://{self.headers.get('Host')}"
                    or self.headers.get("X-Release-Monitor")!="refresh"
                    or self.headers.get("Transfer-Encoding") is not None
                    or self.headers.get("Content-Length","0")!="0"):
                return self.json({"error":"Local dashboard refresh only"},403)
            if self.path!="/api/refresh":return self.json({"error":"Not found"},404)
            body, status = gate.run(60, refresh_report, prepare=current)
            self.json(body, status)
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
    sub.add_parser("recover-pause")
    a=parser.parse_args();ps=policies(a.config);store=Store(a.db)
    if a.action=="refresh":print(f"GitHub requests: {refresh(ps,store)}")
    elif a.action=="report":print(json.dumps(reports(ps,store),indent=2))
    elif a.action=="serve":server(lambda: policies(a.config),store,a.port,a.interval)
    elif a.action=="recover-pause":
        try:
            deadline=store.recover_pause()
        except ValueError as exc:
            raise SystemExit(str(exc)) from None
        if deadline is None:
            print("No invalid quota pause active")
        else:
            print(f"Recovered invalid quota pause; requests paused until {datetime.fromtimestamp(deadline, timezone.utc).isoformat()}")
    elif a.action=="verify":
        p=next((p for p in ps if p["repo"].lower()==a.repo.lower()),None)
        if p is None:raise SystemExit(f"Repository not in watchlist: {a.repo}")
        s=store.latest(p["repo"])
        if not s or s["policy_hash"]!=policy_hash(p):raise SystemExit("Refresh first")
        try:
            store.proof(p["repo"],verify(s,p,a.file,store=store))
        except (BudgetLimit, ValueError) as exc:
            raise SystemExit(str(exc)) from None
        print("Verified actual artifact provenance under configured policy")
if __name__=="__main__":main()
