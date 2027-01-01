"""Local SQLite storage of normalized observations, not raw API responses."""
import json
import sqlite3
from contextlib import contextmanager, closing
from pathlib import Path
from .domain import view, identity

class Store:
    def __init__(self,path):
        self.path=Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.db() as c:
            version=c.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0,1):raise ValueError("Unsupported database schema")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, repo TEXT NOT NULL, observed TEXT NOT NULL, payload TEXT NOT NULL)")
            c.execute("CREATE INDEX IF NOT EXISTS snapshots_repo ON snapshots(repo,id)")
            c.execute("CREATE TABLE IF NOT EXISTS proofs (repo TEXT PRIMARY KEY,payload TEXT NOT NULL)")
            c.execute("PRAGMA user_version=1")
    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.path,timeout=10)) as connection:
            with connection:
                yield connection
    def save(self,s):
        with self.db() as c:
            c.execute("INSERT INTO snapshots(repo,observed,payload) VALUES(?,?,?)",(s["repo"],s["observed_at"],json.dumps(s)))
    def proof(self,repo,p):
        with self.db() as c:c.execute("INSERT OR REPLACE INTO proofs VALUES(?,?)",(repo,json.dumps(p)))
    def latest(self,repo):
        with self.db() as c:r=c.execute("SELECT payload FROM snapshots WHERE repo=? ORDER BY id DESC LIMIT 1",(repo,)).fetchone()
        return json.loads(r[0]) if r else None
    def report(self,repo):
        with self.db() as c:
            # Keep current snapshot, history and proof on one consistent read transaction.
            c.execute("BEGIN")
            rows=c.execute("SELECT observed,payload FROM snapshots WHERE repo=? ORDER BY id DESC LIMIT 30",(repo,)).fetchall()
            if not rows:return None
            p=c.execute("SELECT payload FROM proofs WHERE repo=?",(repo,)).fetchone()
        observations=[json.loads(v) for _,v in rows]
        s=observations[0]
        result=view(s,json.loads(p[0]) if p else None)
        def complete(x):
            return bool(x.get("release")) and not any(c["name"]=="Collection" for c in x["criteria"])
        previous=next((x for x in observations[1:] if complete(x)),None)
        if not complete(s) and previous:
            result["last_release_observation"]={"observed_at":previous["observed_at"],"release":previous["release"],"assets":previous.get("assets",[])}
        result["history"]=[{"observed_at":x["observed_at"],"release":(x.get("release") or {}).get("tag"),"assets":x.get("assets",[]),"collection_complete":not any(c["name"]=="Collection" for c in x["criteria"])} for x in observations]
        result["changes"]=changes(observations)
        return result

def changes(newest_first):
    """Report only actual differences; a first observation is not an event."""
    events=[]
    # Compare consecutive complete observations even across temporary collection gaps.
    # The timestamp is when a change was observed, not when it occurred.
    complete=[s for s in newest_first if not any(c["name"]=="Collection" for c in s["criteria"])]
    for old,new in zip(complete[1:],complete[:-1]):
        a,b=old.get("release"),new.get("release")
        if (a or {}).get("id")!=(b or {}).get("id") or (a or {}).get("sha")!=(b or {}).get("sha"):
            events.append({"observed_at":new["observed_at"],"previous_observed_at":old["observed_at"],"kind":"release_changed","from":(a or {}).get("tag"),"to":(b or {}).get("tag")})
            continue
        prior={x["id"]:x for x in old.get("assets",[]) if x.get("id")}
        for asset in new.get("assets",[]):
            previous=prior.get(asset.get("id"))
            if not previous or not asset.get("digest") or previous.get("digest")!=asset.get("digest"):continue
            n,p=asset.get("download_count"),previous.get("download_count")
            if type(n) is int and type(p) is int and n!=p:
                events.append({"observed_at":new["observed_at"],"previous_observed_at":old["observed_at"],"kind":"download_delta" if n>p else "counter_decrease","asset":asset["name"],"delta":n-p})
    return events
