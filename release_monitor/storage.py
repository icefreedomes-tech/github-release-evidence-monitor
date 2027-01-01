"""Local SQLite storage of normalized observations, not raw API responses."""
import json
import sqlite3
from contextlib import contextmanager, closing
from datetime import datetime, timezone
from pathlib import Path
from .domain import view, asset_key

# The collector writes canonical UTC timestamps. Row IDs only break equal-time ties.
RECENT = "SELECT payload FROM snapshots WHERE lower(repo)=lower(?) ORDER BY observed DESC, id DESC"
WINDOW = 30


def canonical_observed(value):
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is not None:
            return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (TypeError, ValueError):
        pass
    return str(value)


def collected(snapshot):
    return not any(c["name"] == "Collection" for c in snapshot["criteria"])


def history_entry(snapshot):
    release = snapshot.get("release") or {}
    return dict(observed_at=snapshot["observed_at"], release=release.get("tag"),
                release_id=release.get("id"), sha=release.get("sha"),
                assets=snapshot.get("assets", []), collection_complete=collected(snapshot))


def read_window(cursor):
    rows = [json.loads(payload) for (payload,) in cursor.fetchmany(WINDOW)]
    # One older complete observation anchors the oldest visible change.
    baseline = None
    for (payload,) in cursor:
        candidate = json.loads(payload)
        if collected(candidate):
            baseline = candidate
            break
    return rows, baseline

class Store:
    def __init__(self,path):
        self.path=Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.db() as c:
            version=c.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0,1,2):raise ValueError("Unsupported database schema")
            c.execute("PRAGMA journal_mode=WAL")
            if version == 2:
                return
            c.execute("CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, repo TEXT NOT NULL, observed TEXT NOT NULL, payload TEXT NOT NULL)")
            c.execute("CREATE TABLE IF NOT EXISTS proofs (repo TEXT PRIMARY KEY,payload TEXT NOT NULL)")
            c.executescript(Path(__file__).with_name("upgrade.sql").read_text(encoding="utf-8"))
    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.path,timeout=10)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            with connection:
                yield connection

    def state(self, name):
        with self.db() as c:
            row = c.execute("SELECT value FROM monitor_state WHERE name=?", (name,)).fetchone()
            return row[0] if row else 0

    def pause_until(self, deadline):
        with self.db() as c:
            c.execute("""INSERT INTO monitor_state VALUES ('pause', ?)
                         ON CONFLICT(name) DO UPDATE SET value=max(value,excluded.value)""",
                      (deadline,))

    def save(self,s):
        with self.db() as c:
            c.execute("INSERT INTO snapshots(repo,observed,payload) VALUES(?,?,?)",(s["repo"],canonical_observed(s["observed_at"]),json.dumps(s)))
    def proof(self,repo,p):
        with self.db() as c:
            c.execute("DELETE FROM proofs WHERE lower(repo)=lower(?)",(repo,))
            c.execute("INSERT INTO proofs VALUES(?,?)",(repo,json.dumps(p)))
    def latest(self,repo):
        with self.db() as c:r=c.execute(RECENT+" LIMIT 1",(repo,)).fetchone()
        return json.loads(r[0]) if r else None
    def report(self,repo):
        with self.db() as c:
            # Keep current snapshot, history and proof on one consistent read transaction.
            c.execute("BEGIN")
            observations, baseline = read_window(c.execute(RECENT, (repo,)))
            if not observations:return None
            p=c.execute("SELECT payload FROM proofs WHERE lower(repo)=lower(?)",(repo,)).fetchone()
        s=observations[0]
        result=view(s,json.loads(p[0]) if p else None)
        timeline = observations + ([baseline] if baseline else [])
        previous=next((x for x in timeline[1:] if collected(x) and x.get("release")),None)
        if (not collected(s) or not s.get("release")) and previous:
            result["last_release_observation"]={"observed_at":previous["observed_at"],"release":previous["release"],"assets":previous.get("assets",[])}
        result["history"] = [history_entry(x) for x in observations]
        result["changes"]=changes(timeline)
        return result

def changes(newest_first):
    """Report only actual differences; a first observation is not an event."""
    events=[]
    # Compare consecutive complete observations even across temporary collection gaps.
    # The timestamp is when a change was observed, not when it occurred.
    complete=[s for s in newest_first if collected(s)]
    for old,new in zip(complete[1:],complete[:-1]):
        event={"observed_at":new["observed_at"],"previous_observed_at":old["observed_at"]}
        if old.get("repo_id")!=new.get("repo_id"):
            if old.get("repo_id") is not None and new.get("repo_id") is not None:
                events.append({**event,"kind":"repository_changed","from":old["repo_id"],"to":new["repo_id"]})
            continue
        a,b=old.get("release") or {},new.get("release") or {}
        if tuple(a.get(k) for k in ("id","tag","sha"))!=tuple(b.get(k) for k in ("id","tag","sha")):
            events.append({**event,"kind":"release_changed","from":a.get("tag"),"to":b.get("tag"),
                           "from_id":a.get("id"),"to_id":b.get("id"),
                           "from_sha":a.get("sha"),"to_sha":b.get("sha")})
            continue
        before={x["id"]:x for x in old.get("assets",[]) if x.get("id")}
        after={x["id"]:x for x in new.get("assets",[]) if x.get("id")}
        for aid in sorted(before.keys()-after.keys()):
            events.append({**event,"kind":"asset_removed","asset":before[aid].get("name"),"asset_id":aid})
        for aid in sorted(after.keys()-before.keys()):
            events.append({**event,"kind":"asset_added","asset":after[aid].get("name"),"asset_id":aid})
        for aid in sorted(before.keys() & after.keys()):
            previous,asset=before[aid],after[aid]
            old_key,new_key=asset_key(previous),asset_key(asset)
            if old_key is None or new_key is None:continue
            if old_key!=new_key:
                events.append({**event,"kind":"asset_changed","asset":asset["name"],"asset_id":aid,"from":old_key,"to":new_key})
                continue
            n,p=asset.get("download_count"),previous.get("download_count")
            if type(n) is int and type(p) is int and n>=0 and p>=0 and n!=p:
                events.append({**event,"kind":"download_delta" if n>p else "counter_decrease","asset":asset["name"],"delta":n-p})
    return events
