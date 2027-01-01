"""Cross-entry regressions for the packaged local monitor."""
import copy
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest.mock import patch
import urllib.request
import urllib.error

from release_monitor import __main__ as ui
from release_monitor.domain import identity, now
from release_monitor.storage import Store
from test_evidence import POL
from test_premerge_audit import FixtureAPI, known_snapshot


class Acceptance(unittest.TestCase):
    def test_version_one_upgrade_preserves_evidence(self):
        source = Path(ui.__file__).parent
        with self.db.db() as c:
            c.executescript((source / "downgrade.sql").read_text(encoding="utf-8"))
            self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], 1)
            c.execute("DROP TABLE monitor_state")
            c.execute("DROP INDEX ix_snapshots_repo_observed")
            original = c.execute("SELECT payload FROM proofs").fetchall()
        upgraded = Store(self.db.path)
        with upgraded.db() as c:
            self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], 2)
            self.assertEqual(c.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(c.execute("SELECT payload FROM proofs").fetchall(), original)
        self.assertEqual(upgraded.latest(self.repo), self.snapshot)
        self.assertEqual(upgraded.state("pause"), 0)

    def test_gate_still_needed_with_current_version(self):
        from release_monitor.domain import view
        s = dict(self.snapshot, criteria=self.snapshot["criteria"][:-1])
        proof = dict(identity=identity(s), binding_version=2, verified_at=now(), verifier="fixture")
        self.assertEqual(view(s, proof)["state"], "STALE")

    def test_overlapping_clients_reserve_only_available_calls(self):
        from release_monitor.budget import LIMITS, reserve, BudgetLimit
        def claim(_):
            try:
                reserve(self.db, "rest")
                return 1
            except BudgetLimit:
                return 0
        with patch.dict(LIMITS, rest_per_hour=4), patch("time.time", return_value=3600):
            with ThreadPoolExecutor(max_workers=4) as pool:
                self.assertEqual(sum(pool.map(claim, range(10))), 4)
        self.assertEqual(self.db.state("rest"), 4)

    def test_pending_run_is_unknown(self):
        from test_evidence import RUN, W, SHA
        from release_monitor.domain import evaluate_run
        run = dict(RUN, status="queued", conclusion=None)
        self.assertEqual(evaluate_run(W, SHA, "v1", [run], None)["state"], "UNKNOWN")

    def test_recheck_does_not_combine_successful_attempts(self):
        from release_monitor.github import observe
        class Rerun(FixtureAPI):
            def get(self, path):
                body, link = super().get(path)
                if "workflow_runs" in body and self.run_reads == 2:
                    body["workflow_runs"] = [dict(body["workflow_runs"][0], run_attempt=3)]
                return body, link
        s = observe(Rerun(), POL)
        self.assertEqual(s["criteria"][1]["state"], "UNKNOWN")

    def test_publication_time_changed(self):
        from release_monitor.github import observe
        class Changed(FixtureAPI):
            def get(self, path):
                body, link = super().get(path)
                if path.endswith("/releases/latest") and self.latest_reads == 2:
                    body = dict(body, published_at="2027-01-01T10:01:00Z")
                return body, link
        self.assertIsNone(observe(Changed(), POL)["release"])

    def test_changed_page_total(self):
        from release_monitor.github import GitHub, ApiError
        client = GitHub()
        pages = [({"total_count":3, "jobs":[{"id":1}]}, '<https://api.github.com/x?page=2>; rel="next"'),
                 ({"total_count":2, "jobs":[{"id":2}]}, "")]
        with patch.object(client, "get", side_effect=pages):
            with self.assertRaises(ApiError):
                client.pages("/x", "jobs")

    def test_verifier_rejects_changed_bytes_and_wrong_predicate(self):
        from test_proof_binding import verified_response
        from release_monitor.verify import verify
        from hashlib import sha256
        from unittest.mock import Mock
        file = self.root / "artifact"
        self.snapshot["selected_asset"]["digest"] = "sha256:" + sha256(b"data").hexdigest()
        for mode in ("predicate", "bytes"):
            file.write_bytes(b"data")
            def runner(args, **kwargs):
                reply = verified_response(self.snapshot)
                if mode == "predicate":
                    reply[0]["verificationResult"]["statement"]["predicateType"] = "other"
                else:
                    file.write_bytes(b"edit")
                return Mock(returncode=0, stdout=json.dumps(reply))
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                verify(self.snapshot, POL, file, runner)

    def test_no_turn_lost_during_hourly_pause(self):
        from release_monitor.budget import LIMITS
        from release_monitor.github import GitHub
        ps = [POL, dict(POL, repo="example/next")]
        urls = []
        with patch.dict(LIMITS, rest_per_hour=1):
            for tick in (3600, 5400, 7200):
                client = GitHub()
                with patch("time.time", return_value=tick), patch.object(
                        client.opener, "open", side_effect=TimeoutError()) as send:
                    ui.refresh(ps, Store(self.db.path), client)
                    urls.extend(call.args[0].full_url for call in send.call_args_list)
        self.assertEqual(len(urls), 2)
        self.assertEqual(len(set(urls)), 2)

    def test_upgrade_requires_stricter_collector_before_pass(self):
        prior = dict(self.snapshot, observed_at=now())
        prior.pop("collection_version", None)
        self.db.save(prior)
        report = self.db.report(self.repo)
        self.assertEqual(report["state"], "STALE")
        ui.refresh([POL], self.db, FixtureAPI())
        self.assertEqual(self.db.report(self.repo)["state"], "PASS")

    def test_boolean_job_ids_cannot_match_first_attempt(self):
        from test_evidence import RUN, W, SHA, job
        from release_monitor.domain import evaluate_run
        run = dict(RUN, id=1, run_attempt=1)
        for field in ("run_id", "run_attempt"):
            jobs = [dict(job(n), run_id=1, run_attempt=1) for n in W["jobs"]]
            jobs[0][field] = True
            self.assertEqual(evaluate_run(W, SHA, "v1", [run], lambda *_: jobs)["state"], "UNKNOWN")

    def test_package_includes_runtime_and_regressions(self):
        from scripts.package_release import ROOT, FILES
        for folder in ("release_monitor", "tests"):
            for path in (ROOT / folder).iterdir():
                if path.suffix in (".py", ".sql", ".cjs", ".json"):
                    self.assertIn(path.relative_to(ROOT).as_posix(), FILES)

    def test_failed_build_is_atomic(self):
        from scripts.package_release import ROOT, build
        from shutil import copytree
        from zipfile import ZipFile
        source = self.root / "source"
        for folder in ("release_monitor", "tests", "web", "scripts"):
            copytree(ROOT / folder, source / folder)
        for name in ("README.md", "LICENSE", "start-monitor.ps1", "watchlist.json"):
            (source / name).write_bytes((ROOT / name).read_bytes())
        output = self.root / "release.zip"
        missing = source / "web/index.html"
        missing.unlink()
        with self.assertRaises(ValueError):
            build(source, output)
        self.assertFalse(output.exists())
        output.write_bytes(b"last good build")
        with self.assertRaises(ValueError):
            build(source, output)
        self.assertEqual(output.read_bytes(), b"last good build")
        missing.write_bytes((ROOT / "web/index.html").read_bytes())
        build(source, output)
        with ZipFile(output) as z:
            self.assertIsNone(z.testzip())

    def test_limits_reject_invalid_settings(self):
        from release_monitor.budget import LIMITS, validate_limits
        for key in LIMITS:
            for value in [False, 0, -1, "10", 2.5]:
                with self.assertRaises(ValueError):
                    validate_limits(dict(LIMITS, **{key:value}))
        for key, value in [("warning_percent", 101), ("requests_per_refresh", 41)]:
            with self.assertRaises(ValueError):
                validate_limits(dict(LIMITS, **{key:value}))

    def test_rotation_across_clients(self):
        from release_monitor.github import GitHub
        ps = [dict(POL, repo="example/repo"+str(i)) for i in range(3)]
        requests = []
        for _ in ps:
            client = GitHub(budget=1)
            with patch.object(client.opener, "open", side_effect=TimeoutError()) as send:
                ui.refresh(ps, Store(self.db.path), client)
                send.assert_called_once()
                requests.append(send.call_args.args[0].full_url)
        self.assertEqual(len(set(requests)), len(ps))

    @patch("time.time", return_value=3600)
    def test_verification_invocation_cap(self, _clock):
        from release_monitor.budget import LIMITS, BudgetLimit
        from release_monitor.verify import verify
        from unittest.mock import Mock
        from hashlib import sha256
        file = self.root / "artifact"
        file.write_bytes(b"data")
        self.snapshot["selected_asset"]["digest"] = "sha256:" + sha256(b"data").hexdigest()
        runner = Mock(return_value=Mock(returncode=1))
        with patch.dict(LIMITS, verify_per_hour=1):
            with self.assertRaises(ValueError):
                verify(self.snapshot, POL, file, runner, store=self.db)
            with self.assertRaises(BudgetLimit):
                verify(self.snapshot, POL, file, runner, store=Store(self.db.path))
        runner.assert_called_once()

    @patch("time.time", return_value=3600)
    def test_persistent_cap_refuses_before_send(self, _clock):
        from release_monitor.github import GitHub
        from release_monitor.budget import LIMITS
        with patch.dict(LIMITS, rest_per_hour=5), patch("sys.stderr") as stream:
            calls = []
            for _ in range(7):
                client = GitHub()
                with patch.object(client.opener, "open", side_effect=TimeoutError()) as send:
                    ui.refresh([POL], Store(self.db.path), client)
                    calls.append(send.call_count)
            self.assertEqual(calls, [1]*5+[0,0])
            self.assertEqual(sum("80%" in str(x) for x in stream.write.call_args_list), 1)
            self.assertIn("budget", self.db.latest(self.repo)["criteria"][0]["reason"].lower())

    def test_restart_respects_quota(self):
        from release_monitor.github import GitHub
        client = GitHub()
        error = urllib.error.HTTPError("https://example.invalid", 429, "quota", {"Retry-After":"120"}, None)
        with patch.object(client.opener, "open", side_effect=error):
            ui.refresh([POL], self.db, client)
        again = GitHub()
        with patch.object(again.opener, "open", side_effect=TimeoutError()) as send:
            ui.refresh([POL], Store(self.db.path), again)
            send.assert_not_called()
        self.assertEqual(self.db.latest(self.repo)["criteria"][0]["diagnostic"]["kind"], "rate_limited")

    def test_case_duplicate(self):
        path = self.root / "watch.json"
        path.write_text(json.dumps([POL, dict(POL, repo=self.repo.upper())]))
        with self.assertRaises(ValueError):
            ui.policies(path)

    def test_pending_job_and_step(self):
        from test_evidence import RUN, W, SHA, job
        from release_monitor.domain import evaluate_run
        w = dict(W, required_steps={"test": ["Check"]})
        for part in ["job", "step"]:
            j = job("test")
            j["steps"] = [dict(name="Check", status="completed", conclusion="success")]
            item = j if part=="job" else j["steps"][0]
            item.update(status="in_progress", conclusion=None)
            result = evaluate_run(w, SHA, "v1", [RUN], lambda *_: [j, job("build")])
            self.assertEqual(result["state"], "UNKNOWN")

    def test_asset_listing_failure_does_not_confirm_release(self):
        from release_monitor.github import ApiError, observe
        class MissingPage(FixtureAPI):
            def pages(self, path, key=None):
                raise ApiError(503, "offline")
        s = observe(MissingPage(), POL)
        self.assertIsNone(s["release"])
        self.assertEqual([x["state"] for x in s["criteria"]], ["UNKNOWN"])

    def test_missing_asset_is_not_rechecked(self):
        from release_monitor.github import observe
        class NoAsset(FixtureAPI):
            def get(self, path):
                if "/releases/1/assets" in path:
                    return [], ""
                return super().get(path)
        s = observe(NoAsset(), POL)
        consistency = next(c for c in s["criteria"] if c["name"] == "Collection consistency")
        self.assertEqual(consistency["state"], "UNKNOWN")
        self.assertNotIn("asset rechecked", consistency["reason"])

    def test_same_tag_change_identifies_commits(self):
        newer = dict(self.snapshot["release"], id=9, sha="c"*40)
        self.db.save(dict(self.snapshot, release=newer, observed_at=now()))
        report = self.db.report(self.repo)
        event = report["changes"][0]
        self.assertEqual((event["from_sha"], event["to_sha"]), (self.snapshot["release"]["sha"], newer["sha"]))
        self.assertEqual((event["from_id"], event["to_id"]), (1, 9))
        self.assertEqual(report["history"][1]["sha"], event["from_sha"])

    def test_history_baseline_outside_window(self):
        for _ in range(31):
            self.db.save(dict(self.snapshot, observed_at=now(), release=None, assets=[],
                              criteria=[{"name":"Collection", "state":"UNKNOWN"}]))
        historical = self.db.report(self.repo)
        self.db.save(dict(self.snapshot, observed_at=now(),
                          assets=[dict(self.snapshot["assets"][0], download_count=8)]))
        report = self.db.report(self.repo)
        self.assertEqual(len(report["history"]), 30)
        self.assertEqual([e.get("delta") for e in report["changes"]], [6])
        self.assertEqual(historical["last_release_observation"]["release"], self.snapshot["release"])

    def test_transport_interruption_is_local(self):
        from release_monitor.github import GitHub
        for error in [http.client.IncompleteRead(b"partial"), ConnectionResetError()]:
            client = GitHub()
            good = FixtureAPI()
            with patch.object(client.opener, "open", side_effect=[error, TimeoutError()]) as call:
                ui.refresh([POL, dict(POL, repo="example/next")], self.db, client)
            self.assertEqual(call.call_count, 2)
            first = self.db.report(self.repo)
            self.assertEqual(first["state"], "UNKNOWN")
            self.assertIn("last_release_observation", first)
            self.assertIsNotNone(self.db.latest("example/next"))
            ui.refresh([POL], self.db, good)
            self.assertEqual(self.db.report(self.repo)["state"], "PASS")

    def test_incomplete_matching_run_is_not_ignored(self):
        from test_evidence import RUN, W, SHA, job
        from release_monitor.domain import evaluate_run
        for field in ("path", "head_sha", "head_branch", "event", "run_attempt", "id"):
            other = dict(RUN, id=8, created_at="2026-12-31T12:00:00Z")
            other[field] = True if field in ("run_attempt", "id") else None
            with self.subTest(field=field):
                result = evaluate_run(W, SHA, "v1", [RUN, other], lambda *_: [job("test"), job("build")])
                self.assertEqual(result["state"], "UNKNOWN")

    def test_repository_conflict_in_either_read(self):
        from release_monitor.github import observe
        for target in [1, 2]:
            class Conflict(FixtureAPI):
                def get(self, path):
                    body, link = super().get(path)
                    if "workflow_runs" in body:
                        rid = 990 if self.run_reads == target else 100
                        body["workflow_runs"] = [dict(row, repository={"id": rid})
                                                  for row in body["workflow_runs"]]
                    return body, link
            s = observe(Conflict(), POL)
            self.assertEqual(next(c for c in s["criteria"] if c["name"] == "ci.yml")["state"], "UNKNOWN")

    def test_creation_time_order(self):
        from test_evidence import RUN, W, SHA, job
        from release_monitor.domain import evaluate_run
        older = dict(RUN, created_at="2026-12-29T11:00:00Z")
        newer = dict(RUN, id=6, conclusion="failure")
        for value, expected in [(None, "UNKNOWN"), ("unspecified", "UNKNOWN"),
                                ("2026-12-29T12:00:00", "UNKNOWN"),
                                ("2026-12-29T10:00:00-02:00", "FAIL")]:
            row = dict(newer, created_at=value)
            if value is None:
                del row["created_at"]
            for pair in ([row, older], [older, row]):
                with self.subTest(value=value, first=pair[0]["id"]):
                    result = evaluate_run(W, SHA, "v1", pair, lambda *_: [job("test"), job("build")])
                    self.assertEqual(result["state"], expected)

    def test_out_of_order_write(self):
        later = copy.deepcopy(self.snapshot)
        later["observed_at"] = now()
        later["criteria"].append(dict(name="Gate", state="FAIL", reason="Newer failure"))
        self.db.save(later)
        Store(self.db.path).save(self.snapshot)
        self.assertEqual(self.db.latest(self.repo), later)
        report = self.db.report(self.repo)
        self.assertEqual(report["state"], "FAIL")
        self.assertEqual(report["history"][0]["observed_at"], later["observed_at"])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = Store(self.root / "db")
        self.repo = POL["repo"]
        self.snapshot = known_snapshot()
        self.db.save(self.snapshot)
        self.db.proof(self.repo, dict(identity=identity(self.snapshot), binding_version=2,
                                      verified_at=now(), verifier="fixture"))

    @contextmanager
    def dashboard(self, api):
        with patch.object(ui, "GitHub", return_value=api), patch.object(ui, "time") as clock:
            clock.monotonic.return_value = 0
            with ui.make_server([POL], self.db, 0) as srv:
                thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": .02})
                thread.start()
                try:
                    yield f"http://127.0.0.1:{srv.server_port}", srv.RequestHandlerClass, clock
                finally:
                    srv.shutdown()
                    thread.join(3)

    def assert_rejected(self, url, status):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.fetch(url, "refresh")
        with caught.exception as response:
            self.assertEqual(response.code, status)
            self.assertTrue(json.load(response)["error"])

    def test_refresh_response_delivery_does_not_hold_collection_lock(self):
        for held_status in (200, 429):
            with self.subTest(held_status=held_status):
                self.check_delayed_reply(held_status)

    def check_delayed_reply(self, held_status):
        api = FixtureAPI()
        written, resume, done = threading.Event(), threading.Event(), threading.Event()
        with self.dashboard(api) as (url, handler, clock):
            send = handler.send_bytes

            def delayed(request, data, kind, code=200, download=False):
                send(request, data, kind, code, download)
                # The full response is readable before the handler returns.
                if code == held_status and not written.is_set():
                    written.set()
                    resume.wait(10)
                    done.set()

            with patch.object(handler, "send_bytes", delayed):
                try:
                    first = self.fetch(url, "refresh")
                    self.assertGreater(first["requests"], 0)
                    if held_status == 429:
                        self.assert_rejected(url, 429)
                    self.assertTrue(written.wait(3))
                    clock.monotonic.return_value = 59.999
                    self.assert_rejected(url, 429)
                    self.assertEqual(len(api.paths), first["requests"])
                    clock.monotonic.return_value = 60
                    self.assertEqual(self.fetch(url, "refresh")["requests"], first["requests"])
                    self.assertEqual(len(api.paths), 2 * first["requests"])
                    self.assertFalse(done.is_set())
                finally:
                    resume.set()
                    done.wait(3)

    def test_refresh_conflict_only_while_collecting(self):
        api = FixtureAPI()
        entered, resume = threading.Event(), threading.Event()
        get = api.get

        def blocked(path):
            entered.set()
            resume.wait(10)
            return get(path)

        with self.dashboard(api) as (url, _, clock), patch.object(api, "get", side_effect=blocked) as read:
            with ThreadPoolExecutor(max_workers=1) as pool:
                first = pool.submit(self.fetch, url, "refresh")
                try:
                    self.assertTrue(entered.wait(3))
                    for elapsed in (0, 60):
                        clock.monotonic.return_value = elapsed
                        self.assert_rejected(url, 409)
                    read.assert_called_once()
                finally:
                    resume.set()
                self.assertEqual(first.result(timeout=3)["requests"], read.call_count)
            self.assertEqual(len(self.db.report(self.repo)["history"]), 2)

    def test_running_policy(self):
        path = self.root / "watch.json"
        path.write_text(json.dumps([POL]))
        changed = copy.deepcopy(POL)
        changed["workflows"][0]["jobs"].append("new job")
        with patch.object(ui, "GitHub", return_value=FixtureAPI()):
            with ui.make_server(lambda: ui.policies(path), self.db, 0) as srv:
                th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": .02})
                th.start()
                url = f"http://127.0.0.1:{srv.server_port}"
                try:
                    self.assertEqual(self.fetch(url, "report")[0]["state"], "PASS")
                    path.write_text(json.dumps([changed]))
                    self.assertEqual(self.fetch(url, "export")[0]["state"], "STALE")
                    self.assertEqual(self.fetch(url, "refresh")["report"][0]["state"], "UNKNOWN")
                    self.assertEqual(self.fetch(url, "export"), ui.reports([changed], self.db))
                    path.write_text("{")
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        self.fetch(url, "report")
                    with error.exception as err_resp:
                        self.assertEqual(err_resp.code, 503)
                    path.write_text(json.dumps([changed]))
                    self.assertEqual(self.fetch(url, "report")[0]["state"], "UNKNOWN")
                finally:
                    srv.shutdown()
                    th.join(3)

    def fetch(self, url, action):
        req = urllib.request.Request(url + "/api/" + action)
        if action == "refresh":
            req.data = b""
            req.add_header("Origin", url)
            req.add_header("X-Release-Monitor", "refresh")
        with urllib.request.urlopen(req, timeout=3) as response:
            return json.load(response)
