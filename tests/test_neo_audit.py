"""Regression tests for Neo independent final audit findings (v0.2.0)."""
import copy
import hashlib
import http.server
import io
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from email.utils import formatdate
from pathlib import Path
from unittest.mock import Mock, patch

from release_monitor import __main__ as cli
from release_monitor import __version__, budget, domain, github, storage, verify as verifier
from test_evidence import POL, RUN, SHA, W, job, snapshot


def step(name, status="completed", conclusion="success"):
    return {"name": name, "status": status, "conclusion": conclusion}


def slsa_item(repo_id, sha256_hex):
    return {
        "verificationResult": {
            "signature": {"certificate": {"sourceRepositoryIdentifier": str(repo_id)}},
            "statement": {
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{"digest": {"sha256": sha256_hex}}],
            },
        }
    }


def sbom_item(repo_id, sha256_hex):
    return {
        "verificationResult": {
            "signature": {"certificate": {"sourceRepositoryIdentifier": str(repo_id)}},
            "statement": {
                "predicateType": "https://spdx.dev/Document",
                "subject": [{"digest": {"sha256": sha256_hex}}],
            },
        }
    }


class DomainAuditTests(unittest.TestCase):
    def test_job_order_does_not_mask_fail_with_unknown(self):
        # F1: missing or incomplete required job must not hide a later failed job.
        for jobs_list in (
            [job("build")],
            [{**job("test"), "status": "in_progress", "conclusion": None}, job("build")],
        ):
            failed = [{**j, "conclusion": "failure"} if j["name"] == "build" else j for j in jobs_list]
            for order in (["test", "build"], ["build", "test"]):
                w = {**W, "jobs": order}
                with self.subTest(order=order, count=len(failed)):
                    res = domain.evaluate_run(w, SHA, "v1", [RUN], lambda *_: failed)
                    self.assertEqual(res["state"], "FAIL")

    def test_step_order_does_not_mask_fail_with_unknown(self):
        # F1: missing or incomplete required step must not hide a later failed step.
        base_build = job("build")
        for steps_list in (
            [step("two", "completed", "failure")],
            [step("one", "in_progress", None), step("two", "completed", "failure")],
        ):
            t_job = {**job("test"), "steps": steps_list}
            for order in (["one", "two"], ["two", "one"]):
                w = {**W, "required_steps": {"test": order}}
                with self.subTest(order=order, count=len(steps_list)):
                    res = domain.evaluate_run(w, SHA, "v1", [RUN], lambda *_: [t_job, base_build])
                    self.assertEqual(res["state"], "FAIL")

    def test_malformed_steps_returns_unknown_without_crashing(self):
        # F12: direct evaluate_run must tolerate non-list steps or non-dict elements.
        w = {**W, "required_steps": {"test": ["Audit"]}}
        for bad in (None, "abc", [None]):
            with self.subTest(bad=bad):
                res = domain.evaluate_run(w, SHA, "v1", [RUN], lambda *_: [{**job("test"), "steps": bad}, job("build")])
                self.assertEqual(res["state"], "UNKNOWN")

    def test_validate_policy_strict_types_and_guards(self):
        # F9 plus surviving mutants for duplicate jobs and asset without signer.
        cases = []
        for field in ("ref", "event"):
            p = copy.deepcopy(POL)
            p["workflows"][0][field] = 123
            cases.append((field + "_int", p))
        p_asset = copy.deepcopy(POL)
        p_asset["asset"] = 123
        cases.append(("asset_int", p_asset))
        p_jobs_str = copy.deepcopy(POL)
        p_jobs_str["workflows"][0]["jobs"] = "build"
        cases.append(("jobs_string", p_jobs_str))
        p_jobs_dup = copy.deepcopy(POL)
        p_jobs_dup["workflows"][0]["jobs"] = ["test", "test"]
        cases.append(("jobs_duplicate", p_jobs_dup))
        p_jobs_empty = copy.deepcopy(POL)
        p_jobs_empty["workflows"][0]["jobs"] = [""]
        cases.append(("jobs_empty_elem", p_jobs_empty))
        p_jobs_int = copy.deepcopy(POL)
        p_jobs_int["workflows"][0]["jobs"] = [123]
        cases.append(("jobs_int_elem", p_jobs_int))
        p_steps_type = copy.deepcopy(POL)
        p_steps_type["workflows"][0]["required_steps"] = ["Audit"]
        cases.append(("required_steps_list", p_steps_type))
        p_signer = copy.deepcopy(POL)
        p_signer["signer"] = "missing.yml"
        cases.append(("asset_without_signer", p_signer))
        for label, bad_policy in cases:
            with self.subTest(label=label), self.assertRaises(ValueError):
                domain.validate_policy(bad_policy)

    def test_policies_rejects_non_list_root(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "watch.json"
            cfg.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                cli.policies(cfg)

    def test_aggregate_not_published_beats_fail(self):
        self.assertEqual(
            domain.aggregate([
                domain.criterion("ci.yml", "FAIL", "failed"),
                domain.criterion("Stable release", "NOT_PUBLISHED", "none"),
            ]),
            "NOT_PUBLISHED",
        )

    def test_matching_run_rejects_zero_attempt(self):
        zero = {**RUN, "run_attempt": 0}
        self.assertIsNone(domain.matching_run(W, SHA, "v1", [zero]))


class BudgetAuditTests(unittest.TestCase):
    def test_reserve_enforces_pause_and_clock_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            st = storage.Store(Path(d) / "db.sqlite3")
            st.pause_until(5000)
            with patch("time.time", return_value=4000):
                with self.assertRaises(budget.BudgetLimit):
                    budget.reserve(st, "rest")
            with st.db() as c:
                c.execute("DELETE FROM monitor_state WHERE name='pause'")
                c.execute("INSERT OR REPLACE INTO monitor_state VALUES ('rest_hour', 10)")
            with patch("time.time", return_value=5 * 3600):
                with self.assertRaises(budget.BudgetLimit):
                    budget.reserve(st, "rest")


class GitHubAndTransportAuditTests(unittest.TestCase):
    def test_github_init_is_lazy(self):
        with patch("release_monitor.github.urllib.request.build_opener") as m_opener:
            client = github.GitHub()
            m_opener.assert_not_called()
            self.assertIsNotNone(client.opener)

    def test_user_agent_matches_package_version(self):
        client = github.GitHub()
        fake = Mock()
        fake.open.return_value.__enter__ = Mock(return_value=Mock(headers={}, read=Mock(return_value=b"{}")))
        fake.open.return_value.__exit__ = Mock(return_value=False)
        client.opener = fake
        client.get("/repos/example/project")
        req = fake.open.call_args.args[0]
        self.assertEqual(req.get_header("User-agent"), f"ReleaseEvidenceMonitor/{__version__}")

    def test_quota_pause_honors_valid_long_waits_and_flags_invalid_headers(self):
        # F2: legitimate waits above 1h must be honored in full, never truncated early.
        with tempfile.TemporaryDirectory() as d:
            st = storage.Store(Path(d) / "long.sqlite3")
            for label, hdrs in (
                ("numeric_retry_after", {"Retry-After": "7200"}),
                ("reset_epoch", {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "17200"}),
                ("http_date_2h", {"Retry-After": formatdate(17200, usegmt=True)}),
            ):
                with self.subTest(label=label):
                    with st.db() as c:
                        c.execute("DELETE FROM monitor_state")
                    client = github.GitHub()
                    client.begin_refresh(st)
                    err = urllib.error.HTTPError(
                        "https://api.github.com/repos/example/project", 429 if "reset" not in label else 403,
                        "limit", hdrs, io.BytesIO(b"{}"),
                    )
                    client.opener = Mock(open=Mock(side_effect=err))
                    with patch("release_monitor.github.time.time", return_value=10000):
                        with self.assertRaises(github.ApiError) as caught:
                            client.get("/repos/example/project")
                        self.assertEqual(caught.exception.details["kind"], "rate_limited")
                        self.assertEqual(st.state("pause"), 17200)
                        self.assertEqual(client.defer_until, 17200)
                    # Request after 1h (13601) must still be refused until 17200.
                    with patch("release_monitor.github.time.time", return_value=13601):
                        with self.assertRaises(github.ApiError) as still_paused:
                            client.get("/repos/example/project")
                        self.assertEqual(still_paused.exception.details["kind"], "rate_limited")
                        with self.assertRaises(ValueError):
                            st.recover_pause(now_ts=13601)

            # Implausible Retry-After (>24h) alongside valid X-RateLimit-Reset must halt
            # automatic requests instead of silently shortening and polling early.
            with st.db() as c:
                c.execute("DELETE FROM monitor_state")
            client_bad = github.GitHub()
            client_bad.begin_refresh(st)
            err_bad = urllib.error.HTTPError(
                "https://api.github.com/repos/example/project", 429, "limit",
                {"Retry-After": "999999999999", "X-RateLimit-Reset": "11800"},
                io.BytesIO(b"{}"),
            )
            client_bad.opener = Mock(open=Mock(side_effect=err_bad))
            with patch("release_monitor.github.time.time", return_value=10000):
                with self.assertRaises(github.ApiError) as bad_caught:
                    client_bad.get("/repos/example/project")
                self.assertEqual(bad_caught.exception.details["kind"], "invalid_quota_pause")
                self.assertEqual(st.state("pause_invalid"), 1)
                self.assertGreaterEqual(st.state("pause"), 11800)
            # Even past 1h (13700), automatic requests must stay halted until recovery.
            client_restart = github.GitHub()
            client_restart.begin_refresh(st)
            client_restart.opener = Mock()
            with patch("release_monitor.github.time.time", return_value=13700):
                with self.assertRaises(github.ApiError) as halted:
                    client_restart.get("/repos/example/project")
                self.assertEqual(halted.exception.details["kind"], "invalid_quota_pause")
                with self.assertRaises(budget.BudgetLimit):
                    budget.reserve(st, "rest")
                client_restart.opener.open.assert_not_called()
            # Recovery clears pause_invalid while preserving valid reset 11800.
            recovered = st.recover_pause(now_ts=10000)
            self.assertEqual(recovered, 11800)
            self.assertEqual(st.state("pause_invalid"), 0)
            with patch("release_monitor.github.time.time", return_value=11799):
                with self.assertRaises(budget.BudgetLimit):
                    budget.reserve(st, "rest")

            # Corrupted pause epoch without pause_invalid flag still halts and recovers with >=60s floor.
            with st.db() as c:
                c.execute("DELETE FROM monitor_state")
                c.execute("INSERT INTO monitor_state VALUES ('pause', 999999999999)")
            with patch("release_monitor.github.time.time", return_value=10000):
                with self.assertRaises(budget.BudgetLimit):
                    budget.reserve(st, "rest")
            safe_deadline = st.recover_pause(now_ts=10000)
            self.assertEqual(safe_deadline, 10060)
            with patch("release_monitor.github.time.time", return_value=10030):
                with self.assertRaises(budget.BudgetLimit):
                    budget.reserve(st, "rest")
            with patch("release_monitor.github.time.time", return_value=10061):
                budget.reserve(st, "rest")

    def test_long_lived_client_resumes_after_recover_pause_without_restart(self):
        # Single long-lived GitHub instance (as used by serve) must reload pause state
        # from SQLite on begin_refresh so recover-pause takes effect without restart.
        with tempfile.TemporaryDirectory() as d:
            st = storage.Store(Path(d) / "live.sqlite3")
            with st.db() as c:
                c.execute("INSERT INTO monitor_state VALUES ('pause', 999999999999)")
            client = github.GitHub()
            fake = Mock()
            fake.open.return_value.__enter__ = Mock(return_value=Mock(headers={}, read=Mock(return_value=b"{}")))
            fake.open.return_value.__exit__ = Mock(return_value=False)
            client.opener = fake
            with patch("release_monitor.github.time.time", return_value=10000):
                client.begin_refresh(st)
                with self.assertRaises(github.ApiError) as halted:
                    client.get("/repos/example/project")
                self.assertEqual(halted.exception.details["kind"], "invalid_quota_pause")
                fake.open.assert_not_called()

            # Operator runs recover-pause in a separate Store handle.
            other_process_store = storage.Store(st.path)
            self.assertEqual(other_process_store.recover_pause(now_ts=10000), 10060)

            # Before the 60s safety floor, the same client must still refuse requests.
            with patch("release_monitor.github.time.time", return_value=10030):
                client.begin_refresh(st)
                with self.assertRaises(github.ApiError) as cooling:
                    client.get("/repos/example/project")
                self.assertEqual(cooling.exception.details["kind"], "rate_limited")
                self.assertEqual(cooling.exception.details["retry_at"], 10060)
                fake.open.assert_not_called()

            # After the 60s cooldown, the same client resumes without process restart.
            with patch("release_monitor.github.time.time", return_value=10061):
                client.begin_refresh(st)
                self.assertEqual(client.get("/repos/example/project")[0], {})
                fake.open.assert_called_once()

            # A valid active pause written externally is still honored by the same client.
            other_process_store.pause_until(13600)
            with patch("release_monitor.github.time.time", return_value=10070):
                client.begin_refresh(st)
                with self.assertRaises(github.ApiError) as valid_pause:
                    client.get("/repos/example/project")
                self.assertEqual(valid_pause.exception.details["kind"], "rate_limited")
                self.assertEqual(valid_pause.exception.details["retry_at"], 13600)
                fake.open.assert_called_once()

    def test_cli_recover_pause_refuses_valid_pause_and_recovers_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            cfg = tmp / "watch.json"
            cfg.write_text(json.dumps([POL]), encoding="utf-8")
            db = tmp / "db.sqlite3"
            st = storage.Store(db)
            now_s = int(time.time())
            st.pause_until(now_s + 3600)
            blocked = subprocess.run(
                [sys.executable, "-B", "-m", "release_monitor", "--config", str(cfg), "--db", str(db), "recover-pause"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(blocked.returncode, 0)
            self.assertEqual(st.state("pause"), now_s + 3600)

            with st.db() as c:
                c.execute("INSERT OR REPLACE INTO monitor_state VALUES ('pause', 999999999999)")
            ok = subprocess.run(
                [sys.executable, "-B", "-m", "release_monitor", "--config", str(cfg), "--db", str(db), "recover-pause"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(ok.returncode, 0)
            self.assertLessEqual(st.state("pause"), int(time.time()) + 65)
            self.assertGreaterEqual(st.state("pause"), int(time.time()) + 55)

    def test_pages_rejects_zero_id(self):
        # F10: id == 0 must be rejected consistently across pages() and asset_key().
        api = github.GitHub()
        api.get = Mock(return_value=([{"id": 0}], ""))
        with self.assertRaises(github.ApiError):
            api.pages("/x")

    def test_resolve_tag_rejects_cycle(self):
        api = Mock()
        api.one.side_effect = [
            {"object": {"type": "tag", "sha": "c" * 40}},
            {"object": {"type": "tag", "sha": "c" * 40}},
        ]
        with self.assertRaises(github.ApiError):
            github.resolve_tag(api, "/repos/example/project", "v1")

    def test_loopback_refuses_redirect_and_oversize_body(self):
        mode = {"name": "redirect", "hits": 0}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                mode["hits"] += 1
                if mode["name"] == "redirect":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/target")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b'{"x":"' + b"a" * 4_000_050 + b'"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as srv:
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                with patch.object(github, "BASE", f"http://127.0.0.1:{srv.server_port}"):
                    client = github.GitHub()
                    with self.assertRaises(github.ApiError) as caught:
                        client.get("/start")
                    self.assertEqual(caught.exception.status, 302)
                    self.assertEqual(mode["hits"], 1)

                    mode["name"] = "oversize"
                    with self.assertRaises(github.ApiError) as caught_big:
                        client.get("/big")
                    self.assertIn("exceeds bound", str(caught_big.exception))
            finally:
                srv.shutdown()
                th.join(3)


class StorageAuditTests(unittest.TestCase):
    def test_preexisting_mixed_format_rows_sort_by_utc_instant_and_stay_intact(self):
        # F7: rows inserted directly without Store.save() must sort by true UTC instant
        # without rewriting stored payloads or losing history across >30 rows.
        with tempfile.TemporaryDirectory() as d:
            st = storage.Store(Path(d) / "legacy.sqlite3")
            raw_rows = [
                (1, "2027-01-01T21:00:00Z", "v1.0.1"),                 # 21:00:00.000000 UTC
                (2, "2027-01-01T21:00:00.500000+00:00", "v1.0.2"),     # 21:00:00.500000 UTC
                (3, "2027-01-01T21:30:00+02:00", "v1.0.0"),            # 19:30:00.000000 UTC (oldest)
                (4, "2027-01-01T16:00:01-05:00", "v1.0.3"),            # 21:00:01.000000 UTC (tie, lower id)
                (5, "2027-01-01T21:00:01Z", "v1.0.4"),                 # 21:00:01.000000 UTC (tie, higher id -> newest)
            ]
            with st.db() as c:
                for rid, obs, tag in raw_rows:
                    snap = copy.deepcopy(snapshot())
                    snap["observed_at"] = obs
                    snap["release"]["id"] = rid
                    snap["release"]["tag"] = tag
                    c.execute(
                        "INSERT INTO snapshots(id, repo, observed, payload) VALUES (?,?,?,?)",
                        (rid, POL["repo"], obs, json.dumps(snap)),
                    )
                before_rows = c.execute("SELECT id, repo, observed, payload FROM snapshots ORDER BY id").fetchall()
            self.assertEqual(st.latest(POL["repo"])["release"]["tag"], "v1.0.4")
            rep = st.report(POL["repo"])
            self.assertEqual(
                [h["release"] for h in rep["history"]],
                ["v1.0.4", "v1.0.3", "v1.0.2", "v1.0.1", "v1.0.0"],
            )
            self.assertEqual(
                [(e["from"], e["to"]) for e in rep["changes"]],
                [("v1.0.3", "v1.0.4"), ("v1.0.2", "v1.0.3"), ("v1.0.1", "v1.0.2"), ("v1.0.0", "v1.0.1")],
            )
            with st.db() as c:
                after_rows = c.execute("SELECT id, repo, observed, payload FROM snapshots ORDER BY id").fetchall()
            self.assertEqual(before_rows, after_rows)

            # Verify >30 mixed-format rows still locate the true baseline outside the 30-row window.
            st31 = storage.Store(Path(d) / "legacy31.sqlite3")
            with st31.db() as c:
                base = copy.deepcopy(snapshot())
                base["observed_at"] = "2027-01-01T10:00:00+00:00"
                base["assets"] = [{"id": 5, "name": "file.tar", "size": 4, "digest": "sha256:" + "f" * 64, "download_count": 2}]
                c.execute("INSERT INTO snapshots(id, repo, observed, payload) VALUES (?,?,?,?)",
                          (1, POL["repo"], base["observed_at"], json.dumps(base)))
                for i in range(30):
                    ts = f"2027-01-01T11:{i:02d}:00Z"
                    gap = {**snapshot(), "observed_at": ts, "release": None, "assets": [],
                           "criteria": [{"name": "Collection", "state": "UNKNOWN", "reason": "gap"}]}
                    c.execute("INSERT INTO snapshots(id, repo, observed, payload) VALUES (?,?,?,?)",
                              (2 + i, POL["repo"], ts, json.dumps(gap)))
                newest = copy.deepcopy(base)
                newest["observed_at"] = "2027-01-01T12:00:00.250000+00:00"
                newest["assets"][0]["download_count"] = 9
                c.execute("INSERT INTO snapshots(id, repo, observed, payload) VALUES (?,?,?,?)",
                          (32, POL["repo"], newest["observed_at"], json.dumps(newest)))
            rep31 = st31.report(POL["repo"])
            self.assertEqual(len(rep31["history"]), 30)
            self.assertEqual([e.get("delta") for e in rep31["changes"]], [7])

    def test_case_insensitive_repo_lookup_and_proof_replacement(self):
        # F8: mixed casing must find stored snapshot/proof without duplicating proof rows.
        with tempfile.TemporaryDirectory() as d:
            st = storage.Store(Path(d) / "case.sqlite3")
            upper_pol = copy.deepcopy(POL)
            upper_pol["repo"] = "Example/Project"
            s = snapshot()
            s["repo"] = "Example/Project"
            s["policy_hash"] = domain.policy_hash(upper_pol)
            st.save(s)
            proof = {
                "identity": domain.identity(s),
                "verified_at": domain.now(),
                "verifier": "gh test",
                "binding_version": 2,
            }
            st.proof("Example/Project", proof)
            self.assertEqual(st.report("example/project")["state"], "PASS")
            st.proof("example/project", proof)
            with st.db() as c:
                count = c.execute("SELECT count(*) FROM proofs").fetchone()[0]
            self.assertEqual(count, 1)


class VerifyAuditTests(unittest.TestCase):
    def sample(self, tmp):
        f = Path(tmp) / "artifact"
        f.write_bytes(b"data")
        digest = hashlib.sha256(b"data").hexdigest()
        s = snapshot()
        s["policy_hash"] = domain.policy_hash(POL)
        s["selected_asset"]["digest"] = "sha256:" + digest
        return f, s, digest

    def test_multi_attestation_bundle_and_gh_flags(self):
        # F4 and F11: accept valid SLSA v1 + SBOM bundle and pass strict gh flags.
        with tempfile.TemporaryDirectory() as d:
            f, s, digest = self.sample(d)
            bundle = [slsa_item("100", digest), sbom_item("100", digest)]
            runner = Mock(side_effect=[
                Mock(returncode=0, stdout=json.dumps(bundle)),
                Mock(returncode=0, stdout="gh version 2.97.0\n"),
            ])
            proof = verifier.verify(s, POL, f, runner)
            self.assertEqual(proof["binding_version"], 2)
            args = runner.call_args_list[0].args[0]
            self.assertIn("--predicate-type", args)
            self.assertIn("https://slsa.dev/provenance/v1", args)
            self.assertIn("--deny-self-hosted-runners", args)

    def test_invalid_json_and_empty_version_raise_value_error(self):
        with tempfile.TemporaryDirectory() as d:
            f, s, digest = self.sample(d)
            bad_json = Mock(return_value=Mock(returncode=0, stdout="not-json"))
            with self.assertRaises(ValueError):
                verifier.verify(s, POL, f, bad_json)
            empty_ver = Mock(side_effect=[
                Mock(returncode=0, stdout=json.dumps([slsa_item("100", digest)])),
                Mock(returncode=0, stdout=""),
            ])
            with self.assertRaises(ValueError):
                verifier.verify(s, POL, f, empty_ver)

    def test_sha256_mismatch_does_not_invoke_runner(self):
        with tempfile.TemporaryDirectory() as d:
            f, s, _ = self.sample(d)
            f.write_bytes(b"xxxx")
            runner = Mock()
            with self.assertRaises(ValueError):
                verifier.verify(s, POL, f, runner)
            runner.assert_not_called()

    def test_cli_verify_unknown_and_case_mismatch_repo(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            cfg = tmp / "watch.json"
            cfg.write_text(json.dumps([POL]), encoding="utf-8")
            db = tmp / "db.sqlite3"
            f, s, _ = self.sample(d)
            storage.Store(db).save(s)
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "release_monitor", "--config", str(cfg), "--db", str(db),
                 "verify", "example/missing", str(f)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn("StopIteration", proc.stderr)


class ServerAuditTests(unittest.TestCase):
    def test_policy_503_does_not_poison_cooldown_timer(self):
        # F3: rejected 503 due to invalid watchlist must not start the 60s timer.
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            cfg = tmp / "watch.json"
            cfg.write_text("{broken", encoding="utf-8")
            st = storage.Store(tmp / "db.sqlite3")
            with patch.object(cli, "time") as clock:
                clock.monotonic.return_value = 100.0
                with cli.make_server(lambda: cli.policies(cfg), st, 0) as srv:
                    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
                    th.start()
                    url = f"http://127.0.0.1:{srv.server_port}"
                    req = urllib.request.Request(
                        url + "/api/refresh", data=b"", method="POST",
                        headers={"Origin": url, "X-Release-Monitor": "refresh"},
                    )
                    try:
                        with self.assertRaises(urllib.error.HTTPError) as err:
                            urllib.request.urlopen(req, timeout=3)
                        with err.exception as resp:
                            self.assertEqual(resp.code, 503)
                        clock.monotonic.return_value = 101.0
                        cfg.write_text(json.dumps([POL]), encoding="utf-8")
                        with patch.object(cli, "refresh", return_value=0):
                            with urllib.request.urlopen(req, timeout=3) as ok:
                                self.assertEqual(ok.status, 200)
                    finally:
                        srv.shutdown()
                        th.join(3)

    def test_server_security_guards_and_chunked_post(self):
        # F6 plus surviving mutants for GET Host, POST Origin, custom header, and interval min.
        with tempfile.TemporaryDirectory() as d:
            st = storage.Store(Path(d) / "db.sqlite3")
            for bad_interval in (-10, 1, 1799):
                with self.assertRaises(ValueError):
                    cli.make_server([POL], st, 0, interval=bad_interval)
            with patch.object(cli, "refresh", return_value=0) as m_ref:
                with cli.make_server([POL], st, 0) as srv:
                    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
                    th.start()
                    url = f"http://127.0.0.1:{srv.server_port}"
                    try:
                        bad_get = urllib.request.Request(url + "/api/report", headers={"Host": "evil.example"})
                        with self.assertRaises(urllib.error.HTTPError) as e_get:
                            urllib.request.urlopen(bad_get, timeout=3)
                        with e_get.exception as resp:
                            self.assertEqual(resp.code, 403)

                        for headers in (
                            {"X-Release-Monitor": "refresh"},
                            {"Origin": "http://evil.example", "X-Release-Monitor": "refresh"},
                            {"Origin": url},
                        ):
                            req = urllib.request.Request(url + "/api/refresh", data=b"", method="POST", headers=headers)
                            with self.assertRaises(urllib.error.HTTPError) as e_post:
                                urllib.request.urlopen(req, timeout=3)
                            with e_post.exception as resp:
                                self.assertEqual(resp.code, 403)

                        with socket.create_connection(("127.0.0.1", srv.server_port), timeout=3) as sock:
                            raw = (
                                f"POST /api/refresh HTTP/1.1\r\n"
                                f"Host: 127.0.0.1:{srv.server_port}\r\n"
                                f"Origin: http://127.0.0.1:{srv.server_port}\r\n"
                                f"X-Release-Monitor: refresh\r\n"
                                f"Transfer-Encoding: chunked\r\n\r\n"
                                f"1\r\nx\r\n0\r\n\r\n"
                            ).encode()
                            sock.sendall(raw)
                            status_line = sock.recv(4096).decode("utf-8", errors="replace").splitlines()[0]
                            self.assertIn("403", status_line)
                        m_ref.assert_not_called()
                    finally:
                        srv.shutdown()
                        th.join(3)


if __name__ == "__main__":
    unittest.main()
