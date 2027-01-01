"""Release preparation regressions, entirely synthetic except separate pilot validation."""
import copy
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch
from release_monitor.domain import validate_policy
from release_monitor.github import GitHub, ApiError, rate_headers, error_kind
from release_monitor.storage import Store
from test_evidence import POL, snapshot

class CompletionTests(unittest.TestCase):
    def test_validate_required_steps(self):
        for steps in ({"invalid":["audit"]},{"test":[]},{"test":["x","x"]},{"test":"audit"},{"test":[None]}):
            p=copy.deepcopy(POL)
            p["workflows"][0]["required_steps"]=steps
            with self.subTest(steps=steps),self.assertRaises(ValueError):
                validate_policy(p)
        p=copy.deepcopy(POL)
        p["workflows"][0]["required_steps"]={"test":["audit"]}
        self.assertEqual(validate_policy(p),p)

    def test_rate_metadata(self):
        self.assertEqual(rate_headers({"X-RateLimit-Remaining":"0","Retry-After":"60","Authorization":"secret","X-RateLimit-Reset":"garbage"}),{"remaining":0,"retry_after":60})
        for status,rate,kind in [(403,{},"access_denied_or_unclassified_limit"),(403,{"remaining":0},"rate_limited"),(403,{"retry_after":10},"rate_limited"),(429,{},"rate_limited"),(401,{},"authentication_required"),(404,{},"not_found"),(503,{},"upstream_unavailable")]:
            self.assertEqual(error_kind(status,rate),kind)

    def test_rate_pause_survives_refresh(self):
        a=GitHub()
        a.opener=Mock()
        err=urllib.error.HTTPError("https://api.github.com/repos/example/project",403,"forbidden",{"X-RateLimit-Remaining":"0","X-RateLimit-Reset":"2000"},io.BytesIO(b"private response"))
        a.opener.open.side_effect=err
        with patch("release_monitor.github.time.time",return_value=1000):
            with self.assertRaises(ApiError) as first:a.get("/repos/example/project")
            self.assertEqual(first.exception.details["retry_at"],2000)
            a.begin_refresh()
            with self.assertRaises(ApiError) as later:a.get("/repos/example/another")
            self.assertEqual(later.exception.details["kind"],"rate_limited")
            self.assertEqual(a.requests,0)
            self.assertEqual(a.opener.open.call_count,1)
        with patch("release_monitor.github.time.time",return_value=2001):
            a.opener.open.side_effect=None
            a.opener.open.return_value.__enter__=Mock(return_value=Mock(headers={},read=Mock(return_value=b"{}")))
            a.opener.open.return_value.__exit__=Mock(return_value=False)
            self.assertEqual(a.get("/repos/example/another")[0],{})

    def test_ordinary_403_not_guessed(self):
        a=GitHub()
        a.opener=Mock()
        a.opener.open.side_effect=urllib.error.HTTPError("https://api.github.com/repos/example/project",403,"forbidden",{},io.BytesIO(b"body"))
        with self.assertRaises(ApiError) as err:a.get("/repos/example/project")
        self.assertEqual(err.exception.details["kind"],"access_denied_or_unclassified_limit")
        self.assertEqual(a.defer_until,0)

    def test_collection_error_does_not_replace_history_with_pass(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(Path(d)/"db.sqlite")
            prior=snapshot()
            st.save(prior)
            failed={**snapshot(),"release":None,"selected_asset":None,"criteria":[{"name":"Collection","state":"UNKNOWN","reason":"rate limited"}]}
            st.save(failed)
            r=st.report(prior["repo"])
            self.assertEqual(r["state"],"UNKNOWN")
            self.assertIsNone(r["release"])
            self.assertEqual(r["last_release_observation"]["release"],prior["release"])
            self.assertFalse(r["history"][0]["collection_complete"])
            self.assertTrue(r["history"][1]["collection_complete"])

if __name__=="__main__":unittest.main()
