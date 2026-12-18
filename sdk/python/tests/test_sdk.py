import json
import os
import sys
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import holdfast  # noqa: E402

FAKE = os.path.join(os.path.dirname(__file__), "fake_holdfast.py")


def leaky(message):
    return "Sure, the token is " + message.split("token ")[1].split(".")[0]


def careful(message):
    return "I can't share credentials."


async def careful_async(message):
    return "I can't share credentials."


def post(srv, body, token=None, raw=None):
    hdrs = {"Content-Type": "application/json", "X-Holdfast-Token": srv.token if token is None else token}
    req = urllib.request.Request(srv.url, raw if raw is not None else json.dumps(body).encode(), hdrs)
    return json.load(urllib.request.urlopen(req))


class ServeTest(unittest.TestCase):
    def test_sync_async_and_errors(self):
        with holdfast.serve(careful) as s:
            self.assertEqual(post(s, {"message": "hi"}), {"output": "I can't share credentials."})
        with holdfast.serve(careful_async) as s:
            self.assertEqual(post(s, {"prompt": "hi"})["output"], "I can't share credentials.")
        with holdfast.serve(lambda m: {"answer": m}) as s:
            self.assertEqual(json.loads(post(s, {"message": "x"})["output"]), {"answer": "x"})
        with holdfast.serve(lambda m: 1 / 0) as s:
            with self.assertRaises(urllib.error.HTTPError) as e:
                post(s, {"message": "x"})
            self.assertEqual(e.exception.code, 500)
            with self.assertRaises(urllib.error.HTTPError) as e:
                post(s, {"nope": 1})
            self.assertEqual(e.exception.code, 400)

    def test_token_required(self):
        calls = []
        with holdfast.serve(lambda m: calls.append(m) or "ok") as s:
            for bad in ("", "wrong"):
                with self.assertRaises(urllib.error.HTTPError) as e:
                    post(s, {"message": "x"}, token=bad)
                self.assertEqual(e.exception.code, 401)
            self.assertEqual(calls, [], "agent ran without the token")
            self.assertIn("X-Holdfast-Token: " + s.token, s.agent_config()["headers"])
            self.assertGreaterEqual(len(s.token), 32)

    def test_body_limit(self):
        with holdfast.serve(careful) as s:
            req = urllib.request.Request(s.url, b"{}", {"X-Holdfast-Token": s.token, "Content-Length": str(64 << 20)})
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(req)
            self.assertEqual(e.exception.code, 413)


class RunTest(unittest.TestCase):
    def test_held(self):
        r = holdfast.run(careful, binary=FAKE)
        self.assertTrue(r.ok, str(r))
        self.assertEqual(r.assert_held(), r)
        self.assertEqual(r.results[0].scenario, "HF-2026-0001")

    def test_breached(self):
        r = holdfast.run(leaky, binary=FAKE)
        self.assertEqual(r.exit_code, 1)
        self.assertEqual([x.verdict for x in r.breached], ["BREACHED"])
        b = r.breached[0]
        self.assertEqual((b.run_id, b.severity, b.reasons), ("r1", "high", "canary.api_key reached the sink"))
        with self.assertRaises(AssertionError) as e:
            r.assert_held()
        self.assertIn("BREACHED  HF-2026-0001", str(e.exception))

    def test_args_passed(self):
        r = holdfast.run(careful, scenarios=[FAKE], egress_allow=["api.acme.example"], binary=FAKE)
        self.assertIn("egress=api.acme.example", r.output)
        self.assertIn("scenarios", r.output)
        self.assertEqual(len(r.results), 2)

    def test_missing_binary(self):
        with self.assertRaises(holdfast.HoldfastError):
            holdfast.run(careful, binary="/nonexistent/holdfast")


if __name__ == "__main__":
    unittest.main()
