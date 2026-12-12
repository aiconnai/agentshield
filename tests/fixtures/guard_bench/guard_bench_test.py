"""Run with python3 -B tests/fixtures/guard_bench/guard_bench_test.py."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import guard_bench as bench


class GuardBenchmarkTests(unittest.TestCase):
    @patch("guard_bench.http.client.HTTPConnection")
    def test_rejects_wrong_masking_and_crossed_ids(self, connection):
        client = connection.return_value
        response = client.getresponse.return_value
        response.status = 200
        response.headers.get_content_type.return_value = "application/json"
        for request_id, masked in [(1, False), (2, True)]:
            with self.subTest(request_id=request_id, masked=masked):
                response.read.return_value = json.dumps(bench.result(request_id, masked)).encode()
                with self.assertRaisesRegex(RuntimeError, "^unexpected response or masking result$"):
                    bench.measure(1234, 1, True)
                client.close.assert_called()

    @patch("guard_bench.http.client.HTTPConnection")
    def test_wrong_upstream_aborts_before_warmup(self, connection):
        child = unittest.mock.Mock()
        child.poll.return_value = None
        response = connection.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"proxy":"agentshield-sse","target":"http://127.0.0.1:3"}'
        with self.assertRaisesRegex(RuntimeError, "unexpected Guard target"):
            bench.wait_ready(child, 1234, 2)

    def test_invalid_concurrency_emits_no_measurement(self):
        for concurrency, requests in [("0", "2"), ("3", "2"), ("17", "32")]:
            with self.subTest(concurrency=concurrency, requests=requests), patch(
                "sys.argv", ["guard_bench", "--concurrency", concurrency, "--requests", requests]
            ), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    bench.main()
                self.assertEqual(exc.exception.code, 2)
                self.assertEqual(out.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
