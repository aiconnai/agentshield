"""Opt-in local Guard benchmark. See docs/performance/README.md."""

import argparse
import http.client
import json
import math
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
TIMEOUT = 10
# The Guard reserves a POST slot for each request that accepts SSE.
MAX_CONCURRENCY = 16


def result(request_id, masked):
    value = "[REDACTED:generic_secret]" if masked else "TEST-ONLY-guard-benchmark"
    text = f"sample {request_id}\npassword={value}\n"
    return {"jsonrpc": "2.0", "id": request_id,
            "result": {"content": [{"type": "text", "text": text}]}}


class Upstream(ThreadingHTTPServer):
    request_queue_size = 128

    def handle_error(self, request, client_address):
        # The client will fail on an incomplete response. Never print payloads.
        pass


class Handler(BaseHTTPRequestHandler):
    timeout = TIMEOUT

    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        if self.path != "/mcp" or not 0 < size <= 4096:
            self.send_error(400)
            return
        request = json.loads(self.rfile.read(size))
        body = json.dumps(result(request["id"], False)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def measure(port, request_id, masked):
    body = json.dumps({"jsonrpc": "2.0", "method": "tools/call", "id": request_id,
                       "params": {"name": "read_sample", "arguments": {}}})
    conn = http.client.HTTPConnection(HOST, port, timeout=TIMEOUT)
    try:
        start = time.perf_counter_ns()
        conn.request("POST", "/mcp", body, {"Content-Type": "application/json",
                                            "Accept": "application/json, text/event-stream"})
        response = conn.getresponse()
        raw = response.read()
        elapsed = time.perf_counter_ns() - start
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise RuntimeError("expected HTTP 200 JSON")
        if json.loads(raw) != result(request_id, masked):
            raise RuntimeError("unexpected response or masking result")
        return elapsed / 1_000_000
    finally:
        conn.close()


def wait_ready(child, port, target):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        status = child.poll()
        if status is not None:
            raise RuntimeError(f"Guard exited at startup with status {status}")
        conn = http.client.HTTPConnection(HOST, port, timeout=1)
        try:
            conn.request("GET", "/health")
            response = conn.getresponse()
            health = json.loads(response.read())
            if (response.status != 200 or health.get("proxy") != "agentshield-sse"
                    or health.get("target", "").rstrip("/") != f"http://{HOST}:{target}"):
                raise RuntimeError("unexpected Guard target")
            return
        except ConnectionRefusedError:
            time.sleep(0.02)
        finally:
            conn.close()
    raise RuntimeError("Guard startup timed out")


def run(args, target, directory, masked):
    config = Path(directory) / "guard.toml"
    tools = '["read_sample"]' if masked else "[]"
    config.write_text(f"[runtime.proxy]\nredact_http_response_tools = {tools}\n")
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
    command = [args.binary.resolve(), "guard", "--listen", f"{HOST}:{port}",
               "--target", f"http://{HOST}:{target}", "--config", config]
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    with subprocess.Popen(command, cwd=directory, env=env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as child:
        try:
            wait_ready(child, port, target)
            measure(port, 0, masked)
            with ThreadPoolExecutor(args.concurrency) as pool:
                samples = sorted(pool.map(lambda i: measure(port, i, masked),
                                          range(1, args.requests + 1)))
            if child.poll() is not None:
                raise RuntimeError("Guard exited during benchmark")
            # Reap this exact PID to avoid combining the two modes' RSS.
            os.kill(child.pid, signal.SIGKILL)
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            if child.returncode != -signal.SIGKILL:
                raise RuntimeError("Guard exited before measurement completed")
        finally:
            if child.returncode is None:
                child.kill()

    rss = usage.ru_maxrss
    return {"masking": masked, "p50_ms": samples[math.ceil(len(samples) * .50) - 1],
            "p95_ms": samples[math.ceil(len(samples) * .95) - 1],
            "guard_peak_rss_kib": rss / 1024 if sys.platform == "darwin" else rss}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/agentshield"))
    parser.add_argument("--requests", type=int, default=500)
    parser.add_argument("--concurrency", type=int, default=8)
    args = parser.parse_args()
    if not 1 <= args.concurrency <= min(MAX_CONCURRENCY, args.requests):
        parser.error(f"concurrency must be 1..{MAX_CONCURRENCY} and no greater than requests")
    if sys.platform not in ("linux", "darwin"):
        parser.error("RSS accounting requires Linux or macOS")
    with Upstream((HOST, 0), Handler) as server, tempfile.TemporaryDirectory() as directory:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            runs = [run(args, server.server_port, directory, masked) for masked in (False, True)]
        finally:
            server.shutdown()
            thread.join()
    print(json.dumps({"platform": sys.platform, "requests_per_mode": args.requests,
                      "concurrency": args.concurrency, "runs": runs}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"benchmark failed: {exc}")
    except (OSError, ValueError, http.client.HTTPException) as exc:
        sys.exit(f"benchmark failed: {type(exc).__name__}")
