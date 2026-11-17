"""
ForensIQ Phase 10h -- convenience dev launcher.

Starts the live API (phase10/api/server.py, port 5001) and the frontend
static file server (phase10/app, port 8000) together, streams both
processes' output prefixed by name, and stops both cleanly on Ctrl+C.
Equivalent to running the two commands in phase10/api/README.md and
phase10/app/README.md in separate terminals -- this is just the
single-command version for convenience.

    venv\\Scripts\\python.exe phase10\\run_dev.py

The :8000 frontend server also reverse-proxies every request under /api/
to the API on :5001, so the page calls /api/... on its own origin and
works in browsers that block cross-port localhost requests.
"""
import functools
import http.client
import http.server
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PYTHON = sys.executable

APP_PORT = 8000
API_HOST, API_PORT = "localhost", 5001
API_PREFIX = "/api/"
DASHBOARD_URL = f"http://localhost:{APP_PORT}/#/dashboard"
READY_TIMEOUT_SECONDS = 90

# Child startup banners that would advertise the API port; request log lines are kept.
STARTUP_NOISE = ("Running on http", "Serving Flask app", "Debug mode:", "Press CTRL+C to quit",
                 "WARNING: This is a development server", "ForensIQ live API starting", "Endpoints: /api/")

# Hop-by-hop headers (RFC 7230 6.1) are per-connection and must not be forwarded.
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}

PROCS = [
    {"name": "api ", "cwd": ROOT / "api", "cmd": [PYTHON, "server.py"]},
    {"name": "app ", "cwd": ROOT / "app",
     "cmd": [PYTHON, str(Path(__file__).resolve()), "--app-server"]},
]


class AppHandler(http.server.SimpleHTTPRequestHandler):
    """Static files from phase10/app, plus a pass-through proxy for /api/."""

    def _is_api(self):
        return self.path.startswith(API_PREFIX)

    def _proxy(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in HOP_BY_HOP and k.lower() != "host"}
        headers["Host"] = f"{API_HOST}:{API_PORT}"
        conn = http.client.HTTPConnection(API_HOST, API_PORT, timeout=300)
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            if (resp.getheader("Content-Type") or "").startswith("text/event-stream"):
                self._relay_stream(resp)
                return
            data = resp.read()
        except OSError as e:
            msg = (f'{{"error": "API proxy could not reach '
                   f'http://{API_HOST}:{API_PORT} ({type(e).__name__})"}}').encode()
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(msg)))
            # Lets the frontend tell "API down" apart from a real upstream 502.
            self.send_header("X-ForensIQ-Proxy-Error", "upstream-unreachable")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(msg)
            return
        finally:
            conn.close()
        self.log_request(resp.status)
        self.send_response_only(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in HOP_BY_HOP and k.lower() != "content-length":
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _relay_stream(self, resp):
        self.log_request(resp.status)
        self.send_response_only(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in HOP_BY_HOP and k.lower() != "content-length":
                self.send_header(k, v)
        self.end_headers()
        self.close_connection = True
        try:
            while chunk := resp.read1(4096):
                self.wfile.write(chunk)
                self.wfile.flush()
        except OSError:
            pass

    def do_GET(self):
        if self._is_api():
            self._proxy()
        else:
            super().do_GET()

    def do_HEAD(self):
        if self._is_api():
            self._proxy()
        else:
            super().do_HEAD()

    def _proxy_only(self):
        if self._is_api():
            self._proxy()
        else:
            self.send_error(501, f"Unsupported method ({self.command!r})")

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _proxy_only


def serve_app(port=APP_PORT):
    handler = functools.partial(AppHandler, directory=str(ROOT / "app"))
    with http.server.ThreadingHTTPServer(("", port), handler) as httpd:
        httpd.serve_forever()


def stream(proc, name):
    for line in iter(proc.stdout.readline, ""):
        if line and not any(s in line for s in STARTUP_NOISE):
            print(f"[{name}] {line.rstrip()}", flush=True)


def wait_until_ready(procs):
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if any(proc.poll() is not None for proc in procs):
            return False
        try:
            for port in (APP_PORT, API_PORT):
                socket.create_connection(("localhost", port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False


def main():
    procs = []
    threads = []
    try:
        print("Starting ForensIQ...", flush=True)
        for p in PROCS:
            proc = subprocess.Popen(
                p["cmd"], cwd=str(p["cwd"]), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )
            procs.append(proc)
            t = threading.Thread(target=stream, args=(proc, p["name"]), daemon=True)
            t.start()
            threads.append(t)
        if wait_until_ready(procs):
            print(f"\n  Ready. Open the dashboard:  {DASHBOARD_URL}\n  Press Ctrl+C to stop.\n", flush=True)
        else:
            print("ForensIQ did not start; see the output above.", flush=True)
        for proc in procs:
            proc.wait()
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()


if __name__ == "__main__":
    if "--app-server" in sys.argv:
        serve_app()
    else:
        main()
