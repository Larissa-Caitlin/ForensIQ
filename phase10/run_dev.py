"""
ForensIQ Phase 10h -- convenience dev launcher.

Starts the live API (phase10/api/server.py, port 5001) and the frontend
static file server (phase10/app, port 8000) together, streams both
processes' output prefixed by name, and stops both cleanly on Ctrl+C.
Equivalent to running the two commands in phase10/api/README.md and
phase10/app/README.md in separate terminals -- this is just the
single-command version for convenience.

    D:\\forensiq\\venv\\Scripts\\python.exe D:\\forensiq\\phase10\\run_dev.py
"""
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).parent
PYTHON = sys.executable

PROCS = [
    {"name": "api ", "cwd": ROOT / "api", "cmd": [PYTHON, "server.py"]},
    {"name": "app ", "cwd": ROOT / "app", "cmd": [PYTHON, "-m", "http.server", "8000"]},
]


def stream(proc, name):
    for line in iter(proc.stdout.readline, ""):
        if line:
            print(f"[{name}] {line.rstrip()}")


def main():
    procs = []
    threads = []
    try:
        for p in PROCS:
            proc = subprocess.Popen(
                p["cmd"], cwd=str(p["cwd"]), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )
            procs.append(proc)
            t = threading.Thread(target=stream, args=(proc, p["name"]), daemon=True)
            t.start()
            threads.append(t)
        print("Both processes started. API: http://localhost:5001  Frontend: http://localhost:8000")
        print("Press Ctrl+C to stop both.")
        for proc in procs:
            proc.wait()
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()


if __name__ == "__main__":
    main()
