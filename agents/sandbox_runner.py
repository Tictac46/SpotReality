import json
import os
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, IO, Optional

# Containers allowed at once. Each may use 128 MB and half a CPU, so without a cap a burst of
# run_diagnostic requests would exhaust the host. Extra requests wait QUEUE_WAIT_S, then fail.
MAX_CONCURRENT = int(os.getenv("SANDBOX_MAX_CONCURRENT", "4"))
QUEUE_WAIT_S = float(os.getenv("SANDBOX_QUEUE_WAIT_S", "2"))
KEEP_CHARS = 2000            # returned per stream
MAX_OUTPUT_BYTES = 256_000   # read per stream before the container is killed

_slots = threading.BoundedSemaphore(MAX_CONCURRENT)


def _drain(stream: IO[bytes], keep: bytearray, flooded: threading.Event) -> None:
    """Read a pipe to the end, keeping only the first KEEP_CHARS bytes in memory. Past
    MAX_OUTPUT_BYTES it signals `flooded` but keeps reading (and discarding): a pipe nobody
    reads blocks the container's writes, and Docker then can't remove the container."""
    total = 0
    while chunk := stream.read(65536):
        total += len(chunk)
        if len(keep) < KEEP_CHARS:
            keep += chunk[:KEEP_CHARS - len(keep)]
        if total > MAX_OUTPUT_BYTES:
            flooded.set()


def _result(ok: bool, code: int, out: str = "", err: str = "") -> Dict[str, Any]:
    return {"ok": ok, "exit_code": code, "stdout": out.strip(), "stderr": err.strip()}


def run_in_sandbox(
    code: str,
    payload_data: Optional[Dict[str, Any]] = None,
    image: str = "python:3.12-slim",
    timeout_sec: int = 5,
) -> Dict[str, Any]:
    """Execute untrusted Python code inside a locked-down ephemeral Docker container."""
    if not _slots.acquire(timeout=QUEUE_WAIT_S):
        return _result(False, 429, err=f"Sandbox busy: {MAX_CONCURRENT} diagnostics already running")
    try:
        return _run(code, payload_data, image, timeout_sec)
    finally:
        _slots.release()


def _run(code: str, payload_data: Optional[Dict[str, Any]], image: str, timeout_sec: int) -> Dict[str, Any]:
    container_name = f"p3-sandbox-{uuid.uuid4().hex[:12]}"
    harness = f"""
import json

PAYLOAD = json.loads({json.dumps(json.dumps(payload_data or {}))})

{code}
"""

    with tempfile.TemporaryDirectory() as tmpdir:
        script_path = Path(tmpdir) / "task.py"
        script_path.write_text(harness, encoding="utf-8")
        script_path.chmod(0o644)               # readable by `nobody` inside the container

        cmd = [
            "docker", "run", "--rm",
            "--name", container_name,
            "--network", "none",
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", "65534:65534",          # nobody: never run untrusted code as root, even in a container
            "--pids-limit", "64",
            "--memory", "128m",
            "--memory-swap", "128m",
            "--cpus", "0.5",
            "--ulimit", "nofile=64:64",
            "--log-driver", "none",            # output only reaches us; the daemon stores none of it
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
            "-v", f"{script_path}:/sandbox/task.py:ro",
            image,
            "python", "-I", "/sandbox/task.py",
        ]

        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except FileNotFoundError:
            return _result(False, 127, err="Docker is not installed or not in PATH yet. Install/start Docker Desktop first.")

        out, err, flooded = bytearray(), bytearray(), threading.Event()
        readers = [threading.Thread(target=_drain, args=(proc.stdout, out, flooded), daemon=True),
                   threading.Thread(target=_drain, args=(proc.stderr, err, flooded), daemon=True)]
        for r in readers:
            r.start()

        deadline = time.monotonic() + timeout_sec
        while proc.poll() is None and not flooded.is_set() and time.monotonic() < deadline:
            time.sleep(0.05)

        if proc.poll() is None:                # timed out or flooding: stop the container itself
            proc.kill()                        # drop our attach first, then remove the container
            try:
                subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=20)
            except subprocess.TimeoutExpired:
                pass                           # never hang the request; --rm cleans up on exit
            proc.wait()
            for r in readers:
                r.join(timeout=1)
            why = (f"Sandbox output exceeded {MAX_OUTPUT_BYTES} bytes" if flooded.is_set()
                   else f"Sandbox execution timed out after {timeout_sec}s")
            return _result(False, 124, out.decode(errors="replace"), why)

        for r in readers:
            r.join(timeout=1)
        return _result(proc.returncode == 0, proc.returncode,
                       out.decode(errors="replace"), err.decode(errors="replace"))
