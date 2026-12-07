import json
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, Optional


def run_in_sandbox(
    code: str,
    payload_data: Optional[Dict[str, Any]] = None,
    image: str = "python:3.12-slim",
    timeout_sec: int = 5,
) -> Dict[str, Any]:
    """Execute untrusted Python code inside a locked-down ephemeral Docker container."""
    container_name = f"p3-sandbox-{uuid.uuid4().hex[:12]}"
    harness = f"""
import json

PAYLOAD = json.loads({json.dumps(json.dumps(payload_data or {}))})

{code}
"""

    with tempfile.TemporaryDirectory() as tmpdir:
        script_path = Path(tmpdir) / "task.py"
        script_path.write_text(harness, encoding="utf-8")

        cmd = [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            "65534:65534",          # nobody: never run untrusted code as root, even in a container
            "--pids-limit",
            "64",
            "--memory",
            "128m",
            "--memory-swap",
            "128m",
            "--cpus",
            "0.5",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=16m",
            "-v",
            f"{script_path}:/sandbox/task.py:ro",
            image,
            "python",
            "-I",
            "/sandbox/task.py",
        ]

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            return {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "stdout": proc.stdout.strip()[:2000],
                "stderr": proc.stderr.strip()[:2000],
            }
        except FileNotFoundError:
            return {
                "ok": False,
                "exit_code": 127,
                "stdout": "",
                "stderr": "Docker is not installed or not in PATH yet. Install/start Docker Desktop first.",
            }
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
            return {
                "ok": False,
                "exit_code": 124,
                "stdout": "",
                "stderr": f"Sandbox execution timed out after {timeout_sec}s",
            }
