"""Manage only this checkout's localhost API/UI. Never stop PostgreSQL or foreign PIDs.

Run with backend/.venv/bin/python scripts/localhost.py start|stop|status|check.
"""

import argparse
import fcntl
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".work" / "localhost"
STATE = RUNTIME / "servers.json"
OPENER = build_opener(ProxyHandler({}))


def environment():
    env = os.environ.copy()
    env.update(
        LLM_PROVIDER="disabled",
        EMBEDDING_LOCAL_FILES_ONLY="true",
        HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1",
        HF_HUB_DISABLE_TELEMETRY="1",
        ANONYMIZED_TELEMETRY="False",
        TOKENIZERS_PARALLELISM="false",
        VITE_API_BASE_URL="http://127.0.0.1:8000",
        VITE_DEMO_MODE="false",
        TMPDIR=str(RUNTIME / "tmp"),
        PYTHONPYCACHEPREFIX=str(ROOT / ".cache" / "python"),
    )
    return env


def process_identity(pid):
    if type(pid) is not int or pid <= 1:
        return ""
    result = subprocess.run(
        ["/bin/ps", "-p", str(pid), "-o", "lstart=", "-o", "command="],
        capture_output=True, text=True, check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def owned(record):
    if not isinstance(record, dict) or record.get("role") not in ("backend", "frontend"):
        return False
    identity = process_identity(record.get("pid"))
    marker = str(ROOT / ("backend/.venv/bin/python" if record["role"] == "backend" else "frontend/node_modules/vite/bin/vite.js"))
    return bool(identity and identity == record.get("identity") and marker in identity)


def load_state():
    if not STATE.exists():
        return []
    data = json.loads(STATE.read_text())
    if not isinstance(data, list):
        raise RuntimeError("Invalid server state. Preserve it and inspect the runtime directory.")
    return data


def save_state(records):
    STATE.write_text(json.dumps(records, indent=2))
    STATE.chmod(0o600)


def ready(url):
    try:
        with OPENER.open(url, timeout=2) as response:
            return response.status == 200
    except (URLError, OSError):
        return False


def port_free(port):
    with socket.socket() as sock:
        # An orderly stop can leave accepted connections in TIME_WAIT. Match
        # the servers' reuse behavior without allowing a second live listener.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def check():
    from sqlalchemy import create_engine, text
    from app.core.config import Settings

    settings = Settings(llm_provider="disabled", embedding_local_files_only=True)
    if not settings.database_url:
        raise RuntimeError("DATABASE_URL is missing in backend/.env.")
    if "http://127.0.0.1:5173" not in settings.cors_origins:
        raise RuntimeError("CORS_ORIGINS must include http://127.0.0.1:5173.")
    engine = create_engine(settings.database_url.get_secret_value(), connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as connection:
            connection.execute(text("SET TRANSACTION READ ONLY"))
            revision = connection.scalar(text("SELECT version_num FROM alembic_version"))
            if revision != "0003":
                raise RuntimeError("Database migration revision is unexpected; inspect it before the demo.")
            result = {
                "database": "connected", "migration": revision,
                "vulnerabilities": connection.scalar(text("SELECT count(*) FROM vulnerabilities")),
                "kev_entries": connection.scalar(text("SELECT count(*) FROM kev_entries")),
                "generation": "disabled", "embeddings": "cached-only",
            }
        return result
    finally:
        engine.dispose()


def terminate(records):
    for record in reversed(records):
        if not owned(record):
            continue
        os.kill(record["pid"], signal.SIGTERM)
        deadline = time.monotonic() + 15
        while owned(record) and time.monotonic() < deadline:
            time.sleep(0.1)
        if owned(record):
            raise RuntimeError("A managed server has not stopped. Inspect it; no force-kill was issued.")


def start():
    previous = load_state()
    active = [record for record in previous if owned(record)]
    if active:
        if len(active) == 2 and ready("http://127.0.0.1:8000/api/health") and ready("http://127.0.0.1:5173/"):
            print("Already running: http://127.0.0.1:5173 (generation disabled).")
            return
        raise RuntimeError("A partial managed run exists. Run stop, then start; no unrelated process will be stopped.")
    python = ROOT / "backend/.venv/bin/python"
    vite = ROOT / "frontend/node_modules/vite/bin/vite.js"
    node = shutil.which("node") or ("/usr/local/bin/node" if Path("/usr/local/bin/node").is_file() else None)
    if not python.is_file() or not vite.is_file() or not node:
        raise RuntimeError("Missing Python environment, frontend dependencies or Node. See docs/localhost-demo.md.")
    for port in (8000, 5173):
        if not port_free(port):
            raise RuntimeError(f"Port {port} is already occupied. No foreign process was stopped.")
    print(json.dumps(check(), indent=2))
    commands = [
        ("backend", [str(python), "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000", "--no-proxy-headers"], ROOT / "backend", "http://127.0.0.1:8000/api/health"),
        ("frontend", [str(node), str(vite), "--host", "127.0.0.1", "--port", "5173", "--strictPort"], ROOT / "frontend", "http://127.0.0.1:5173/"),
    ]
    records = []
    try:
        for role, command, cwd, url in commands:
            log = RUNTIME / f"{role}.log"
            with log.open("ab") as stream:
                log.chmod(0o600)
                child = subprocess.Popen(command, cwd=cwd, env=environment(), stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
            record = {"role": role, "pid": child.pid, "identity": ""}
            records.append(record)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                record["identity"] = process_identity(child.pid)
                save_state(records)
                if child.poll() is not None:
                    raise RuntimeError(f"{role} exited. Inspect .work/localhost/{role}.log privately.")
                if ready(url):
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError(f"{role} did not become ready. Inspect its project-local log.")
        print("Ready: http://127.0.0.1:5173 · API http://127.0.0.1:8000 · no generation or scheduler.")
    except BaseException:
        terminate(records)
        save_state(records)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["start", "stop", "status", "check"])
    args = parser.parse_args()
    RUNTIME.mkdir(parents=True, exist_ok=True, mode=0o700)
    (RUNTIME / "tmp").mkdir(exist_ok=True, mode=0o700)
    # Serialize manager operations, including double-clicked startup scripts.
    lock = (RUNTIME / "manager.lock").open("a")
    os.chmod(lock.name, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise RuntimeError("Another localhost start/stop/check operation is running.") from None
    # Imports resolve from the selected checkout, independent of caller cwd.
    sys.path.insert(0, str(ROOT / "backend"))
    if args.action == "start":
        start()
    elif args.action == "stop":
        records = load_state()
        terminate(records)
        save_state(records)
        print("Managed API/UI stopped. PostgreSQL, data, logs and other processes were preserved.")
    elif args.action == "check":
        print(json.dumps(check(), indent=2))
    else:
        print(json.dumps({"servers": [{"role": r.get("role"), "running": owned(r)} for r in load_state()], "api_ready": ready("http://127.0.0.1:8000/api/health"), "ui_ready": ready("http://127.0.0.1:5173/")}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError) as error:
        print(f"Localhost operation stopped: {error}", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        # Database/transport exceptions can include credentials; never echo them.
        print(f"Localhost operation failed ({type(error).__name__}). Check PostgreSQL and private backend configuration.", file=sys.stderr)
        sys.exit(1)
