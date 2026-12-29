#!/usr/bin/env python3
"""Isolated verification harness for ngnix-access-list-deny.

Starts a local mock Nginx Proxy Manager (NPM) API server paired with disposable
CONFIG_DIR, STATE_DIR, and LOG_DIR directories so real bin/*.sh scripts can be
driven end-to-end without touching the live NPM instance or repo blocklist.db.

Subcommands:
  start   Create isolated run dir, start mock NPM server, optional DB seed
  doctor  Read-only health check (tools, layout, owned server, auth, GET, DB)
  run     Execute bin/<script> against the isolated run dir and save evidence
  inspect Read-only snapshot of mock API state, blocklist.db, backups, logs
  config  Adjust mock NPM API responses/faults (auth/get/put/delay/reset)
  stop    Stop only this run's mock server and delete scratch state (keeps evidence/)
"""

import argparse
import datetime
import json
import os
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_ACCESS_LIST_ID = 2
DEFAULT_EMAIL = "verify@example.invalid"
DEFAULT_PASSWORD = "verify-password"
REQUIRED_TOOLS = ("bash", "jq", "curl", "sqlite3", "python3")
MOCK_TOKEN = "verify-npm-token"


def default_access_list(access_list_id=DEFAULT_ACCESS_LIST_ID):
    return {
        "id": access_list_id,
        "name": "Verify Access List",
        "satisfy_any": False,
        "pass_auth": True,
        "items": [
            {"username": "alice", "password": "secret-bcrypt-hash"},
        ],
        "clients": [
            {"directive": "allow", "address": "all"},
        ],
    }


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_dirs(run_dir):
    root = Path(run_dir).resolve()
    return {
        "root": root,
        "etc": root / "etc",
        "state": root / "var-lib",
        "log": root / "var-log",
        "evidence": root / "evidence",
        "server_json": root / "server.json",
        "mock_log": root / "mock.log",
        "scratch": root / "scratch",
    }


def read_server_meta(paths):
    if not paths["server_json"].is_file():
        return None
    return json.loads(paths["server_json"].read_text())


def http_json(method, url, data=None, headers=None, timeout=5):
    body = None
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    if data is not None:
        body = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {"raw": raw}
        return exc.code, payload


def _atomic_write_json(path, data):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)


def _serve(args):
    paths = run_dirs(args.run_dir)
    access_list_id = args.access_list_id
    initial_list = (
        json.loads(Path(args.seed_list).read_text())
        if args.seed_list
        else default_access_list(access_list_id)
    )
    state = {
        "token": args.verify_token,
        "access_list_id": access_list_id,
        "email": DEFAULT_EMAIL,
        "password": DEFAULT_PASSWORD,
        "auth_status": 200,
        "get_status": 200,
        "put_status": 200,
        "put_saves_on_error": False,
        "delay": 0.0,
        "current": initial_list,
        "updates": [],
    }
    lock = None
    import threading

    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *fmt_args):
            sys.stderr.write(f"[{utc_now()}] {fmt % fmt_args}\n")
            sys.stderr.flush()

        def send_json(self, status, payload):
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def read_json(self):
            length = int(self.headers.get("Content-Length") or "0")
            if length == 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            return json.loads(raw) if raw else {}

        def _authorized_npm(self):
            return self.headers.get("Authorization") == f"Bearer {MOCK_TOKEN}"

        def _authorized_verify(self):
            return self.headers.get("X-Verify-Token") == state["token"]

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/_verify/health":
                with lock:
                    self.send_json(
                        200,
                        {
                            "ok": True,
                            "token": state["token"],
                            "pid": os.getpid(),
                            "port": server.server_port,
                            "access_list_id": state["access_list_id"],
                        },
                    )
                return

            if parsed.path == "/_verify/state":
                if not self._authorized_verify():
                    self.send_json(403, {"error": "forbidden"})
                    return
                with lock:
                    self.send_json(
                        200,
                        {
                            "access_list_id": state["access_list_id"],
                            "auth_status": state["auth_status"],
                            "get_status": state["get_status"],
                            "put_status": state["put_status"],
                            "put_saves_on_error": state["put_saves_on_error"],
                            "delay": state["delay"],
                            "current": state["current"],
                            "update_count": len(state["updates"]),
                            "updates": state["updates"],
                        },
                    )
                return

            expected_path = f"/api/nginx/access-lists/{state['access_list_id']}"
            if parsed.path == expected_path:
                if not self._authorized_npm():
                    self.send_json(401, {"error": "unauthorized"})
                    return
                with lock:
                    delay = state["delay"]
                    get_status = state["get_status"]
                    current = state["current"]
                if delay > 0:
                    time.sleep(delay)
                if get_status != 200:
                    self.send_json(get_status, {"error": "simulated get failure"})
                    return
                self.send_json(200, current)
                return

            self.send_json(404, {"error": f"not found: {parsed.path}"})

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/_verify/config":
                if not self._authorized_verify():
                    self.send_json(403, {"error": "forbidden"})
                    return
                body = self.read_json()
                with lock:
                    for key in (
                        "auth_status",
                        "get_status",
                        "put_status",
                        "put_saves_on_error",
                        "delay",
                    ):
                        if key in body:
                            state[key] = body[key]
                    if "current" in body:
                        state["current"] = body["current"]
                    if body.get("clear_updates"):
                        state["updates"] = []
                    self.send_json(
                        200,
                        {
                            "ok": True,
                            "auth_status": state["auth_status"],
                            "get_status": state["get_status"],
                            "put_status": state["put_status"],
                            "put_saves_on_error": state["put_saves_on_error"],
                            "delay": state["delay"],
                            "update_count": len(state["updates"]),
                        },
                    )
                return

            if parsed.path == "/api/tokens":
                body = self.read_json()
                with lock:
                    auth_status = state["auth_status"]
                    expected_email = state["email"]
                    expected_password = state["password"]
                if auth_status != 200:
                    self.send_json(auth_status, {"error": "simulated auth failure"})
                    return
                if (
                    body.get("identity") != expected_email
                    or body.get("secret") != expected_password
                ):
                    self.send_json(401, {"error": "invalid credentials"})
                    return
                self.send_json(200, {"token": MOCK_TOKEN})
                return

            self.send_json(404, {"error": f"not found: {parsed.path}"})

        def do_PUT(self):
            parsed = urllib.parse.urlparse(self.path)
            expected_path = f"/api/nginx/access-lists/{state['access_list_id']}"
            if parsed.path != expected_path:
                self.send_json(404, {"error": f"not found: {parsed.path}"})
                return
            if not self._authorized_npm():
                self.send_json(401, {"error": "unauthorized"})
                return
            body = self.read_json()
            with lock:
                put_status = state["put_status"]
                put_saves_on_error = state["put_saves_on_error"]
                if put_status != 200:
                    if put_saves_on_error:
                        saved = dict(body)
                        saved.setdefault("id", state["access_list_id"])
                        state["current"] = saved
                    self.send_json(put_status, {"error": "simulated put failure"})
                    return
                saved = dict(body)
                saved.setdefault("id", state["access_list_id"])
                state["current"] = saved
                state["updates"].append(
                    {"timestamp": utc_now(), "path": self.path, "body": body}
                )
            self.send_json(200, saved)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    meta = {
        "pid": os.getpid(),
        "port": server.server_port,
        "token": state["token"],
        "access_list_id": access_list_id,
        "api_url": f"http://127.0.0.1:{server.server_port}/api",
        "email": DEFAULT_EMAIL,
        "password": DEFAULT_PASSWORD,
        "repo_root": str(REPO_ROOT),
        "started_at": utc_now(),
    }
    _atomic_write_json(paths["server_json"], meta)

    def _handle_sigterm(signum, frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def _write_env(paths, meta):
    env_text = (
        f"NPM_URL={meta['api_url']}\n"
        f"NPM_EMAIL={meta['email']}\n"
        f"NPM_PASSWORD={meta['password']}\n"
        f"ACCESS_LIST_ID={meta['access_list_id']}\n"
        "DOCKER_CONTAINER_NAME=verify-proxy-app\n"
        "DOCKER_CONTAINER_LOG=/data/logs/proxy-host-verify_access.log\n"
        "FILTER_PATTERN=bot|crawl|wp|env|\\.git|denied\n"
        "LINES_TO_READ=200\n"
    )
    (paths["etc"] / ".env").write_text(env_text)


def _process_exists(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _verify_pid_is_ours(pid, run_dir_str):
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    if not cmdline_path.is_file():
        return False
    raw = cmdline_path.read_bytes().decode("utf-8", errors="replace")
    parts = [p for p in raw.split("\x00") if p]
    return (
        any("npm_verify.py" in p for p in parts)
        and "_serve" in parts
        and run_dir_str in parts
    )


def cmd_start(args):
    paths = run_dirs(args.run_dir)
    if paths["server_json"].exists():
        meta = read_server_meta(paths)
        if meta and _process_exists(meta["pid"]):
            print(
                f"Error: verification instance already running in {paths['root']} (pid {meta['pid']})",
                file=sys.stderr,
            )
            return 1

    for key in ("root", "etc", "state", "log", "evidence", "scratch"):
        paths[key].mkdir(parents=True, exist_ok=True)

    verify_token = secrets.token_hex(16)
    serve_cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "_serve",
        "--run-dir",
        str(paths["root"]),
        "--verify-token",
        verify_token,
        "--access-list-id",
        str(args.access_list_id),
    ]
    if args.seed_list:
        serve_cmd += ["--seed-list", str(Path(args.seed_list).resolve())]

    with open(paths["mock_log"], "ab") as log_fh:
        proc = subprocess.Popen(
            serve_cmd,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=log_fh,
            close_fds=True,
        )

    deadline = time.time() + 10
    meta = None
    while time.time() < deadline:
        if proc.poll() is not None:
            print(
                f"Error: mock server exited early (code {proc.returncode}); see {paths['mock_log']}",
                file=sys.stderr,
            )
            return 1
        if paths["server_json"].is_file():
            meta = read_server_meta(paths)
            try:
                status, payload = http_json(
                    "GET",
                    f"http://127.0.0.1:{meta['port']}/_verify/health",
                    timeout=2,
                )
                if status == 200 and payload.get("token") == verify_token:
                    break
            except Exception:
                pass
        time.sleep(0.05)
    else:
        if _process_exists(proc.pid) and _verify_pid_is_ours(proc.pid, str(paths["root"])):
            os.kill(proc.pid, signal.SIGTERM)
        print("Error: mock server did not become healthy in time", file=sys.stderr)
        return 1

    _write_env(paths, meta)

    seed_output = None
    if args.seed_ips:
        seed_path = Path(args.seed_ips).resolve()
        env = os.environ.copy()
        env.update(
            {
                "CONFIG_DIR": str(paths["etc"]),
                "STATE_DIR": str(paths["state"]),
                "LOG_DIR": str(paths["log"]),
            }
        )
        res = subprocess.run(
            ["bash", str(REPO_ROOT / "bin" / "import_blocklist.sh"), str(seed_path)],
            env=env,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            print(f"Error: seeding blocklist.db failed:\n{res.stderr}", file=sys.stderr)
            return 1
        seed_output = res.stdout.strip()

    out = {
        "ok": True,
        "run_dir": str(paths["root"]),
        "pid": meta["pid"],
        "api_url": meta["api_url"],
        "access_list_id": meta["access_list_id"],
        "config_dir": str(paths["etc"]),
        "state_dir": str(paths["state"]),
        "log_dir": str(paths["log"]),
        "evidence_dir": str(paths["evidence"]),
        "blocklist_db_present": (paths["state"] / "blocklist.db").is_file(),
    }
    if seed_output is not None:
        out["seed_output"] = seed_output
    print(json.dumps(out, indent=2))
    return 0


def cmd_doctor(args):
    paths = run_dirs(args.run_dir)
    checks = []
    ok = True

    def record(name, passed, detail):
        nonlocal ok
        if not passed:
            ok = False
        checks.append({"check": name, "ok": passed, "detail": detail})

    missing_tools = [t for t in REQUIRED_TOOLS if shutil.which(t) is None]
    record(
        "required_tools",
        not missing_tools,
        "all present" if not missing_tools else f"missing: {', '.join(missing_tools)}",
    )

    layout_missing = [
        name
        for name, p in (
            ("etc/.env", paths["etc"] / ".env"),
            ("var-lib", paths["state"]),
            ("var-log", paths["log"]),
            ("evidence", paths["evidence"]),
            ("server.json", paths["server_json"]),
        )
        if not p.exists()
    ]
    record(
        "run_dir_layout",
        not layout_missing,
        "ok" if not layout_missing else f"missing: {', '.join(layout_missing)}",
    )

    meta = read_server_meta(paths) if paths["server_json"].is_file() else None
    if meta:
        pid = meta["pid"]
        alive = _process_exists(pid)
        record("mock_pid_alive", alive, f"pid={pid}")
        try:
            st, health = http_json(
                "GET", f"http://127.0.0.1:{meta['port']}/_verify/health", timeout=3
            )
            owned = (
                st == 200
                and health.get("ok") is True
                and health.get("token") == meta["token"]
                and health.get("pid") == pid
            )
            record("mock_port_owned", owned, f"http={st} port={meta['port']} pid={health.get('pid')}")
        except Exception as exc:
            record("mock_port_owned", False, str(exc))

        try:
            st, tok_body = http_json(
                "POST",
                f"{meta['api_url']}/tokens",
                data={"identity": meta["email"], "secret": meta["password"]},
                timeout=3,
            )
            token = tok_body.get("token") if isinstance(tok_body, dict) else None
            auth_ok = st == 200 and bool(token)
            record("npm_auth", auth_ok, f"http={st}")
            if auth_ok:
                gst, lst = http_json(
                    "GET",
                    f"{meta['api_url']}/nginx/access-lists/{meta['access_list_id']}?expand=clients,items",
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=3,
                )
                valid_list = (
                    gst == 200
                    and isinstance(lst, dict)
                    and isinstance(lst.get("name"), str)
                    and isinstance(lst.get("items"), list)
                    and isinstance(lst.get("clients"), list)
                )
                record("npm_get_access_list", valid_list, f"http={gst}")
            else:
                record("npm_get_access_list", False, "skipped (auth failed)")
        except Exception as exc:
            record("npm_auth", False, str(exc))
            record("npm_get_access_list", False, "skipped (auth exception)")

        # Verify .env points at our mock URL and not production.
        env_text = (paths["etc"] / ".env").read_text() if (paths["etc"] / ".env").is_file() else ""
        points_to_mock = f"NPM_URL={meta['api_url']}" in env_text.splitlines()
        record("env_targets_mock", points_to_mock, meta["api_url"])
    else:
        record("mock_pid_alive", False, "server.json missing")

    db_path = paths["state"] / "blocklist.db"
    db_status = "present" if db_path.is_file() else "absent"
    if db_path.is_file():
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            row_count = conn.execute("SELECT COUNT(*) FROM blocklist").fetchone()[0]
            conn.close()
            db_detail = f"present ({row_count} rows)"
            db_ok = True
        except Exception as exc:
            db_detail = f"unreadable: {exc}"
            db_ok = False
    else:
        db_detail = "absent (expected before import_blocklist.sh)"
        db_ok = True
    record("blocklist_db", db_ok, db_detail)

    result = {
        "ok": ok,
        "run_dir": str(paths["root"]),
        "blocklist_db_status": db_status,
        "checks": checks,
    }
    print(json.dumps(result, indent=2))
    return 0 if ok else 1


def _read_db_rows(db_path):
    if not db_path.is_file():
        return {"exists": False, "rows": []}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT ip, created_at, first_log_line, revoked_at FROM blocklist ORDER BY ip"
        ).fetchall()
    finally:
        conn.close()
    return {
        "exists": True,
        "rows": [
            {
                "ip": r[0],
                "created_at": r[1],
                "first_log_line": r[2],
                "revoked_at": r[3],
            }
            for r in rows
        ],
    }


def _list_files(directory):
    if not directory.is_dir():
        return []
    return sorted(p.name for p in directory.iterdir() if p.is_file())


def cmd_inspect(args):
    paths = run_dirs(args.run_dir)
    meta = read_server_meta(paths)
    if not meta:
        print(f"Error: server.json not found in {paths['root']}", file=sys.stderr)
        return 1
    st, api_state = http_json(
        "GET",
        f"http://127.0.0.1:{meta['port']}/_verify/state",
        headers={"X-Verify-Token": meta["token"]},
        timeout=3,
    )
    if st != 200:
        print(f"Error: failed to read mock state (HTTP {st})", file=sys.stderr)
        return 1

    status_log_path = paths["log"] / "pipeline_status.log"
    status_lines = (
        status_log_path.read_text().splitlines() if status_log_path.is_file() else []
    )
    pending_markers = sorted(
        p.name for p in paths["state"].glob(".apply_pending_*")
    )
    snapshot = {
        "mock": api_state,
        "blocklist_db": _read_db_rows(paths["state"] / "blocklist.db"),
        "access_list_backups": _list_files(paths["state"] / "access_list_backups"),
        "blocklist_backups": _list_files(paths["state"] / "blocklist_backups"),
        "pending_markers": pending_markers,
        "logs_txt_exists": (paths["log"] / "logs.txt").is_file(),
        "pipeline_status_tail": status_lines[-20:],
    }
    text = json.dumps(snapshot, indent=2) + "\n"
    if args.output:
        out_path = Path(args.output)
        if not out_path.is_absolute():
            out_path = paths["evidence"] / out_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text)
    print(text, end="")
    return 0


def cmd_config(args):
    paths = run_dirs(args.run_dir)
    meta = read_server_meta(paths)
    if not meta:
        print(f"Error: server.json not found in {paths['root']}", file=sys.stderr)
        return 1
    body = {}
    if args.auth_status is not None:
        body["auth_status"] = args.auth_status
    if args.get_status is not None:
        body["get_status"] = args.get_status
    if args.put_status is not None:
        body["put_status"] = args.put_status
    if args.put_saves_on_error is not None:
        body["put_saves_on_error"] = args.put_saves_on_error == "true"
    if args.delay is not None:
        body["delay"] = args.delay
    if args.reset_list:
        body["current"] = json.loads(Path(args.reset_list).read_text())
    if args.clear_updates:
        body["clear_updates"] = True
    st, payload = http_json(
        "POST",
        f"http://127.0.0.1:{meta['port']}/_verify/config",
        data=body,
        headers={"X-Verify-Token": meta["token"]},
        timeout=3,
    )
    print(json.dumps(payload, indent=2))
    return 0 if st == 200 else 1


def cmd_run(args):
    paths = run_dirs(args.run_dir)
    script_args = list(args.script_args)
    if script_args and script_args[0] == "--":
        script_args = script_args[1:]
    if not script_args:
        print("Error: specify a script under bin/ after '--'", file=sys.stderr)
        return 1

    script_name = script_args[0]
    script_path = Path(script_name)
    if not script_path.is_absolute():
        candidate = REPO_ROOT / "bin" / script_name
        if candidate.is_file():
            script_path = candidate
        else:
            candidate = REPO_ROOT / script_name
            if candidate.is_file():
                script_path = candidate
    if not script_path.is_file():
        print(f"Error: script not found: {script_name}", file=sys.stderr)
        return 1

    env = os.environ.copy()
    env.update(
        {
            "CONFIG_DIR": str(paths["etc"]),
            "STATE_DIR": str(paths["state"]),
            "LOG_DIR": str(paths["log"]),
        }
    )
    applied_overrides = {}
    for pair in args.env or []:
        if "=" not in pair:
            print(f"Error: invalid --env entry (expected KEY=VALUE): {pair}", file=sys.stderr)
            return 1
        k, v = pair.split("=", 1)
        env[k] = v
        applied_overrides[k] = "<redacted>" if "PASSWORD" in k.upper() else v

    full_cmd = ["bash", str(script_path), *script_args[1:]]
    started_at = utc_now()
    res = subprocess.run(full_cmd, env=env, capture_output=True, text=True)
    finished_at = utc_now()

    sys.stdout.write(res.stdout)
    sys.stderr.write(res.stderr)

    if args.evidence:
        ev_path = Path(args.evidence)
        if not ev_path.is_absolute():
            ev_path = paths["evidence"] / ev_path
        ev_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "command": full_cmd,
            "env_overrides": {
                "CONFIG_DIR": str(paths["etc"]),
                "STATE_DIR": str(paths["state"]),
                "LOG_DIR": str(paths["log"]),
                **applied_overrides,
            },
            "started_at": started_at,
            "finished_at": finished_at,
            "exit_code": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr,
        }
        ev_path.write_text(json.dumps(record, indent=2) + "\n")

    return res.returncode


def cmd_stop(args):
    paths = run_dirs(args.run_dir)
    killed_pid = None

    if paths["server_json"].is_file():
        meta = read_server_meta(paths)
        pid = meta.get("pid") if meta else None
        if pid and _process_exists(pid):
            is_ours = False
            try:
                st, health = http_json(
                    "GET",
                    f"http://127.0.0.1:{meta['port']}/_verify/health",
                    timeout=2,
                )
                is_ours = st == 200 and health.get("token") == meta.get("token")
            except Exception:
                is_ours = _verify_pid_is_ours(pid, str(paths["root"]))

            if not is_ours:
                print(
                    f"Error: refusing to kill pid {pid}; could not verify ownership",
                    file=sys.stderr,
                )
                return 1

            os.kill(pid, signal.SIGTERM)
            deadline = time.time() + 5
            while time.time() < deadline and _process_exists(pid):
                time.sleep(0.05)
            if _process_exists(pid) and _verify_pid_is_ours(pid, str(paths["root"])):
                os.kill(pid, signal.SIGKILL)
            killed_pid = pid

    removed = []
    for key in ("etc", "state", "log", "scratch"):
        if paths[key].exists():
            shutil.rmtree(paths[key])
            removed.append(str(paths[key]))
    for key in ("server_json", "mock_log"):
        if paths[key].exists():
            paths[key].unlink()
            removed.append(str(paths[key]))

    preserved = []
    if paths["evidence"].is_dir():
        preserved = sorted(
            str(p.relative_to(paths["evidence"]))
            for p in paths["evidence"].rglob("*")
            if p.is_file()
        )

    print(
        json.dumps(
            {
                "ok": True,
                "killed_pid": killed_pid,
                "removed_scratch": removed,
                "evidence_dir": str(paths["evidence"]),
                "preserved_evidence": preserved,
            },
            indent=2,
        )
    )
    return 0


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    sp_start = sub.add_parser("start")
    sp_start.add_argument("--run-dir", required=True)
    sp_start.add_argument("--access-list-id", type=int, default=DEFAULT_ACCESS_LIST_ID)
    sp_start.add_argument("--seed-ips", help="Seed blocklist.db via bin/import_blocklist.sh")
    sp_start.add_argument("--seed-list", help="JSON file for initial mock Access List")
    sp_start.set_defaults(func=cmd_start)

    sp_serve = sub.add_parser("_serve")
    sp_serve.add_argument("--run-dir", required=True)
    sp_serve.add_argument("--verify-token", required=True)
    sp_serve.add_argument("--access-list-id", type=int, default=DEFAULT_ACCESS_LIST_ID)
    sp_serve.add_argument("--seed-list")
    sp_serve.set_defaults(func=_serve)

    sp_doctor = sub.add_parser("doctor")
    sp_doctor.add_argument("--run-dir", required=True)
    sp_doctor.set_defaults(func=cmd_doctor)

    sp_inspect = sub.add_parser("inspect")
    sp_inspect.add_argument("--run-dir", required=True)
    sp_inspect.add_argument("--output", help="Save JSON snapshot (relative to evidence/ or absolute)")
    sp_inspect.set_defaults(func=cmd_inspect)

    sp_config = sub.add_parser("config")
    sp_config.add_argument("--run-dir", required=True)
    sp_config.add_argument("--auth-status", type=int)
    sp_config.add_argument("--get-status", type=int)
    sp_config.add_argument("--put-status", type=int)
    sp_config.add_argument("--put-saves-on-error", choices=("true", "false"))
    sp_config.add_argument("--delay", type=float)
    sp_config.add_argument("--reset-list", help="Replace current mock Access List from JSON file")
    sp_config.add_argument("--clear-updates", action="store_true")
    sp_config.set_defaults(func=cmd_config)

    sp_run = sub.add_parser("run")
    sp_run.add_argument("--run-dir", required=True)
    sp_run.add_argument("--env", action="append", help="Extra KEY=VALUE env override")
    sp_run.add_argument("--evidence", help="Save JSON transcript (relative to evidence/ or absolute)")
    sp_run.add_argument("script_args", nargs=argparse.REMAINDER)
    sp_run.set_defaults(func=cmd_run)

    sp_stop = sub.add_parser("stop")
    sp_stop.add_argument("--run-dir", required=True)
    sp_stop.set_defaults(func=cmd_stop)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
