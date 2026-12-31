import json
import os
import shutil
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "bin" / "ngnix.sh"
ROLLBACK_SCRIPT = REPO_ROOT / "bin" / "rollback_access_list.sh"
SCRAPE_SCRIPT = REPO_ROOT / "bin" / "logs_reader_access_list.sh"
IMPORT_SCRIPT = REPO_ROOT / "bin" / "import_blocklist.sh"
REVOKE_SCRIPT = REPO_ROOT / "bin" / "revoke_ip.sh"


ARG_LIMIT = 128 * 1024  # Linux's cap on a single command argument


def make_ips(block, count):
    # Long addresses, so fewer rules are needed to pass ARG_LIMIT.
    return [f"{block}.{100 + i // 10000}.{100 + i // 100 % 100}.{100 + i % 100}"
            for i in range(count)]


def deny_rules(ips):
    return [{"directive": "deny", "address": ip} for ip in ips]


def compact_size(value):
    return len(json.dumps(value, separators=(",", ":")))


def setup_sandbox(directory, *scripts):
    if scripts:
        bin_dir = directory / "bin"
        bin_dir.mkdir(exist_ok=True)
        for script in scripts:
            shutil.copy(script, bin_dir / script.name)
    shutil.copytree(REPO_ROOT / "lib", directory / "lib")


def make_custom_paths(directory):
    """Create etc/, var-lib/ and var-log/, move .env to etc/, return the env overrides."""
    paths = {"CONFIG_DIR": directory / "etc", "STATE_DIR": directory / "var-lib",
             "LOG_DIR": directory / "var-log"}
    for path in paths.values():
        path.mkdir()
    if (directory / ".env").exists():
        (directory / ".env").rename(paths["CONFIG_DIR"] / ".env")
    return {name: str(path) for name, path in paths.items()}


def bad_path_overrides(directory):
    """(variable, env) pairs that every script must reject before writing anything."""
    # Relative path to an existing temp dir: rejected only for being relative.
    return (
        ("LOG_DIR", {"LOG_DIR": str(directory / "missing")}),
        ("STATE_DIR", {"STATE_DIR": os.path.relpath(directory)}),
    )


def make_npm_handler(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, data):
            self.respond_status(200, data)

        def respond_status(self, status, data):
            encoded = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(encoded)

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            if state.auth_status != 200:
                self.respond_status(state.auth_status, {"error": "nope"})
                return
            self.respond({"token": "test-token"})

        def do_GET(self):
            if state.get_status != 200:
                self.respond_status(state.get_status, {"error": "boom"})
                return
            if state.delay:
                time.sleep(state.delay)
            self.respond(state.current)

        def do_PUT(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if state.put_status != 200:
                if state.put_saves_on_error:
                    state.current = body
                self.respond_status(state.put_status, {"error": "boom"})
                return
            state.updates.append(body)
            self.respond(body)

    return Handler


def start_mock_npm(test_case):
    test_case.updates = []
    test_case.auth_status = 200
    test_case.get_status = 200
    test_case.put_status = 200
    test_case.put_saves_on_error = False
    test_case.delay = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_npm_handler(test_case))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    test_case.server = server
    test_case.thread = thread
    test_case.addCleanup(server.server_close)
    test_case.addCleanup(thread.join)
    test_case.addCleanup(server.shutdown)
    (test_case.directory / ".env").write_text(
        f"NPM_URL=http://127.0.0.1:{server.server_port}/api\n"
        "NPM_EMAIL=test@example.invalid\nNPM_PASSWORD=test\nACCESS_LIST_ID=2\n"
    )


class FailurePathsMixin:
    """Failure-path tests shared by Apply and Rollback (both use lib/npm_client.sh).

    Subclasses provide: self.run_script(), self.directory, self.updates,
    self.server, self.status_log_text().
    """

    def assert_fails_loudly(self, result):
        self.assertNotEqual(result.returncode, 0, msg=result.stdout)
        self.assertEqual(self.updates, [])

    def test_auth_failure_fails_loudly(self):
        self.auth_status = 401
        result = self.run_script()
        self.assert_fails_loudly(result)
        self.assertIn("Authentication failed (HTTP 401)", result.stderr)
        self.assertIn("Authentication failed (HTTP 401)", self.status_log_text())

    def test_get_non_200_fails_loudly(self):
        self.get_status = 500
        result = self.run_script()
        self.assert_fails_loudly(result)
        self.assertIn("Failed to fetch access list (HTTP 500)", result.stderr)
        self.assertIn("Failed to fetch access list (HTTP 500)", self.status_log_text())

    def test_put_non_200_fails_loudly(self):
        self.put_status = 500
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("(HTTP 500)", result.stderr)
        self.assertIn("(HTTP 500)", self.status_log_text())

    def test_get_timeout_fails_loudly_and_writes_no_backup(self):
        # Server stalls past NPM_MAX_TIME: GET must fail, not reuse the auth response.
        self.delay = 3
        result = self.run_script(env_extra={"NPM_MAX_TIME": "1"})
        self.assert_fails_loudly(result)
        self.assertIn("curl request failed: GET", result.stderr)
        self.assertIn("curl request failed: GET", self.status_log_text())
        backups = list((self.directory / "access_list_backups").glob("*before_rollback*")) \
            if (self.directory / "access_list_backups").exists() else []
        self.assertEqual(backups, [])
        for f in (self.directory / "access_list_backups").glob("*.json") \
                if (self.directory / "access_list_backups").exists() else []:
            self.assertNotIn("test-token", f.read_text())

    def test_unreachable_server_fails_loudly(self):
        self.server.shutdown()
        self.server.server_close()
        result = self.run_script(env_extra={"NPM_CONNECT_TIMEOUT": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("curl request failed", result.stderr)
        self.assertIn("curl request failed", self.status_log_text())
        self.addCleanup(lambda: None)

    def _run_with_fake_cmd(self, cmd, script_body):
        # lib/npm_client.sh prepends system dirs to PATH, so override the command
        # via a BASH_ENV function in the child shell.
        hook = self.directory / f"fake_{cmd}.sh"
        hook.write_text(f"{cmd}() {{\n{script_body}\n}}\n")
        return self.run_script(env_extra={"BASH_ENV": str(hook)})

    def assert_backup_step_failure(self, command, body, message="Failed to write backup"):
        """A failing Backup step aborts, is logged, leaves no files and sends no PUT."""
        backup_dir = self.directory / "access_list_backups"
        before = set(backup_dir.iterdir()) if backup_dir.exists() else set()
        result = self._run_with_fake_cmd(command, body)
        self.assert_fails_loudly(result)
        self.assertIn(message, result.stderr)
        self.assertIn(message, self.status_log_text())
        after = set(backup_dir.iterdir()) if backup_dir.exists() else set()
        self.assertEqual(after - before, set())

    def test_backup_mkdir_failure_fails_loudly_without_put(self):
        self.assert_backup_step_failure("mkdir", "return 1", "Failed to create backup directory")

    def test_backup_jq_failure_fails_loudly_without_put(self):
        # authenticate/fetch use jq -n/-r/-e; only write_backup calls bare `jq .`.
        self.assert_backup_step_failure(
            "jq", 'if [[ "$1" == "." && $# -eq 1 ]]; then return 1; fi\ncommand jq "$@"'
        )

    def test_backup_publish_failure_fails_loudly_without_put(self):
        self.assert_backup_step_failure("ln", "return 1")

    def test_backup_timestamp_failure_fails_loudly_without_put(self):
        self.assert_backup_step_failure(
            "date", 'if [[ "$1" == "+%Y%m%d_%H%M%S" ]]; then return 1; fi\ncommand date "$@"'
        )


class AccessListUpdateTest(FailurePathsMixin, unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        setup_sandbox(self.directory, SCRIPT)
        self.current = {
            "name": "block-up",
            "satisfy_any": True,
            "pass_auth": True,
            "items": [{"username": "test-user", "password": "masked"}],
            "clients": [
                {"directive": "allow", "address": "all"},
                {"directive": "deny", "address": "203.0.113.7"},
                {"directive": "allow", "address": "0.0.0.0/0"},
            ],
        }
        start_mock_npm(self)

    def run_script(self, env_extra=None):
        seed_blocklist_db(self.directory / "blocklist.db", ["198.51.100.1"])
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=20,
            env={**os.environ, **(env_extra or {})},
        )

    def status_log_text(self):
        log = self.directory / "pipeline_status.log"
        return log.read_text() if log.exists() else ""

    def run_update(self, ips, *args):
        entries = [line for line in ips.splitlines() if line]
        seed_blocklist_db(self.directory / "blocklist.db", entries)
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh"), *args],
            check=True, capture_output=True, text=True, timeout=10,
        )

    def test_denies_precede_allows_and_rules_are_preserved(self):
        self.run_update("203.0.113.7\n198.51.100.1\n198.51.100.1\n")
        self.assertEqual(len(self.updates), 1)
        update = self.updates[0]
        self.assertEqual(update["name"], self.current["name"])
        self.assertEqual(update["satisfy_any"], self.current["satisfy_any"])
        self.assertEqual(update["pass_auth"], self.current["pass_auth"])
        self.assertEqual(update["items"], [{"username": "test-user", "password": ""}])
        self.assertEqual(update["clients"], [
            {"directive": "deny", "address": "198.51.100.1"},
            {"directive": "deny", "address": "203.0.113.7"},
            {"directive": "allow", "address": "0.0.0.0/0"},
            {"directive": "allow", "address": "all"},
        ])

    def test_existing_rules_are_reordered_without_new_ips(self):
        self.run_update("203.0.113.7\n")
        self.assertEqual([rule["directive"] for rule in self.updates[0]["clients"]],
                         ["deny", "allow", "allow"])

    def test_missing_allow_all_is_added_after_denies(self):
        self.current["clients"] = [{"directive": "deny", "address": "203.0.113.7"}]
        self.run_update("")
        self.assertEqual(self.updates[0]["clients"], [
            {"directive": "deny", "address": "203.0.113.7"},
            {"directive": "allow", "address": "all"},
        ])

    def test_missing_allow_all_is_added_after_new_denies(self):
        self.current["clients"] = [{"directive": "deny", "address": "203.0.113.7"}]
        self.run_update("198.51.100.1\n")
        self.assertEqual([r["directive"] for r in self.updates[0]["clients"]],
                         ["deny", "deny", "allow"])
        self.assertEqual(self.updates[0]["clients"][-1],
                         {"directive": "allow", "address": "all"})

    def test_duplicate_blocklist_lines_are_deduped(self):
        self.run_update("198.51.100.1\n198.51.100.1\n203.0.113.7\n")
        denies = [r["address"] for r in self.updates[0]["clients"] if r["directive"] == "deny"]
        self.assertEqual(sorted(denies), ["198.51.100.1", "203.0.113.7"])

    def test_basic_auth_users_preserved_with_blanked_passwords(self):
        self.current["items"] = [
            {"username": "alice", "password": "masked"},
            {"username": "bob", "password": "masked"},
        ]
        self.run_update("198.51.100.1\n")
        self.assertEqual(self.updates[0]["items"], [
            {"username": "alice", "password": ""},
            {"username": "bob", "password": ""},
        ])

    def test_manually_added_deny_survives_apply(self):
        self.current["clients"].append({"directive": "deny", "address": "192.0.2.50"})
        self.run_update("198.51.100.1\n")
        denies = {r["address"] for r in self.updates[0]["clients"] if r["directive"] == "deny"}
        self.assertEqual(denies, {"203.0.113.7", "192.0.2.50", "198.51.100.1"})

    def test_mixed_rules_are_ordered_deny_first_then_by_address(self):
        # Pins the sort contract: denies first, each group ordered by address.
        self.current["clients"] = [
            {"directive": "allow", "address": "all"},
            {"directive": "allow", "address": "10.0.0.0/8"},
            {"directive": "deny", "address": "203.0.113.7"},
            {"directive": "deny", "address": "192.0.2.50"},
        ]
        self.run_update("198.51.100.1\n")
        self.assertEqual(self.updates[0]["clients"], [
            {"directive": "deny", "address": "192.0.2.50"},
            {"directive": "deny", "address": "198.51.100.1"},
            {"directive": "deny", "address": "203.0.113.7"},
            {"directive": "allow", "address": "10.0.0.0/8"},
            {"directive": "allow", "address": "all"},
        ])

    def test_apply_logs_status_record(self):
        self.run_update("198.51.100.1\n")
        self.assertIn("Updated 1 IP(s)", self.status_log_text())

    def set_live_in_sync(self):
        """Live state already equals the plan for Blocklist "203.0.113.7"."""
        self.current["clients"] = [
            {"directive": "deny", "address": "203.0.113.7"},
            {"directive": "allow", "address": "all"},
        ]

    def assert_backup_count(self, count):
        backups = list((self.directory / "access_list_backups").glob("access_list_2_*.json"))
        self.assertEqual(len(backups), count)
        return backups

    def test_apply_without_changes_sends_no_put_and_creates_no_backup(self):
        # Issue #40: planned payload equal to the live Access List (same rules,
        # same order, Allow-all Rule present) -> no PUT, no Backup, no-op reported.
        self.set_live_in_sync()
        self.run_update("203.0.113.7\n")
        self.assertEqual(self.updates, [])
        self.assert_backup_count(0)
        self.assertIn("No changes", self.status_log_text())

    def test_normal_apply_does_not_print_full_json(self):
        # Issue #40: normal runs stay short for the cron log; the full JSON
        # preview belongs to Dry Run only.
        result = self.run_script()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertNotIn('"clients"', result.stdout)
        self.assertIn("Updated 1 IP(s)", result.stdout)

    def test_apply_with_changes_backs_up_live_state_before_put(self):
        # Issue #40 moved the Backup after plan building; a mutating Apply must
        # still snapshot the pre-change live state that Rollback restores.
        self.run_update("198.51.100.1\n")
        self.assertEqual(len(self.updates), 1)
        backups = self.assert_backup_count(1)
        self.assertEqual(json.loads(backups[0].read_text()), self.current)

    def test_dry_run_does_not_update_access_list(self):
        self.run_update("198.51.100.1\n", "--dry-run")
        self.assertEqual(self.updates, [])

    def test_dry_run_previews_same_payload_without_put(self):
        self.current["clients"] = [{"directive": "deny", "address": "203.0.113.7"}]
        seed_blocklist_db(self.directory / "blocklist.db", ["198.51.100.1"])
        preview = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh"), "--dry-run"],
            check=True, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(self.updates, [])
        payload = json.loads(preview.stdout)
        self.assertEqual(
            [rule["directive"] for rule in payload["clients"]],
            ["deny", "deny", "allow"],
        )
        self.assertEqual(payload["clients"][-1], {"directive": "allow", "address": "all"})
        self.assertEqual(
            {rule["address"] for rule in payload["clients"] if rule["directive"] == "deny"},
            {"203.0.113.7", "198.51.100.1"},
        )
        self.assertEqual(payload["items"], [{"username": "test-user", "password": ""}])
        subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            check=True, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(self.updates[0], payload)

    def test_dry_run_reports_changes_for_reorder_only_plan(self):
        # Issue #40: a reorder-only plan has 0 new deny rules but still changes
        # the list; the Dry Run report must not rely on the deny count alone.
        self.current["clients"] = [
            {"directive": "allow", "address": "all"},
            {"directive": "deny", "address": "203.0.113.7"},
        ]
        result = self.run_update("203.0.113.7\n", "--dry-run")
        self.assertEqual(self.updates, [])
        self.assertIn("Access list would change: true", result.stderr)
        self.assertIn("New deny rules to add: 0", result.stderr)
        self.assert_backup_count(1)

    def test_dry_run_reports_no_change_when_plan_matches_live(self):
        # Issue #40: Dry Run is not side-effect free — it still takes a Backup
        # and reports that nothing would change.
        self.set_live_in_sync()
        result = self.run_update("203.0.113.7\n", "--dry-run")
        self.assertEqual(self.updates, [])
        self.assertIn("Access list would change: false", result.stderr)
        self.assert_backup_count(1)

    def test_apply_then_dry_run_then_rollback_restores_pre_apply_state(self):
        # Issue #44: Dry Run backups must not shadow the pre-Apply restore point.
        shutil.copy(ROLLBACK_SCRIPT, self.directory / "bin" / ROLLBACK_SCRIPT.name)
        pre_apply = json.loads(json.dumps(self.current))

        self.run_update("198.51.100.1\n")
        self.assertEqual(len(self.updates), 1)
        # Simulate NPM persisting the Apply so the Dry Run snapshots post-Apply state.
        self.current = json.loads(json.dumps(self.updates[0]))

        # Wait past the 1s timestamp granularity so Dry Run would beat Apply if un-tagged.
        time.sleep(1.1)
        dry_run = self.run_update("198.51.100.1\n", "--dry-run")
        self.assertEqual(dry_run.returncode, 0, msg=dry_run.stderr)
        dry_run_backups = list(
            (self.directory / "access_list_backups").glob("access_list_2_dry_run_*.json")
        )
        self.assertEqual(len(dry_run_backups), 1)
        self.assertEqual(json.loads(dry_run_backups[0].read_text()), self.current)

        rollback = subprocess.run(
            ["bash", str(self.directory / "bin" / "rollback_access_list.sh")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(rollback.returncode, 0, msg=rollback.stderr)
        self.assertNotIn("Warning", rollback.stderr)
        self.assertEqual(len(self.updates), 2)
        self.assertEqual(self.updates[1]["clients"], pre_apply["clients"])
        self.assertEqual(self.updates[1]["name"], pre_apply["name"])
        self.assertEqual(self.updates[1]["satisfy_any"], pre_apply["satisfy_any"])
        self.assertEqual(self.updates[1]["pass_auth"], pre_apply["pass_auth"])
        self.assertEqual(
            self.updates[1]["items"],
            [{"username": "test-user", "password": ""}],
        )

    def test_half_failed_put_is_resent_until_it_succeeds(self):
        # NPM can save the rules and still answer an error (nginx reload failed).
        marker = self.directory / ".apply_pending_2"
        self.put_status, self.put_saves_on_error = 500, True
        self.assertNotEqual(self.run_script().returncode, 0)
        self.assertTrue(marker.exists())

        preview = self.run_update("198.51.100.1\n", "--dry-run")
        self.assertIn("next Apply will re-send", preview.stderr)
        self.assertTrue(marker.exists())
        self.assertEqual(self.updates, [])

        self.put_status = 200
        retry = self.run_script()
        self.assertEqual(retry.returncode, 0, msg=retry.stderr)
        self.assertEqual(len(self.updates), 1)
        self.assertFalse(marker.exists())
        self.assertIn("Retrying unfinished update", self.status_log_text())

        third = self.run_script()
        self.assertEqual(third.returncode, 0, msg=third.stderr)
        self.assertIn("No changes", third.stdout)
        self.assertEqual(len(self.updates), 1)

    def test_uncreatable_marker_fails_loudly_without_put(self):
        (self.directory / ".apply_pending_2").mkdir()
        result = self.run_script()
        self.assert_fails_loudly(result)
        self.assertIn("Failed to create marker", result.stderr)
        self.assertIn("Failed to create marker", self.status_log_text())

    def test_apply_rejects_unexpected_live_response_shapes(self):
        bad_responses = [
            ("empty object", {}),
            ("unrelated object", {"error": "unexpected", "data": []}),
            ("wrong items type", {"name": "block-up", "satisfy_any": True, "pass_auth": True, "items": "bad", "clients": []}),
            ("empty item username", {"name": "block-up", "satisfy_any": True, "pass_auth": True, "items": [{"username": ""}], "clients": []}),
            ("wrong clients type", {"name": "block-up", "satisfy_any": True, "pass_auth": True, "items": [], "clients": "bad"}),
            ("client missing address", {"name": "block-up", "satisfy_any": True, "pass_auth": True, "items": [], "clients": [{"directive": "deny"}]}),
            ("top-level array", []),
        ]
        backup_dir = self.directory / "access_list_backups"
        status_log = self.directory / "pipeline_status.log"
        for label, payload in bad_responses:
            with self.subTest(label=label):
                if status_log.exists():
                    status_log.unlink()
                self.current = payload
                result = self.run_script()
                self.assert_fails_loudly(result)
                self.assertTrue(self.status_log_text().strip(), msg=f"empty status log for {label}")
                self.assertIn("not a valid Access List", result.stderr)
                self.assertIn("not a valid Access List", self.status_log_text())
                self.assertEqual(list(backup_dir.glob("*.json")) if backup_dir.exists() else [], [])

    def test_dry_run_handles_payload_larger_than_one_argument(self):
        # Linux caps a single command argument at 128 KiB.
        ips = "".join(f"10.0.{i // 250}.{i % 250 + 1}\n" for i in range(1900))
        result = self.run_update(ips, "--dry-run")
        self.assertGreater(len(result.stdout), 128 * 1024)
        self.assertIn("Access list would change: true", result.stderr)

    def test_apply_handles_access_list_and_blocklist_larger_than_one_argument(self):
        # Issue #41: existing-deny list, new-deny list, live state, payload and
        # Backup are each larger than one argument may be.
        existing_ips, new_ips = make_ips(101, 8000), make_ips(102, 3500)
        self.current["clients"] = deny_rules(existing_ips) + [
            {"directive": "allow", "address": "all"}
        ]
        self.assertGreater(compact_size(existing_ips), ARG_LIMIT)
        self.assertGreater(compact_size(deny_rules(new_ips)), ARG_LIMIT)
        temp_dir = self.directory / "tmp"
        temp_dir.mkdir()
        # One already-denied address checks the existing-deny filter.
        seed_blocklist_db(self.directory / "blocklist.db", [existing_ips[0], *new_ips])

        def apply():
            return subprocess.run(
                ["bash", str(self.directory / "bin" / "ngnix.sh")],
                capture_output=True, text=True, timeout=60,
                env={**os.environ, "TMPDIR": str(temp_dir)},
            )

        result = apply()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn(f"Updated {len(new_ips)} IP(s)", result.stdout)
        self.assertEqual(len(self.updates), 1)
        sent = self.updates[0]
        self.assertEqual(sent["clients"], deny_rules(existing_ips + new_ips) + [
            {"directive": "allow", "address": "all"}
        ])
        backups = self.assert_backup_count(1)
        self.assertEqual(json.loads(backups[0].read_text()), self.current)
        self.assertEqual(list(temp_dir.iterdir()), [])

        # The no-op skip still holds at this size.
        self.current = sent
        repeat = apply()
        self.assertEqual(repeat.returncode, 0, msg=repeat.stderr)
        self.assertIn("No changes", repeat.stdout)
        self.assertEqual(len(self.updates), 1)

    # --- Ticket #13: Apply validates Blocklist at trust boundary ---

    def run_apply_with_blocklist(self, entries):
        """Seed raw Blocklist ip entries into SQLite, run Apply, return (result, applied denies)."""
        db_path = self.directory / "blocklist.db"
        seed_blocklist_db(db_path, entries)
        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, errors="replace", timeout=10,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        existing = {r["address"] for r in self.current["clients"] if r["directive"] == "deny"}
        denies = set()
        if self.updates:
            denies = {r["address"] for r in self.updates[0]["clients"] if r["directive"] == "deny"}
        # Only report denies this run added (the mock list already holds some).
        return result, denies - existing

    def test_apply_rejects_crlf_lines(self):
        # CRLF remnants are malformed: rejected, never applied, never deleted.
        entries = ["198.51.100.1\r", "203.0.113.50"]
        result, denies = self.run_apply_with_blocklist(entries)
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(denies, {"203.0.113.50"})
        self.assertIn("198.51.100.1\\r", result.stderr)
        self.assertIn("1 malformed line(s) rejected", self.status_log_text())
        # Append-only: DB row untouched.
        self.assertEqual(set(query_blocklist_rows(self.directory / "blocklist.db").keys()), set(entries))

    def test_apply_reports_bare_cr_line(self):
        # A line holding only "\r" must be reported, not silently dropped.
        result, denies = self.run_apply_with_blocklist(["198.51.100.1", "\r"])
        self.assertEqual(denies, {"198.51.100.1"})
        self.assertIn("malformed", result.stderr.lower())
        self.assertIn("1 malformed line(s) rejected", self.status_log_text())

    def test_apply_rejects_whitespace_only_lines(self):
        # Whitespace-only and padded lines are rejected and reported, not applied.
        result, denies = self.run_apply_with_blocklist(
            ["198.51.100.1", "   ", "\t", " 203.0.113.9 ", "203.0.113.7"]
        )
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(denies, {"198.51.100.1"})
        self.assertEqual(result.stderr.lower().count("rejecting malformed line"), 3)
        self.assertIn("' 203.0.113.9 '", result.stderr)
        self.assertIn("3 malformed line(s) rejected", self.status_log_text())

    def test_apply_rejects_non_ipv4_garbage(self):
        # Non-IPv4 garbage must not become deny rules.
        result, denies = self.run_apply_with_blocklist(
            ["198.51.100.1", "not-an-ip", "999.999.999.999", "203.0.113.7"]
        )
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(denies, {"198.51.100.1"})
        self.assertIn("not-an-ip", result.stderr)
        self.assertIn("999.999.999.999", result.stderr)
        self.assertIn("2 malformed line(s) rejected", self.status_log_text())

    def test_apply_rejects_leading_zero_and_boundary_octets_without_bash_errors(self):
        entries = [
            "0.0.0.0", "10.0.0.1", "255.255.255.255",
            "08.09.1.1", "008.1.1.1", "010.1.1.1", "256.0.0.1",
            "203.0.113.7",
        ]
        result, denies = self.run_apply_with_blocklist(entries)
        self.assertEqual(denies, {"0.0.0.0", "10.0.0.1", "255.255.255.255"})
        self.assertNotIn("value too great for base", result.stderr.lower())
        for bad in ("08.09.1.1", "008.1.1.1", "010.1.1.1", "256.0.0.1"):
            self.assertIn(f"'{bad}'", result.stderr)
        self.assertIn("4 malformed line(s) rejected", self.status_log_text())
        self.assertEqual(set(query_blocklist_rows(self.directory / "blocklist.db").keys()), set(entries))

    def test_apply_rejects_raw_non_ascii_bytes_and_preserves_valid_ips(self):
        db_path = self.directory / "blocklist.db"
        seed_blocklist_db(db_path, ["198.51.100.1", "203.0.113.7"])
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "INSERT INTO blocklist (ip, created_at, first_log_line, revoked_at) "
                "VALUES (CAST(X'FF0D' AS TEXT), '', '', '')"
            )
            conn.commit()
        finally:
            conn.close()

        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr.decode("utf-8", errors="replace"))
        self.assertEqual(len(self.updates), 1)
        denies = {r["address"] for r in self.updates[0]["clients"] if r["directive"] == "deny"}
        self.assertEqual(denies, {"198.51.100.1", "203.0.113.7"})
        self.assertIn(b"'\xff\\r'", result.stderr)
        status_bytes = (self.directory / "pipeline_status.log").read_bytes()
        self.assertIn(b"1 malformed line(s) rejected", status_bytes)
        self.assertIn(b"WARNING: Rejected malformed line: '\xff\\r'", status_bytes)
        # Append-only: raw non-ASCII row stays intact in SQLite.
        conn = sqlite3.connect(str(db_path))
        try:
            hex_rows = {
                row[0] for row in conn.execute("SELECT hex(CAST(ip AS BLOB)) FROM blocklist").fetchall()
            }
        finally:
            conn.close()
        self.assertIn("FF0D", hex_rows)
        self.assertEqual(len(hex_rows), 3)

    def test_apply_mixed_valid_and_invalid_only_applies_valid(self):
        # Mixed fixture: only well-formed IPs become deny rules; the rest are reported.
        result, denies = self.run_apply_with_blocklist(
            ["198.51.100.1", "garbage", "   ", "10.0.0.1\r", "203.0.113.7"]
        )
        self.assertEqual(denies, {"198.51.100.1"})
        self.assertEqual(result.stderr.lower().count("rejecting malformed line"), 3)
        self.assertIn("3 malformed line(s) rejected", self.status_log_text())

    def test_apply_all_malformed_blocklist_adds_no_denies(self):
        # Every line malformed: Apply still succeeds and adds no deny rules.
        result, denies = self.run_apply_with_blocklist(["garbage", "   ", "1.2.3"])
        self.assertEqual(denies, set())
        self.assertEqual(result.stderr.lower().count("rejecting malformed line"), 3)
        self.assertIn("3 malformed line(s) rejected", self.status_log_text())

    def test_apply_does_not_modify_blocklist_with_malformed_lines(self):
        # Append-only invariant: malformed rows are never deleted from blocklist.db.
        entries = ["198.51.100.1", "garbage", "10.0.0.2\r", "203.0.113.7"]
        self.run_apply_with_blocklist(entries)
        self.assertEqual(set(query_blocklist_rows(self.directory / "blocklist.db").keys()), set(entries))

    def test_apply_ignores_revoked_ips(self):
        seed_blocklist_db(self.directory / "blocklist.db", [
            ("198.51.100.1", "2026-12-01T00:00:00Z", "active", ""),
            ("198.51.100.99", "2026-12-01T00:00:00Z", "revoked", "2026-12-02T00:00:00Z"),
        ])
        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        denies = {r["address"] for r in self.updates[0]["clients"] if r["directive"] == "deny"}
        self.assertIn("198.51.100.1", denies)
        self.assertNotIn("198.51.100.99", denies)

    def test_apply_missing_database_fails_without_creating_it_or_put(self):
        db_path = self.directory / "blocklist.db"
        if db_path.exists():
            db_path.unlink()
        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.updates, [])
        self.assertFalse(db_path.exists())
        self.assertIn("not found", result.stderr.lower())
        self.assertIn("Blocklist database", self.status_log_text())

    def test_apply_unreadable_database_fails_without_put(self):
        if os.geteuid() == 0:
            self.skipTest("chmod 0200 does not block reads as root")
        db_path = self.directory / "blocklist.db"
        seed_blocklist_db(db_path, ["198.51.100.1"])
        db_path.chmod(0o200)
        self.addCleanup(lambda: db_path.chmod(0o644) if db_path.exists() else None)
        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.updates, [])
        self.assertIn("unreadable", result.stderr.lower())
        self.assertIn("Blocklist database not found or unreadable", self.status_log_text())

    def test_apply_query_failure_fails_loudly_without_put(self):
        (self.directory / "blocklist.db").write_text("not a sqlite database")
        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.updates, [])
        self.assertIn("Failed to read active IPs", result.stderr)
        self.assertIn("Failed to read active IPs", self.status_log_text())
        self.assertNotIn("failed at line", result.stderr)

    def assert_blocklist_read_failure(self, hook_body, message):
        hook = self.directory / "hook.sh"
        hook.write_text(hook_body)
        result = self.run_script(env_extra={"BASH_ENV": str(hook)})
        self.assert_fails_loudly(result)
        self.assertIn(message, result.stderr)
        self.assertIn(message, self.status_log_text())

    def test_apply_unwritable_valid_ips_file_fails_without_put(self):
        # A directory where the output file goes blocks the write, even for root.
        self.assert_blocklist_read_failure(
            'mktemp() {\n'
            '  [[ "${1:-}" == -d ]] || { command mktemp "$@"; return; }\n'
            '  local dir\n'
            '  dir=$(command mktemp -d) && command mkdir "$dir/valid_ips_file" && echo "$dir"\n'
            '}\n',
            "Failed to write valid IPs file",
        )

    def test_apply_query_failing_after_partial_output_fails_without_put(self):
        self.assert_blocklist_read_failure(
            "sqlite3() { echo 198.51.100.1; return 1; }\n", "Failed to read active IPs"
        )

    def test_apply_and_dry_run_work_without_legacy_blocklist_modules(self):
        for legacy in ("blocklist.sh", "ipv4_validator.sh"):
            self.assertFalse((self.directory / "lib" / legacy).exists())
        seed_blocklist_db(self.directory / "blocklist.db", ["198.51.100.1", "garbage", "10.0.0.2\r"])

        preview = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh"), "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(preview.returncode, 0, msg=preview.stderr)
        self.assertEqual(self.updates, [])
        preview_denies = {r["address"] for r in json.loads(preview.stdout)["clients"] if r["directive"] == "deny"}
        self.assertIn("198.51.100.1", preview_denies)
        self.assertIn("10.0.0.2\\r", preview.stderr)

        applied = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(applied.returncode, 0, msg=applied.stderr)
        self.assertEqual(len(self.updates), 1)
        applied_denies = {r["address"] for r in self.updates[0]["clients"] if r["directive"] == "deny"}
        self.assertEqual(applied_denies, {"198.51.100.1", "203.0.113.7"})
        self.assertIn("2 malformed line(s) rejected", self.status_log_text())

    def test_dry_run_after_import_matches_imported_ips(self):
        shutil.copy(IMPORT_SCRIPT, self.directory / "bin" / IMPORT_SCRIPT.name)
        source_file = self.directory / "client_ips.txt"
        # Unsorted, with a duplicate and a deny that is already live (203.0.113.7).
        source_file.write_text("203.0.113.7\n198.51.100.1\n192.0.2.42\n198.51.100.1\n")
        imported = subprocess.run(
            ["bash", str(self.directory / "bin" / "import_blocklist.sh")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(imported.returncode, 0, msg=imported.stderr)
        source_file.unlink()
        preview = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh"), "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(preview.returncode, 0, msg=preview.stderr)
        self.assertEqual(self.updates, [])
        # The whole payload the text Blocklist produced for this file.
        self.assertEqual(json.loads(preview.stdout), {
            "name": "block-up",
            "satisfy_any": True,
            "pass_auth": True,
            "items": [{"username": "test-user", "password": ""}],
            "clients": [
                *deny_rules(["192.0.2.42", "198.51.100.1", "203.0.113.7"]),
                {"directive": "allow", "address": "0.0.0.0/0"},
                {"directive": "allow", "address": "all"},
            ],
        })

    def test_custom_paths_preserve_apply_invariants_and_isolate_repo_root(self):
        env = make_custom_paths(self.directory)
        state_dir = self.directory / "var-lib"
        log_dir = self.directory / "var-log"
        seed_blocklist_db(state_dir / "blocklist.db", ["203.0.113.7", "198.51.100.1", "198.51.100.1"])

        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, **env},
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(len(self.updates), 1)
        update = self.updates[0]
        self.assertEqual(update["items"], [{"username": "test-user", "password": ""}])
        self.assertEqual(update["clients"], [
            {"directive": "deny", "address": "198.51.100.1"},
            {"directive": "deny", "address": "203.0.113.7"},
            {"directive": "allow", "address": "0.0.0.0/0"},
            {"directive": "allow", "address": "all"},
        ])
        self.assertEqual(len(list((state_dir / "access_list_backups").glob("access_list_2_*.json"))), 1)
        self.assertIn("Updated 1 IP(s)", (log_dir / "pipeline_status.log").read_text())
        self.assertFalse((self.directory / "blocklist.db").exists())
        self.assertFalse((self.directory / "access_list_backups").exists())
        self.assertFalse((self.directory / "pipeline_status.log").exists())

    def test_custom_state_dir_ignores_repo_root_blocklist_and_fails_without_put(self):
        env = make_custom_paths(self.directory)
        state_dir = self.directory / "var-lib"
        log_dir = self.directory / "var-log"
        # Decoy DB in repo root must NOT be read when STATE_DIR is set.
        seed_blocklist_db(self.directory / "blocklist.db", ["198.51.100.1"])

        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, **env},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.updates, [])
        self.assertFalse((state_dir / "blocklist.db").exists())
        self.assertIn("Blocklist database not found", result.stderr)
        self.assertIn(str(state_dir / "blocklist.db"), (log_dir / "pipeline_status.log").read_text())

    def test_custom_state_dir_uses_its_own_pending_marker(self):
        env = make_custom_paths(self.directory)
        state_dir = self.directory / "var-lib"
        log_dir = self.directory / "var-log"
        self.current["clients"] = [
            {"directive": "deny", "address": "198.51.100.1"},
            {"directive": "allow", "address": "all"},
        ]
        seed_blocklist_db(state_dir / "blocklist.db", ["198.51.100.1"])
        marker = state_dir / ".apply_pending_2"
        marker.touch()

        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, **env},
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(len(self.updates), 1)
        self.assertFalse(marker.exists())
        self.assertFalse((self.directory / ".apply_pending_2").exists())

    def test_env_file_defining_a_path_variable_fails_without_put(self):
        original = (self.directory / ".env").read_text()
        for name in ("CONFIG_DIR", "STATE_DIR", "LOG_DIR"):
            with self.subTest(name=name):
                (self.directory / ".env").write_text(f"{original}{name}={self.directory}\n")
                result = self.run_script()
                self.assert_fails_loudly(result)
                self.assertIn(f"{name} cannot be set in", result.stderr)

    def test_bad_path_override_fails_without_put(self):
        for name, env in bad_path_overrides(self.directory):
            with self.subTest(name=name):
                result = self.run_script(env_extra=env)
                self.assert_fails_loudly(result)
                self.assertIn(f"{name} must be an absolute path", result.stderr)

    def test_apply_and_dry_run_work_without_backup_naming(self):
        (self.directory / "lib" / "backup_naming.sh").unlink()
        seed_blocklist_db(self.directory / "blocklist.db", ["198.51.100.1"])
        backup_dir = self.directory / "access_list_backups"

        preview = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh"), "--dry-run"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(preview.returncode, 0, msg=preview.stderr)
        self.assertEqual(self.updates, [])
        self.assertEqual(len(list(backup_dir.glob("access_list_2_dry_run_*.json"))), 1)

        applied = subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(applied.returncode, 0, msg=applied.stderr)
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(len(list(backup_dir.glob("access_list_2_[0-9]*.json"))), 1)
        self.assertFalse((self.directory / ".apply_pending_2").exists())

    def test_same_second_backups_leave_two_distinct_files(self):
        hook = self.directory / "fake_date.sh"
        hook.write_text(
            'date() {\n  if [[ "$1" == "+%Y%m%d_%H%M%S" ]]; then echo "20261227_120000"; return; fi\n'
            '  command date "$@"\n}\n'
        )
        backup_dir = self.directory / "access_list_backups"
        cases = [
            ("apply", (), "access_list_2_20261227_120000.json", "access_list_2_20261227_120000_1.json"),
            ("dry_run", ("--dry-run",), "access_list_2_dry_run_20261227_120000.json", "access_list_2_dry_run_20261227_120000_1.json"),
        ]
        seed_blocklist_db(self.directory / "blocklist.db", ["198.51.100.1"])
        env = {**os.environ, "BASH_ENV": str(hook)}
        for label, extra_args, first_name, second_name in cases:
            with self.subTest(kind=label):
                if backup_dir.exists():
                    shutil.rmtree(backup_dir)
                self.current["name"] = f"{label}-1"
                first = subprocess.run(
                    ["bash", str(self.directory / "bin" / "ngnix.sh"), *extra_args],
                    capture_output=True, text=True, timeout=10, env=env,
                )
                self.assertEqual(first.returncode, 0, msg=first.stderr)
                self.current["name"] = f"{label}-2"
                second = subprocess.run(
                    ["bash", str(self.directory / "bin" / "ngnix.sh"), *extra_args],
                    capture_output=True, text=True, timeout=10, env=env,
                )
                self.assertEqual(second.returncode, 0, msg=second.stderr)
                first_path = backup_dir / first_name
                second_path = backup_dir / second_name
                self.assertTrue(first_path.is_file(), msg=list(backup_dir.iterdir()))
                self.assertTrue(second_path.is_file(), msg=list(backup_dir.iterdir()))
                self.assertEqual(json.loads(first_path.read_text())["name"], f"{label}-1")
                self.assertEqual(json.loads(second_path.read_text())["name"], f"{label}-2")

    def test_same_second_concurrent_backups_leave_two_distinct_files(self):
        hook = self.directory / "fake_date.sh"
        hook.write_text(
            'date() {\n  if [[ "$1" == "+%Y%m%d_%H%M%S" ]]; then echo "20261227_120000"; return; fi\n'
            '  command date "$@"\n}\n'
        )
        seed_blocklist_db(self.directory / "blocklist.db", ["198.51.100.1"])
        env = {**os.environ, "BASH_ENV": str(hook)}
        cmd = ["bash", str(self.directory / "bin" / "ngnix.sh")]
        p1 = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        p2 = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        _, err1 = p1.communicate(timeout=20)
        _, err2 = p2.communicate(timeout=20)
        self.assertEqual(p1.returncode, 0, msg=err1)
        self.assertEqual(p2.returncode, 0, msg=err2)
        files = sorted((self.directory / "access_list_backups").glob("access_list_2_20261227_120000*.json"))
        self.assertEqual(len(files), 2, msg=files)
        for path in files:
            self.assertEqual(json.loads(path.read_text()), self.current)
        self.assertEqual(len(self.updates), 2)

    def test_backup_permissions_follow_umask(self):
        hook = self.directory / "umask.sh"
        hook.write_text("umask 022\n")
        result = self.run_script(env_extra={"BASH_ENV": str(hook)})
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        backups = list((self.directory / "access_list_backups").glob("access_list_2_*.json"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].stat().st_mode & 0o777, 0o644)

    def test_apply_backup_failure_creates_no_marker_and_skips_put(self):
        result = self._run_with_fake_cmd("ln", "return 1")
        self.assert_fails_loudly(result)
        self.assertIn("Failed to write backup", result.stderr)
        self.assertFalse((self.directory / ".apply_pending_2").exists())
        backup_dir = self.directory / "access_list_backups"
        self.assertEqual(list(backup_dir.glob("*.json")) if backup_dir.exists() else [], [])

    def test_apply_marker_removal_failure_warns_and_succeeds(self):
        marker = self.directory / ".apply_pending_2"
        result = self._run_with_fake_cmd(
            "rm",
            f'if [[ "$*" == *"{marker}"* ]]; then return 1; fi\ncommand rm "$@"',
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(len(self.updates), 1)
        self.assertIn("WARNING: Failed to remove marker", result.stderr)
        self.assertIn("WARNING: Failed to remove marker", self.status_log_text())
        self.assertTrue(marker.exists())


class RollbackTest(FailurePathsMixin, unittest.TestCase):
    """Harness for rollback_access_list.sh against a mock NPM."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        setup_sandbox(self.directory, ROLLBACK_SCRIPT)

        self.backup_fixture = {
            "name": "block-up",
            "satisfy_any": True,
            "pass_auth": True,
            "items": [{"username": "admin", "password": "masked"}],
            "clients": [
                {"directive": "allow", "address": "all"},
                {"directive": "deny", "address": "10.0.0.1"},
            ],
        }

        self.current = {
            "name": "block-up",
            "satisfy_any": True,
            "pass_auth": True,
            "items": [{"username": "admin", "password": "masked"}],
            "clients": [
                {"directive": "allow", "address": "all"},
                {"directive": "deny", "address": "10.0.0.1"},
                {"directive": "deny", "address": "192.168.1.1"},
            ],
        }

        start_mock_npm(self)

        # Create backup dir with fixture
        backup_dir = self.directory / "access_list_backups"
        backup_dir.mkdir()
        backup_file = backup_dir / "access_list_2_20260101_120000.json"
        backup_file.write_text(json.dumps(self.backup_fixture, indent=2))

    def run_script(self, env_extra=None):
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "rollback_access_list.sh")],
            capture_output=True, text=True, timeout=20,
            env={**os.environ, **(env_extra or {})},
        )

    def status_log_text(self):
        log = self.directory / "pipeline_status.log"
        return log.read_text() if log.exists() else ""

    def run_rollback(self, *args):
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "rollback_access_list.sh"), *args],
            capture_output=True, text=True, timeout=10,
        )

    def test_rollback_restores_backup_with_password_blanking(self):
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(len(self.updates), 1)
        update = self.updates[0]
        # Password blanking: API never returns passwords
        self.assertEqual(update["items"], [{"username": "admin", "password": ""}])

    def test_rollback_preserves_allow_all(self):
        # Backup without allow-all
        self.backup_fixture["clients"] = [{"directive": "deny", "address": "10.0.0.1"}]
        backup_dir = self.directory / "access_list_backups"
        backup_file = backup_dir / "access_list_2_20260101_120000.json"
        backup_file.write_text(json.dumps(self.backup_fixture, indent=2))

        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        update = self.updates[0]
        directives = [c["directive"] for c in update["clients"]]
        self.assertIn("allow", directives)
        # Verify allow-all is present
        allow_all = [c for c in update["clients"] if c["directive"] == "allow" and c["address"] == "all"]
        self.assertEqual(len(allow_all), 1)

    def test_rollback_sends_correct_payload_structure(self):
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        update = self.updates[0]
        self.assertEqual(update["name"], self.backup_fixture["name"])
        self.assertEqual(update["satisfy_any"], self.backup_fixture["satisfy_any"])
        self.assertEqual(update["pass_auth"], self.backup_fixture["pass_auth"])

    def test_rollback_dedupes_duplicate_clients(self):
        # Backup with duplicate deny entries — rollback must dedupe them
        self.backup_fixture["clients"] = [
            {"directive": "deny", "address": "10.0.0.1"},
            {"directive": "deny", "address": "10.0.0.1"},
            {"directive": "allow", "address": "all"},
        ]
        backup_dir = self.directory / "access_list_backups"
        backup_file = backup_dir / "access_list_2_20260101_120000.json"
        backup_file.write_text(json.dumps(self.backup_fixture, indent=2))

        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        update = self.updates[0]
        # Deduped: 10.0.0.1 appears only once
        deny_ips = [c["address"] for c in update["clients"] if c["directive"] == "deny"]
        self.assertEqual(deny_ips, ["10.0.0.1"])

    def test_rollback_preserves_backup_order_no_deny_first_sort(self):
        # Backup with allow before deny — rollback preserves that order (no sort)
        self.backup_fixture["clients"] = [
            {"directive": "allow", "address": "0.0.0.0/0"},
            {"directive": "deny", "address": "10.0.0.1"},
            {"directive": "allow", "address": "all"},
        ]
        backup_dir = self.directory / "access_list_backups"
        backup_file = backup_dir / "access_list_2_20260101_120000.json"
        backup_file.write_text(json.dumps(self.backup_fixture, indent=2))

        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        update = self.updates[0]
        # Order preserved: allow, deny, allow (no deny-first sort)
        directives = [c["directive"] for c in update["clients"]]
        self.assertEqual(directives, ["allow", "deny", "allow"])

    def test_rollback_handles_backup_larger_than_one_argument(self):
        # Issue #41: Backup, live state and restore payload all exceed the limit.
        allow_all = {"directive": "allow", "address": "all"}
        self.backup_fixture["clients"] = deny_rules(make_ips(103, 3500)) + [allow_all]
        self.current["clients"] = deny_rules(make_ips(104, 3500)) + [allow_all]
        self.assertGreater(compact_size(self.backup_fixture), ARG_LIMIT)
        self.assertGreater(compact_size(self.current), ARG_LIMIT)
        backup_dir = self.directory / "access_list_backups"
        (backup_dir / "access_list_2_20260101_120000.json").write_text(
            json.dumps(self.backup_fixture)
        )

        result = self.run_script()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(self.updates[0]["clients"], self.backup_fixture["clients"])
        safety = list(backup_dir.glob("access_list_2_before_rollback_*.json"))
        self.assertEqual(json.loads(safety[0].read_text()), self.current)

    def test_rollback_rejects_backup_with_several_documents(self):
        (self.directory / "access_list_backups" / "access_list_2_20260101_120000.json").write_text(
            json.dumps(self.backup_fixture) + "\n[]\n"
        )
        result = self.run_script()
        self.assert_fails_loudly(result)
        self.assertIn("exactly one Access List document", result.stderr)
        self.assertIn("Failed to build restore payload", self.status_log_text())

    def test_rollback_rejects_non_access_list_backups(self):
        bad_backups = [
            ("empty object", {}),
            ("top-level array", []),
            ("unrelated object", {"error": "not found", "status": 404}),
            ("wrong clients type", {"name": "block-up", "satisfy_any": True, "pass_auth": True, "items": [], "clients": "not-a-list"}),
            ("invalid client directive", {"name": "block-up", "satisfy_any": True, "pass_auth": True, "items": [], "clients": [{"directive": "drop", "address": "10.0.0.1"}]}),
            ("item missing username", {"name": "block-up", "satisfy_any": True, "pass_auth": True, "items": [{}], "clients": []}),
            ("empty item username", {"name": "block-up", "satisfy_any": True, "pass_auth": True, "items": [{"username": ""}], "clients": []}),
        ]
        backup_dir = self.directory / "access_list_backups"
        backup_file = backup_dir / "access_list_2_20260101_120000.json"
        status_log = self.directory / "pipeline_status.log"
        for label, payload in bad_backups:
            with self.subTest(label=label):
                if status_log.exists():
                    status_log.unlink()
                backup_file.write_text(json.dumps(payload) + "\n")
                result = self.run_script()
                self.assert_fails_loudly(result)
                self.assertIn("not a valid Access List", result.stderr)
                self.assertIn("not a valid Access List", self.status_log_text())
                self.assertEqual(list(backup_dir.glob("access_list_2_before_rollback_*.json")), [])

    def test_rollback_rejects_unexpected_live_response_shape(self):
        backup_dir = self.directory / "access_list_backups"
        for label, payload in [("empty object", {}), ("top-level array", [])]:
            with self.subTest(label=label):
                self.current = payload
                result = self.run_script()
                self.assert_fails_loudly(result)
                self.assertIn("not a valid Access List", result.stderr)
                self.assertIn("not a valid Access List", self.status_log_text())
                self.assertEqual(list(backup_dir.glob("access_list_2_before_rollback_*.json")), [])

    def test_rollback_writes_safety_backup_and_status_record(self):
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        safety = list((self.directory / "access_list_backups").glob("access_list_2_before_rollback_*.json"))
        self.assertEqual(len(safety), 1)
        self.assertEqual(json.loads(safety[0].read_text()), self.current)
        self.assertIn("Restored access list 2", self.status_log_text())

    def test_default_selection_ignores_before_rollback_snapshots(self):
        # A safety snapshot sorts after digit timestamps; it must not be picked by default.
        backup_dir = self.directory / "access_list_backups"
        snapshot = dict(self.backup_fixture, clients=[{"directive": "deny", "address": "172.16.0.9"}])
        (backup_dir / "access_list_2_before_rollback_20260102_000000.json").write_text(json.dumps(snapshot))
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        addresses = {c["address"] for c in self.updates[0]["clients"]}
        self.assertIn("10.0.0.1", addresses)
        self.assertNotIn("172.16.0.9", addresses)

    def test_newer_apply_wins_over_older_safety_by_timestamp(self):
        # Newer Apply backup (20260103) + older safety backup (20260102) → Apply wins.
        # This verifies timestamp-based selection, not lexicographic order.
        backup_dir = self.directory / "access_list_backups"
        # Newer Apply backup with distinct IP
        newer_apply = dict(self.backup_fixture, clients=[{"directive": "deny", "address": "10.10.10.10"}])
        (backup_dir / "access_list_2_20260103_150000.json").write_text(json.dumps(newer_apply))
        # Older safety backup with different IP
        older_safety = dict(self.backup_fixture, clients=[{"directive": "deny", "address": "172.16.0.9"}])
        (backup_dir / "access_list_2_before_rollback_20260102_120000.json").write_text(json.dumps(older_safety))
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        addresses = {c["address"] for c in self.updates[0]["clients"]}
        self.assertIn("10.10.10.10", addresses)
        self.assertNotIn("172.16.0.9", addresses)

    def test_only_safety_backups_gives_clear_error(self):
        # When only before_rollback backups exist, default selection must fail with a clear error.
        backup_dir = self.directory / "access_list_backups"
        # Remove the Apply backup created in setUp
        for f in backup_dir.glob("access_list_2_*.json"):
            if "before_rollback" not in f.name:
                f.unlink()
        # Add only a safety backup
        safety = dict(self.backup_fixture, clients=[{"directive": "deny", "address": "172.16.0.9"}])
        (backup_dir / "access_list_2_before_rollback_20260102_000000.json").write_text(json.dumps(safety))
        result = self.run_rollback()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No backup files found", result.stderr)

    def test_empty_backup_directory_gives_clear_error(self):
        # When the backup directory exists but is empty, rollback must fail with a clear error.
        backup_dir = self.directory / "access_list_backups"
        for f in backup_dir.iterdir():
            f.unlink()
        result = self.run_rollback()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No backup files found", result.stderr)

    def test_explicit_path_resolution(self):
        # Explicit absolute path to a backup file works.
        backup_dir = self.directory / "access_list_backups"
        explicit_backup = dict(self.backup_fixture, clients=[{"directive": "deny", "address": "192.168.99.1"}])
        explicit_file = backup_dir / "access_list_2_20260105_090000.json"
        explicit_file.write_text(json.dumps(explicit_backup))
        result = self.run_rollback(str(explicit_file))
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        addresses = {c["address"] for c in self.updates[0]["clients"]}
        self.assertIn("192.168.99.1", addresses)

    def test_explicit_name_resolution(self):
        # Bare filename (no path) resolves inside BACKUP_DIR.
        backup_dir = self.directory / "access_list_backups"
        named_backup = dict(self.backup_fixture, clients=[{"directive": "deny", "address": "192.168.88.1"}])
        named_file = "access_list_2_20260106_100000.json"
        (backup_dir / named_file).write_text(json.dumps(named_backup))
        result = self.run_rollback(named_file)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        addresses = {c["address"] for c in self.updates[0]["clients"]}
        self.assertIn("192.168.88.1", addresses)

    def test_explicit_restore_of_dry_run_and_safety_backups_by_path_and_name(self):
        backup_dir = self.directory / "access_list_backups"
        cases = [
            ("access_list_2_dry_run_20260107_100000.json", "198.51.100.21"),
            ("access_list_2_before_rollback_20260107_100001.json", "198.51.100.22"),
        ]
        for filename, ip in cases:
            data = dict(self.backup_fixture, clients=[{"directive": "deny", "address": ip}])
            path = backup_dir / filename
            path.write_text(json.dumps(data))
            for arg_kind, arg in (("path", str(path)), ("name", filename)):
                with self.subTest(filename=filename, arg_kind=arg_kind):
                    before_count = len(self.updates)
                    result = self.run_rollback(arg)
                    self.assertEqual(result.returncode, 0, msg=result.stderr)
                    self.assertEqual(len(self.updates), before_count + 1)
                    addresses = {c["address"] for c in self.updates[-1]["clients"]}
                    self.assertEqual(addresses, {ip, "all"})

    def test_rollback_writes_before_rollback_safety_backup_with_current_state(self):
        backup_dir = self.directory / "access_list_backups"
        before = set(backup_dir.iterdir())
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        created = set(backup_dir.iterdir()) - before
        self.assertEqual(len(created), 1, msg=created)
        safety = created.pop()
        self.assertRegex(safety.name, r"^access_list_2_before_rollback_\d{8}_\d{6}\.json$")
        addresses = {c["address"] for c in json.loads(safety.read_text())["clients"]}
        self.assertIn("192.168.1.1", addresses)  # current state, not the restored backup
        self.assertIn(f"Current state backup saved to {safety}", result.stdout)

    def test_missing_backup_directory_gives_clear_error(self):
        shutil.rmtree(self.directory / "access_list_backups")
        result = self.run_rollback()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Backup directory not found", result.stderr)

    def test_malformed_backup_names_are_warned_and_ignored(self):
        backup_dir = self.directory / "access_list_backups"
        for f in backup_dir.iterdir():
            f.unlink()
        # Looks newer but does not follow the naming scheme.
        (backup_dir / "access_list_2_20260109_15000.json").write_text("{}")
        good = dict(self.backup_fixture, clients=[{"directive": "deny", "address": "10.20.30.40"}])
        (backup_dir / "access_list_2_20260101_000000.json").write_text(json.dumps(good))
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("ignoring backup with unrecognised name: access_list_2_20260109_15000.json", result.stderr)
        self.assertIn("10.20.30.40", {c["address"] for c in self.updates[0]["clients"]})

    def test_only_malformed_names_gives_clear_error(self):
        backup_dir = self.directory / "access_list_backups"
        for f in backup_dir.iterdir():
            f.unlink()
        (backup_dir / "access_list_2_20260109_15000.json").write_text("{}")
        result = self.run_rollback()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No backup files found", result.stderr)

    def test_newest_is_chosen_across_year_boundary(self):
        backup_dir = self.directory / "access_list_backups"
        for f in backup_dir.iterdir():
            f.unlink()
        for name, address in [
            ("access_list_2_20251231_235959.json", "10.0.0.31"),
            ("access_list_2_20260101_000000.json", "10.0.0.1"),
            ("access_list_2_20260101_000001_before_rollback.json", "10.9.9.9"),
        ]:
            data = dict(self.backup_fixture, clients=[{"directive": "deny", "address": address}])
            (backup_dir / name).write_text(json.dumps(data))
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        addresses = {c["address"] for c in self.updates[0]["clients"]}
        self.assertIn("10.0.0.1", addresses)
        self.assertNotIn("10.0.0.31", addresses)

    def test_invalid_backup_json_is_logged_and_fails(self):
        bad = self.directory / "access_list_backups" / "access_list_2_20260102_000000.json"
        bad.write_text("{not json")
        result = self.run_rollback()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.updates, [])
        self.assertIn("not valid JSON", self.status_log_text())

    def test_custom_paths_resolve_backup_save_safety_snapshot_and_preserve_invariants(self):
        env = make_custom_paths(self.directory)
        state_dir = self.directory / "var-lib"
        log_dir = self.directory / "var-log"
        (state_dir / "access_list_backups").mkdir()

        custom_backup = {
            "name": "block-up",
            "satisfy_any": True,
            "pass_auth": True,
            "items": [{"username": "admin", "password": "masked"}],
            "clients": [
                {"directive": "allow", "address": "all"},
                {"directive": "deny", "address": "10.0.0.99"},
                {"directive": "deny", "address": "10.0.0.99"},
            ],
        }
        (state_dir / "access_list_backups" / "access_list_2_20260201_120000.json").write_text(
            json.dumps(custom_backup, indent=2)
        )
        # Newer decoy backup left in repo root must NOT be picked.
        (self.directory / "access_list_backups" / "access_list_2_20260301_120000.json").write_text(
            json.dumps(self.backup_fixture)
        )

        result = self.run_script(env_extra=env)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(len(self.updates), 1)
        update = self.updates[0]
        self.assertEqual(update["items"], [{"username": "admin", "password": ""}])
        # Original order preserved (allow all before deny), duplicate removed.
        self.assertEqual(update["clients"], [
            {"directive": "allow", "address": "all"},
            {"directive": "deny", "address": "10.0.0.99"},
        ])
        safety = list((state_dir / "access_list_backups").glob("access_list_2_before_rollback_*.json"))
        self.assertEqual(len(safety), 1)
        self.assertIn("Restored access list 2", (log_dir / "pipeline_status.log").read_text())
        self.assertEqual(list((self.directory / "access_list_backups").glob("*_before_rollback*")), [])
        self.assertFalse((self.directory / "pipeline_status.log").exists())

    def test_bad_path_override_fails_without_put(self):
        for name, env in bad_path_overrides(self.directory):
            with self.subTest(name=name):
                result = self.run_script(env_extra=env)
                self.assert_fails_loudly(result)
                self.assertIn(f"{name} must be an absolute path", result.stderr)

    def test_custom_paths_invalid_backup_fails_without_put(self):
        env = make_custom_paths(self.directory)
        backup_dir = self.directory / "var-lib" / "access_list_backups"
        backup_dir.mkdir()
        (backup_dir / "access_list_2_20260201_120000.json").write_text("not json")
        result = self.run_script(env_extra=env)
        self.assert_fails_loudly(result)
        self.assertIn("not valid JSON", (self.directory / "var-log" / "pipeline_status.log").read_text())

    def test_custom_paths_rollback_readds_allow_all(self):
        env = make_custom_paths(self.directory)
        backup_dir = self.directory / "var-lib" / "access_list_backups"
        backup_dir.mkdir()
        self.backup_fixture["clients"] = [{"directive": "deny", "address": "10.0.0.99"}]
        (backup_dir / "access_list_2_20260201_120000.json").write_text(json.dumps(self.backup_fixture))
        result = self.run_script(env_extra=env)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(self.updates[0]["clients"], [
            {"directive": "deny", "address": "10.0.0.99"},
            {"directive": "allow", "address": "all"},
        ])

    def test_access_list_id_is_matched_literally(self):
        env_file = self.directory / ".env"
        env_file.write_text(env_file.read_text().replace("ACCESS_LIST_ID=2", "ACCESS_LIST_ID=1.1"))
        backup_dir = self.directory / "access_list_backups"
        for f in backup_dir.iterdir():
            f.unlink()
        decoy = dict(self.backup_fixture, clients=[{"directive": "deny", "address": "198.51.100.99"}])
        target = dict(self.backup_fixture, clients=[{"directive": "deny", "address": "198.51.100.11"}])
        (backup_dir / "access_list_1x1_20260105_000000.json").write_text(json.dumps(decoy))
        (backup_dir / "access_list_1.1_20260101_000000.json").write_text(json.dumps(target))

        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        addresses = {c["address"] for c in self.updates[0]["clients"]}
        self.assertIn("198.51.100.11", addresses)
        self.assertNotIn("198.51.100.99", addresses)

    def test_other_access_lists_are_ignored_silently(self):
        backup_dir = self.directory / "access_list_backups"
        for f in backup_dir.iterdir():
            f.unlink()
        (backup_dir / "access_list_3_20260105_000000.json").write_text(json.dumps(self.backup_fixture))

        result = self.run_rollback()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No backup files found", result.stderr)
        self.assertNotIn("Warning", result.stderr)

    def test_same_second_safety_backups_leave_two_distinct_files(self):
        backup_dir = self.directory / "access_list_backups"
        fake_date_body = (
            'if [[ "$1" == "+%Y%m%d_%H%M%S" ]]; then echo "20261227_120000"; return 0; fi\n'
            'command date "$@"'
        )
        first_current = dict(self.current, clients=[{"directive": "deny", "address": "192.0.2.1"}])
        second_current = dict(self.current, clients=[{"directive": "deny", "address": "192.0.2.2"}])

        self.current = first_current
        first = self._run_with_fake_cmd("date", fake_date_body)
        self.assertEqual(first.returncode, 0, msg=first.stderr)

        self.current = second_current
        second = self._run_with_fake_cmd("date", fake_date_body)
        self.assertEqual(second.returncode, 0, msg=second.stderr)

        first_safety = backup_dir / "access_list_2_before_rollback_20261227_120000.json"
        second_safety = backup_dir / "access_list_2_before_rollback_20261227_120000_1.json"
        self.assertTrue(first_safety.is_file(), msg=list(backup_dir.iterdir()))
        self.assertTrue(second_safety.is_file(), msg=list(backup_dir.iterdir()))
        self.assertEqual(json.loads(first_safety.read_text()), first_current)
        self.assertEqual(json.loads(second_safety.read_text()), second_current)

    def test_select_newest_handles_same_second_suffix_and_ignores_suffixed_safety(self):
        backup_dir = self.directory / "access_list_backups"
        for f in backup_dir.iterdir():
            f.unlink()
        for name, ip in (
            ("access_list_2_20261227_115959.json", "198.51.100.1"),
            ("access_list_2_20261227_120000.json", "198.51.100.2"),
            ("access_list_2_20261227_120000_1.json", "198.51.100.3"),
            ("access_list_2_20261227_120000_2.json", "198.51.100.4"),
            ("access_list_2_20261227_120000_10.json", "198.51.100.10"),
            ("access_list_2_before_rollback_20261227_120001_1.json", "198.51.100.99"),
        ):
            data = dict(self.backup_fixture, clients=[{"directive": "deny", "address": ip}])
            (backup_dir / name).write_text(json.dumps(data))

        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        addresses = {c["address"] for c in self.updates[0]["clients"]}
        self.assertIn("198.51.100.10", addresses)
        self.assertNotIn("198.51.100.99", addresses)
        self.assertNotIn("Warning", result.stderr)

    def test_select_newest_ignores_dry_run_backups_without_warning(self):
        backup_dir = self.directory / "access_list_backups"
        for f in backup_dir.iterdir():
            f.unlink()
        for name, ip in (
            ("access_list_2_20261227_120000.json", "198.51.100.20"),
            ("access_list_2_dry_run_20261227_120005.json", "198.51.100.50"),
            ("access_list_2_dry_run_20261227_120005_1.json", "198.51.100.51"),
        ):
            data = dict(self.backup_fixture, clients=[{"directive": "deny", "address": ip}])
            (backup_dir / name).write_text(json.dumps(data))

        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        addresses = {c["address"] for c in self.updates[0]["clients"]}
        self.assertIn("198.51.100.20", addresses)
        self.assertNotIn("198.51.100.50", addresses)
        self.assertNotIn("198.51.100.51", addresses)
        self.assertNotIn("Warning", result.stderr)

    def test_only_dry_run_backups_gives_clear_error_without_warning(self):
        backup_dir = self.directory / "access_list_backups"
        for f in backup_dir.iterdir():
            f.unlink()
        (backup_dir / "access_list_2_dry_run_20261227_120005.json").write_text(
            json.dumps(self.backup_fixture)
        )

        result = self.run_rollback()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No backup files found", result.stderr)
        self.assertNotIn("Warning", result.stderr)

    def test_rollback_prints_formatted_proxy_response_json_and_messages(self):
        backup_file = self.directory / "access_list_backups" / "access_list_2_20260101_120000.json"
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        response, end_idx = json.JSONDecoder().raw_decode(result.stdout)
        self.assertEqual(response, self.updates[0])
        self.assertIn("\n  ", result.stdout[:end_idx])
        trailing = result.stdout[end_idx:]
        safety = list((self.directory / "access_list_backups").glob("access_list_2_before_rollback_*.json"))
        self.assertEqual(len(safety), 1)
        self.assertIn(f"Restored access list from {backup_file}", trailing)
        self.assertIn(f"Current state backup saved to {safety[0]}", trailing)


def make_fixed_backup_date_bin(directory, fixed_ts="20261230_120000"):
    """Put a fake `date` on a temp bin dir that pins UTC backup timestamps."""
    real_date = shutil.which("date")
    fake_bin = directory / "fake_date_bin"
    fake_bin.mkdir(exist_ok=True)
    fake_date = fake_bin / "date"
    fake_date.write_text(
        "#!/usr/bin/env bash\n"
        'if [[ "$*" == "+%Y%m%d_%H%M%S" || "$*" == "-u +%Y%m%d_%H%M%S" ]]; then\n'
        f'  printf "%s\\n" "{fixed_ts}"\n'
        "  exit 0\n"
        "fi\n"
        f'exec "{real_date}" "$@"\n'
    )
    fake_date.chmod(0o755)
    return f"{fake_bin}:{os.environ['PATH']}"


def bump_mtime_past(path, reference):
    """Ensure `path` has a strictly newer mtime than `reference`."""
    ref_ns = reference.stat().st_mtime_ns
    target_ns = max(path.stat().st_mtime_ns, ref_ns + 1_000_000_000)
    os.utime(path, ns=(target_ns, target_ns))


def assert_same_second_db_backup_collision(
    test_case, run_first, run_second, fixed_ts="20261230_120000"
):
    """Run two DB-mutating commands under a pinned backup timestamp and return both backups."""
    env_extra = {"PATH": make_fixed_backup_date_bin(test_case.directory, fixed_ts)}
    first = run_first(env_extra)
    test_case.assertEqual(first.returncode, 0, msg=first.stderr)
    first_backup = test_case.backup_dir / f"blocklist_{fixed_ts}.db"
    test_case.assertTrue(first_backup.exists())

    # Guarantee the second run sees the DB as strictly newer than the first copy.
    bump_mtime_past(test_case.db_path, first_backup)
    second = run_second(env_extra)
    test_case.assertEqual(second.returncode, 0, msg=second.stderr)
    second_backup = test_case.backup_dir / f"blocklist_{fixed_ts}_1.db"
    test_case.assertTrue(second_backup.exists())
    return first_backup, second_backup


class ScrapeTest(unittest.TestCase):
    """Harness for logs_reader_access_list.sh with fixture log files, no Docker."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        setup_sandbox(self.directory, SCRAPE_SCRIPT)
        self.db_path = self.directory / "blocklist.db"
        self.backup_dir = self.directory / "blocklist_backups"
        seed_blocklist_db(self.db_path)

        (self.directory / ".env").write_text(
            "DOCKER_CONTAINER_NAME=fake\n"
            "DOCKER_CONTAINER_LOG=/var/log/fake.log\n"
            "FILTER_PATTERN=denied\n"
            "LINES_TO_READ=1000\n"
        )

    def run_scrape(self, *args, env_extra=None):
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "logs_reader_access_list.sh"), *args],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, **(env_extra or {})},
        )

    def test_scrape_extracts_client_ips_from_fixture_log(self):
        fixture = self.directory / "fixture.log"
        fixture.write_text(
            "2026-01-01 some log line\n"
            "[Client 203.0.113.5] denied access\n"
            "normal log line\n"
            "[Client 198.51.100.2] blocked\n"
            "[Client 203.0.113.5] duplicate should be deduped\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(set(rows.keys()), {"203.0.113.5", "198.51.100.2"})
        self.assertEqual(rows["203.0.113.5"]["first_log_line"], "[Client 203.0.113.5] denied access")
        self.assertEqual(rows["198.51.100.2"]["first_log_line"], "[Client 198.51.100.2] blocked")
        self.assertRegex(rows["203.0.113.5"]["created_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(rows["203.0.113.5"]["revoked_at"], "")

    def test_scrape_does_not_add_duplicate_to_existing_blocklist(self):
        seed_blocklist_db(self.db_path, [
            ("203.0.113.5", "2026-11-01T00:00:00Z", "original line", ""),
        ])

        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] denied again\n[Client 198.51.100.2] denied\n")

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(set(rows.keys()), {"203.0.113.5", "198.51.100.2"})
        self.assertEqual(rows["203.0.113.5"]["created_at"], "2026-11-01T00:00:00Z")
        self.assertEqual(rows["203.0.113.5"]["first_log_line"], "original line")

    def test_scrape_skips_malformed_ips(self):
        fixture = self.directory / "fixture.log"
        fixture.write_text(
            "[Client 203.0.113.5] ok\n"
            "[Client 999.999.999.999] malformed\n"
            "[Client 198.51.100.2] ok\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(set(rows.keys()), {"203.0.113.5", "198.51.100.2"})

    def test_scrape_rejects_leading_zero_ipv4_without_octal_error(self):
        fixture = self.directory / "fixture.log"
        fixture.write_text(
            "[Client 08.09.1.1] bad leading zero\n"
            "[Client 008.1.1.1] bad triple digit leading zero\n"
            "[Client 010.1.1.1] bad octal-looking\n"
            "[Client 0.0.0.0] valid zero\n"
            "[Client 10.0.0.1] valid ten\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(set(rows.keys()), {"0.0.0.0", "10.0.0.1"})
        for bad_ip in ("08.09.1.1", "008.1.1.1", "010.1.1.1"):
            self.assertIn(f"Skipping malformed IP: {bad_ip}", result.stderr)
        self.assertNotIn("value too great for base", result.stderr)

    def test_scrape_works_without_backup_naming_or_retired_ipv4_module(self):
        (self.directory / "lib" / "backup_naming.sh").unlink()
        self.assertFalse((self.directory / "lib" / "ipv4_validator.sh").exists())
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] denied\n")

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("203.0.113.5", query_blocklist_rows(self.db_path))
        self.assertEqual(len(list(self.backup_dir.glob("blocklist_*.db"))), 1)

    def test_scrape_same_second_backup_collision_appends_sequence_suffix(self):
        first_log = self.directory / "first.log"
        first_log.write_text("[Client 203.0.113.5] first hit\n")
        second_log = self.directory / "second.log"
        second_log.write_text("[Client 198.51.100.2] second hit\n")

        first_backup, second_backup = assert_same_second_db_backup_collision(
            self,
            lambda env_extra: self.run_scrape(str(first_log), env_extra=env_extra),
            lambda env_extra: self.run_scrape(str(second_log), env_extra=env_extra),
        )
        self.assertEqual(set(query_blocklist_rows(first_backup).keys()), {"203.0.113.5"})
        self.assertEqual(set(query_blocklist_rows(second_backup).keys()), {"203.0.113.5", "198.51.100.2"})

    # --- Ticket #11: Adapter seam, zero-match handling, conditional env ---

    def test_zero_match_fixture_does_not_abort(self):
        # Fixture with no [Client ...] lines → exit 0, empty blocklist.db.
        fixture = self.directory / "fixture.log"
        fixture.write_text(
            "2026-01-01 some log line\n"
            "another normal line\n"
            "no client IPs here at all\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(query_blocklist_rows(self.db_path), {})

    def test_vanished_entries_file_fails_instead_of_inserting_nothing(self):
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] denied\n")
        dir_record = self.directory / "tmp_dir_path"
        hook = self.directory / "hook.sh"
        # Delete entries.tsv when the insert asks for its SQL file.
        hook.write_text(
            "mktemp() {\n"
            f"  if [[ $# -eq 0 ]]; then rm -f \"$(cat '{dir_record}')/entries.tsv\"; command mktemp\n"
            f"  else command mktemp \"$@\" | tee '{dir_record}'; fi\n"
            "}\n"
        )
        result = self.run_scrape(str(fixture), env_extra={"BASH_ENV": str(hook)})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Failed to read entries file", result.stderr)
        self.assertEqual(query_blocklist_rows(self.db_path), {})

    def test_file_mode_without_docker_vars(self):
        # .env without Docker vars, file argument → works.
        # File mode must not demand DOCKER_CONTAINER_NAME or DOCKER_CONTAINER_LOG.
        (self.directory / ".env").write_text(
            "FILTER_PATTERN=denied\n"
            "LINES_TO_READ=1000\n"
        )

        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] denied\n")

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("203.0.113.5", query_blocklist_rows(self.db_path))

    def run_scrape_with_fake_docker(self, inspect_script, exec_script, env_extra=None):
        # Fake docker on PATH; each argument is a bash snippet for that subcommand.
        fake_bin = self.directory / "fake_bin"
        fake_bin.mkdir(exist_ok=True)
        fake_docker = fake_bin / "docker"
        fake_docker.write_text(
            "#!/usr/bin/env bash\n"
            'if [[ "$1" == "container" && "$2" == "inspect" ]]; then\n'
            f"  {inspect_script}\n"
            'elif [[ "$1" == "exec" ]]; then\n'
            f"  {exec_script}\n"
            "fi\n"
        )
        fake_docker.chmod(0o755)
        env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}", **(env_extra or {})}
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "logs_reader_access_list.sh")],
            capture_output=True, text=True, timeout=10,
            env=env,
        )

    RUNNING = "echo true; exit 0"

    def test_docker_adapter_fake_docker(self):
        result = self.run_scrape_with_fake_docker(
            self.RUNNING,
            "echo '[Client 10.0.0.1] denied'; echo '[Client 10.0.0.2] denied'; exit 0",
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(set(rows.keys()), {"10.0.0.1", "10.0.0.2"})

    def test_docker_adapter_respects_lines_to_read_limit(self):
        (self.directory / ".env").write_text(
            "DOCKER_CONTAINER_NAME=fake\n"
            "DOCKER_CONTAINER_LOG=/var/log/fake.log\n"
            "FILTER_PATTERN=denied\n"
            "LINES_TO_READ=1\n"
        )
        result = self.run_scrape_with_fake_docker(
            self.RUNNING,
            "echo '[Client 10.0.0.1] denied'; echo '[Client 10.0.0.2] denied'; exit 0",
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual((self.directory / "logs.txt").read_text(), "[Client 10.0.0.2] denied\n")
        self.assertEqual(set(query_blocklist_rows(self.db_path).keys()), {"10.0.0.2"})

    def test_docker_failure_fails_loudly(self):
        # Container missing: inspect fails -> Scrape fails, distinct from no-match.
        result = self.run_scrape_with_fake_docker(
            "echo 'Error: No such container' >&2; exit 1", "exit 0"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not found or not running", result.stderr)

    def test_docker_stopped_container_fails_loudly(self):
        # Container exists but is stopped: must not be mistaken for zero matches.
        result = self.run_scrape_with_fake_docker("echo false; exit 0", "exit 1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not found or not running", result.stderr)

    def test_docker_exec_failure_fails_loudly(self):
        # docker exec itself failing (exit 125) is a fetch error, not zero matches.
        result = self.run_scrape_with_fake_docker(self.RUNNING, "exit 125")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Failed to read logs", result.stderr)

    def test_docker_zero_matches_does_not_abort(self):
        # grep no-match (exec exit 1) on a running container -> empty input, exit 0.
        result = self.run_scrape_with_fake_docker(self.RUNNING, "exit 1")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(query_blocklist_rows(self.db_path), {})

    def test_file_mode_needs_only_env_file(self):
        # File mode uses neither Docker vars nor FILTER_PATTERN/LINES_TO_READ.
        (self.directory / ".env").write_text("UNRELATED=1\n")
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.9] denied\n")
        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

    def test_file_mode_does_not_touch_logs_txt(self):
        logs = self.directory / "logs.txt"
        logs.write_text("sentinel\n")
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.9] denied\n")
        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(logs.read_text(), "sentinel\n")

    def test_combined_fixture_new_already_listed_and_malformed(self):
        # Combined fixture: new IPs + already-listed IPs + malformed IPs.
        seed_blocklist_db(self.db_path, ["203.0.113.5"])

        fixture = self.directory / "fixture.log"
        fixture.write_text(
            "[Client 203.0.113.5] already listed, should not duplicate\n"
            "[Client 198.51.100.2] new valid IP, should be appended\n"
            "[Client 999.999.999.999] malformed, should be rejected\n"
            "[Client 10.0.0.1] another new valid IP, should be appended\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(set(rows.keys()), {"203.0.113.5", "198.51.100.2", "10.0.0.1"})

    # --- Issue #48: Scrape read/write failures exit non-zero ---

    def test_invalid_lines_to_read_fails(self):
        for bad_value in ("abc", "0", "-5", "10abc"):
            with self.subTest(lines_to_read=bad_value):
                (self.directory / ".env").write_text(
                    "DOCKER_CONTAINER_NAME=fake\n"
                    "DOCKER_CONTAINER_LOG=/var/log/fake.log\n"
                    "FILTER_PATTERN=denied\n"
                    f"LINES_TO_READ={bad_value}\n"
                )
                result = self.run_scrape_with_fake_docker(
                    self.RUNNING,
                    "echo '[Client 10.0.0.1] denied'; exit 0",
                )
                self.assertNotEqual(result.returncode, 0, msg=f"LINES_TO_READ={bad_value}")
                self.assertIn("LINES_TO_READ", result.stderr)

    def test_invalid_lines_to_read_fails_even_with_zero_matches(self):
        (self.directory / ".env").write_text(
            "DOCKER_CONTAINER_NAME=fake\n"
            "DOCKER_CONTAINER_LOG=/var/log/fake.log\n"
            "FILTER_PATTERN=denied\n"
            "LINES_TO_READ=notanumber\n"
        )
        result = self.run_scrape_with_fake_docker(self.RUNNING, "exit 1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("LINES_TO_READ", result.stderr)

    def test_output_file_is_directory_fails_without_claiming_no_ips(self):
        (self.directory / "logs.txt").mkdir()
        result = self.run_scrape_with_fake_docker(
            self.RUNNING,
            "echo '[Client 10.0.0.1] denied'; exit 0",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Failed to write", result.stderr)
        self.assertNotIn("No valid client IPs found", result.stderr)

    def assert_stale_logs_not_rescanned(self, docker_exec_body):
        if os.geteuid() == 0:
            self.skipTest("chmod 0444 does not block writes as root")
        stale = self.directory / "logs.txt"
        stale.write_text("[Client 192.0.2.99] stale\n")
        stale.chmod(0o444)
        self.addCleanup(lambda: stale.chmod(0o644) if stale.exists() else None)
        result = self.run_scrape_with_fake_docker(self.RUNNING, docker_exec_body)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Failed to write", result.stderr)
        self.assertNotIn("192.0.2.99", query_blocklist_rows(self.db_path))

    def test_output_file_write_failure_fails_without_rescanning_stale_logs(self):
        self.assert_stale_logs_not_rescanned("echo '[Client 10.0.0.1] denied'; exit 0")

    def test_output_file_write_failure_on_zero_matches_fails_without_rescanning_stale_logs(self):
        self.assert_stale_logs_not_rescanned("exit 1")

    def test_ip_extraction_failure_fails_without_claiming_no_ips(self):
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] denied\n")
        hook = self.directory / "hook.sh"
        hook.write_text("sed() { return 2; }\n")
        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "logs_reader_access_list.sh"), str(fixture)],
            capture_output=True, text=True, timeout=20,
            env={**os.environ, "BASH_ENV": str(hook)},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Failed to extract", result.stderr)
        self.assertNotIn("No valid client IPs found", result.stderr)

    def test_unreadable_input_file_fails_without_claiming_no_ips(self):
        if os.geteuid() == 0:
            self.skipTest("chmod 0000 does not block reads as root")
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] denied\n")
        fixture.chmod(0o000)
        self.addCleanup(lambda: fixture.chmod(0o644) if fixture.exists() else None)
        result = self.run_scrape(str(fixture))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Failed to read log file", result.stderr)
        self.assertNotIn("No valid client IPs found", result.stderr)

    # --- Issue #50: SQLite metadata, revocation, injection safety, backups ---

    def test_scrape_does_not_reactivate_revoked_ip(self):
        seed_blocklist_db(self.db_path, [
            ("203.0.113.5", "2026-11-01T00:00:00Z", "first seen", "2026-11-05T00:00:00Z"),
        ])
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] seen again after unblock\n")

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(rows["203.0.113.5"]["revoked_at"], "2026-11-05T00:00:00Z")
        self.assertEqual(rows["203.0.113.5"]["first_log_line"], "first seen")

    def test_scrape_preserves_existing_and_malformed_rows_when_inserting(self):
        seed_blocklist_db(self.db_path, [
            ("not-an-ip", "", "", ""),
            ("198.51.100.1", "2026-11-01T00:00:00Z", "old line", ""),
        ])
        fixture = self.directory / "fixture.log"
        fixture.write_text(
            "[Client 198.51.100.1] already present\n"
            "[Client 198.51.100.2] new\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(set(rows.keys()), {"not-an-ip", "198.51.100.1", "198.51.100.2"})
        self.assertEqual(rows["198.51.100.1"]["first_log_line"], "old line")

    def test_scrape_stores_hostile_sql_injection_log_line_literally(self):
        pwn_marker = self.directory / "pwned"
        hostile_line = (
            "[Client 203.0.113.77] GET /?x='; DROP TABLE blocklist; -- "
            f"'.shell touch {pwn_marker}"
        )
        fixture = self.directory / "fixture.log"
        fixture.write_text(
            f"{hostile_line}\n"
            "[Client 198.51.100.9] normal after hostile\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertFalse(pwn_marker.exists())
        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(set(rows.keys()), {"203.0.113.77", "198.51.100.9"})
        self.assertEqual(rows["203.0.113.77"]["first_log_line"], hostile_line)

    def test_scrape_backs_up_db_only_when_new_row_inserted(self):
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] first hit\n")

        first = self.run_scrape(str(fixture))
        self.assertEqual(first.returncode, 0, msg=first.stderr)
        backups_after_first = list(self.backup_dir.glob("blocklist_*.db"))
        self.assertEqual(len(backups_after_first), 1)
        self.assertIn("203.0.113.5", query_blocklist_rows(backups_after_first[0]))

        # Nothing changed since that copy: neither a re-scrape nor a zero-match run copies.
        empty = self.directory / "empty.log"
        empty.write_text("no matching client lines\n")
        for log in (fixture, empty):
            again = self.run_scrape(str(log))
            self.assertEqual(again.returncode, 0, msg=again.stderr)
            self.assertEqual(len(list(self.backup_dir.glob("blocklist_*.db"))), 1)

    def test_scrape_copies_a_database_that_has_no_backup_even_without_inserts(self):
        fixture = self.directory / "fixture.log"
        fixture.write_text("no matching client lines\n")
        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(len(list(self.backup_dir.glob("blocklist_*.db"))), 1)

    def test_scrape_retries_a_failed_backup_on_the_next_run(self):
        self.backup_dir.write_text("not a directory")
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] first hit\n")
        failed = self.run_scrape(str(fixture))
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("Failed to create backup directory", failed.stderr)
        self.assertIn("203.0.113.5", query_blocklist_rows(self.db_path))

        self.backup_dir.unlink()
        retried = self.run_scrape(str(fixture))
        self.assertEqual(retried.returncode, 0, msg=retried.stderr)
        [copy] = self.backup_dir.glob("blocklist_*.db")
        self.assertIn("203.0.113.5", query_blocklist_rows(copy))

    def test_scrape_prunes_database_backups_to_last_30(self):
        self.backup_dir.mkdir()
        for i in range(30):
            (self.backup_dir / f"blocklist_20250101_0000{i:02d}.db").write_bytes(b"old")
        oldest = self.backup_dir / "blocklist_20250101_000000.db"

        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] new\n")
        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        backups = sorted(self.backup_dir.glob("blocklist_*.db"))
        self.assertEqual(len(backups), 30)
        self.assertFalse(oldest.exists())

    def test_scrape_missing_database_fails_without_creating_it(self):
        self.db_path.unlink()
        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] denied\n")

        result = self.run_scrape(str(fixture))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not found", result.stderr.lower())
        self.assertFalse(self.db_path.exists())

    def test_scrape_missing_database_fails_even_with_zero_matches(self):
        self.db_path.unlink()
        fixture = self.directory / "fixture.log"
        fixture.write_text("no matching client lines\n")

        result = self.run_scrape(str(fixture))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not found", result.stderr.lower())
        self.assertFalse(self.db_path.exists())

    def test_scrape_unreadable_blocklist_fails(self):
        if os.geteuid() == 0:
            self.skipTest("chmod 0200 does not block reads as root")
        self.db_path.chmod(0o200)
        self.addCleanup(lambda: self.db_path.chmod(0o644) if self.db_path.exists() else None)

        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] new\n")

        result = self.run_scrape(str(fixture))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unreadable", result.stderr.lower())
        self.assertNotIn("No valid client IPs found", result.stderr)

    def test_scrape_blocklist_is_directory_fails(self):
        self.db_path.unlink()
        self.db_path.mkdir()

        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 198.51.100.2] new\n")

        result = self.run_scrape(str(fixture))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("No valid client IPs found", result.stderr)

    def test_scrape_blocklist_is_directory_fails_even_with_zero_matches(self):
        self.db_path.unlink()
        self.db_path.mkdir()

        fixture = self.directory / "fixture.log"
        fixture.write_text("no matching client lines\n")

        result = self.run_scrape(str(fixture))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("No valid client IPs found", result.stderr)

    def test_scrape_custom_paths_isolate_config_state_and_logs(self):
        env = make_custom_paths(self.directory)
        state_dir = self.directory / "var-lib"
        log_dir = self.directory / "var-log"
        custom_db = state_dir / "blocklist.db"
        seed_blocklist_db(custom_db)

        result = self.run_scrape_with_fake_docker(
            self.RUNNING,
            "echo '[Client 10.0.0.42] denied'; exit 0",
            env_extra=env,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual((log_dir / "logs.txt").read_text(), "[Client 10.0.0.42] denied\n")
        self.assertEqual(set(query_blocklist_rows(custom_db).keys()), {"10.0.0.42"})
        self.assertEqual(len(list((state_dir / "blocklist_backups").glob("blocklist_*.db"))), 1)
        # Repo root DB/backup/logs stay untouched.
        self.assertEqual(query_blocklist_rows(self.db_path), {})
        self.assertFalse(self.backup_dir.exists())
        self.assertFalse((self.directory / "logs.txt").exists())

    def test_bad_path_override_inserts_nothing(self):
        for name, env in bad_path_overrides(self.directory):
            with self.subTest(name=name):
                result = self.run_scrape_with_fake_docker(
                    self.RUNNING, "echo '[Client 10.0.0.42] denied'; exit 0", env_extra=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{name} must be an absolute path", result.stderr)
                self.assertEqual(query_blocklist_rows(self.db_path), {})
                self.assertFalse((self.directory / "logs.txt").exists())


class ConfigLoaderTest(unittest.TestCase):
    """Tests for lib/env.sh edge cases."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        setup_sandbox(self.directory)

    def run_loader(self, env_text, required, body=""):
        """Write .env (if given), source env.sh, init_env, then run body."""
        if env_text is not None:
            (self.directory / ".env").write_bytes(env_text.encode())
        script_path = self.directory / "test_loader.sh"
        script_path.write_text(
            "#!/usr/bin/env bash\n"
            "set -Eeuo pipefail\n"
            f'source "{self.directory}/lib/env.sh"\n'
            f'init_env "{self.directory}" {required}\n'
            f"{body}\n"
        )
        script_path.chmod(0o755)
        return subprocess.run(
            ["bash", str(script_path)],
            capture_output=True, text=True, timeout=5,
        )

    def test_missing_env_file_fails_loudly(self):
        result = self.run_loader(None, "SOME_VAR")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(".env file not found", result.stderr)

    def test_unset_required_var_fails_loudly(self):
        result = self.run_loader("SOME_VAR=hello\n", "SOME_VAR MISSING_VAR")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MISSING_VAR", result.stderr)
        self.assertIn("not set", result.stderr)

    def test_malformed_env_lines_are_rejected(self):
        result = self.run_loader(
            "GOOD_VAR=hello\nthis line has no equals sign\nANOTHER_GOOD=world\n",
            "GOOD_VAR ANOTHER_GOOD",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Malformed line", result.stderr)

    def test_export_prefix_is_rejected(self):
        result = self.run_loader("export GOOD_VAR=hello\n", "GOOD_VAR")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Malformed line", result.stderr)

    def test_blank_lines_and_comments_are_skipped(self):
        result = self.run_loader(
            "GOOD_VAR=hello\n   \n# comment line\nANOTHER_GOOD=world\n",
            "GOOD_VAR ANOTHER_GOOD",
            'echo "GOOD_VAR=$GOOD_VAR"\necho "ANOTHER_GOOD=$ANOTHER_GOOD"',
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("GOOD_VAR=hello", result.stdout)
        self.assertIn("ANOTHER_GOOD=world", result.stdout)

    def test_crlf_line_endings_handled(self):
        result = self.run_loader(
            "CRLF_VAR=value\r\nANOTHER=test\r\n", "CRLF_VAR ANOTHER",
            'echo "CRLF_VAR=[$CRLF_VAR]"',
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("CRLF_VAR=[value]", result.stdout)

    def test_quote_stripping_double_quotes(self):
        result = self.run_loader('QUOTED_VAR="hello world"\n', "QUOTED_VAR",
                                 'echo "QUOTED_VAR=[$QUOTED_VAR]"')
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("QUOTED_VAR=[hello world]", result.stdout)

    def test_quote_stripping_single_quotes(self):
        result = self.run_loader("QUOTED_VAR='hello world'\n", "QUOTED_VAR",
                                 'echo "QUOTED_VAR=[$QUOTED_VAR]"')
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("QUOTED_VAR=[hello world]", result.stdout)

    def test_whitespace_trimming(self):
        result = self.run_loader("  SPACED_VAR  =  spaced value  \n", "SPACED_VAR",
                                 'echo "SPACED_VAR=[$SPACED_VAR]"')
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("SPACED_VAR=[spaced value]", result.stdout)

    def test_no_shell_expansion(self):
        result = self.run_loader(
            "LITERAL_VAR=$HOME/path\nCMD_VAR=$(whoami)\n", "LITERAL_VAR CMD_VAR",
            'echo "LITERAL_VAR=[$LITERAL_VAR]"\necho "CMD_VAR=[$CMD_VAR]"',
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("LITERAL_VAR=[$HOME/path]", result.stdout)
        self.assertIn("CMD_VAR=[$(whoami)]", result.stdout)


class ScriptConfigFailureTest(unittest.TestCase):
    """Each real script rejects a bad .env loudly, before doing any work."""

    SCRIPTS = (SCRIPT, ROLLBACK_SCRIPT, SCRAPE_SCRIPT)

    def run_script(self, script, env_text):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            setup_sandbox(directory, script)
            if env_text is not None:
                (directory / ".env").write_text(env_text)
            return subprocess.run(
                ["bash", str(directory / "bin" / script.name)],
                capture_output=True, text=True, timeout=10,
            )

    def test_missing_env_file_fails_in_every_script(self):
        for script in self.SCRIPTS:
            with self.subTest(script=script.name):
                result = self.run_script(script, None)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(".env file not found", result.stderr)

    def test_malformed_env_fails_in_every_script(self):
        for script in self.SCRIPTS:
            with self.subTest(script=script.name):
                result = self.run_script(script, "not a valid line\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Malformed line", result.stderr)

    def test_unset_required_var_fails_in_every_script(self):
        for script in self.SCRIPTS:
            with self.subTest(script=script.name):
                result = self.run_script(script, "UNRELATED=1\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("is not set", result.stderr)


class MainPipelineTest(unittest.TestCase):
    """bin/main.sh runs the pipeline and records status via log_status."""

    def run_main(self, reader_exit, nginx_exit):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            setup_sandbox(directory, REPO_ROOT / "bin" / "main.sh")
            bin_dir = directory / "bin"
            (bin_dir / "logs_reader_access_list.sh").write_text(
                f"#!/usr/bin/env bash\nexit {reader_exit}\n")
            (bin_dir / "ngnix.sh").write_text(
                f"#!/usr/bin/env bash\nexit {nginx_exit}\n")
            result = subprocess.run(
                ["bash", str(bin_dir / "main.sh")],
                capture_output=True, text=True, timeout=10,
            )
            log = directory / "pipeline_status.log"
            status = log.read_text() if log.exists() else ""
            return result, status

    def test_success_logs_status_and_exits_zero(self):
        result, status = self.run_main(0, 0)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("Starting pipeline", status)
        self.assertIn("Pipeline completed successfully", status)

    def test_reader_failure_is_logged_and_fails(self):
        result, status = self.run_main(1, 0)
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERROR: logs_reader_access_list.sh failed", status)

    def test_nginx_failure_is_logged_and_fails(self):
        result, status = self.run_main(0, 1)
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERROR: ngnix.sh failed", status)

    def test_custom_paths_log_status_and_propagate_to_children(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            env = make_custom_paths(directory)
            log_dir = directory / "var-log"
            setup_sandbox(directory, REPO_ROOT / "bin" / "main.sh")
            bin_dir = directory / "bin"
            for name in ("logs_reader_access_list.sh", "ngnix.sh"):
                (bin_dir / name).write_text(
                    "#!/usr/bin/env bash\n"
                    f"printf '%s:%s|%s|%s\\n' '{name}' \"$CONFIG_DIR\" \"$STATE_DIR\" \"$LOG_DIR\" >> \"$STATUS_LOG\"\n"
                )
            result = subprocess.run(
                ["bash", str(bin_dir / "main.sh")],
                capture_output=True, text=True, timeout=10,
                env={**os.environ, **env},
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            status = (log_dir / "pipeline_status.log").read_text()
            expected_vars = "|".join(env.values())
            self.assertIn(f"logs_reader_access_list.sh:{expected_vars}", status)
            self.assertIn(f"ngnix.sh:{expected_vars}", status)
            self.assertIn("Pipeline completed successfully", status)
            self.assertFalse((directory / "pipeline_status.log").exists())

    def test_bad_path_override_runs_no_step(self):
        for name, env in bad_path_overrides(REPO_ROOT / "tests"):
            with self.subTest(name=name), mock.patch.dict(os.environ, env):
                result, status = self.run_main(0, 0)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{name} must be an absolute path", result.stderr)
                self.assertEqual(status, "")

    def test_pipeline_apply_validates_active_blocklist_without_legacy_modules(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.directory = directory
            self.current = {
                "name": "block-up",
                "satisfy_any": True,
                "pass_auth": True,
                "items": [],
                "clients": [{"directive": "allow", "address": "all"}],
            }
            setup_sandbox(directory, REPO_ROOT / "bin" / "main.sh", SCRIPT, SCRAPE_SCRIPT)
            for legacy in ("blocklist.sh", "ipv4_validator.sh"):
                self.assertFalse((directory / "lib" / legacy).exists())
            start_mock_npm(self)
            with (directory / ".env").open("a") as env_file:
                env_file.write("DOCKER_CONTAINER_NAME=fake\nDOCKER_CONTAINER_LOG=/var/log/fake.log\n"
                               "FILTER_PATTERN=denied\nLINES_TO_READ=1000\n")
            # A function, not a PATH entry: main.sh pins PATH ahead of any fake binary.
            hook = directory / "fake_docker.sh"
            hook.write_text(
                "docker() {\n"
                '  if [[ "$1" == container ]]; then echo true; return; fi\n'
                "  echo '[Client 203.0.113.5] denied'\n"
                "  echo '[Client 198.51.100.99] denied'\n"
                "}\n"
            )
            entries = [
                ("198.51.100.1", "2026-12-01T00:00:00Z", "active", ""),
                ("198.51.100.99", "2026-12-01T00:00:00Z", "revoked", "2026-12-02T00:00:00Z"),
                ("10.0.0.2\r", "", "", ""),
                ("08.09.1.1", "", "", ""),
            ]
            seed_blocklist_db(directory / "blocklist.db", entries)

            result = subprocess.run(
                ["bash", str(directory / "bin" / "main.sh")],
                capture_output=True, text=True, timeout=10,
                env={**os.environ, "BASH_ENV": str(hook)},
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertEqual(len(self.updates), 1)
            denies = {r["address"] for r in self.updates[0]["clients"] if r["directive"] == "deny"}
            # The new IP is scraped and applied; the revoked one seen again stays revoked.
            self.assertEqual(denies, {"198.51.100.1", "203.0.113.5"})
            status = (directory / "pipeline_status.log").read_text()
            self.assertIn("2 malformed line(s) rejected", status)
            self.assertIn("Pipeline completed successfully", status)
            self.assertEqual(
                set(query_blocklist_rows(directory / "blocklist.db").keys()),
                {row[0] for row in entries} | {"203.0.113.5"},
            )


def run_bash(script, *modules, strict=True, input=None):
    """Source the named lib/ modules in a fresh bash and run script."""
    mode = "set -Eeuo pipefail" if strict else "set -u"
    sources = "\n".join(f"source '{REPO_ROOT}/lib/{m}'" for m in modules)
    return subprocess.run(
        ["bash", "-c", f"{mode}\n{sources}\n{script}"],
        input=input, capture_output=True, text=True, timeout=10,
    )


class BackupNamingTest(unittest.TestCase):
    """lib/backup_naming.sh and write_backup, driven directly through bash."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)

    def run_bash(self, script, *, strict=True, source_modules=("env.sh", "backup_naming.sh")):
        return run_bash(script, *source_modules, strict=strict)

    def bash(self, script):
        return run_bash(script, "env.sh", "backup_naming.sh", "npm_client.sh")

    def test_names_follow_documented_scheme(self):
        result = self.bash("apply_backup_name 7; echo; safety_backup_name 7")
        apply_name, safety_name = result.stdout.split("\n")[:2]
        self.assertRegex(apply_name, r"^access_list_7_\d{8}_\d{6}\.json$")
        self.assertRegex(safety_name, r"^access_list_7_before_rollback_\d{8}_\d{6}\.json$")

    def test_dry_run_backup_name_and_write_backup(self):
        result = self.bash(f"dry_run_backup_name 7; echo; write_backup '{self.dir}' 7 '{{}}' _dry_run")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        name, path = result.stdout.strip().splitlines()
        self.assertRegex(name, r"^access_list_7_dry_run_\d{8}_\d{6}\.json$")
        self.assertRegex(Path(path).name, r"^access_list_7_dry_run_\d{8}_\d{6}\.json$")

    def test_write_backup_uses_naming_authority(self):
        result = self.bash(
            f"write_backup '{self.dir}' 7 '{{}}'; write_backup '{self.dir}' 7 '{{}}' _before_rollback",
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        names = [Path(p).name for p in result.stdout.split()]
        self.assertRegex(names[0], r"^access_list_7_\d{8}_\d{6}\.json$")
        self.assertRegex(names[1], r"^access_list_7_before_rollback_\d{8}_\d{6}\.json$")

    def test_write_backup_rejects_unknown_suffix(self):
        result = self.bash(f"write_backup '{self.dir}' 7 '{{}}' _before_rollbak")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown backup suffix", result.stderr)
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_access_list_id_is_matched_literally(self):
        # '.' must not act as a regex wildcard, '*' not as a glob.
        (self.dir / "access_list_1x1_20260105_000000.json").write_text("{}")
        (self.dir / "access_list_1.1_20260101_000000.json").write_text("{}")
        result = self.bash(f"select_newest_apply_backup '{self.dir}' '1.1'")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(Path(result.stdout.strip()).name, "access_list_1.1_20260101_000000.json")

    def test_other_access_lists_are_ignored_silently(self):
        (self.dir / "access_list_3_20260105_000000.json").write_text("{}")
        result = self.bash(f"select_newest_apply_backup '{self.dir}' 2")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Warning", result.stderr)

    def test_same_second_backups_leave_two_distinct_files(self):
        cases = [
            (
                "apply",
                "",
                r"^access_list_7_20261227_120000\.json$",
                r"^access_list_7_20261227_120000_1\.json$",
            ),
            (
                "safety",
                " _before_rollback",
                r"^access_list_7_before_rollback_20261227_120000\.json$",
                r"^access_list_7_before_rollback_20261227_120000_1\.json$",
            ),
            (
                "dry_run",
                " _dry_run",
                r"^access_list_7_dry_run_20261227_120000\.json$",
                r"^access_list_7_dry_run_20261227_120000_1\.json$",
            ),
        ]
        for label, suffix_arg, first_pattern, second_pattern in cases:
            with self.subTest(kind=label):
                result = self.bash(
                    "date() { echo '20261227_120000'; }\n"
                    f"write_backup '{self.dir}' 7 '{{\"run\":1}}'{suffix_arg}\n"
                    f"write_backup '{self.dir}' 7 '{{\"run\":2}}'{suffix_arg}",
                )
                self.assertEqual(result.returncode, 0, msg=result.stderr)
                paths = [Path(p) for p in result.stdout.strip().splitlines()]
                self.assertEqual(len(paths), 2, msg=result.stdout)
                self.assertNotEqual(paths[0], paths[1])
                self.assertRegex(paths[0].name, first_pattern)
                self.assertRegex(paths[1].name, second_pattern)
                self.assertEqual(json.loads(paths[0].read_text()), {"run": 1})
                self.assertEqual(json.loads(paths[1].read_text()), {"run": 2})

    def test_same_second_concurrent_backups_leave_two_distinct_files(self):
        result = self.bash(
            "date() { echo '20261227_120000'; }\n"
            f"write_backup '{self.dir}' 7 '{{\"run\":1}}' >/dev/null &\n"
            "p1=$!\n"
            f"write_backup '{self.dir}' 7 '{{\"run\":2}}' >/dev/null &\n"
            "p2=$!\n"
            'wait "$p1" "$p2"',
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        files = sorted(self.dir.glob("*.json"))
        self.assertEqual(len(files), 2, msg=files)
        runs = sorted(json.loads(f.read_text())["run"] for f in files)
        self.assertEqual(runs, [1, 2])

    def test_backup_permissions_follow_umask(self):
        result = self.bash(f'umask 022; f=$(write_backup "{self.dir}" 2 "{{}}"); stat -c %a "$f"')
        self.assertEqual(result.stdout.strip(), "644", msg=result.stderr)

    def test_select_newest_handles_same_second_suffix_and_ignores_suffixed_safety(self):
        for name in (
            "access_list_7_20261227_115959.json",
            "access_list_7_20261227_120000.json",
            "access_list_7_20261227_120000_1.json",
            "access_list_7_20261227_120000_2.json",
            "access_list_7_20261227_120000_10.json",
            "access_list_7_before_rollback_20261227_120001_1.json",
        ):
            (self.dir / name).write_text("{}")
        result = self.bash(f"select_newest_apply_backup '{self.dir}' 7")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(Path(result.stdout.strip()).name, "access_list_7_20261227_120000_10.json")
        self.assertNotIn("Warning", result.stderr)

    def test_select_newest_ignores_dry_run_backups_without_warning(self):
        for name in (
            "access_list_7_20261227_120000.json",
            "access_list_7_dry_run_20261227_120005.json",
            "access_list_7_dry_run_20261227_120005_1.json",
        ):
            (self.dir / name).write_text("{}")
        result = self.bash(f"select_newest_apply_backup '{self.dir}' 7")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(Path(result.stdout.strip()).name, "access_list_7_20261227_120000.json")
        self.assertNotIn("Warning", result.stderr)

    def test_only_dry_run_backups_gives_clear_error_without_warning(self):
        (self.dir / "access_list_7_dry_run_20261227_120005.json").write_text("{}")
        result = self.bash(f"select_newest_apply_backup '{self.dir}' 7")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No backup files found", result.stderr)
        self.assertNotIn("Warning", result.stderr)

    def test_npm_client_does_not_define_backup_functions(self):
        result = self.run_bash(
            "! declare -F write_backup >/dev/null\n! declare -F _backup_error >/dev/null",
            source_modules=("env.sh", "npm_client.sh"),
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)

    def test_backup_module_writes_backup_without_npm_client(self):
        result = self.run_bash(f"write_backup '{self.dir}' '7' '{{\"ok\":true}}'")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        path = Path(result.stdout.strip())
        self.assertTrue(path.is_file(), msg=result.stdout)
        self.assertEqual(json.loads(path.read_text()), {"ok": True})

    def test_backup_functions_accept_explicit_inputs_without_globals(self):
        result = self.run_bash(
            f"""unset ACCESS_LIST_ID BACKUP_DIR
apply_backup_name 7; echo
safety_backup_name 7; echo
dry_run_backup_name 7; echo
backup_name_for_suffix 7 _dry_run; echo
path=$(write_backup '{self.dir}' 7 '{{"ok":true}}')
selected=$(select_newest_apply_backup '{self.dir}' 7)
resolved=$(resolve_backup_file '{self.dir}' 7)
[[ "$path" == "$selected" && "$selected" == "$resolved" ]]
printf '%s\n' "$resolved"
""",
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        lines = result.stdout.strip().splitlines()
        self.assertEqual(len(lines), 5, msg=result.stdout)
        self.assertRegex(lines[0], r"^access_list_7_\d{8}_\d{6}\.json$")
        self.assertRegex(lines[1], r"^access_list_7_before_rollback_\d{8}_\d{6}\.json$")
        self.assertRegex(lines[2], r"^access_list_7_dry_run_\d{8}_\d{6}\.json$")
        self.assertRegex(lines[3], r"^access_list_7_dry_run_\d{8}_\d{6}\.json$")
        self.assertRegex(Path(lines[4]).name, r"^access_list_7_\d{8}_\d{6}\.json$")

    def test_missing_explicit_inputs_return_error_without_exiting_shell(self):
        result = self.run_bash(
            f"""unset ACCESS_LIST_ID BACKUP_DIR
apply_backup_name ""
echo "after_apply=$?"
write_backup "" "7" '{{}}'
echo "after_empty_dir=$?"
write_backup '{self.dir}' "" '{{}}'
echo "after_empty_id=$?"
select_newest_apply_backup "" "7"
echo "after_select_dir=$?"
resolve_backup_file "" "7"
echo "after_resolve_dir=$?"
""",
            strict=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(
            result.stdout.strip().splitlines(),
            [
                "after_apply=1",
                "after_empty_dir=1",
                "after_empty_id=1",
                "after_select_dir=1",
                "after_resolve_dir=1",
            ],
            msg=result.stderr,
        )

    def test_snapshot_and_write_saves_backup_and_preserves_body(self):
        log_file = self.dir / "calls.log"
        result = self.run_bash(
            f"""unset ACCESS_LIST_ID BACKUP_DIR
BODY=""
put_access_list() {{
  printf '%s|%s|%s\n' "$2" "$3" "$1" >>'{log_file}'
  BODY='{{"restored":true}}'
}}
saved=""
snapshot_and_write_access_list '{self.dir}' 7 '{{"before":true}}' '_before_rollback' '{{"after":true}}' 'restore' saved
printf '%s\n%s\n' "$saved" "$BODY"
""",
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        saved_path, body = result.stdout.strip().splitlines()
        self.assertRegex(Path(saved_path).name, r"^access_list_7_before_rollback_\d{8}_\d{6}\.json$")
        self.assertEqual(json.loads(Path(saved_path).read_text()), {"before": True})
        self.assertEqual(body, '{"restored":true}')
        self.assertEqual(log_file.read_text().strip(), 'restore|7|{"after":true}')

    def test_snapshot_and_write_skips_put_and_marker_when_backup_fails(self):
        marker = self.dir / ".apply_pending_7"
        put_called = self.dir / "put_called"
        result = self.run_bash(
            f"""put_access_list() {{ : >'{put_called}'; }}
saved=""
snapshot_and_write_access_list '{self.dir}' 7 'not-json' '' '{{"after":true}}' 'update' saved '{marker}'
echo "rc=$?"
""",
            strict=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(result.stdout.strip(), "rc=1", msg=result.stderr)
        self.assertFalse(put_called.exists())
        self.assertFalse(marker.exists())
        self.assertEqual(list(self.dir.glob("*.json")), [])

    def test_snapshot_and_write_manages_pending_marker(self):
        marker = self.dir / ".apply_pending_7"
        status_log = self.dir / "status.log"
        # First call fails on PUT -> marker stays on disk.
        fail_result = self.run_bash(
            f"""STATUS_LOG='{status_log}'
put_access_list() {{ return 1; }}
saved=""
snapshot_and_write_access_list '{self.dir}' 7 '{{"v":1}}' '' '{{"v":2}}' 'update' saved '{marker}'
echo "rc=$?"
""",
            strict=False,
        )
        self.assertEqual(fail_result.stdout.strip(), "rc=1", msg=fail_result.stderr)
        self.assertTrue(marker.exists())

        # Second call sees existing marker -> logs retry, removes marker on success.
        ok_result = self.run_bash(
            f"""STATUS_LOG='{status_log}'
put_access_list() {{ [[ -e '{marker}' ]]; }}
saved=""
snapshot_and_write_access_list '{self.dir}' 7 '{{"v":1}}' '' '{{"v":2}}' 'update' saved '{marker}'
""",
        )
        self.assertEqual(ok_result.returncode, 0, msg=ok_result.stderr)
        self.assertFalse(marker.exists())
        self.assertIn("Retrying unfinished update of access list 7", status_log.read_text())

    def test_snapshot_and_write_marker_creation_failure_skips_put(self):
        missing_dir_marker = self.dir / "missing_dir" / ".apply_pending_7"
        put_called = self.dir / "put_called"
        result = self.run_bash(
            f"""put_access_list() {{ : >'{put_called}'; }}
saved=""
snapshot_and_write_access_list '{self.dir}' 7 '{{"v":1}}' '' '{{"v":2}}' 'update' saved '{missing_dir_marker}'
echo "rc=$?"
""",
            strict=False,
        )
        self.assertEqual(result.stdout.strip(), "rc=1", msg=result.stderr)
        self.assertIn("Failed to create marker", result.stderr)
        self.assertFalse(put_called.exists())

    def test_snapshot_and_write_marker_removal_failure_warns_and_succeeds(self):
        marker = self.dir / ".apply_pending_7"
        status_log = self.dir / "status.log"
        result = self.run_bash(
            f"""STATUS_LOG='{status_log}'
put_access_list() {{ return 0; }}
rm() {{
  if [[ "$*" == *"{marker}"* ]]; then return 1; fi
  command rm "$@"
}}
saved=""
snapshot_and_write_access_list '{self.dir}' 7 '{{"v":1}}' '' '{{"v":2}}' 'update' saved '{marker}'
""",
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("WARNING: Failed to remove marker", result.stderr)
        self.assertIn("WARNING: Failed to remove marker", status_log.read_text())

    def test_snapshot_and_write_rejects_invalid_output_var_or_empty_action(self):
        result = self.run_bash(
            f"""put_access_list() {{ echo "PUT_SHOULD_NOT_RUN" >&2; return 1; }}
snapshot_and_write_access_list '{self.dir}' 7 '{{"v":1}}' '' '{{"v":2}}' 'update' 'bad-var'
echo "bad_var=$?"
saved=""
snapshot_and_write_access_list '{self.dir}' 7 '{{"v":1}}' '' '{{"v":2}}' '' saved
echo "empty_action=$?"
unset -f put_access_list
snapshot_and_write_access_list '{self.dir}' 7 '{{"v":1}}' '' '{{"v":2}}' 'update' saved '{self.dir}/.apply_pending_7'
echo "missing_put=$?"
""",
            strict=False,
        )
        self.assertEqual(
            result.stdout.strip().splitlines(),
            ["bad_var=1", "empty_action=1", "missing_put=1"],
            msg=result.stderr,
        )
        self.assertNotIn("PUT_SHOULD_NOT_RUN", result.stderr)
        self.assertIn("put_access_list is not defined", result.stderr)
        self.assertFalse((self.dir / ".apply_pending_7").exists())
        self.assertEqual(list(self.dir.glob("*.json")), [])


class IpExtractorTest(unittest.TestCase):
    """lib/ip_extractor.sh extracts and validates Client IPs from log lines on stdin."""

    def run_extractor(self, log_text, *, prefix="", suffix="", strict=True):
        return run_bash(
            f"{prefix}extract_client_ip_lines{suffix}", "blocklist_db.sh", "ip_extractor.sh",
            strict=strict, input=log_text,
        )

    def test_extracts_unique_valid_client_ips_and_warns_on_malformed(self):
        lines = (
            "2026-01-01 normal line\n"
            "[Client 203.0.113.5] denied\n"
            "[Client 198.51.100.2] blocked [Client 203.0.113.5] again\n"
            "[Client 999.999.999.999] malformed octet\n"
            "[Client 10.0.0.1] denied\n"
        )
        result = self.run_extractor(lines)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        log = lines.splitlines()
        self.assertEqual(result.stdout.splitlines(), [
            f"203.0.113.5\t{log[1]}",
            f"198.51.100.2\t{log[2]}",
            f"10.0.0.1\t{log[4]}",
        ])
        self.assertIn("999.999.999.999", result.stderr)

    def test_zero_matches_and_empty_input_succeed_silently(self):
        for payload in ("", "no client ip here\nanother normal line\n"):
            with self.subTest(payload=payload):
                result = self.run_extractor(payload)
                self.assertEqual(result.returncode, 0, msg=result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "")

    def test_extraction_failure_returns_nonzero_without_exiting_shell(self):
        for failing_cmd in ("grep", "sed"):
            with self.subTest(failing_cmd=failing_cmd):
                result = self.run_extractor(
                    "[Client 203.0.113.5] denied\n",
                    prefix=f"{failing_cmd}() {{ return 2; }}\n",
                    suffix="; printf 'rc=%d\\n' \"$?\"",
                    strict=False,
                )
                self.assertEqual(result.returncode, 0, msg=result.stderr)
                self.assertEqual(result.stdout, "rc=1\n")
                self.assertIn("Failed to extract", result.stderr)


def seed_blocklist_db(db_path, entries=()):
    """Create a Blocklist SQLite DB seeded with IP strings or 4-tuples."""
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE blocklist (
              ip TEXT PRIMARY KEY,
              created_at TEXT NOT NULL DEFAULT '',
              first_log_line TEXT NOT NULL DEFAULT '',
              revoked_at TEXT NOT NULL DEFAULT ''
            )
            """
        )
        rows = []
        for entry in entries:
            if isinstance(entry, str):
                rows.append((entry, "", "", ""))
            else:
                rows.append(entry)
        if rows:
            conn.executemany(
                "INSERT OR IGNORE INTO blocklist (ip, created_at, first_log_line, revoked_at) VALUES (?, ?, ?, ?)",
                rows,
            )
        conn.commit()
    finally:
        conn.close()


def query_blocklist_rows(db_path):
    """Read all rows from the Blocklist DB keyed by ip."""
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT ip, created_at, first_log_line, revoked_at FROM blocklist ORDER BY ip"
        ).fetchall()
    finally:
        conn.close()
    return {
        ip: {
            "ip": ip,
            "created_at": created_at,
            "first_log_line": first_log_line,
            "revoked_at": revoked_at,
        }
        for ip, created_at, first_log_line, revoked_at in rows
    }


class BlocklistImportTest(unittest.TestCase):
    """Harness for bin/import_blocklist.sh (one-time import into blocklist.db)."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        setup_sandbox(self.directory, IMPORT_SCRIPT)
        self.db_path = self.directory / "blocklist.db"

    def run_import(self, *args, env_extra=None):
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "import_blocklist.sh"), *args],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, **(env_extra or {})},
        )

    def test_import_creates_db_with_unknown_metadata_and_matching_counts(self):
        source = self.directory / "client_ips.txt"
        source.write_bytes(
            b"203.0.113.5\n"
            b"198.51.100.2\n"
            b"203.0.113.5\n"
            b"10.0.0.1\r\n"
            b"not-an-ip\n"
            b"   \n"
            b"\n"
            b"192.0.2.9"
        )

        result = self.run_import()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(set(rows.keys()), {"192.0.2.9", "198.51.100.2", "203.0.113.5"})
        for entry in rows.values():
            self.assertEqual(entry["created_at"], "")
            self.assertEqual(entry["first_log_line"], "")
            self.assertEqual(entry["revoked_at"], "")

        # Reports malformed lines and counts that match DB row count.
        self.assertIn("10.0.0.1\\r", result.stderr)
        self.assertIn("not-an-ip", result.stderr)
        self.assertIn("Malformed lines: 3", result.stdout)
        self.assertIn("Unique valid IPs: 3", result.stdout)
        self.assertIn("Imported rows: 3", result.stdout)

    def test_import_works_without_legacy_blocklist_or_ipv4_modules(self):
        self.assertFalse((self.directory / "lib" / "blocklist.sh").exists())
        self.assertFalse((self.directory / "lib" / "ipv4_validator.sh").exists())
        source = self.directory / "client_ips.txt"
        source.write_text("198.51.100.2\n203.0.113.5\n198.51.100.2\nnot-an-ip\n")

        result = self.run_import()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(set(query_blocklist_rows(self.db_path).keys()), {"198.51.100.2", "203.0.113.5"})
        self.assertEqual(result.stdout.splitlines(), [
            "Valid lines: 3",
            "Unique valid IPs: 2",
            "Malformed lines: 1",
            "Imported rows: 2",
            f"Database created: {self.db_path}",
        ])

    def test_import_rejects_leading_zero_ipv4_without_octal_error(self):
        source = self.directory / "client_ips.txt"
        source.write_text("08.09.1.1\n008.1.1.1\n010.1.1.1\n0.0.0.0\n10.0.0.1\n")

        result = self.run_import()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(set(query_blocklist_rows(self.db_path).keys()), {"0.0.0.0", "10.0.0.1"})
        for bad_ip in ("08.09.1.1", "008.1.1.1", "010.1.1.1"):
            self.assertIn(f"Rejecting malformed line in {source}: '{bad_ip}'", result.stderr)
        self.assertNotIn("value too great for base", result.stderr)
        self.assertIn("Valid lines: 2", result.stdout)
        self.assertIn("Malformed lines: 3", result.stdout)
        self.assertIn("Imported rows: 2", result.stdout)

    def test_import_handles_raw_binary_malformed_line_without_modifying_source(self):
        source = self.directory / "client_ips.txt"
        raw = b"198.51.100.1\ngarbage\n\xff\r\n203.0.113.7\n"
        source.write_bytes(raw)

        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "import_blocklist.sh")],
            capture_output=True, text=False, timeout=10,
            env={**os.environ},
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(source.read_bytes(), raw)
        self.assertEqual(set(query_blocklist_rows(self.db_path).keys()), {"198.51.100.1", "203.0.113.7"})
        self.assertIn(b"garbage", result.stderr)
        self.assertIn(b"\xff\\r", result.stderr)
        self.assertIn(b"Malformed lines: 2", result.stdout)
        self.assertIn(b"Imported rows: 2", result.stdout)

    def test_import_rejects_unreadable_source_and_directory_source(self):
        src_dir = self.directory / "source_dir"
        src_dir.mkdir()
        dir_result = self.run_import(str(src_dir))
        self.assertNotEqual(dir_result.returncode, 0)
        self.assertIn("not found or unreadable", dir_result.stderr)
        self.assertEqual(list(self.directory.glob("blocklist.db*")), [])

        if os.geteuid() != 0:
            unreadable = self.directory / "unreadable.txt"
            unreadable.write_text("198.51.100.1\n")
            unreadable.chmod(0o200)
            self.addCleanup(lambda: unreadable.chmod(0o600))
            result = self.run_import(str(unreadable))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not found or unreadable", result.stderr)
            self.assertEqual(list(self.directory.glob("blocklist.db*")), [])

    def test_import_fails_when_source_vanishes_after_the_checks(self):
        source = self.directory / "client_ips.txt"
        source.write_text("198.51.100.2\n")
        fake_bin = self.directory / "fake-bin"
        fake_bin.mkdir()
        shim = fake_bin / "mktemp"
        shim.write_text(
            "#!/usr/bin/env bash\n"
            f"[[ \"$*\" == *.import.* ]] && rm -f '{source}'\n"
            f"exec {shutil.which('mktemp')} \"$@\"\n"
        )
        shim.chmod(0o755)

        result = self.run_import(env_extra={"PATH": f"{fake_bin}:{os.environ['PATH']}"})
        self.assertNotEqual(result.returncode, 0, msg=result.stdout)
        self.assertFalse(source.exists())
        self.assertIn("Failed to read blocklist file", result.stderr)
        self.assertFalse(self.db_path.exists())
        self.assertEqual(list(self.directory.glob("blocklist.db.import.*")), [])

    def test_import_refuses_when_database_already_exists(self):
        source = self.directory / "client_ips.txt"
        source.write_text("198.51.100.2\n")
        self.assertEqual(self.run_import().returncode, 0)

        original_bytes = self.db_path.read_bytes()
        source.write_text("203.0.113.99\n")
        second = self.run_import()
        self.assertNotEqual(second.returncode, 0)
        self.assertIn("already exists", second.stderr)
        self.assertEqual(self.db_path.read_bytes(), original_bytes)

    def test_import_accepts_explicit_source_file_and_handles_missing_source(self):
        missing = self.run_import(str(self.directory / "does_not_exist.txt"))
        self.assertNotEqual(missing.returncode, 0)
        self.assertFalse(self.db_path.exists())

        alt = self.directory / "saved_ips.txt"
        alt.write_text("198.51.100.7\n")
        ok = self.run_import(str(alt))
        self.assertEqual(ok.returncode, 0, msg=ok.stderr)
        self.assertEqual(set(query_blocklist_rows(self.db_path).keys()), {"198.51.100.7"})

    def test_interrupted_import_leaves_no_partial_database(self):
        source = self.directory / "client_ips.txt"
        source.write_text("198.51.100.2\n203.0.113.5\n")
        hook = self.directory / "fail_sqlite.sh"
        hook.write_text("sqlite3() { echo 'simulated crash' >&2; return 1; }\n")
        result = self.run_import(env_extra={"BASH_ENV": str(hook)})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.db_path.exists())
        self.assertEqual(list(self.directory.glob("blocklist.db.import.*")), [])


    def test_sigterm_during_import_leaves_no_partial_database(self):
        self.assert_signal_leaves_no_database(lambda p: p.send_signal(signal.SIGTERM), 143)

    def test_sigint_during_import_leaves_no_partial_database(self):
        # Ctrl-C signals the whole process group.
        self.assert_signal_leaves_no_database(lambda p: os.killpg(p.pid, signal.SIGINT), 130)

    def assert_signal_leaves_no_database(self, send, exit_code):
        (self.directory / "client_ips.txt").write_text("198.51.100.2\n")
        ready = self.directory / "ready"
        hook = self.directory / "slow_sqlite.sh"
        # Signals readiness from inside the import, then finishes normally, so
        # only the signal can stop the database from being published.
        hook.write_text(f"sqlite3() {{ : >'{ready}'; sleep 1; command sqlite3 \"$@\"; }}\n")
        process = subprocess.Popen(
            ["bash", str(self.directory / "bin" / "import_blocklist.sh")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, "BASH_ENV": str(hook)},
            start_new_session=True,
            # bash cannot trap a signal that was already ignored when it started.
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
        )
        self.addCleanup(process.kill)
        deadline = time.monotonic() + 10
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(ready.exists())
        send(process)
        process.communicate(timeout=10)
        self.assertEqual(process.returncode, exit_code)
        self.assertFalse(self.db_path.exists())
        self.assertEqual(list(self.directory.glob("blocklist.db.import.*")), [])

    def test_import_creates_database_in_custom_state_dir(self):
        env = make_custom_paths(self.directory)
        state_dir = self.directory / "var-lib"
        source = self.directory / "client_ips.txt"
        source.write_text("198.51.100.7\n203.0.113.9\n")

        result = self.run_import(env_extra=env)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        custom_db = state_dir / "blocklist.db"
        self.assertEqual(set(query_blocklist_rows(custom_db).keys()), {"198.51.100.7", "203.0.113.9"})
        self.assertFalse(self.db_path.exists())

    def test_bad_path_override_creates_no_database(self):
        (self.directory / "client_ips.txt").write_text("198.51.100.7\n")
        for name, env in bad_path_overrides(self.directory):
            with self.subTest(name=name):
                result = self.run_import(env_extra=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{name} must be an absolute path", result.stderr)
                self.assertEqual(list(self.directory.rglob("blocklist.db*")), [])


class RevokeIpTest(unittest.TestCase):
    """Harness for bin/revoke_ip.sh (soft revocation of one Client IP)."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        setup_sandbox(self.directory, REVOKE_SCRIPT)
        self.db_path = self.directory / "blocklist.db"
        self.backup_dir = self.directory / "blocklist_backups"

    def run_revoke(self, *args, env_extra=None):
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "revoke_ip.sh"), *args],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, **(env_extra or {})},
        )

    def test_revoke_marks_ip_revoked_backs_up_db_and_reminds_ui_cleanup(self):
        seed_blocklist_db(self.db_path, [
            ("203.0.113.5", "2026-12-01T10:00:00Z", "[Client 203.0.113.5] denied", ""),
            ("198.51.100.2", "2026-12-02T11:00:00Z", "[Client 198.51.100.2] denied", ""),
        ])

        result = self.run_revoke("203.0.113.5")
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        rows = query_blocklist_rows(self.db_path)
        self.assertEqual(rows["203.0.113.5"]["created_at"], "2026-12-01T10:00:00Z")
        self.assertEqual(rows["203.0.113.5"]["first_log_line"], "[Client 203.0.113.5] denied")
        self.assertRegex(rows["203.0.113.5"]["revoked_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(rows["198.51.100.2"]["revoked_at"], "")

        # Reminder to complete Unblock manually in the proxy UI.
        self.assertIn("UI", result.stdout)
        self.assertIn("203.0.113.5", result.stdout)

        # Backup includes the revocation.
        backups = list(self.backup_dir.glob("blocklist_*.db"))
        self.assertEqual(len(backups), 1)
        backup_rows = query_blocklist_rows(backups[0])
        self.assertEqual(backup_rows["203.0.113.5"]["revoked_at"], rows["203.0.113.5"]["revoked_at"])

    def test_revoke_fails_for_unknown_ip_without_backup(self):
        seed_blocklist_db(self.db_path, ["198.51.100.2"])
        result = self.run_revoke("203.0.113.99")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not found", result.stderr.lower())
        self.assertNotIn("Reminder", result.stdout)
        self.assertFalse(self.backup_dir.exists())

    def test_revoke_fails_for_already_revoked_ip(self):
        seed_blocklist_db(self.db_path, [
            ("203.0.113.5", "2026-12-01T10:00:00Z", "line", "2026-12-05T12:00:00Z"),
        ])
        result = self.run_revoke("203.0.113.5")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already revoked", result.stderr.lower())
        self.assertIn("Reminder", result.stdout)
        self.assertEqual(
            query_blocklist_rows(self.db_path)["203.0.113.5"]["revoked_at"],
            "2026-12-05T12:00:00Z",
        )
        # No copy existed yet, so the rerun makes one, and only one.
        self.assertEqual(len(list(self.backup_dir.glob("blocklist_*.db"))), 1)
        self.run_revoke("203.0.113.5")
        self.assertEqual(len(list(self.backup_dir.glob("blocklist_*.db"))), 1)

    def test_revoke_reports_a_failed_backup_and_a_rerun_recovers_it(self):
        seed_blocklist_db(self.db_path, ["203.0.113.5"])
        self.backup_dir.write_text("not a directory")

        failed = self.run_revoke("203.0.113.5")
        self.assertEqual(failed.returncode, 1)
        self.assertIn("Revoked 203.0.113.5", failed.stdout)
        self.assertIn("Reminder", failed.stdout)
        self.assertIn("IS in effect", failed.stderr)
        status = (self.directory / "pipeline_status.log").read_text()
        self.assertIn("Revoked IP 203.0.113.5", status)
        self.assertIn("IS in effect", status)
        self.assertNotEqual(query_blocklist_rows(self.db_path)["203.0.113.5"]["revoked_at"], "")

        self.backup_dir.unlink()
        self.run_revoke("203.0.113.5")
        [copy] = self.backup_dir.glob("blocklist_*.db")
        self.assertNotEqual(query_blocklist_rows(copy)["203.0.113.5"]["revoked_at"], "")

    def test_revoke_fails_for_invalid_ip(self):
        seed_blocklist_db(self.db_path, ["198.51.100.2"])
        result = self.run_revoke("999.999.999.999")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid IPv4", result.stderr)
        self.assertNotIn("Reminder", result.stdout)
        self.assertFalse(self.backup_dir.exists())

    def test_revoke_rejects_leading_zero_and_malformed_ipv4_without_octal_error(self):
        seed_blocklist_db(self.db_path, ["198.51.100.2"])
        for bad_ip in ("08.09.1.1", "008.1.1.1", "010.1.1.1", "198.51.100.2\r", " 198.51.100.2 ", "not-an-ip"):
            with self.subTest(bad_ip=bad_ip):
                result = self.run_revoke(bad_ip)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Invalid IPv4", result.stderr)
                self.assertNotIn("value too great for base", result.stderr)
                self.assertNotIn("Reminder", result.stdout)
                self.assertFalse(self.backup_dir.exists())

    def test_revoke_works_without_backup_naming_or_retired_ipv4_module(self):
        (self.directory / "lib" / "backup_naming.sh").unlink()
        self.assertFalse((self.directory / "lib" / "ipv4_validator.sh").exists())
        seed_blocklist_db(self.db_path, ["203.0.113.5"])

        result = self.run_revoke("203.0.113.5")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertNotEqual(query_blocklist_rows(self.db_path)["203.0.113.5"]["revoked_at"], "")
        self.assertEqual(len(list(self.backup_dir.glob("blocklist_*.db"))), 1)

    def test_revoke_same_second_backup_collision_appends_sequence_suffix(self):
        seed_blocklist_db(self.db_path, ["203.0.113.5", "198.51.100.2"])

        first_backup, second_backup = assert_same_second_db_backup_collision(
            self,
            lambda env_extra: self.run_revoke("203.0.113.5", env_extra=env_extra),
            lambda env_extra: self.run_revoke("198.51.100.2", env_extra=env_extra),
        )
        first_rows = query_blocklist_rows(first_backup)
        self.assertNotEqual(first_rows["203.0.113.5"]["revoked_at"], "")
        self.assertEqual(first_rows["198.51.100.2"]["revoked_at"], "")
        second_rows = query_blocklist_rows(second_backup)
        self.assertNotEqual(second_rows["203.0.113.5"]["revoked_at"], "")
        self.assertNotEqual(second_rows["198.51.100.2"]["revoked_at"], "")

    def test_revoke_fails_when_database_missing_without_creating_it(self):
        result = self.run_revoke("203.0.113.5")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not found", result.stderr.lower())
        self.assertFalse(self.db_path.exists())

    def test_revoke_prunes_database_backups_to_last_30(self):
        seed_blocklist_db(self.db_path, ["203.0.113.5"])
        self.backup_dir.mkdir()
        for i in range(30):
            (self.backup_dir / f"blocklist_20250101_0000{i:02d}.db").write_bytes(b"old")
        oldest = self.backup_dir / "blocklist_20250101_000000.db"

        result = self.run_revoke("203.0.113.5")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        backups = sorted(self.backup_dir.glob("blocklist_*.db"))
        self.assertEqual(len(backups), 30)
        self.assertFalse(oldest.exists())

    def test_revoke_uses_custom_state_and_log_dirs(self):
        env = make_custom_paths(self.directory)
        state_dir = self.directory / "var-lib"
        log_dir = self.directory / "var-log"
        custom_db = state_dir / "blocklist.db"
        seed_blocklist_db(custom_db, ["203.0.113.5"])
        # Decoy DB in repo root must remain active.
        seed_blocklist_db(self.db_path, ["203.0.113.5"])

        result = self.run_revoke("203.0.113.5", env_extra=env)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertNotEqual(query_blocklist_rows(custom_db)["203.0.113.5"]["revoked_at"], "")
        self.assertEqual(len(list((state_dir / "blocklist_backups").glob("blocklist_*.db"))), 1)
        self.assertIn("Revoked IP 203.0.113.5", (log_dir / "pipeline_status.log").read_text())
        self.assertEqual(query_blocklist_rows(self.db_path)["203.0.113.5"]["revoked_at"], "")
        self.assertFalse(self.backup_dir.exists())
        self.assertFalse((self.directory / "pipeline_status.log").exists())

    def test_bad_path_override_leaves_row_active(self):
        seed_blocklist_db(self.db_path, ["203.0.113.5"])
        for name, env in bad_path_overrides(self.directory):
            with self.subTest(name=name):
                result = self.run_revoke("203.0.113.5", env_extra=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{name} must be an absolute path", result.stderr)
                self.assertEqual(query_blocklist_rows(self.db_path)["203.0.113.5"]["revoked_at"], "")


if __name__ == "__main__":
    unittest.main()
