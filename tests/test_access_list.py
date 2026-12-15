import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "bin" / "ngnix.sh"
ROLLBACK_SCRIPT = REPO_ROOT / "bin" / "rollback_access_list.sh"
SCRAPE_SCRIPT = REPO_ROOT / "bin" / "logs_reader_access_list.sh"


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


class AccessListUpdateTest(FailurePathsMixin, unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        bin_dir = self.directory / "bin"
        bin_dir.mkdir()
        shutil.copy(SCRIPT, bin_dir / "ngnix.sh")
        shutil.copytree(REPO_ROOT / "lib", self.directory / "lib")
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
        self.updates = []
        self.auth_status = 200
        self.get_status = 200
        self.put_status = 200
        self.delay = 0
        test = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def respond(self, data):
                data = json.dumps(data).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(data)

            def respond_status(self, status, data):
                data = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                if test.auth_status != 200:
                    self.respond_status(test.auth_status, {"error": "nope"})
                    return
                self.respond({"token": "test-token"})

            def do_GET(self):
                if test.get_status != 200:
                    self.respond_status(test.get_status, {"error": "boom"})
                    return
                if test.delay:
                    time.sleep(test.delay)
                self.respond(test.current)

            def do_PUT(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if test.put_status != 200:
                    self.respond_status(test.put_status, {"error": "boom"})
                    return
                test.updates.append(body)
                self.respond(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.shutdown)
        (self.directory / ".env").write_text(
            f"NPM_URL=http://127.0.0.1:{self.server.server_port}/api\n"
            "NPM_EMAIL=test@example.invalid\nNPM_PASSWORD=test\nACCESS_LIST_ID=2\n"
        )

    def run_script(self, env_extra=None):
        (self.directory / "client_ips.txt").write_text("198.51.100.1\n")
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "ngnix.sh")],
            capture_output=True, text=True, timeout=20,
            env={**os.environ, **(env_extra or {})},
        )

    def status_log_text(self):
        log = self.directory / "pipeline_status.log"
        return log.read_text() if log.exists() else ""

    def run_update(self, ips, *args):
        (self.directory / "client_ips.txt").write_text(ips)
        subprocess.run(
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

    def test_dry_run_does_not_update_access_list(self):
        self.run_update("198.51.100.1\n", "--dry-run")
        self.assertEqual(self.updates, [])

    def test_dry_run_previews_same_payload_without_put(self):
        self.current["clients"] = [{"directive": "deny", "address": "203.0.113.7"}]
        (self.directory / "client_ips.txt").write_text("198.51.100.1\n")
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

    # --- Ticket #13: Apply validates Blocklist at trust boundary ---

    def run_apply_with_blocklist(self, content):
        """Write raw Blocklist bytes/text, run Apply, return (result, applied denies)."""
        path = self.directory / "client_ips.txt"
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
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
        # CRLF remnants from Windows editors are malformed: rejected, never applied.
        content = b"198.51.100.1\r\n203.0.113.50\n"
        result, denies = self.run_apply_with_blocklist(content)
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(denies, {"203.0.113.50"})
        self.assertIn("198.51.100.1\\r", result.stderr)
        self.assertIn("1 malformed line(s) rejected", self.status_log_text())
        # Append-only: Blocklist bytes untouched.
        self.assertEqual((self.directory / "client_ips.txt").read_bytes(), content)

    def test_apply_reports_bare_cr_line(self):
        # A line holding only "\r" must be reported, not silently dropped.
        result, denies = self.run_apply_with_blocklist(b"198.51.100.1\n\r\n")
        self.assertEqual(denies, {"198.51.100.1"})
        self.assertIn("malformed", result.stderr.lower())
        self.assertIn("1 malformed line(s) rejected", self.status_log_text())

    def test_apply_rejects_whitespace_only_lines(self):
        # Whitespace-only and padded lines are rejected and reported, not applied.
        result, denies = self.run_apply_with_blocklist(
            "198.51.100.1\n   \n\t\n 203.0.113.9 \n203.0.113.7\n"
        )
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(denies, {"198.51.100.1"})
        self.assertEqual(result.stderr.lower().count("rejecting malformed line"), 3)
        self.assertIn("' 203.0.113.9 '", result.stderr)
        self.assertIn("3 malformed line(s) rejected", self.status_log_text())

    def test_apply_rejects_non_ipv4_garbage(self):
        # Non-IPv4 garbage must not become deny rules.
        result, denies = self.run_apply_with_blocklist(
            "198.51.100.1\nnot-an-ip\n999.999.999.999\n203.0.113.7\n"
        )
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(denies, {"198.51.100.1"})
        self.assertIn("not-an-ip", result.stderr)
        self.assertIn("999.999.999.999", result.stderr)
        self.assertIn("2 malformed line(s) rejected", self.status_log_text())

    def test_apply_mixed_valid_and_invalid_only_applies_valid(self):
        # Mixed fixture: only well-formed IPs become deny rules; the rest are reported.
        result, denies = self.run_apply_with_blocklist(
            b"198.51.100.1\ngarbage\n   \n10.0.0.1\r\n203.0.113.7\n"
        )
        self.assertEqual(denies, {"198.51.100.1"})
        self.assertEqual(result.stderr.lower().count("rejecting malformed line"), 3)
        self.assertIn("3 malformed line(s) rejected", self.status_log_text())

    def test_apply_all_malformed_blocklist_adds_no_denies(self):
        # Every line malformed: Apply still succeeds and adds no deny rules.
        result, denies = self.run_apply_with_blocklist("garbage\n   \n1.2.3\n")
        self.assertEqual(denies, set())
        self.assertEqual(result.stderr.lower().count("rejecting malformed line"), 3)
        self.assertIn("3 malformed line(s) rejected", self.status_log_text())

    def test_apply_does_not_modify_blocklist_with_malformed_lines(self):
        # Append-only invariant: malformed lines are never deleted from client_ips.txt.
        content = b"198.51.100.1\ngarbage\n\xff\r\n203.0.113.7\n"
        self.run_apply_with_blocklist(content)
        self.assertEqual((self.directory / "client_ips.txt").read_bytes(), content)


class RollbackTest(FailurePathsMixin, unittest.TestCase):
    """Harness for rollback_access_list.sh against a mock NPM."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        bin_dir = self.directory / "bin"
        bin_dir.mkdir()
        shutil.copy(ROLLBACK_SCRIPT, bin_dir / "rollback_access_list.sh")
        lib_dir = self.directory / "lib"
        lib_dir.mkdir()
        shutil.copy(REPO_ROOT / "lib" / "npm_client.sh", lib_dir / "npm_client.sh")
        shutil.copy(REPO_ROOT / "lib" / "env.sh", lib_dir / "env.sh")
        shutil.copy(REPO_ROOT / "lib" / "payload_builder.sh", lib_dir / "payload_builder.sh")
        shutil.copy(REPO_ROOT / "lib" / "backup_naming.sh", lib_dir / "backup_naming.sh")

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

        self.updates = []
        self.auth_status = 200
        self.get_status = 200
        self.put_status = 200
        self.delay = 0
        test = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def respond(self, data):
                data = json.dumps(data).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(data)

            def respond_status(self, status, data):
                data = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                if test.auth_status != 200:
                    self.respond_status(test.auth_status, {"error": "nope"})
                    return
                self.respond({"token": "test-token"})

            def do_GET(self):
                if test.get_status != 200:
                    self.respond_status(test.get_status, {"error": "boom"})
                    return
                if test.delay:
                    time.sleep(test.delay)
                self.respond(test.current)

            def do_PUT(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if test.put_status != 200:
                    self.respond_status(test.put_status, {"error": "boom"})
                    return
                test.updates.append(body)
                self.respond(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.shutdown)

        (self.directory / ".env").write_text(
            f"NPM_URL=http://127.0.0.1:{self.server.server_port}/api\n"
            "NPM_EMAIL=test@example.invalid\nNPM_PASSWORD=test\nACCESS_LIST_ID=2\n"
        )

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


class ScrapeTest(unittest.TestCase):
    """Harness for logs_reader_access_list.sh with fixture log files, no Docker."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        bin_dir = self.directory / "bin"
        bin_dir.mkdir()
        shutil.copy(SCRAPE_SCRIPT, bin_dir / "logs_reader_access_list.sh")
        (self.directory / "lib").mkdir()
        shutil.copy(REPO_ROOT / "lib" / "env.sh", self.directory / "lib" / "env.sh")
        shutil.copy(REPO_ROOT / "lib" / "ipv4_validator.sh", self.directory / "lib" / "ipv4_validator.sh")
        self.addCleanup(self.temp.cleanup)

        (self.directory / ".env").write_text(
            "DOCKER_CONTAINER_NAME=fake\n"
            "DOCKER_CONTAINER_LOG=/var/log/fake.log\n"
            "FILTER_PATTERN=denied\n"
            "LINES_TO_READ=1000\n"
        )

    def run_scrape(self, *args):
        return subprocess.run(
            ["bash", str(self.directory / "bin" / "logs_reader_access_list.sh"), *args],
            capture_output=True, text=True, timeout=10,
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

        ip_file = self.directory / "client_ips.txt"
        self.assertTrue(ip_file.exists())
        ips = ip_file.read_text().strip().splitlines()
        self.assertIn("203.0.113.5", ips)
        self.assertIn("198.51.100.2", ips)
        # Deduplication: 203.0.113.5 appears once
        self.assertEqual(ips.count("203.0.113.5"), 1)

    def test_scrape_does_not_add_duplicate_to_existing_blocklist(self):
        ip_file = self.directory / "client_ips.txt"
        ip_file.write_text("203.0.113.5\n")

        fixture = self.directory / "fixture.log"
        fixture.write_text("[Client 203.0.113.5] denied\n[Client 198.51.100.2] denied\n")

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        ips = ip_file.read_text().strip().splitlines()
        self.assertIn("203.0.113.5", ips)
        self.assertIn("198.51.100.2", ips)
        self.assertEqual(len(ips), 2)

    def test_scrape_skips_malformed_ips(self):
        fixture = self.directory / "fixture.log"
        fixture.write_text(
            "[Client 203.0.113.5] ok\n"
            "[Client 999.999.999.999] malformed\n"
            "[Client 198.51.100.2] ok\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        ip_file = self.directory / "client_ips.txt"
        ips = ip_file.read_text().strip().splitlines()
        self.assertEqual(len(ips), 2)
        self.assertNotIn("999.999.999.999", ips)

    # --- Ticket #11: Adapter seam, zero-match handling, conditional env ---

    def test_zero_match_fixture_does_not_abort(self):
        # Fixture with no [Client ...] lines → exit 0, empty client_ips.txt.
        # grep exit 1 (no matches) must not abort the pipeline under pipefail.
        fixture = self.directory / "fixture.log"
        fixture.write_text(
            "2026-01-01 some log line\n"
            "another normal line\n"
            "no client IPs here at all\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        ip_file = self.directory / "client_ips.txt"
        # client_ips.txt may or may not exist; if it does, it must be empty.
        if ip_file.exists():
            ips = ip_file.read_text().strip()
            self.assertEqual(ips, "")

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

        ip_file = self.directory / "client_ips.txt"
        self.assertTrue(ip_file.exists())
        ips = ip_file.read_text().strip().splitlines()
        self.assertIn("203.0.113.5", ips)

    def test_docker_adapter_fake_docker(self):
        # Fake docker on PATH, no file arg → exercises Docker branch.
        # The fake docker handles both 'container inspect' and 'exec' commands.
        fake_bin = self.directory / "fake_bin"
        fake_bin.mkdir()
        fake_docker = fake_bin / "docker"
        fake_docker.write_text(
            "#!/usr/bin/env bash\n"
            "# Fake docker: handle container inspect and exec\n"
            "if [[ \"$1\" == \"container\" && \"$2\" == \"inspect\" ]]; then\n"
            "  exit 0  # Container exists\n"
            "elif [[ \"$1\" == \"exec\" ]]; then\n"
            "  echo '[Client 10.0.0.1] denied'\n"
            "  echo '[Client 10.0.0.2] denied'\n"
            "  exit 0\n"
            "fi\n"
        )
        fake_docker.chmod(0o755)

        env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}
        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "logs_reader_access_list.sh")],
            capture_output=True, text=True, timeout=10,
            env=env,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        ip_file = self.directory / "client_ips.txt"
        self.assertTrue(ip_file.exists())
        ips = ip_file.read_text().strip().splitlines()
        self.assertIn("10.0.0.1", ips)
        self.assertIn("10.0.0.2", ips)

    def test_docker_failure_fails_loudly(self):
        # Fake docker that fails 'container inspect' (container missing) → Scrape fails loudly.
        # This tests the pre-flight check that distinguishes "container missing" from "grep no-match".
        fake_bin = self.directory / "fake_bin"
        fake_bin.mkdir()
        fake_docker = fake_bin / "docker"
        fake_docker.write_text(
            "#!/usr/bin/env bash\n"
            "# Fake docker: fail container inspect (container missing)\n"
            "if [[ \"$1\" == \"container\" && \"$2\" == \"inspect\" ]]; then\n"
            "  echo 'Error: No such container' >&2\n"
            "  exit 1\n"
            "fi\n"
        )
        fake_docker.chmod(0o755)

        env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}
        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "logs_reader_access_list.sh")],
            capture_output=True, text=True, timeout=10,
            env=env,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not found or not running", result.stderr)

    def test_docker_zero_matches_does_not_abort(self):
        # Docker mode: grep finds no matches (exit 1) → must not abort pipeline.
        # Fake docker passes container inspect but exec exits 1 (grep no-match).
        fake_bin = self.directory / "fake_bin"
        fake_bin.mkdir()
        fake_docker = fake_bin / "docker"
        fake_docker.write_text(
            "#!/usr/bin/env bash\n"
            "# Fake docker: pass container inspect, but exec exits 1 (grep no-match)\n"
            "if [[ \"$1\" == \"container\" && \"$2\" == \"inspect\" ]]; then\n"
            "  exit 0  # Container exists\n"
            "elif [[ \"$1\" == \"exec\" ]]; then\n"
            "  exit 1  # grep found no matches\n"
            "fi\n"
        )
        fake_docker.chmod(0o755)

        env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}
        result = subprocess.run(
            ["bash", str(self.directory / "bin" / "logs_reader_access_list.sh")],
            capture_output=True, text=True, timeout=10,
            env=env,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        ip_file = self.directory / "client_ips.txt"
        if ip_file.exists():
            ips = ip_file.read_text().strip()
            self.assertEqual(ips, "")

    def test_combined_fixture_new_already_listed_and_malformed(self):
        # Combined fixture: new IPs + already-listed IPs + malformed IPs.
        # Only new, well-formed IPs should be appended (dedupe + validation in one test).
        # This satisfies AC: "new + already-listed + malformed IPs → only new well-formed IPs appended"
        ip_file = self.directory / "client_ips.txt"
        ip_file.write_text("203.0.113.5\n")  # Already listed

        fixture = self.directory / "fixture.log"
        fixture.write_text(
            "[Client 203.0.113.5] already listed, should not duplicate\n"
            "[Client 198.51.100.2] new valid IP, should be appended\n"
            "[Client 999.999.999.999] malformed, should be rejected\n"
            "[Client 10.0.0.1] another new valid IP, should be appended\n"
        )

        result = self.run_scrape(str(fixture))
        self.assertEqual(result.returncode, 0, msg=result.stderr)

        ips = ip_file.read_text().strip().splitlines()
        # Should contain: 203.0.113.5 (existing), 198.51.100.2 (new), 10.0.0.1 (new)
        # Should NOT contain: 999.999.999.999 (malformed)
        self.assertEqual(len(ips), 3)
        self.assertIn("203.0.113.5", ips)
        self.assertIn("198.51.100.2", ips)
        self.assertIn("10.0.0.1", ips)
        self.assertNotIn("999.999.999.999", ips)
        # 203.0.113.5 should appear exactly once (no duplicate)
        self.assertEqual(ips.count("203.0.113.5"), 1)


class ConfigLoaderTest(unittest.TestCase):
    """Tests for lib/env.sh edge cases."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        lib_dir = self.directory / "lib"
        lib_dir.mkdir()
        shutil.copy(REPO_ROOT / "lib" / "env.sh", lib_dir / "env.sh")
        self.addCleanup(self.temp.cleanup)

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

    SCRIPTS = [
        (SCRIPT, ["lib/env.sh", "lib/backup_naming.sh", "lib/npm_client.sh", "lib/payload_builder.sh", "lib/ipv4_validator.sh"]),
        (ROLLBACK_SCRIPT, ["lib/env.sh", "lib/backup_naming.sh", "lib/npm_client.sh", "lib/payload_builder.sh"]),
        (SCRAPE_SCRIPT, ["lib/env.sh", "lib/ipv4_validator.sh"]),
    ]

    def run_script(self, script, libs, env_text):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            bin_dir = directory / "bin"
            bin_dir.mkdir()
            shutil.copy(script, bin_dir / script.name)
            (directory / "lib").mkdir()
            for lib in libs:
                shutil.copy(REPO_ROOT / lib, directory / lib)
            if env_text is not None:
                (directory / ".env").write_text(env_text)
            return subprocess.run(
                ["bash", str(bin_dir / script.name)],
                capture_output=True, text=True, timeout=10,
            )

    def test_missing_env_file_fails_in_every_script(self):
        for script, libs in self.SCRIPTS:
            with self.subTest(script=script.name):
                result = self.run_script(script, libs, None)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(".env file not found", result.stderr)

    def test_malformed_env_fails_in_every_script(self):
        for script, libs in self.SCRIPTS:
            with self.subTest(script=script.name):
                result = self.run_script(script, libs, "not a valid line\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Malformed line", result.stderr)

    def test_unset_required_var_fails_in_every_script(self):
        for script, libs in self.SCRIPTS:
            with self.subTest(script=script.name):
                result = self.run_script(script, libs, "UNRELATED=1\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("is not set", result.stderr)


class MainPipelineTest(unittest.TestCase):
    """bin/main.sh runs the pipeline and records status via log_status."""

    def run_main(self, reader_exit, nginx_exit):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            bin_dir = directory / "bin"
            bin_dir.mkdir()
            shutil.copy(REPO_ROOT / "bin" / "main.sh", bin_dir / "main.sh")
            (directory / "lib").mkdir()
            for lib in ("lib/env.sh", "lib/npm_client.sh"):
                shutil.copy(REPO_ROOT / lib, directory / lib)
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


class BackupNamingTest(unittest.TestCase):
    """lib/backup_naming.sh and write_backup, driven directly through bash."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)

    def bash(self, access_list_id, script):
        return subprocess.run(
            ["bash", "-c", f"""set -Eeuo pipefail
ACCESS_LIST_ID='{access_list_id}'
BACKUP_DIR='{self.dir}'
source '{REPO_ROOT}/lib/env.sh'
source '{REPO_ROOT}/lib/backup_naming.sh'
source '{REPO_ROOT}/lib/npm_client.sh'
{script}"""],
            capture_output=True, text=True, timeout=10,
        )

    def test_names_follow_documented_scheme(self):
        result = self.bash(7, "apply_backup_name; echo; safety_backup_name")
        apply_name, safety_name = result.stdout.split("\n")[:2]
        self.assertRegex(apply_name, r"^access_list_7_\d{8}_\d{6}\.json$")
        self.assertRegex(safety_name, r"^access_list_7_before_rollback_\d{8}_\d{6}\.json$")

    def test_write_backup_uses_naming_authority(self):
        result = self.bash(7, "write_backup '{}'; write_backup '{}' _before_rollback")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        names = [Path(p).name for p in result.stdout.split()]
        self.assertRegex(names[0], r"^access_list_7_\d{8}_\d{6}\.json$")
        self.assertRegex(names[1], r"^access_list_7_before_rollback_\d{8}_\d{6}\.json$")

    def test_write_backup_rejects_unknown_suffix(self):
        result = self.bash(7, "write_backup '{}' _before_rollbak")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown backup suffix", result.stderr)
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_access_list_id_is_matched_literally(self):
        # '.' must not act as a regex wildcard, '*' not as a glob.
        (self.dir / "access_list_1x1_20260105_000000.json").write_text("{}")
        (self.dir / "access_list_1.1_20260101_000000.json").write_text("{}")
        result = self.bash("1.1", "select_newest_apply_backup")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(Path(result.stdout.strip()).name, "access_list_1.1_20260101_000000.json")

    def test_other_access_lists_are_ignored_silently(self):
        (self.dir / "access_list_3_20260105_000000.json").write_text("{}")
        result = self.bash(2, "select_newest_apply_backup")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Warning", result.stderr)


if __name__ == "__main__":
    unittest.main()
