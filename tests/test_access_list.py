import json
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "ngnix.sh"
ROLLBACK_SCRIPT = REPO_ROOT / "rollback_access_list.sh"
SCRAPE_SCRIPT = REPO_ROOT / "logs_reader_access_list.sh"


class AccessListUpdateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        shutil.copy(SCRIPT, self.directory / "ngnix.sh")
        lib_dir = self.directory / "lib"
        lib_dir.mkdir()
        shutil.copy(SCRIPT.parent / "lib" / "npm_client.sh", lib_dir / "npm_client.sh")
        shutil.copy(SCRIPT.parent / "lib" / "payload_builder.sh", lib_dir / "payload_builder.sh")
        shutil.copy(SCRIPT.parent / "lib" / "config_loader.sh", lib_dir / "config_loader.sh")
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

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.respond({"token": "test-token"})

            def do_GET(self):
                self.respond(test.current)

            def do_PUT(self):
                test.updates.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.respond(test.updates[-1])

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

    def run_update(self, ips, *args):
        (self.directory / "client_ips.txt").write_text(ips)
        subprocess.run(
            ["bash", str(self.directory / "ngnix.sh"), *args],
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

    def test_dry_run_does_not_update_access_list(self):
        self.run_update("198.51.100.1\n", "--dry-run")
        self.assertEqual(self.updates, [])

    def test_dry_run_previews_same_payload_without_put(self):
        self.current["clients"] = [{"directive": "deny", "address": "203.0.113.7"}]
        (self.directory / "client_ips.txt").write_text("198.51.100.1\n")
        preview = subprocess.run(
            ["bash", str(self.directory / "ngnix.sh"), "--dry-run"],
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
            ["bash", str(self.directory / "ngnix.sh")],
            check=True, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(len(self.updates), 1)
        self.assertEqual(self.updates[0], payload)


class RollbackTest(unittest.TestCase):
    """Harness for rollback_access_list.sh against a mock NPM."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        shutil.copy(ROLLBACK_SCRIPT, self.directory / "rollback_access_list.sh")
        lib_dir = self.directory / "lib"
        lib_dir.mkdir()
        shutil.copy(ROLLBACK_SCRIPT.parent / "lib" / "npm_client.sh", lib_dir / "npm_client.sh")
        shutil.copy(ROLLBACK_SCRIPT.parent / "lib" / "payload_builder.sh", lib_dir / "payload_builder.sh")
        shutil.copy(ROLLBACK_SCRIPT.parent / "lib" / "config_loader.sh", lib_dir / "config_loader.sh")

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

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.respond({"token": "test-token"})

            def do_GET(self):
                self.respond(test.current)

            def do_PUT(self):
                test.updates.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.respond(test.updates[-1])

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

    def run_rollback(self, *args):
        return subprocess.run(
            ["bash", str(self.directory / "rollback_access_list.sh"), *args],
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


class ScrapeTest(unittest.TestCase):
    """Harness for logs_reader_access_list.sh with fixture log files, no Docker."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        shutil.copy(SCRAPE_SCRIPT, self.directory / "logs_reader_access_list.sh")
        lib_dir = self.directory / "lib"
        lib_dir.mkdir()
        shutil.copy(SCRAPE_SCRIPT.parent / "lib" / "config_loader.sh", lib_dir / "config_loader.sh")
        self.addCleanup(self.temp.cleanup)

        (self.directory / ".env").write_text(
            "DOCKER_CONTAINER_NAME=fake\n"
            "DOCKER_CONTAINER_LOG=/var/log/fake.log\n"
            "FILTER_PATTERN=denied\n"
            "LINES_TO_READ=1000\n"
        )

    def run_scrape(self, *args):
        return subprocess.run(
            ["bash", str(self.directory / "logs_reader_access_list.sh"), *args],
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


class ConfigLoaderTest(unittest.TestCase):
    """Tests for lib/config_loader.sh edge cases."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        lib_dir = self.directory / "lib"
        lib_dir.mkdir()
        shutil.copy(REPO_ROOT / "lib" / "config_loader.sh", lib_dir / "config_loader.sh")
        self.addCleanup(self.temp.cleanup)

    def run_loader(self, env_text, required, body=""):
        """Write .env (if given), source config_loader.sh, load_config, then run body."""
        if env_text is not None:
            (self.directory / ".env").write_bytes(env_text.encode())
        script_path = self.directory / "test_loader.sh"
        script_path.write_text(
            "#!/usr/bin/env bash\n"
            "set -Eeuo pipefail\n"
            f'source "{self.directory}/lib/config_loader.sh"\n'
            f'load_config "{self.directory}" {required}\n'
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
        (SCRIPT, ["lib/config_loader.sh", "lib/npm_client.sh", "lib/payload_builder.sh"]),
        (ROLLBACK_SCRIPT, ["lib/config_loader.sh", "lib/npm_client.sh", "lib/payload_builder.sh"]),
        (SCRAPE_SCRIPT, ["lib/config_loader.sh"]),
    ]

    def run_script(self, script, libs, env_text):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            shutil.copy(script, directory / script.name)
            (directory / "lib").mkdir()
            for lib in libs:
                shutil.copy(REPO_ROOT / lib, directory / lib)
            if env_text is not None:
                (directory / ".env").write_text(env_text)
            return subprocess.run(
                ["bash", str(directory / script.name)],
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


if __name__ == "__main__":
    unittest.main()
