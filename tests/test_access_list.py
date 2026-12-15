import json
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "ngnix.sh"


class AccessListUpdateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        shutil.copy(SCRIPT, self.directory / "ngnix.sh")
        shutil.copytree(SCRIPT.parent / "lib", self.directory / "lib")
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


if __name__ == "__main__":
    unittest.main()
