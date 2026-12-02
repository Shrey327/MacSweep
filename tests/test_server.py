"""Safety and API tests. All file mutations are confined to temporary homes."""
import concurrent.futures
import http.client
import importlib.util
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="macsweep-test-")
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name).resolve()
        with patch.dict(os.environ, {"MACSWEEP_HOME": str(self.home)}):
            spec = importlib.util.spec_from_file_location("macsweep_server", ROOT / "server.py")
            self.s = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.s)

    def file(self, relative, data="keep me"):
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def item(self, *paths, **extra):
        self.s.SCAN.add(dict(paths=[str(p) for p in paths], name="Fixture", size=4096,
                             minSize=0, risk="safe", **extra))
        return list(self.s.SCAN.items.values())[-1]

    def test_protected_paths_and_apple_descendants(self):
        for relative in ("", "Documents", "Library", ".ssh/key", ".AWS/credentials",
                         "Library/Mail/data", "Library/Preferences/a", "Library/CloudStorage/a",
                         "Library/Caches/com.apple.test/child", "Pictures/a.photoslibrary/data",
                         "Applications/Mac Sweep.app/Contents/file"):
            self.assertFalse(self.s.is_path_allowed(str(self.home / relative)), relative)
        self.assertFalse(self.s.is_path_allowed("relative"))
        self.assertFalse(self.s.is_path_allowed("/etc/passwd"))
        self.assertTrue(self.s.is_path_allowed(str(self.home / "Library/Caches/Example")))
        self.assertTrue(self.s.is_path_allowed(str(self.home / "Library/Application Support/Example/GPUCache")))
        self.assertFalse(self.s.is_path_allowed(str(self.home / "Library/Application Support/Example/GPUCache/data")))

    def test_parent_symlink_cannot_escape(self):
        protected = self.file("Library/Keychains/secret")
        link = self.home / "alias"
        link.symlink_to(protected.parent, target_is_directory=True)
        self.assertFalse(self.s.is_path_allowed(str(link / "secret")))

    def test_permanent_delete_never_follows_nested_symlink(self):
        protected = self.file(".ssh/key")
        cache = self.home / "cache"
        cache.mkdir()
        (cache / "secret").symlink_to(protected)
        item = self.item(cache)
        self.assertTrue(self.s.delete_item(item, False)[0])
        self.assertEqual(protected.read_text(), "keep me")
        self.assertFalse(cache.exists())

    def test_replacement_is_not_deleted(self):
        path = self.file("cache/a")
        item = self.item(path)
        replacement = self.file("replacement", "new data")
        replacement.replace(path)
        self.assertFalse(self.s.delete_item(item, False)[0])
        self.assertEqual(path.read_text(), "new data")

    def test_changed_parent_is_not_followed(self):
        path = self.file("cache/a")
        item = self.item(path)
        path.parent.rename(self.home / "old-cache")
        target = self.file("other/a", "new data")
        (self.home / "cache").symlink_to(target.parent, target_is_directory=True)
        self.assertFalse(self.s.delete_item(item, False)[0])
        self.assertEqual(target.read_text(), "new data")

    def test_entire_group_validated_before_deletion(self):
        a, b = self.file("a"), self.file("b")
        item = self.item(a, b)
        b.unlink()
        self.assertFalse(self.s.delete_item(item, False)[0])
        self.assertTrue(a.exists())

    @unittest.skipUnless(sys.platform == "darwin", "macOS Trash API")
    def test_trash_preserves_existing_files_and_names(self):
        old = self.file(".Trash/a", "old data")
        new = self.file("cache/a", "new data")
        item = self.item(new)
        self.assertTrue(self.s.delete_item(item, True)[0])
        self.assertFalse(new.exists())
        self.assertEqual(old.read_text(), "old data")
        self.assertEqual(sorted(p.read_text() for p in old.parent.iterdir()), ["new data", "old data"])

    @unittest.skipUnless(sys.platform == "darwin", "macOS Trash API")
    def test_trash_preserves_dangling_symlink(self):
        link = self.home / ".Trash/a"
        link.parent.mkdir()
        link.symlink_to(self.home / "missing")
        new = self.file("cache/a")
        self.assertTrue(self.s.delete_item(self.item(new), True)[0])
        self.assertTrue(link.is_symlink())
        self.assertEqual(len(list(link.parent.iterdir())), 2)

    def test_symlinked_trash_is_rejected(self):
        outside = self.home / "other"
        outside.mkdir()
        (self.home / ".Trash").symlink_to(outside, target_is_directory=True)
        path = self.file("cache/a")
        self.assertFalse(self.s.delete_item(self.item(path), True)[0])
        self.assertTrue(path.exists())

    def test_trash_contents_cannot_be_cleaned(self):
        path = self.file(".Trash/a")
        self.assertFalse(self.s.delete_item(self.item(path), False)[0])
        self.assertTrue(path.exists())

    def test_failed_removal_reports_error_without_chmod(self):
        path = self.file("cache/a")
        item = self.item(path)
        mode = path.parent.stat().st_mode
        with patch.object(self.s.os, "unlink", side_effect=PermissionError("blocked")):
            self.assertFalse(self.s.delete_item(item, False)[0])
        self.assertEqual(path.parent.stat().st_mode, mode)
        self.assertTrue(path.exists())

    def test_snapshot_is_detached_and_hides_fingerprints(self):
        item = self.item(self.file("cache/a"))
        snap = self.s.SCAN.snapshot()
        snap["items"][0]["paths"].clear()
        self.assertEqual(len(item["paths"]), 1)
        self.assertNotIn("_identities", snap["items"][0])

    def test_docker_does_not_force_remove_started_containers(self):
        with patch.object(self.s, "docker_bin", return_value="docker"), patch.object(self.s, "run") as run:
            run.return_value.returncode = 1
            run.return_value.stderr = "container is running"
            ok, _ = self.s.delete_item(dict(kind="docker", dtype="container", ref="abc"), False)
            self.assertFalse(ok)
            self.assertEqual(run.call_args.args[0], ["docker", "rm", "abc"])

    def test_scan_and_cleanup_are_exclusive(self):
        self.s.SCAN.operation_lock.acquire()
        try:
            self.assertFalse(self.s.SCAN.start())
        finally:
            self.s.SCAN.operation_lock.release()

    def test_gitignore_negations_and_tracked_files_are_respected(self):
        init = self.s.run(["git", "-C", str(self.home), "init"])
        if init is None or init.returncode:
            self.skipTest("git is not installed")
        self.file(".gitignore", "build/\n!build/\ndist/\ncache/\n")
        self.file("build/source.txt")
        self.file("dist/important.txt")
        self.file("cache/regenerated.txt")
        added = self.s.run(["git", "-C", str(self.home), "add", "-f", "dist/important.txt"])
        self.assertEqual(added.returncode, 0)
        ignored = self.s.gitignored_dirs(str(self.home))
        self.assertEqual([name for _, name, _ in ignored], ["cache"])
        self.assertTrue(self.s.git_dirty(str(self.home)))
        self.assertIsNone(self.s.git_unpushed(str(self.home)))

    def test_complete_scan_in_fixture_home(self):
        cache = self.home / "Library/Caches/Example"
        cache.mkdir(parents=True)
        (cache / "data").write_bytes(b"x" * (2 * 1024 * 1024))
        scandir = self.s.os.scandir

        def fixture_dirs(path):
            return iter(()) if str(path) == "/Applications" else scandir(path)

        def measure():
            self.s.SCAN.home_du = 4 * 1024 * 1024

        with patch.object(self.s.os, "scandir", side_effect=fixture_dirs), \
                patch.object(self.s, "run", return_value=None), \
                patch.object(self.s.SCAN, "_measure_home", side_effect=measure):
            self.assertTrue(self.s.SCAN.start())
            deadline = time.monotonic() + 5
            while self.s.SCAN.status["running"] and time.monotonic() < deadline:
                time.sleep(0.01)
            snapshot = self.s.SCAN.snapshot()
            self.assertFalse(snapshot["status"]["running"])
            self.assertEqual(snapshot["status"]["errors"], [])
            self.assertTrue(any(i.get("paths") == [str(cache)] for i in snapshot["items"]))

    def test_scanner_failure_is_reported_and_operation_unlocked(self):
        scan = self.s.SCAN
        steps = ("scan_caches", "scan_models", "scan_projects", "scan_docker", "scan_logs_trash",
                 "scan_tools", "scan_apps", "scan_system", "scan_downloads", "scan_references", "_measure_home")
        from contextlib import ExitStack
        with ExitStack() as stack:
            for step in steps:
                stack.enter_context(patch.object(scan, step, side_effect=OSError("no access") if step == "scan_caches" else None))
            scan.start()
            deadline = time.monotonic() + 5
            while scan.status["running"] and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertFalse(scan.status["running"])
        self.assertEqual(scan.status["errors"], ["caches"])
        self.assertTrue(scan.operation_lock.acquire(blocking=False))
        scan.operation_lock.release()

    def test_main_reuses_session_and_can_restart_after_quit(self):
        code = ("import importlib.util; "
                "s=importlib.util.spec_from_file_location('s', %r); "
                "m=importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                "m.SCAN.start=lambda: False; m.main()") % str(ROOT / "server.py")
        env = dict(os.environ, MACSWEEP_HOME=str(self.home), MACSWEEP_NO_BROWSER="1", MACSWEEP_PORT="0")
        lock = self.home / "Library/Application Support/MacSweep/server.lock"
        for _ in range(2):
            process = subprocess.Popen([sys.executable, "-I", "-B", "-c", code], env=env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 30
                session = {}
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        self.fail("server exited during startup: " + process.stderr.read().decode(errors="replace"))
                    try:
                        candidate = json.loads(lock.read_text())
                        conn = http.client.HTTPConnection("127.0.0.1", candidate["port"], timeout=1)
                        conn.request("GET", "/api/state", headers={"X-Sweep-Token": candidate["token"]})
                        response = conn.getresponse()
                        response.read()
                        conn.close()
                        if response.status == 200:
                            session = candidate
                            break
                    except (OSError, ValueError, KeyError):
                        time.sleep(0.02)
                self.assertTrue(session, "server did not become ready within 30 seconds")
                self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
                second = subprocess.run([sys.executable, "-I", "-B", "-c", code], env=env,
                                        capture_output=True, timeout=5)
                self.assertEqual(second.returncode, 0, second.stderr)
                self.assertEqual(session, json.loads(lock.read_text()))
                conn = http.client.HTTPConnection("127.0.0.1", session["port"], timeout=3)
                conn.request("POST", "/api/quit", "{}", {"X-Sweep-Token": session["token"]})
                self.assertEqual(conn.getresponse().status, 200)
                conn.close()
                self.assertEqual(process.wait(timeout=5), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stderr.close()

    def start_http(self):
        with patch.object(self.s.socket, "getfqdn", side_effect=AssertionError("unexpected DNS lookup")):
            server = self.s.LocalServer(("127.0.0.1", 0), self.s.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def request(self, server, path, body=None, headers=None, method="POST"):
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            h = {"X-Sweep-Token": self.s.TOKEN}
            h.update(headers or {})
            conn.request(method, path, body=body, headers=h)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def test_http_boundaries_and_security_headers(self):
        server = self.start_http()
        for headers in ({"X-Sweep-Token": "wrong"}, {"Origin": "https://evil.example"},
                        {"Host": "evil.example"}, {"Sec-Fetch-Site": "cross-site"}):
            self.assertEqual(self.request(server, "/api/delete", "{}", headers)[0], 403)
        for body in ("[1]", '"text"', "null", "{bad", '{"id":[]}', '{"trash":"false"}', '{"acknowledged":1}'):
            self.assertEqual(self.request(server, "/api/delete", body)[0], 400, body)
        self.assertEqual(self.request(server, "/api/delete", "{}", {"Content-Length": "bad"})[0], 400)
        self.assertEqual(self.request(server, "/api/delete", "{}", {"Content-Length": "-1"})[0], 413)
        self.assertEqual(self.request(server, "/api/delete", "{}", {"Content-Length": "16385"})[0], 413)
        status, headers, html = self.request(server, "/", method="GET")
        self.assertEqual(status, 200)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertIn(('nonce="%s"' % self.s.NONCE).encode(), html)
        self.assertNotIn(self.s.TOKEN.encode(), html)
        self.assertNotIn(b"__SWEEP_NONCE__", html)

    def test_http_risky_confirmation_and_default_trash(self):
        server = self.start_http()
        path = self.file("cache/a")
        item = self.item(path)
        item["risk"] = "risky"
        body = {"id": item["id"]}
        self.assertEqual(self.request(server, "/api/delete", json.dumps(body))[0], 400)
        body["acknowledged"] = True
        with patch.object(self.s, "delete_item", return_value=(True, "")) as delete:
            self.assertEqual(self.request(server, "/api/delete", json.dumps(body))[0], 200)
            self.assertTrue(delete.call_args.args[1])

    def test_concurrent_delete_runs_once_and_old_id_expires(self):
        server = self.start_http()
        item = self.item(self.file("cache/a"))
        entered, release = threading.Event(), threading.Event()

        def delete(*args):
            entered.set()
            release.wait(3)
            return True, ""

        body = json.dumps({"id": item["id"]})
        with patch.object(self.s, "delete_item", side_effect=delete) as mock:
            with concurrent.futures.ThreadPoolExecutor() as pool:
                first = pool.submit(self.request, server, "/api/delete", body)
                self.assertTrue(entered.wait(3))
                try:
                    self.assertEqual(self.request(server, "/api/delete", body)[0], 409)
                    self.assertEqual(self.request(server, "/api/scan", "{}")[0], 409)
                    self.assertEqual(self.request(server, "/api/quit", "{}")[0], 409)
                finally:
                    release.set()
                self.assertEqual(first.result()[0], 200)
            self.assertEqual(mock.call_count, 1)
        self.assertEqual(self.request(server, "/api/delete", body)[0], 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
