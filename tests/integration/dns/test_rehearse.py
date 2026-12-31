from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from rehearse import active_version, counter_snapshot, require_restored, resolver_health, saved_counters, serve, unpack, wait_for_growth


class HealthTests(unittest.TestCase):
    def test_status_must_follow_resolver_availability(self):
        with patch("rehearse.subprocess.run") as command:
            command.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, "status"):
                resolver_health("gatekeeper.exe", "resolver.json", running=True)
            resolver_health("gatekeeper.exe", "resolver.json", running=False)
            command.return_value.returncode = 0
            with self.assertRaisesRegex(RuntimeError, "status"):
                resolver_health("gatekeeper.exe", "resolver.json", running=False)
            resolver_health("gatekeeper.exe", "resolver.json", running=True)


class CounterTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.database = Path(root.name) / "store.sqlite"
        with closing(sqlite3.connect(self.database)) as store, store:
            store.execute("PRAGMA journal_mode=WAL")
            store.execute("CREATE TABLE gatekeeper_schema(version)")
            store.execute("INSERT INTO gatekeeper_schema VALUES (1)")
            store.execute("CREATE TABLE policies(version, active)")
            store.execute("INSERT INTO policies VALUES (1, 1)")
            store.execute("CREATE TABLE counters(policy_version, day, allow, deny, error)")
            store.execute("INSERT INTO counters VALUES (1, '2026-12-30', 11, 7, 2)")
        self.saved = counter_snapshot(self.database)

    def test_only_empty_stores_need_a_seed_for_the_active_version(self):
        version = active_version(self.database, 1)
        self.assertEqual(saved_counters(self.database, version), self.saved)
        with closing(sqlite3.connect(self.database)) as store, store:
            store.execute("DELETE FROM counters")
        seeded = saved_counters(self.database, version)
        self.assertEqual(list(seeded.values()), [(11, 7, 2)])
        self.assertEqual(next(iter(seeded))[0], 1)
        self.assertFalse(Path(str(self.database) + "-wal").exists())

    def test_growth_must_belong_to_the_active_policy_and_preserve_history(self):
        extra = {(2, "2026-12-31"): (3, 2, 0)}
        with patch("rehearse.counter_snapshot", return_value=self.saved | extra), \
                patch("rehearse.time.monotonic", side_effect=[0, 31]):
            with self.assertRaisesRegex(RuntimeError, "growth"):
                wait_for_growth(self.database, self.saved, 1)
        with patch("rehearse.counter_snapshot", return_value={(1, "2026-12-31"): (20, 10, 2)}):
            with self.assertRaisesRegex(RuntimeError, "lost"):
                wait_for_growth(self.database, self.saved, 1)
        expected = self.saved | {(1, "2026-12-31"): (3, 2, 0)}
        with patch("rehearse.counter_snapshot", return_value=expected):
            self.assertEqual(wait_for_growth(self.database, self.saved, 1), expected)

    def test_rollback_rejects_an_extra_row_even_if_totals_match(self):
        with self.assertRaisesRegex(RuntimeError, "rollback"):
            require_restored(self.saved, self.saved | {(2, "2026-12-31"): (0, 0, 0)})
        require_restored(self.saved, self.saved)


class StartupTests(unittest.TestCase):
    def test_a_process_that_exits_before_readiness_cannot_pass(self):
        with tempfile.TemporaryDirectory() as tmp, patch("test_gatekeeper_server.subprocess.Popen") as popen:
            popen.return_value.poll.return_value = 1
            with self.assertRaisesRegex(RuntimeError, "exited"):
                with serve(Path(tmp) / "gatekeeper.exe", Path(tmp) / "config.json"):
                    self.fail("The service never announced readiness")


class PackageTests(unittest.TestCase):
    def test_only_the_verified_versioned_binary_is_staged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "gatekeeper-v0.1.0-windows-amd64.zip"
            with zipfile.ZipFile(archive, "w") as package:
                package.writestr(archive.with_suffix(".exe").name, b"binary")
                package.writestr("../outside", b"ignored")
            manifest = root / "SHA256SUMS"
            target = root / "gatekeeper.exe"
            manifest.write_text("0" * 64 + "  " + archive.name)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                unpack(archive, target)
            self.assertFalse(target.exists())
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            manifest.write_text(f"{digest.upper()}  {archive.name}\n")
            unpack(archive, target)
            self.assertEqual(target.read_bytes(), b"binary")
            self.assertFalse((root.parent / "outside").exists())
