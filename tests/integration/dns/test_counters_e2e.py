"""Aggregate counters end to end: real queries through the real resolver,
counted by the real service into the store.

ADR 0006 feeds the counters from `unbound-control stats_noreset` deltas. The
unit tests pin the sampler arithmetic on fakes; this lab test pins the whole
path on the platforms CI covers. What the sampler records depends on what the
connected resolver reports (ADR 0006, recorded per version in the lab
transcripts):

- a resolver that exposes the RPZ action counters: blocked queries raise
  `deny`, allowed queries raise `allow` (`queries - deny - error`), errored
  queries raise `error` - the tick that absorbs the batch must carry exactly
  the batch;
- a resolver that hides them (1.22.0 does): only `error` is measurable, so
  allow and deny stay at zero by absence instead of being invented.

Needs GATEKEEPER_BIN and Unbound.

    GATEKEEPER_BIN=... python tests/integration/dns/run_tests.py
"""

import json
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest

import dnswire
import run
from test_gatekeeper import lab_resolver_config

BIN = os.environ.get("GATEKEEPER_BIN", "")
SBIN = os.environ.get("UNBOUND_SBIN", "")
if not SBIN:
    try:
        SBIN = run.Lab.find_sbindir()
    except run.LabError:
        SBIN = ""
UNBOUND_INSTALLED = bool(SBIN) and os.path.isfile(os.path.join(SBIN, "unbound" + run.EXECUTABLE_SUFFIXES[0]))

REASON_CLI = "platform: needs the built gatekeeper CLI in GATEKEEPER_BIN"
REASON_UNBOUND = "platform: needs Unbound with unbound-control and unbound-checkconf"
# Observed on CI's windows-latest (Unbound 1.26.3), 2026-12-29: the resolver
# reports every counter (total.num.queries, num.answer.rcode.SERVFAIL,
# num.rpz.action.rpz-nxdomain) to a direct stats_noreset while the service
# runs, and the same binary writes nothing into the counters table on that
# platform - the Ubuntu 1.24.2 run of this very test is green. The exact-batch
# test below runs unskipped while the cause is being diagnosed: its failure
# message carries the raw stats bytes the service itself reads, so the run
# that shows the empty store also shows what the sampler has to parse.


POLICY = {
    "version": 1,
    "rules": [
        {"domain": "example.test", "action": "block"},
        {"domain": "safe.example.test", "action": "allow"},
    ],
}

BLOCKED_QUERIES = 3
ALLOWED_QUERIES = 4
ERROR_QUERIES = 2
POLL_SECONDS = 5


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as source:
            return source.read()
    except OSError:
        return "(no stderr file)"


def write_json(path, document):
    with open(path, "w", encoding="utf-8") as target:
        json.dump(document, target)
    return path


class CountersEndToEnd(unittest.TestCase):
    def ask(self, name, timeout=2.0):
        try:
            return dnswire.query(self.lab.host, self.lab.port, name, "A", timeout=timeout).rcode
        except dnswire.ProbeError:
            return "no answer"

    def wait_until(self, condition, description, deadline_seconds=15):
        deadline = time.monotonic() + deadline_seconds
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.5)
        self.fail(description)

    def read_stats(self):
        """One raw stats_noreset read, as the service itself issues it.

        The bytes stay raw: on Windows the line endings of this report are
        the first suspect of the counters defect - the service's sampler
        parses the capture without any newline translation, while this
        helper's old universal-newline read hid them."""
        try:
            done = subprocess.run(
                [self.lab.control, "-c", self.lab.resolver_conf, "stats_noreset"],
                capture_output=True, timeout=20,
            )
            text = done.stdout.decode("utf-8", "replace")
            lines = [line for line in text.splitlines()
                     if any(key in line for key in ("rpz", "num.queries=", "SERVFAIL"))]
            return "rc=%d %s %s\nraw bytes: %r" % (
                done.returncode, " | ".join(lines[:6]),
                done.stderr.decode("utf-8", "replace").strip()[:200], done.stdout[:160])
        except (OSError, subprocess.SubprocessError) as error:
            return "stats read failed: %s" % error

    def read_counters(self, database_path):
        # Explicit close: on Windows a connection left open keeps the file
        # in use and the lab directory cannot be removed afterwards.
        store = sqlite3.connect(database_path)
        try:
            return store.execute("SELECT allow, deny, error FROM counters").fetchall()
        finally:
            store.close()

    def wait_for_counters(self, database_path, want_error, deadline_seconds=60):
        """The rows, once a row carries an error (the batch ends with the
        outage, so the error column is the last to arrive) - or, with
        want_error false, once any row has a deny or an error. The service
        samples on its poll ticks, and the outage alone can take ~18 s."""
        deadline = time.monotonic() + deadline_seconds
        while time.monotonic() < deadline:
            rows = self.read_counters(database_path)
            arrived = any(error for _, _, error in rows) if want_error else any(deny or error for _, deny, error in rows)
            if arrived:
                return rows
            time.sleep(1)
        return self.read_counters(database_path)

    def resolver_reports_rpz_counters(self):
        """One stats_noreset read after one blocked query. The service is
        stopped by now, so the reset touches nobody's baseline."""
        self.assertEqual(self.ask("example.test"), "NXDOMAIN")
        stats = subprocess.run(
            [self.lab.control, "-c", self.lab.resolver_conf, "stats_noreset"],
            capture_output=True, universal_newlines=True, timeout=20, check=True,
        )
        # The sampler's own rule (src/stats_sampler.cpp): a key that names
        # rpz and an nxdomain or drop action. The spelling differs per
        # version (1.22.0: num.rpz.action.rpz-nxdomain; later:
        # total.num.query.rpz.nxdomain).
        for line in stats.stdout.splitlines():
            key = line.split("=", 1)[0]
            if "rpz" in key and ("nxdomain" in key or ".drop" in key):
                return True
        return False

    def run_service(self, config):
        stderr_path = os.path.join(self.lab.workdir, "service.stderr")
        with open(stderr_path, "w", encoding="utf-8") as errors:
            service = subprocess.Popen(
                [BIN, "serve", "--config", config],
                stdout=subprocess.DEVNULL, stderr=errors,
            )
            return service, errors

    def stop_service(self, service):
        service.terminate()
        try:
            service.wait(timeout=20)
        except subprocess.TimeoutExpired:
            service.kill()
            service.wait(timeout=5)
        # The service leaves the resolver serving; so does this helper. The
        # resolver stays up for the RPZ probe and tearDown stops it.

    def setUp(self):
        if not BIN:
            self.skipTest(REASON_CLI)
        if not UNBOUND_INSTALLED:
            self.skipTest(REASON_UNBOUND)
        self._tmp = tempfile.TemporaryDirectory()
        tmp = self._tmp.name
        self.lab = run.Lab(run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))
        self.lab.write_files()
        self.lab.start_upstream()
        self.lab.start_resolver()

    def tearDown(self):
        try:
            self.lab.stop_all()
            self.lab.remove_workdir()
        finally:
            self._tmp.cleanup()

    def count_servfails(self):
        """ERROR_QUERIES SERVFAILs during the outage, however long the first one
        takes: the resolver retries the dead forwarder for about 18 s on
        Unbound 1.22.0 before it answers SERVFAIL and other versions differ,
        so the wait is bounded by a deadline rather than one socket timeout."""
        deadline = time.monotonic() + 90
        servfails = 0
        while servfails < ERROR_QUERIES and time.monotonic() < deadline:
            # One never-asked name per query: a cached answer cannot stand in.
            name = "outage-%d-%s.test" % (servfails, os.urandom(4).hex())
            if self.ask(name, timeout=5.0) == "SERVFAIL":
                servfails += 1
        return servfails

    def test_the_batch_that_one_tick_absorbs_lands_in_the_store_exactly(self):
        write_json(os.path.join(self.lab.workdir, "policy.gk.json"), POLICY)
        config = write_json(
            os.path.join(self.lab.workdir, "service.gk.json"),
            {
                "databasePath": os.path.join(self.lab.workdir, "gatekeeper.sqlite"),
                "policySourcePath": os.path.join(self.lab.workdir, "policy.gk.json"),
                "pollSeconds": POLL_SECONDS,
                "counterRetentionDays": 30,
                "resolver": lab_resolver_config(self.lab),
            },
        )
        service, _ = self.run_service(config)
        try:
            self.wait_until(lambda: self.ask("example.test") == "NXDOMAIN",
                            "the policy never reached the resolver")
            # The service's first poll is its baseline; the batch has to
            # land after it, inside one poll interval, so the tick that
            # samples it sees exactly this batch and nothing else. The RPZ
            # probe above reset the resolver's counters, so the baseline
            # itself adds nothing.
            time.sleep(POLL_SECONDS + 1)
            for _ in range(BLOCKED_QUERIES):
                self.assertEqual(self.ask("example.test"), "NXDOMAIN")
            for _ in range(ALLOWED_QUERIES):
                self.assertEqual(self.ask("safe.example.test"), "NOERROR")
            self.lab.stop(self.lab.upstream_conf, self.lab.upstream_ok)
            servfails = self.count_servfails()
            self.lab.start_upstream()
            self.assertEqual(servfails, ERROR_QUERIES)

            # Let the tick that absorbs the batch run while the service is
            # still alive to sample it.
            self.stats_snapshot = self.read_stats()
            rows = self.wait_for_counters(os.path.join(self.lab.workdir, "gatekeeper.sqlite"), want_error=True)
            self.stop_service(service)
            # With the service gone and the resolver still serving, one stats
            # read tells which counters this resolver version reports.
            rpz_counters = self.resolver_reports_rpz_counters()
        finally:
            self.stop_service(service)

        self.assertTrue(rows, "no counters reached the store; service stderr:\n" +
                        read_text(os.path.join(self.lab.workdir, "service.stderr")) +
                        "\nstats_noreset while the service was alive returned:\n" + self.stats_snapshot)
        if rpz_counters:
            # deny and error are exact: they are the RPZ and SERVFAIL
            # counters and nothing else in the batch moves them. allow is a
            # lower bound: a client that gives up before the resolver
            # answers (the 5 s probe timeout on a query the resolver then
            # answers SERVFAIL) leaves a query the resolver counted and the
            # error counter did not, and it lands in allow.
            self.assertEqual(sum(row[1] for row in rows), BLOCKED_QUERIES, rows)
            self.assertEqual(sum(row[2] for row in rows), ERROR_QUERIES, rows)
            self.assertGreaterEqual(sum(row[0] for row in rows), ALLOWED_QUERIES, rows)
        else:
            # A resolver that hides the RPZ counters: the sampler records the
            # errors it can measure and refuses to invent allow and deny
            # (ADR 0006).
            self.assertIn((0, 0, ERROR_QUERIES), rows, rows)

    def test_forward_only_queries_raise_error_only(self):
        # No policy: the resolver runs forward-only. Every query is plain
        # traffic; a resolver failure is the only thing the sampler may
        # record, and it must not present allow or deny it cannot measure.
        config = write_json(
            os.path.join(self.lab.workdir, "service.gk.json"),
            {
                "databasePath": os.path.join(self.lab.workdir, "gatekeeper.sqlite"),
                "policySourcePath": os.path.join(self.lab.workdir, "policy.gk.json"),
                "pollSeconds": POLL_SECONDS,
                "counterRetentionDays": 30,
                "resolver": lab_resolver_config(self.lab),
            },
        )
        service, _ = self.run_service(config)
        try:
            self.wait_until(lambda: self.ask("fresh.test") == "NOERROR",
                            "the resolver never came up")
            # Let the service take its baseline before the batch.
            time.sleep(POLL_SECONDS + 1)
            self.lab.stop(self.lab.upstream_conf, self.lab.upstream_ok)
            servfails = self.count_servfails()
            self.lab.start_upstream()
            self.assertEqual(servfails, ERROR_QUERIES)
            rows = self.wait_for_counters(os.path.join(self.lab.workdir, "gatekeeper.sqlite"), want_error=True)
        finally:
            self.stop_service(service)
        # Forward-only runs have no policy version to key a row by, so the
        # store may hold nothing at all; what must never happen is a deny.
        self.assertEqual(sum(row[1] for row in rows), 0, rows)
        if rows:
            self.assertIn((0, 0, ERROR_QUERIES), rows, rows)


if __name__ == "__main__":
    unittest.main()
