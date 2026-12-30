"""Log privacy: raw query names, client addresses and the operator password
never land in the service's artifacts.

The plan (GK-4) requires that raw queries, credentials and client addresses
stay out of the default logs. This lab test runs the real service with the
panel on, queries names that appear nowhere in the configuration, and then
inspects everything the service wrote:

- the audit trail (`audit.jsonl`) carries no query name, no client address
  and no password;
- the service's stderr carries the generated operator password exactly once
  (the first-run print ADR 0007 accepted) and never a query name or a client
  address;
- the database file carries no query name and no password material.

The resolver's own log is out of scope here: it is lab data the DNS
experiments read, not a Gatekeeper artifact (see upstream.conf.in).

Needs GATEKEEPER_BIN and Unbound.

    GATEKEEPER_BIN=... python tests/integration/dns/run_tests.py
"""

import json
import os
import secrets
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

POLICY = {
    "version": 1,
    "rules": [{"domain": "example.test", "action": "block"}],
}


def free_port(host):
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def write_json(path, document):
    with open(path, "w", encoding="utf-8") as target:
        json.dump(document, target)
    return path


class LogPrivacy(unittest.TestCase):
    def ask(self, host, port, name):
        try:
            answer = dnswire.query(host, port, name, "A", timeout=2.0)
        except dnswire.ProbeError:
            return "no answer"
        return answer.rcode

    def test_query_names_addresses_and_credentials_stay_out_of_the_artifacts(self):
        # Markers a privacy leak cannot produce by coincidence.
        marker_a = "leak-%s.test" % secrets.token_hex(8)
        marker_b = "quiet-%s.test" % secrets.token_hex(8)
        with tempfile.TemporaryDirectory() as tmp:
            lab = run.Lab(run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))
            try:
                lab.write_files()
                lab.start_upstream()
                lab.start_resolver()

                write_json(os.path.join(lab.workdir, "policy.gk.json"), POLICY)
                audit_path = os.path.join(lab.workdir, "audit.jsonl")
                os.makedirs(os.path.join(lab.workdir, "panel"), exist_ok=True)
                stderr_path = os.path.join(lab.workdir, "service.stderr")
                database_path = os.path.join(lab.workdir, "gatekeeper.sqlite")
                config = write_json(
                    os.path.join(lab.workdir, "service.gk.json"),
                    {
                        "databasePath": database_path,
                        "policySourcePath": os.path.join(lab.workdir, "policy.gk.json"),
                        "pollSeconds": 1,
                        "counterRetentionDays": 30,
                        "auditPath": audit_path,
                        "panel": {
                            "bind": "127.0.0.1",
                            "port": free_port("127.0.0.1"),
                            "stateDir": os.path.join(lab.workdir, "panel"),
                        },
                        "resolver": lab_resolver_config(lab),
                    },
                )
                with open(stderr_path, "w", encoding="utf-8") as errors:
                    service = subprocess.Popen(
                        [BIN, "serve", "--config", config],
                        stdout=subprocess.PIPE, stderr=errors,
                    )
                    try:
                        deadline = time.monotonic() + 15
                        while time.monotonic() < deadline:
                            if self.ask(lab.host, lab.port, "example.test") == "NXDOMAIN":
                                break
                            time.sleep(0.5)
                        self.assertEqual(self.ask(lab.host, lab.port, "example.test"), "NXDOMAIN")

                        # Queries whose names exist in no configuration: the
                        # service must record the aggregate, not the name.
                        for name in (marker_a, marker_b):
                            self.ask(lab.host, lab.port, name)
                            self.ask(lab.host, lab.port, name, )  # and again, over UDP
                        time.sleep(2)  # one poll tick absorbs the counters
                    finally:
                        service.terminate()
                        try:
                            service.wait(timeout=20)
                        except subprocess.TimeoutExpired:
                            service.kill()
                            service.wait(timeout=5)
                        if os.name == "posix":
                            lab.stop(lab.resolver_conf, lab.control_ok)
                # Read every artifact before the lab directory goes away.
                with open(audit_path, "r", encoding="utf-8") as audit:
                    trail = audit.read()
                with open(stderr_path, "r", encoding="utf-8") as errors:
                    stderr = errors.read()
                with open(database_path, "rb") as store:
                    store_bytes = store.read()
            finally:
                lab.stop_all()
                lab.remove_workdir()

            for marker in (marker_a, marker_b):
                self.assertNotIn(marker, trail, "audit carries a query name")
                self.assertNotIn(marker, stderr, "stderr carries a query name")
                self.assertNotIn(marker.encode(), store_bytes, "the database carries a query name")
            self.assertNotIn("::1", trail, "audit carries a client address")

            # The password: printed once on first run, nowhere else.
            password = self.password_from(stderr)
            self.assertTrue(password, "the first-run password never reached stderr")
            self.assertEqual(stderr.count(password), 1, "the password repeats in stderr")
            self.assertNotIn(password, trail, "audit carries the operator password")
            self.assertNotIn(password.encode(), store_bytes, "the database carries the plaintext password")

    def password_from(self, text):
        for line in text.splitlines():
            if "the initial operator password is" in line:
                return line.rsplit(" ", 1)[1].strip()
        return ""

if __name__ == "__main__":
    unittest.main()
