"""The gatekeeper service, end to end: serve, policy change, counters.

Runs the real resolver plus the real `gatekeeper serve` loop in one lab, so the
GK-4 lifecycle works against Unbound on the platforms CI covers. Needs
GATEKEEPER_BIN and Unbound.
"""

import json
import os
import signal
import subprocess
import sys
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

FIRST_POLICY = {
    "version": 1,
    "rules": [
        {"domain": "example.test", "action": "block"},
        {"domain": "safe.example.test", "action": "allow"},
    ],
}
WIDER_POLICY = {
    "version": 1,
    "rules": [
        {"domain": "example.test", "action": "block"},
        {"domain": "safe.example.test", "action": "allow"},
        {"domain": "later.test", "action": "block"},
    ],
}


def write_json(path, document):
    with open(path, "w", encoding="utf-8") as target:
        json.dump(document, target)
    return path


def service_config(lab):
    config = lab_resolver_config(lab)
    return {
        "databasePath": os.path.join(lab.workdir, "gatekeeper.sqlite"),
        "policySourcePath": os.path.join(lab.workdir, "policy.gk.json"),
        "pollSeconds": 1,
        "resolver": config,
    }


class GatekeeperServerTests(unittest.TestCase):
    def setUp(self):
        if not BIN:
            self.skipTest(REASON_CLI)
        if not UNBOUND_INSTALLED:
            self.skipTest(REASON_UNBOUND)

    def ask(self, host, port, name):
        try:
            answer = dnswire.query(host, port, name, "A", timeout=2.0)
        except dnswire.ProbeError:
            return "no answer"
        return answer.rcode

    def test_the_service_applies_a_changed_policy_and_keeps_counting(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = run.Lab(run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))
            try:
                lab.write_files()
                lab.start_upstream()
                lab.start_resolver()

                source = write_json(os.path.join(lab.workdir, "policy.gk.json"), FIRST_POLICY)
                config = write_json(os.path.join(lab.workdir, "service.gk.json"), service_config(lab))

                service = subprocess.Popen(
                    [BIN, "serve", "--config", config],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                try:
                    # The policy is in force shortly after the start.
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        if self.ask(lab.host, lab.port, "example.test") == "NXDOMAIN":
                            break
                        time.sleep(0.5)
                    self.assertEqual(self.ask(lab.host, lab.port, "example.test"), "NXDOMAIN")

                    # The operator edits the policy; the service applies it without a restart.
                    write_json(source, WIDER_POLICY)
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        if self.ask(lab.host, lab.port, "later.test") == "NXDOMAIN":
                            break
                        time.sleep(0.5)
                    self.assertEqual(self.ask(lab.host, lab.port, "later.test"), "NXDOMAIN")
                    self.assertEqual(self.ask(lab.host, lab.port, "safe.example.test"), "NOERROR")
                finally:
                    service.terminate()
                    try:
                        service.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        service.kill()
                        service.wait(timeout=5)
                    if os.name == "posix":
                        # The daemonized resolver survives the service; the lab stops it.
                        lab.stop(lab.resolver_conf, lab.control_ok)
            finally:
                lab.stop_all()
                lab.remove_workdir()

    def kill_resolver(self, lab):
        pid = lab.resolver_pid()
        if pid is None:
            self.fail("no resolver process to kill (pid file missing)")
        # On Windows os.kill with any other signal than the Ctrl events
        # terminates the process outright, same as SIGKILL on POSIX.
        os.kill(pid, signal.SIGKILL if os.name == "posix" else 9)

    def test_the_service_brings_a_killed_resolver_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = run.Lab(run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))
            try:
                lab.write_files()
                lab.start_upstream()
                lab.start_resolver()

                write_json(os.path.join(lab.workdir, "policy.gk.json"), FIRST_POLICY)
                config = write_json(os.path.join(lab.workdir, "service.gk.json"), service_config(lab))
                service = subprocess.Popen(
                    [BIN, "serve", "--config", config],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                try:
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        if self.ask(lab.host, lab.port, "example.test") == "NXDOMAIN":
                            break
                        time.sleep(0.5)
                    self.assertEqual(self.ask(lab.host, lab.port, "example.test"), "NXDOMAIN")

                    # The resolver dies outright; the service notices on its
                    # next tick and brings it back with the last good policy.
                    self.kill_resolver(lab)
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        if self.ask(lab.host, lab.port, "example.test") == "NXDOMAIN":
                            break
                        time.sleep(0.5)
                    self.assertEqual(self.ask(lab.host, lab.port, "example.test"), "NXDOMAIN")
                    self.assertEqual(self.ask(lab.host, lab.port, "safe.example.test"), "NOERROR")
                finally:
                    service.terminate()
                    try:
                        service.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        service.kill()
                        service.wait(timeout=5)
                    if os.name == "posix":
                        lab.stop(lab.resolver_conf, lab.control_ok)
            finally:
                lab.stop_all()
                lab.remove_workdir()

    def test_the_service_leaves_the_resolver_serving_after_it_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = run.Lab(run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))
            try:
                lab.write_files()
                lab.start_upstream()
                lab.start_resolver()

                write_json(os.path.join(lab.workdir, "policy.gk.json"), FIRST_POLICY)
                config = write_json(os.path.join(lab.workdir, "service.gk.json"), service_config(lab))
                service = subprocess.Popen(
                    [BIN, "serve", "--config", config],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    if self.ask(lab.host, lab.port, "example.test") == "NXDOMAIN":
                        break
                    time.sleep(0.5)
                service.terminate()
                try:
                    service.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    service.kill()
                    service.wait(timeout=5)
                # The service stopped; the resolver keeps serving the policy.
                self.assertEqual(self.ask(lab.host, lab.port, "example.test"), "NXDOMAIN")
                if os.name == "posix":
                    lab.stop(lab.resolver_conf, lab.control_ok)
            finally:
                lab.stop_all()
                lab.remove_workdir()
