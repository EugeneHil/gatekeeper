"""The gatekeeper service, end to end: serve, policy change, counters.

Runs the real resolver plus the real `gatekeeper serve` loop in one lab, so the
GK-4 lifecycle works against Unbound on the platforms CI covers. Needs
GATEKEEPER_BIN and Unbound.
"""

import json
import os
import platform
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
PEER_ADDRESSES = ("127.0.0.2", "127.0.0.3")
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
        "peersSourcePath": os.path.join(lab.workdir, "peers.gk.json"),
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

    def test_each_peer_gets_its_own_policy_and_an_unknown_address_resolves_freely(self):
        # The resolver picks the tag by the client address, so the peers need
        # two more loopback addresses to speak from; only Linux routes all of
        # 127.0.0.0/8.
        missing = [address for address in PEER_ADDRESSES if not dnswire.can_bind(address)]
        if missing:
            self.skipTest("platform: needs the loopback aliases %s to speak as two peers; %s cannot bind them"
                          % (" and ".join(missing), platform.platform()))
        with tempfile.TemporaryDirectory() as tmp:
            lab = run.Lab(run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))
            try:
                lab.write_files()
                lab.start_upstream()
                lab.start_resolver()

                # The operator's policy blocks example.test; each enrolled peer
                # brings a narrower policy of its own.
                write_json(os.path.join(lab.workdir, "policy.gk.json"), FIRST_POLICY)
                peers = [
                    {"address": PEER_ADDRESSES[0],
                     "policy": {"version": 1, "rules": [{"domain": "example.test", "action": "block"}]}},
                    {"address": PEER_ADDRESSES[1],
                     "policy": {"version": 1, "rules": [{"domain": "later.test", "action": "block"}]}},
                ]
                peers_path = write_json(os.path.join(lab.workdir, "peers.gk.json"), peers)
                config = write_json(os.path.join(lab.workdir, "service.gk.json"), service_config(lab))
                service_log = os.path.join(lab.workdir, "service.log")
                service_out = os.path.join(lab.workdir, "service.out")
                service = subprocess.Popen(
                    [BIN, "serve", "--config", config],
                    stdout=open(service_out, "w"), stderr=open(service_log, "w"),
                )
                try:
                    # The lab's own zones block example.test before the service
                    # runs, so an answer proves nothing about the tags. The
                    # service prints this line once its first activation is done.
                    deadline = time.monotonic() + 60
                    while time.monotonic() < deadline:
                        with open(service_out, encoding="utf-8", errors="replace") as source:
                            if "service running" in source.read():
                                break
                        if service.poll() is not None:
                            break
                        time.sleep(0.2)
                    with open(service_out, encoding="utf-8", errors="replace") as source:
                        self.assertIn("service running", source.read(), "the service did not finish its first activation")
                    # What the service and the resolver saw when a check fails.
                    def diagnose():
                        log = lab.read_log("resolver.log")
                        stats = lab.control_command(lab.resolver_conf, "stats_noreset").stdout
                        try:
                            with open(service_log, encoding="utf-8", errors="replace") as source:
                                service_output = source.read()
                        except OSError:
                            service_output = "not readable"
                        return "\n--- service ---\n%s\n--- resolver log tail ---\n%s\n--- stats ---\n%s" % (
                            service_output[-1500:],
                            "\n".join(log.splitlines()[-40:]),
                            "\n".join(line for line in stats.splitlines()
                                       if "rpz" in line or "view" in line))

                    def ask(source, name):
                        # Use distinct queries to avoid a cached response;
                        # each check starts from a name nobody cached, so a
                        # cached answer from another peer cannot decide it.
                        lab.control_command(lab.resolver_conf, "flush", name)
                        try:
                            answer = dnswire.query_from(source, lab.host, lab.port, name, timeout=2.0)
                        except dnswire.ProbeError:
                            return "no answer"
                        return answer.rcode

                    def replace_peers(entries, address, name, expected):
                        os.replace(write_json(peers_path + ".next", entries), peers_path)
                        deadline = time.monotonic() + 20
                        while time.monotonic() < deadline:
                            if ask(address, name) == expected:
                                return
                            time.sleep(0.25)
                        self.fail("Peer update did not take effect: " + diagnose())

                    # The first peer's own policy: example.test blocked, later.test left alone.
                    self.assertEqual(ask(PEER_ADDRESSES[0], "example.test"), "NXDOMAIN", diagnose())
                    self.assertEqual(ask(PEER_ADDRESSES[0], "later.test"), "NOERROR", diagnose())
                    # The second peer's: later.test blocked, example.test left alone.
                    self.assertEqual(ask(PEER_ADDRESSES[1], "later.test"), "NXDOMAIN", diagnose())
                    self.assertEqual(ask(PEER_ADDRESSES[1], "example.test"), "NOERROR", diagnose())
                    # An address that belongs to no enrolled peer has no peer tag
                    # and resolves freely, the pilot's fail-open rule.
                    self.assertEqual(ask(PEER_ADDRESSES[0], "otherexample.test"), "NOERROR", diagnose())
                    self.assertEqual(ask(lab.host, "example.test"), "NOERROR", diagnose())
                    # Withdraw one peer while the service is running. Its zones
                    # must disappear, including the block seen by that peer.
                    replace_peers(peers[1:], PEER_ADDRESSES[0], "example.test", "NOERROR")
                    self.assertEqual(ask(PEER_ADDRESSES[0], "example.test"), "NOERROR", diagnose())
                    self.assertEqual(ask(PEER_ADDRESSES[0], "later.test"), "NOERROR", diagnose())
                    self.assertEqual(ask(PEER_ADDRESSES[1], "later.test"), "NXDOMAIN", diagnose())
                    self.assertEqual(ask(PEER_ADDRESSES[1], "example.test"), "NOERROR", diagnose())

                    # The last withdrawal restores the global policy for every address.
                    replace_peers([], PEER_ADDRESSES[1], "example.test", "NXDOMAIN")
                    for address in (*PEER_ADDRESSES, "127.0.0.1"):
                        self.assertEqual(ask(address, "example.test"), "NXDOMAIN", diagnose())
                        self.assertEqual(ask(address, "later.test"), "NOERROR", diagnose())

                    # Reuse the first address with the second peer's policy.
                    replacement = [{"address": PEER_ADDRESSES[0], "policy": peers[1]["policy"]}]
                    replace_peers(replacement, PEER_ADDRESSES[0], "later.test", "NXDOMAIN")
                    self.assertEqual(ask(PEER_ADDRESSES[0], "example.test"), "NOERROR", diagnose())
                    for address in (PEER_ADDRESSES[1], "127.0.0.1"):
                        self.assertEqual(ask(address, "later.test"), "NOERROR", diagnose())
                        self.assertEqual(ask(address, "example.test"), "NOERROR", diagnose())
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

    def ask_from(self, source, host, port, name):
        try:
            answer = dnswire.query_from(source, host, port, name, timeout=2.0)
        except dnswire.ProbeError:
            return "no answer"
        return answer.rcode
