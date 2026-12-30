"""The tags portability probe of ADR 0008: do server-level RPZ zones scoped by
`access-control-tag` isolate per-peer policies on the resolver versions CI
runs (Ubuntu 1.24.2, Windows 1.26.3), and does an untagged base zone still
apply to tagged clients?

The spike on 1.22.0 (spikes/2026-12-29-views-cache/) answered "views cannot
scope RPZ; tags can" on macOS. This stand repeats that matrix where the pilot
versions run. It renders its own upstream and resolver configs, starts both
daemons, and asks every client every name in one fresh pass.

Needs Unbound with unbound-checkconf installed; pass UNBOUND_SBIN when it is
not on PATH or in its usual directory.

    python tests/integration/dns/run_tests.py
"""

import ipaddress
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

import dnswire
import run

SBIN = os.environ.get("UNBOUND_SBIN", "")
if not SBIN:
    try:
        SBIN = run.Lab.find_sbindir()
    except run.LabError:
        SBIN = ""
UNBOUND_INSTALLED = bool(SBIN) and os.path.isfile(os.path.join(SBIN, "unbound" + run.EXECUTABLE_SUFFIXES[0]))

REASON_UNBOUND = "platform: needs Unbound with unbound-checkconf"

UPSTREAM_ZONE = """$ORIGIN test.
$TTL 300
@ SOA ns.test. hostmaster.test. 1 60 60 300 60
  NS  ns.test.
ns  A  198.51.100.53
base.test.  A  198.51.100.4
blocked.test.  A  198.51.100.1
other.test.  A  198.51.100.9
plain.test.  A  198.51.100.2
"""

# Every zone's records are qualified with the zone name; a trigger record has
# to be a subdomain of its zone, as checkconf demands.
BASE_RPZ = """$ORIGIN base.rpz.probe.
$TTL 300
@ SOA ns.probe. hostmaster.probe. 1 60 60 300 60
  NS  ns.probe.
base.test.base.rpz.probe.  CNAME  .
"""

PEER_A_RPZ = """$ORIGIN peer-a.rpz.probe.
$TTL 300
@ SOA ns.probe. hostmaster.probe. 1 60 60 300 60
  NS  ns.probe.
blocked.test.peer-a.rpz.probe.  CNAME  .
*.blocked.test.peer-a.rpz.probe.  CNAME  .
"""

PEER_B_RPZ = """$ORIGIN peer-b.rpz.probe.
$TTL 300
@ SOA ns.probe. hostmaster.probe. 1 60 60 300 60
  NS  ns.probe.
other.test.peer-b.rpz.probe.  CNAME  .
"""

UPSTREAM_CONF = """server:
	username: ""
	chroot: ""
	directory: "{workdir}"
	logfile: "{workdir}/upstream.log"
	pidfile: "{workdir}/upstream.pid"
	verbosity: 1
	interface: 127.0.0.1
	port: {port}
	do-ip4: yes
	do-ip6: no
	access-control: 127.0.0.0/8 allow
	local-zone: "test." nodefault
	auth-zone:
		name: "test."
		zonefile: "{workdir}/upstream.zone"
		for-downstream: yes
		for-upstream: no
"""

RESOLVER_CONF = """server:
	module-config: "respip validator iterator"
	define-tag: "peer-a"
	define-tag: "peer-b"
	username: ""
	chroot: ""
	directory: "{workdir}"
	logfile: "{workdir}/resolver.log"
	pidfile: "{workdir}/resolver.pid"
	verbosity: 1
	interface: 127.0.0.1
	interface: ::1
	port: {port}
	do-ip4: yes
	do-ip6: yes
	access-control: 127.0.0.0/8 allow
	access-control: "::1/128" allow
	access-control: 0.0.0.0/0 refuse
	access-control-tag: 127.0.0.1 "peer-a"
	access-control-tag: ::1 "peer-b"
	do-not-query-localhost: no
	local-zone: "test." nodefault
	rpz:
		name: "base.rpz.probe."
		zonefile: "{workdir}/base.rpz"
	rpz:
		name: "peer-a.rpz.probe."
		zonefile: "{workdir}/peer-a.rpz"
		tags: peer-a
	rpz:
		name: "peer-b.rpz.probe."
		zonefile: "{workdir}/peer-b.rpz"
		tags: peer-b
	forward-zone:
		name: "."
		forward-addr: 127.0.0.1@{upstream_port}
"""

PEER_A = "127.0.0.1"
PEER_B = "::1"
TIMEOUT = 2.0


def free_port(host):
    family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def ask(host, name):
    """(rcode, first A record or None) for one query, or ("TIMEOUT", None)."""
    try:
        answer = dnswire.query(host, PORTS["resolver"], name, timeout=TIMEOUT)
    except (dnswire.ProbeError, OSError):
        return ("TIMEOUT", None)
    addresses = answer.addresses()
    return (answer.rcode, addresses[0] if addresses else None)


class TagsIsolation(unittest.TestCase):
    """One stand per run; the matrix asserts per client, never short-circuiting
    on the first miss, so a single CI round discriminates the outcomes."""

    @classmethod
    def setUpClass(cls):
        if not UNBOUND_INSTALLED:
            raise unittest.SkipTest(REASON_UNBOUND)
        cls.workdir = tempfile.mkdtemp(prefix="gatekeeper-rpz-tags-")
        unbound = run.Lab.binary(SBIN, "unbound")
        checkconf = run.Lab.binary(SBIN, "unbound-checkconf")
        PORTS["resolver"] = free_port("127.0.0.1")
        PORTS["upstream"] = free_port("127.0.0.1")
        files = {
            "upstream.zone": UPSTREAM_ZONE,
            "base.rpz": BASE_RPZ,
            "peer-a.rpz": PEER_A_RPZ,
            "peer-b.rpz": PEER_B_RPZ,
            "upstream.conf": UPSTREAM_CONF.format(workdir=cls.workdir, port=PORTS["upstream"]),
            "resolver.conf": RESOLVER_CONF.format(
                workdir=cls.workdir, port=PORTS["resolver"], upstream_port=PORTS["upstream"]
            ),
        }
        for name, text in files.items():
            with open(os.path.join(cls.workdir, name), "w", encoding="utf-8") as handle:
                handle.write(text)
        for name in ("upstream.conf", "resolver.conf"):
            rendered = subprocess.run(
                [checkconf, "-o", "directory", os.path.join(cls.workdir, name)],
                capture_output=True, universal_newlines=True, timeout=30,
            )
            if rendered.returncode != 0:
                raise AssertionError("checkconf rejected %s: %s" % (name, rendered.stderr.strip()))
        cls.processes = []
        for conf in ("upstream.conf", "resolver.conf"):
            cls.start(os.path.join(cls.workdir, conf), unbound)
        # The resolver answers plain.test only when it is up and forwarding.
        deadline = time.monotonic() + 10
        while True:
            rcode, _ = ask(PEER_A, "plain.test")
            if rcode == "NOERROR":
                break
            if time.monotonic() >= deadline:
                raise AssertionError("the resolver never came up (check %s/resolver.log)" % cls.workdir)
            time.sleep(0.2)

    @classmethod
    def start(cls, conf, unbound):
        process = subprocess.Popen([unbound, "-d", "-c", conf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.processes.append(process)
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        if process.returncode not in (None, 0):
            raise AssertionError("%s exited with code %s" % (os.path.basename(conf), process.returncode))

    @classmethod
    def tearDownClass(cls):
        for process in cls.processes:
            process.terminate()
        deadline = time.monotonic() + run.STOP_SECONDS
        for process in cls.processes:
            try:
                process.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=run.STOP_SECONDS)
        shutil.rmtree(cls.workdir, ignore_errors=True)

    def test_the_untagged_base_zone_applies_to_tagged_clients(self):
        # The resolver's own policy is the untagged zone; a peer with a tag
        # must still see it.
        for peer, tag in ((PEER_A, "peer-a"), (PEER_B, "peer-b")):
            rcode, address = ask(peer, "base.test")
            self.assertEqual(
                (rcode, address), ("NXDOMAIN", None),
                "%s (%s) must see the untagged base zone" % (peer, tag),
            )

    def test_each_tagged_peer_sees_only_its_own_zone(self):
        rcode, address = ask(PEER_A, "blocked.test")
        self.assertEqual((rcode, address), ("NXDOMAIN", None), "peer-a must see its own block")
        rcode, address = ask(PEER_A, "other.test")
        self.assertEqual(
            (rcode, address), ("NOERROR", "198.51.100.9"),
            "peer-a must get the real answer for peer-b's blocked name",
        )
        rcode, address = ask(PEER_B, "other.test")
        self.assertEqual((rcode, address), ("NXDOMAIN", None), "peer-b must see its own block")
        rcode, address = ask(PEER_B, "blocked.test")
        self.assertEqual(
            (rcode, address), ("NOERROR", "198.51.100.1"),
            "peer-b must get the real answer for peer-a's blocked name",
        )

    def test_forwarding_stays_healthy(self):
        for peer in (PEER_A, PEER_B):
            rcode, address = ask(peer, "plain.test")
            self.assertEqual((rcode, address), ("NOERROR", "198.51.100.2"))


PORTS = {}


if __name__ == "__main__":
    unittest.main()
