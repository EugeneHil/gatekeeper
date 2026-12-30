"""The per-peer probe and the per-peer counter source, spiked on the tags
layout (ADR 0008) across the resolver versions CI runs.

Two questions the pilot still owes answers to (ADR 0006 records that
per-peer counters need a source other than `stats_noreset`; PR #13 notes
that no probe exists from the peer itself):

1. **Can a peer be identified by a distinct IPv4 tunnel address on the
   lab stand?** The pilot's peers differ by IPv4 address inside one
   subnet, not by address family. This stand tags two distinct loopback
   addresses (127.0.0.2 and 127.0.0.3) through `/32` access-control-tag
   lines, sends every query from the peer's own address, and asserts the
   isolation matrix per peer.
2. **Does the resolver expose any per-peer counter feed?** After queries
   from both peers this stand reads `unbound-control stats_noreset` and
   pins what moved: the aggregate action counters only - no key carries a
   peer address, a tag or a view, on any version CI covers. That pins the
   ADR 0006 note by experiment and names the bounds of the panel's
   counters until a different source exists.

Needs Unbound with unbound-checkconf and unbound-control; pass
UNBOUND_SBIN when it is not on PATH or in its usual directory.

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
UNBOUND_INSTALLED = bool(SBIN) and os.path.isfile(
    os.path.join(SBIN, "unbound" + run.EXECUTABLE_SUFFIXES[0])
)
CONTROL = ""
if SBIN:
    control = os.path.join(SBIN, "unbound-control" + run.EXECUTABLE_SUFFIXES[0])
    if os.path.isfile(control):
        CONTROL = control

REASON_UNBOUND = "platform: needs Unbound with unbound-checkconf"
REASON_CONTROL = "platform: needs unbound-control for the statistics read"
REASON_OPENSSL = "platform: needs openssl for the control channel certificates"


def create_control_certificates(workdir):
    """The lab's way of building the control key pair, with openssl alone.

    unbound-control-setup is not used: its Windows .cmd wrapper runs every
    step as (command || echo) && exit 1, so a successful step exits 1 and
    a failing one prints. The lab (run.py) calls openssl itself; this
    stand repeats those steps with the same file names and configs.
    """
    openssl = shutil.which("openssl")
    if not openssl:
        raise unittest.SkipTest(REASON_OPENSSL)

    server_request = """[req]
default_bits=3072
default_md=sha256
prompt=no
distinguished_name=req_distinguished_name
x509_extensions=v3_ca
[req_distinguished_name]
commonName=unbound
[v3_ca]
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always,issuer:always
basicConstraints=critical,CA:TRUE,pathlen:0
subjectAltName=DNS:unbound
"""
    client_request = """[req]
default_bits=3072
default_md=sha256
prompt=no
distinguished_name=req_distinguished_name
req_extensions=v3_req
[req_distinguished_name]
commonName=unbound-control
[v3_req]
basicConstraints=critical,CA:FALSE
subjectAltName=DNS:unbound-control
"""
    def openssl_run(*arguments, stdin=None):
        done = subprocess.run(
            [openssl] + list(arguments), cwd=workdir, input=stdin,
            capture_output=True, timeout=60,
        )
        if done.returncode != 0:
            detail = done.stderr.decode("utf-8", "replace").strip()
            raise AssertionError("openssl %s failed: %s" % (arguments[0], detail[:300]))
        return done.stdout

    for name, text in (("server.cnf", server_request), ("client.cnf", client_request)):
        with open(os.path.join(workdir, name), "w", encoding="utf-8") as handle:
            handle.write(text)
    for key in ("unbound_server.key", "unbound_control.key"):
        openssl_run("genrsa", "-out", key, "3072")
    openssl_run("req", "-new", "-x509", "-key", "unbound_server.key",
                "-config", "server.cnf", "-days", "7200", "-out", "unbound_server.pem")
    openssl_run("x509", "-addtrust", "serverAuth", "-in", "unbound_server.pem",
                "-out", "unbound_server_trust.pem")
    request = openssl_run("req", "-new", "-config", "client.cnf", "-key", "unbound_control.key")
    openssl_run(
        "x509", "-req", "-days", "7200", "-CA", "unbound_server_trust.pem",
        "-CAkey", "unbound_server.key", "-CAcreateserial", "-sha256",
        "-extfile", "client.cnf", "-extensions", "v3_req",
        "-out", "unbound_control.pem", stdin=request,
    )
    os.remove(os.path.join(workdir, "unbound_server_trust.pem"))
    os.remove(os.path.join(workdir, "unbound_server_trust.srl"))

UPSTREAM_ZONE = """$ORIGIN test.
$TTL 300
@ SOA ns.test. hostmaster.test. 1 60 60 300 60
  NS  ns.test.
ns  A  198.51.100.53
base.test.  A  198.51.100.4
peer-a-only.test.  A  198.51.100.5
peer-b-only.test.  A  198.51.100.6
plain.test.  A  198.51.100.2
"""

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
peer-a-only.test.peer-a.rpz.probe.  CNAME  .
"""

PEER_B_RPZ = """$ORIGIN peer-b.rpz.probe.
$TTL 300
@ SOA ns.probe. hostmaster.probe. 1 60 60 300 60
  NS  ns.probe.
peer-b-only.test.peer-b.rpz.probe.  CNAME  .
"""

UPSTREAM_CONF = """server:
\tusername: ""
\tchroot: ""
\tdirectory: "{workdir}"
\tlogfile: "{workdir}/upstream.log"
\tpidfile: "{workdir}/upstream.pid"
\tverbosity: 1
\tinterface: 127.0.0.1
\tport: {port}
\tdo-ip4: yes
\tdo-ip6: no
\taccess-control: 127.0.0.0/8 allow
\tlocal-zone: "test." nodefault
\tauth-zone:
\t\tname: "test."
\t\tzonefile: "{workdir}/upstream.zone"
\t\tfor-downstream: yes
\t\tfor-upstream: no
"""

# Two peers the tunnel presents by address: the /32 lines map each address
# to its tag, nothing else in the subnet is tagged, and untagged clients
# fall to the base policy only. On a platform where a second loopback
# address cannot bind (macOS without an alias), the second peer is ::1 and
# the {peer_b} line carries it instead; the tagging rule itself is the
# same.
RESOLVER_CONF = """server:
	extended-statistics: yes
\tmodule-config: "respip validator iterator"
\tdefine-tag: "peer-a"
\tdefine-tag: "peer-b"
\tusername: ""
\tchroot: ""
\tdirectory: "{workdir}"
\tlogfile: "{workdir}/resolver.log"
\tpidfile: "{workdir}/resolver.pid"
\tverbosity: 1
\tinterface: 127.0.0.1
\tinterface: ::1
\tport: {port}
\tdo-ip4: yes
\tdo-ip6: yes
\taccess-control: 127.0.0.0/8 allow
\taccess-control: "::1/128" allow
\taccess-control: 0.0.0.0/0 refuse
\taccess-control-tag: {peer_a}/32 "peer-a"
\taccess-control-tag: {peer_b} "peer-b"
\tdo-not-query-localhost: no
\tlocal-zone: "test." nodefault
\trpz:
\t\tname: "base.rpz.probe."
\t\tzonefile: "{workdir}/base.rpz"
\trpz:
\t\tname: "peer-a.rpz.probe."
\t\tzonefile: "{workdir}/peer-a.rpz"
\t\ttags: peer-a
\trpz:
\t\tname: "peer-b.rpz.probe."
\t\tzonefile: "{workdir}/peer-b.rpz"
\t\ttags: peer-b
\tforward-zone:
\t\tname: "."
\t\tforward-addr: 127.0.0.1@{upstream_port}
\tremote-control:
\t\tcontrol-enable: yes
\t\tcontrol-interface: 127.0.0.1
\t\tcontrol-port: {control_port}
\t\tserver-key-file: "{workdir}/unbound_server.key"
\t\tserver-cert-file: "{workdir}/unbound_server.pem"
\t\tcontrol-key-file: "{workdir}/unbound_control.key"
\t\tcontrol-cert-file: "{workdir}/unbound_control.pem"
"""

PEER_A = "127.0.0.2"
PEER_B = "127.0.0.3"
TIMEOUT = 2.0

PORTS = {}


def free_port(host):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def bindable(address):
    """True when a UDP socket can bind the address as its source. Linux and
    Windows treat the whole loopback network as local, so the peers can be
    two IPv4 addresses of one subnet; macOS ships only 127.0.0.1 and needs
    an alias (or the address-family fallback) for the second peer."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.bind((address, 0))
        return True
    except OSError:
        return False


class PerPeerProbe(unittest.TestCase):
    """One stand per run; every assertion reads per peer, never
    short-circuiting, so one CI round discriminates all the outcomes."""

    @classmethod
    def setUpClass(cls):
        if not UNBOUND_INSTALLED:
            raise unittest.SkipTest(REASON_UNBOUND)
        cls.workdir = tempfile.mkdtemp(prefix="gatekeeper-per-peer-probe-")
        unbound = run.Lab.binary(SBIN, "unbound")
        checkconf = run.Lab.binary(SBIN, "unbound-checkconf")
        PORTS["resolver"] = free_port("127.0.0.1")
        PORTS["upstream"] = free_port("127.0.0.1")
        PORTS["control"] = free_port("127.0.0.1")
        # The peers by address: two IPv4 addresses of one subnet when the
        # platform treats the whole loopback network as local (Linux and
        # Windows do), else the address-family fallback with the tagging
        # rule unchanged.
        if bindable(PEER_A) and bindable(PEER_B):
            peer_a, peer_b = PEER_A, PEER_B
        else:
            peer_a, peer_b = "127.0.0.1", "::1"
        cls.peer_a, cls.peer_b = peer_a, peer_b
        print(
            "SPIKE per-peer probe: peer identity scheme: %s (peer-a) / %s (peer-b)"
            % (peer_a, peer_b)
        )
        files = {
            "upstream.zone": UPSTREAM_ZONE,
            "base.rpz": BASE_RPZ,
            "peer-a.rpz": PEER_A_RPZ,
            "peer-b.rpz": PEER_B_RPZ,
            "upstream.conf": UPSTREAM_CONF.format(workdir=cls.workdir, port=PORTS["upstream"]),
            "resolver.conf": RESOLVER_CONF.format(
                workdir=cls.workdir,
                port=PORTS["resolver"],
                upstream_port=PORTS["upstream"],
                control_port=PORTS["control"],
                peer_a=peer_a,
                peer_b=peer_b,
            ),
        }
        for name, text in files.items():
            with open(os.path.join(cls.workdir, name), "w", encoding="utf-8") as handle:
                handle.write(text)
        # The control channel needs its key material; the stand generates
        # the standard pair with openssl alone, the way the lab does, so no
        # platform-specific setup script is involved.
        create_control_certificates(cls.workdir)
        rendered = subprocess.run(
            [checkconf, "-o", "directory", os.path.join(cls.workdir, "resolver.conf")],
            capture_output=True, universal_newlines=True, timeout=30,
        )
        if rendered.returncode != 0:
            raise AssertionError("checkconf rejected resolver.conf: %s" % rendered.stderr.strip())
        cls.processes = []
        for conf in ("upstream.conf", "resolver.conf"):
            cls.start(os.path.join(cls.workdir, conf), unbound)
        deadline = time.monotonic() + 10
        while True:
            rcode, _ = cls.ask(cls.peer_a, "plain.test")
            if rcode == "NOERROR":
                break
            if time.monotonic() >= deadline:
                raise AssertionError(
                    "the resolver never came up (check %s/resolver.log)" % cls.workdir
                )
            time.sleep(0.2)

    @classmethod
    def start(cls, conf, unbound):
        errors = os.path.join(cls.workdir, os.path.basename(conf) + ".stderr")
        with open(errors, "wb") as sink:
            process = subprocess.Popen([unbound, "-d", "-c", conf], stdout=subprocess.DEVNULL, stderr=sink)
        cls.processes.append(process)
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        if process.returncode not in (None, 0):
            with open(errors, "rb") as source:
                detail = source.read().decode("utf-8", "replace").strip()
            raise AssertionError(
                "%s exited with code %s: %s"
                % (os.path.basename(conf), process.returncode, detail[-800:])
            )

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

    @staticmethod
    def ask(peer, name):
        """(rcode, first A record or None) queried from the peer's own source
        address, or ("TIMEOUT", None)."""
        host = "::1" if ":" in peer else "127.0.0.1"
        try:
            answer = dnswire.query_from(peer, host, PORTS["resolver"], name, timeout=TIMEOUT)
        except (dnswire.ProbeError, OSError):
            return ("TIMEOUT", None)
        addresses = answer.addresses()
        return (answer.rcode, addresses[0] if addresses else None)

    @staticmethod
    def stats_noreset():
        """The raw statistics text, or None when the control channel is not
        available on this platform."""
        if not CONTROL:
            return None
        try:
            done = subprocess.run(
                [CONTROL, "-c", os.path.join(PerPeerProbe.workdir, "resolver.conf"),
                 "stats_noreset"],
                capture_output=True, timeout=20,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if done.returncode != 0:
            return None
        return done.stdout.decode("utf-8", "replace")

    def test_each_tagged_peer_sees_only_its_own_zone_from_its_own_address(self):
        rcode, address = self.ask(self.peer_a, "peer-a-only.test")
        self.assertEqual((rcode, address), ("NXDOMAIN", None), "peer-a must see its own block")
        rcode, address = self.ask(self.peer_a, "peer-b-only.test")
        self.assertEqual(
            (rcode, address), ("NOERROR", "198.51.100.6"),
            "peer-a must get the real answer for peer-b's blocked name",
        )
        rcode, address = self.ask(self.peer_b, "peer-b-only.test")
        self.assertEqual((rcode, address), ("NXDOMAIN", None), "peer-b must see its own block")
        rcode, address = self.ask(self.peer_b, "peer-a-only.test")
        self.assertEqual(
            (rcode, address), ("NOERROR", "198.51.100.5"),
            "peer-b must get the real answer for peer-a's blocked name",
        )

    def test_the_untagged_base_zone_applies_to_both_peers(self):
        for peer in (self.peer_a, self.peer_b):
            rcode, address = self.ask(peer, "base.test")
            self.assertEqual(
                (rcode, address), ("NXDOMAIN", None),
                "%s must see the untagged base zone" % peer,
            )

    def test_stats_noreset_reports_no_per_peer_keys(self):
        """The ADR 0006 note, pinned by experiment: whatever the resolver
        version, the statistics feed moves only aggregate counters. No key
        names a peer address, a tag or a view, so the panel's per-peer
        counters need a source other than stats_noreset."""
        if not CONTROL:
            self.skipTest(REASON_CONTROL)
        # Warm the resolver, then reset; the batch then lands on a clean
        # baseline and every key that moves is one of the batch's.
        baseline = self.stats_noreset()
        self.assertIsNotNone(baseline, "the control channel never answered")
        for _ in range(3):
            # One action per zone kind: base.test is the untagged zone's
            # block, the peer names are the tagged zones' blocks.
            self.ask(self.peer_a, "base.test")
            self.ask(self.peer_a, "peer-a-only.test")
            self.ask(self.peer_b, "peer-b-only.test")
            self.ask(self.peer_a, "plain.test")
            self.ask(self.peer_b, "plain.test")
        after = self.stats_noreset()
        self.assertIsNotNone(after, "the control channel never answered")

        def keys(text):
            feed = {}
            for line in text.splitlines():
                key, _, value = line.partition("=")
                if value.strip().isdigit():
                    feed[key.strip()] = int(value.strip())
            return feed

        moved = {}
        before, post = keys(baseline), keys(after)
        for key, value in post.items():
            if value != before.get(key, 0) and value > 0:
                moved[key] = value
        self.assertTrue(moved, "the batch moved no counter: %r" % after[:400])
        suspect = [
            key for key in moved
            if any(marker in key.lower() for marker in ("peer", "tag", "view", "127.0.0"))
        ]
        self.assertEqual(
            suspect, [],
            "the statistics feed carries per-peer keys: %r" % suspect,
        )
        # Every moved key is an aggregate the sampler already reads or a
        # resolver-internal aggregate; print them for the spike transcript.
        print("SPIKE per-peer probe: moved counters: %r" % moved)
        rpz = {key: value for key, value in post.items() if "rpz" in key.lower()}
        print("SPIKE per-peer probe: rpz keys after the batch: %r" % rpz)


if __name__ == "__main__":
    unittest.main()
