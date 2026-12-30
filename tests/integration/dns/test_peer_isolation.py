"""The per-peer isolation cases the plan owes: unknown peers, withdrawn
enrolments and forged source addresses.

ADR 0008 settled the mechanism: per-peer policies are server-level RPZ zones
scoped by `tags:` plus one `access-control-tag` line per enrolled address.
These tests pin the behaviour every address class must get from that design:

- an enrolled peer sees its own policy on top of the base policy;
- an address that belongs to no enrolled peer (unknown, or a forged source
  claim from outside the tunnel) sees the base policy only - the pilot's
  fail-open rule;
- a peer whose enrolment is withdrawn (its tag line removed and the resolver
  reloaded) falls back to the base policy.

The stand is the tags layout of ADR 0008, which the portability probe
(`test_rpz_tags.py`) verified on Unbound 1.22.0, 1.24.2 and 1.26.3. Needs
Unbound with unbound-checkconf installed; pass UNBOUND_SBIN when it is not on
PATH or in its usual directory.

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
peer-a-only.test.  A  198.51.100.5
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
*.peer-a-only.test.peer-a.rpz.probe.  CNAME  .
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


def resolver_conf(with_peer_tag):
    """The resolver template. `with_peer_tag` models the enrolled-peer set:
    True renders the config the service installs while 127.0.0.1 is enrolled;
    False is the config after the enrolment is withdrawn."""
    tag_line = '\taccess-control-tag: 127.0.0.1 "peer-a"\n' if with_peer_tag else ""
    zone = ('\trpz:\n\t\tname: "peer-a.rpz.probe."\n\t\tzonefile: "{workdir}/peer-a.rpz"\n'
            '\t\ttags: peer-a\n') if with_peer_tag else ""
    return f"""server:
	module-config: "respip validator iterator"
	define-tag: "peer-a"
	username: ""
	chroot: ""
	directory: "{{workdir}}"
	logfile: "{{workdir}}/resolver.log"
	pidfile: "{{workdir}}/resolver.pid"
	verbosity: 1
	interface: 127.0.0.1
	interface: ::1
	port: {{port}}
	do-ip4: yes
	do-ip6: yes
	access-control: 127.0.0.0/8 allow
	access-control: "::1/128" allow
	access-control: 0.0.0.0/0 refuse
{tag_line}\tdo-not-query-localhost: no
	local-zone: "test." nodefault
	rpz:
		name: "base.rpz.probe."
		zonefile: "{{workdir}}/base.rpz"
{zone}\tforward-zone:
		name: "."
		forward-addr: 127.0.0.1@{{upstream_port}}
"""

PEER_A = "127.0.0.1"
UNKNOWN = "::1"
TIMEOUT = 2.0
PORTS = {}


def free_port(host):
    family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def ask(host, name):
    try:
        answer = dnswire.query(host, PORTS["resolver"], name, timeout=TIMEOUT)
    except (dnswire.ProbeError, OSError):
        return ("TIMEOUT", None)
    addresses = answer.addresses()
    return (answer.rcode, addresses[0] if addresses else None)


class PeerIsolation(unittest.TestCase):
    """One stand per run; every case gets a fresh daemon so no answer is
    served from a previous scenario."""

    @classmethod
    def setUpClass(cls):
        if not UNBOUND_INSTALLED:
            raise unittest.SkipTest(REASON_UNBOUND)
        cls.workdir = tempfile.mkdtemp(prefix="gatekeeper-peer-isolation-")
        cls.unbound = run.Lab.binary(SBIN, "unbound")
        cls.checkconf = run.Lab.binary(SBIN, "unbound-checkconf")
        PORTS["resolver"] = free_port("127.0.0.1")
        PORTS["upstream"] = free_port("127.0.0.1")
        cls.write("upstream.zone", UPSTREAM_ZONE)
        cls.write("base.rpz", BASE_RPZ)
        cls.write("peer-a.rpz", PEER_A_RPZ)
        cls.write("upstream.conf", UPSTREAM_CONF.format(workdir=cls.workdir, port=PORTS["upstream"]))
        cls.processes = []
        cls.start_stand(UPSTREAM_CONF.format(workdir=cls.workdir, port=PORTS["upstream"]), "upstream.conf")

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

    @classmethod
    def write(cls, name, text):
        with open(os.path.join(cls.workdir, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    @classmethod
    def start_stand(cls, conf_text, name):
        cls.write(name, conf_text)
        cls.processes.append(
            cls.launch(cls.unbound, os.path.join(cls.workdir, name))
        )

    @classmethod
    def launch(cls, binary, conf):
        process = subprocess.Popen([binary, "-d", "-c", conf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        if process.returncode not in (None, 0):
            raise AssertionError("%s exited with code %s" % (os.path.basename(conf), process.returncode))
        return process

    @classmethod
    def start_resolver(cls, with_peer_tag):
        text = resolver_conf(with_peer_tag).format(
            workdir=cls.workdir, port=PORTS["resolver"], upstream_port=PORTS["upstream"]
        )
        conf_path = os.path.join(cls.workdir, "resolver.conf")
        cls.write("resolver.conf", text)
        rendered = subprocess.run(
            [cls.checkconf, os.path.join(cls.workdir, "resolver.conf")],
            capture_output=True, universal_newlines=True, timeout=30,
        )
        if rendered.returncode != 0:
            raise AssertionError("checkconf rejected resolver.conf: %s" % rendered.stderr.strip())
        cls.processes.append(cls.launch(cls.unbound, conf_path))
        deadline = time.monotonic() + 10
        while True:
            rcode, _ = ask(PEER_A, "plain.test")
            if rcode == "NOERROR":
                return
            if time.monotonic() >= deadline:
                raise AssertionError("the resolver never came up (check %s/resolver.log)" % cls.workdir)
            time.sleep(0.2)

    @classmethod
    def stop_resolver(cls):
        process = cls.processes.pop()
        process.terminate()
        try:
            process.wait(timeout=run.STOP_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=run.STOP_SECONDS)

    def test_an_enrolled_peer_sees_its_policy_on_top_of_the_base(self):
        self.start_resolver(with_peer_tag=True)
        try:
            self.assertEqual(ask(PEER_A, "peer-a-only.test"), ("NXDOMAIN", None))
            self.assertEqual(ask(PEER_A, "base.test"), ("NXDOMAIN", None))
            self.assertEqual(ask(PEER_A, "plain.test"), ("NOERROR", "198.51.100.2"))
        finally:
            self.stop_resolver()

    def test_an_unknown_address_sees_only_the_base_policy(self):
        # ::1 carries no tag: the fail-open rule of ADR 0007 - an address the
        # enrolment does not name resolves by the base policy alone.
        self.start_resolver(with_peer_tag=True)
        try:
            self.assertEqual(ask(UNKNOWN, "peer-a-only.test"), ("NOERROR", "198.51.100.5"))
            self.assertEqual(ask(UNKNOWN, "base.test"), ("NXDOMAIN", None))
            self.assertEqual(ask(UNKNOWN, "plain.test"), ("NOERROR", "198.51.100.2"))
        finally:
            self.stop_resolver()

    def test_a_forged_source_claim_gets_the_unknown_treatment(self):
        # WireGuard's cryptokey routing decides who may carry a peer address;
        # the resolver can only see the source. A forged source address that
        # is not in the enrolment lands here: the same fail-open as an
        # unknown address, and never the peer's own block.
        self.start_resolver(with_peer_tag=True)
        try:
            self.assertEqual(ask(UNKNOWN, "peer-a-only.test"), ("NOERROR", "198.51.100.5"))
        finally:
            self.stop_resolver()

    def test_a_withdrawn_enrolment_falls_back_to_the_base_policy(self):
        # The enrolment is gone: the tag line and the zone tag are out of the
        # config, which is the reload the service performs.
        self.start_resolver(with_peer_tag=False)
        try:
            self.assertEqual(ask(PEER_A, "peer-a-only.test"), ("NOERROR", "198.51.100.5"))
            self.assertEqual(ask(PEER_A, "base.test"), ("NXDOMAIN", None))
        finally:
            self.stop_resolver()


if __name__ == "__main__":
    unittest.main()
