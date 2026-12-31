#!/usr/bin/env python3
"""DNS lab fixture for ADR 0001 and ADR 0002.

Unbound runs in forwarding mode with two RPZ policy files and a controlled
upstream. The probes cover the behaviour the design relies on.

    python3 run.py local                             everything on loopback, writes a transcript
    python3 run.py serve [--listen ADDR] [--port N]  upstream and resolver only, for probes from elsewhere
    python3 run.py probe --target HOST:PORT          stateless probes against a served resolver
    python3 run.py probe --target HOST:PORT --expect-silence

Standard library only. Nothing here changes the DNS settings of the host.
"""

import argparse
import ipaddress
import os
import platform
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import weakref
from contextlib import ExitStack
from collections import namedtuple

import dnswire
import winhost

HERE = os.path.dirname(os.path.abspath(__file__))
SBIN_CANDIDATES = ("/opt/homebrew/sbin", "/usr/local/sbin", "/usr/sbin", "/sbin")
if os.name == "nt":
    # The official installer puts every program into this one directory.
    SBIN_CANDIDATES += (os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Unbound"),)
EXECUTABLE_SUFFIXES = (".exe",) if os.name == "nt" else ("",)
# Exceptions come first: Unbound reads RPZ sections in order and the first match decides.
RPZ_ZONES = {
    "exceptions": "exceptions.rpz.gatekeeper.test.",
    "blocks": "blocks.rpz.gatekeeper.test.",
}
ZONES = tuple(RPZ_ZONES)
# Each rule needs two records: a bare trigger matches one name, a wildcard its children.
# The trigger has to sit inside its RPZ zone, so the zone name is part of the owner.
BLOCK_RECORD = "%s\t300\tIN\tCNAME\t.\n"
ALLOW_RECORD = "%s\t300\tIN\tCNAME\trpz-passthru.\n"
# Documentation range, so no host has it assigned.
ABSENT_ADDRESS = "192.0.2.1"
SILENT = "SILENT"
MALFORMED_LINE = "this line is not a DNS record\n"
STOP_SECONDS = 10
UNBOUND_PROGRAMS = ("unbound", "unbound-control", "unbound-checkconf")

# The control channel certificates follow unbound-control-setup.sh: the same files, key size,
# lifetime, names and requests. The lab calls openssl itself instead of that script, so that
# Windows needs neither the script nor unbound-control-setup.cmd.
CONTROL_FILES = ("unbound_server.key", "unbound_server.pem", "unbound_control.key", "unbound_control.pem")
CONTROL_KEY_BITS = "3072"
CONTROL_DAYS = "7200"
SERVER_REQUEST = """[req]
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
CLIENT_REQUEST = """[req]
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

FIRST_CHECK = "Private resolution probe fails before the resolver starts"
LAST_CHECK = "Default resolver log holds no query names"
LOCAL_SCOPE = "Loopback on one host. This is not Windows, not a WireGuard tunnel and not the pilot resolver version unless the environment says so."
AWAITING_LIVE_LAB = (
    "Unbound 1.26.3 as a Windows service: installer integrity against the published checksum or PGP signature, start after boot and after wg-server appears.",
    "The listener on 192.168.137.1 only, failing closed while wg-server is absent.",
    "UDP and TCP 53 from the enrolled peer at 192.168.137.2, and no answer from outside the VPN.",
    "Refusal of a VPN peer that has no policy, seen from that peer.",
    "A public upstream candidate instead of the loopback one, and the DNSSEC validation choice.",
    "Bridger on Mac and iPhone: imported DNS and routes, A and AAAA from the device, reconnect and rollback.",
)

FORWARDED = (
    ("otherexample.test", "A", ("NOERROR", "198.51.100.30")),
    ("otherexample.test", "AAAA", ("NOERROR", "2001:db8:1::30")),
)
PEER_RECORDS = FORWARDED + (
    ("example.test", "A", ("NOERROR", "192.0.2.10")),
    ("example.test", "AAAA", ("NOERROR", "2001:db8::10")),
)
BLOCKED = (
    ("example.test", "A", "NXDOMAIN"),
    ("example.test", "AAAA", "NXDOMAIN"),
    ("EXAMPLE.test", "A", "NXDOMAIN"),
)
BLOCKED_CHILDREN = (
    ("www.example.test", "A", "NXDOMAIN"),
    ("deep.www.example.test", "A", "NXDOMAIN"),
)
EXCEPTION = (
    ("safe.example.test", "A", ("NOERROR", "192.0.2.20")),
    ("safe.example.test", "AAAA", ("NOERROR", "2001:db8::20")),
    ("a.safe.example.test", "A", ("NOERROR", "192.0.2.21")),
)

Result = namedtuple("Result", "number name expected observed ok")


class LabError(Exception):
    """The lab could not be set up or a process did not behave."""


def read(path):
    with open(path, encoding="utf-8") as source:
        return source.read()


def write(path, text):
    with open(path, "w", encoding="utf-8") as target:
        target.write(text)


def template(name):
    return read(os.path.join(HERE, name))


def render(text, values):
    """Fill {{name}} placeholders and refuse any placeholder left behind."""

    def fill(match):
        if match.group(1) not in values:
            raise KeyError(match.group(1))
        return str(values[match.group(1)])

    filled = re.sub(r"\{\{(\w+)\}\}", fill, text)
    leftover = re.search(r"\{\{.*?\}\}", filled)
    if leftover:
        raise ValueError("placeholder not filled: %s" % leftover.group(0))
    return filled


def table(rows):
    return "\n".join("| " + " | ".join(str(cell) for cell in row) + " |" for row in rows)


def render_transcript(text, report, scope):
    """Fill a transcript template from a report."""
    passed = len(report.checks) - len(report.failed())
    return render(
        text,
        {
            "scope": scope,
            "summary": "%d of %d checks passed" % (passed, len(report.checks)),
            "environment": table(report.environment),
            "checks": table(
                (check.number, check.name, check.expected, check.observed, "PASS" if check.ok else "FAIL")
                for check in report.checks
            ),
            "observations": table(("O%d" % number, name, value) for number, (name, value) in enumerate(report.observations, 1)),
            "awaiting": "\n".join("- " + item for item in AWAITING_LIVE_LAB),
        },
    )


def upstream_queries(log, name, qtype):
    """Count the queries the controlled upstream logged for name and type."""
    pattern = r"info: \S+ %s %s IN$" % (re.escape(dnswire.canonical(name)), qtype)
    return len(re.findall(pattern, log, re.M))


def rule_records(zone, name):
    """The two RPZ records one rule needs: bare for the name, wildcard for its children."""
    record = BLOCK_RECORD if zone == "blocks" else ALLOW_RECORD
    trigger = dnswire.canonical(name) + RPZ_ZONES[zone]
    return record % trigger + record % ("*." + trigger)


def describe(result):
    if not isinstance(result, dnswire.Response):
        return str(result)
    if result.answers:
        return result.rcode + " " + " ".join("%s=%s" % (rtype, data) for _, rtype, _, data in result.answers)
    soa = [name for name, rtype, _, _ in result.authority if rtype == "SOA"]
    return "%s, no answer records%s" % (result.rcode, ", %s SOA in authority" % soa[0] if soa else "")


def tidy(text, workdir):
    """Drop Unbound's timestamps, process tags and the work directory from a message."""
    text = re.sub(r"\[\d+\] .*?\[\d+:\d+\] ", "", text)
    for separator in ("/", "\\"):
        text = text.replace(workdir + separator, "")
    return " ".join(text.split())


def silent(result):
    return isinstance(result, dnswire.NoReply)


def satisfies(result, expected):
    """Compare a probe result with what a check expects.

    expected is an rcode without answer records, an rcode with one address,
    NXDOMAIN with an SOA, or SILENT for a probe that must stay unanswered.
    """
    if expected == SILENT:
        return silent(result)
    if not isinstance(result, dnswire.Response):
        return False
    if expected == "NXDOMAIN with SOA":
        return result.rcode == "NXDOMAIN" and any(rtype == "SOA" for _, rtype, _, _ in result.authority)
    if isinstance(expected, str):
        return result.rcode == expected and not result.answers
    rcode, address = expected
    return result.rcode == rcode and result.addresses(result.qtype) == [address]


class Report:
    """Checks carry a verdict. Observations only record what this build does."""

    def __init__(self, environment):
        self.environment = environment
        self.checks = []
        self.observations = []

    def check(self, name, expected, observed, ok):
        self.checks.append(Result("L%d" % (len(self.checks) + 1), name, expected, observed, ok))

    def observe(self, name, value):
        self.observations.append((name, value))

    def failed(self):
        return [check for check in self.checks if not check.ok]

    @property
    def passed(self):
        return bool(self.checks) and not self.failed()


class Target:
    """Sends probes to one resolver address."""

    def __init__(self, host, port, timeout=3.0, source=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.source = source
        self.names = set()

    def ask(self, name, qtype="A", tcp=False, timeout=None):
        """Return a response, a NoReply for silence, or a diagnostic for other errors."""
        self.names.add(dnswire.canonical(name))
        try:
            return dnswire.query(self.host, self.port, name, qtype, tcp=tcp,
                                 timeout=timeout or self.timeout, source=self.source)
        except dnswire.NoReply as error:
            return dnswire.NoReply("no answer: %s" % error)
        except dnswire.ProbeError as error:
            return "probe failed: %s" % error

    def batch(self, cases):
        """Run (name, type, tcp, expected) probes. Return what was seen and whether all of them satisfy their expectation."""
        cases, results = tuple(cases), []
        for name, qtype, tcp, _ in cases:
            results.append(self.ask(name, qtype, tcp))
        observed = "; ".join(
            "%s %s %s: %s" % (name, qtype, "TCP" if tcp else "UDP", describe(result))
            for (name, qtype, tcp, _), result in zip(cases, results)
        )
        return observed, all(satisfies(result, case[3]) for case, result in zip(cases, results))


def stateless_checks(target, report):
    """Checks that need only the resolver address and the baseline policy."""
    cases = [(name, qtype, tcp, expected) for name, qtype, expected in FORWARDED for tcp in (False, True)]
    observed, ok = target.batch(cases)
    report.check("Allowed name is forwarded over UDP and TCP", "NOERROR with the upstream address", observed, ok)

    cases = [(name, qtype, tcp, expected) for name, qtype, expected in BLOCKED for tcp in (False, True)]
    observed, ok = target.batch(cases)
    report.check("Blocked name answers NXDOMAIN over UDP and TCP", "NXDOMAIN", observed, ok)

    cases = [(name, qtype, tcp, expected) for name, qtype, expected in BLOCKED_CHILDREN for tcp in (False, True)]
    observed, ok = target.batch(cases)
    report.check("Children of a blocked name answer NXDOMAIN over UDP and TCP", "NXDOMAIN", observed, ok)

    cases = [(name, qtype, tcp, expected) for name, qtype, expected in EXCEPTION for tcp in (False, True)]
    observed, ok = target.batch(cases)
    report.check("Exception and its children are forwarded over UDP and TCP", "NOERROR with the upstream address", observed, ok)

    missing = target.ask("nonexistent.otherexample.test")
    report.check("A name missing upstream keeps the upstream NXDOMAIN", "NXDOMAIN with SOA", describe(missing), satisfies(missing, "NXDOMAIN with SOA"))


def reserve_local_ports(options):
    """Keep one loopback socket per block until the lab releases its workdir.

    The six service ports must be free for Unbound itself to bind. Other labs
    claim the same guard before probing, so they cannot pick this block too.
    """
    for _ in range(64):
        base = random.randrange(20000, 40000, 8)
        guard = socket.socket()
        try:
            guard.bind(("127.0.0.1", base))
            with ExitStack() as probes:
                for offset in range(1, 7):
                    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                        probe = probes.enter_context(socket.socket(socket.AF_INET, kind))
                        probe.bind(("127.0.0.1", base + offset))
        except OSError:
            guard.close()
            continue
        options.upstream_port = base + 1
        options.port = base + 2
        options.control_port = base + 4
        return guard
    raise LabError("no free local DNS lab port block")


class Lab(Target):
    """Work directory, Unbound processes and policy activation for one lab session."""

    def __init__(self, options):
        if ipaddress.ip_address(options.listen).is_unspecified:
            raise LabError("%s is a wildcard address; --listen takes one address of this host" % options.listen)
        self.o = options
        sbin = options.sbindir or self.find_sbindir()
        tools = [self.binary(sbin, name) for name in UNBOUND_PROGRAMS]
        self.release_ports = None
        if options.mode == "local" and options.port is None:
            guard = reserve_local_ports(options)
            self.release_ports = weakref.finalize(self, guard.close)
        Target.__init__(self, options.listen, options.port, options.timeout)
        self.owns_workdir = not options.workdir
        self.workdir = options.workdir or tempfile.mkdtemp(prefix="gatekeeper-dns-")
        os.makedirs(os.path.join(self.workdir, "policy"), exist_ok=True)
        self.unbound, self.control, self.checkconf = tools
        self.openssl = shutil.which("openssl")
        self.upstream_host = "::1" if ":" in options.listen else "127.0.0.1"
        self.resolver_conf = self.path("resolver.conf")
        self.upstream_conf = self.path("upstream.conf")
        self.processes = []
        self.handles = []
        self.started = {}

    @staticmethod
    def find_sbindir(candidates=None, suffixes=EXECUTABLE_SUFFIXES):
        """The first directory that holds unbound: the directory of the one on PATH, then the usual ones."""
        found = shutil.which("unbound")
        for candidate in ([os.path.dirname(found)] if found else []) + list(candidates if candidates is not None else SBIN_CANDIDATES):
            if any(os.path.isfile(os.path.join(candidate, "unbound" + suffix)) for suffix in suffixes):
                return candidate
        raise LabError("unbound is not installed; pass --sbindir")

    @staticmethod
    def binary(sbin, name, suffixes=EXECUTABLE_SUFFIXES):
        for suffix in suffixes:
            path = os.path.join(sbin, name + suffix)
            if os.path.isfile(path):
                return path
        raise LabError("%s not found in %s" % (name, sbin))

    def path(self, name):
        return os.path.join(self.workdir, name)

    def holds(self, name):
        """Whether the work directory holds name as a file."""
        return os.path.isfile(self.path(name))

    def resolver_pid(self):
        """The process id of the resolver.

        From its pid file. Unbound 1.26.3 on Windows, started as a console process, wrote none,
        so the process the lab started stands in while it is the one still running: on POSIX
        that process is the parent that exits after the daemon has started.
        """
        try:
            return int(read(self.path("resolver.pid")))
        except (OSError, ValueError):
            pass
        process = self.started.get(self.resolver_conf)
        return process.pid if process is not None and process.poll() is None else None

    def remove_workdir(self):
        """Remove the temporary directory, with the control keys in it. A directory the lab was given stays."""
        if self.release_ports is not None:
            self.release_ports()
        if not self.owns_workdir:
            return
        deadline = time.monotonic() + STOP_SECONDS
        while True:
            try:
                shutil.rmtree(self.workdir)
                return
            except OSError:
                # A just-stopped daemon can hold the directory for a moment on
                # Windows before its last handles are released.
                if time.monotonic() >= deadline:
                    print("lab files kept in %s" % self.workdir)
                    return
                time.sleep(0.2)

    def zone_path(self, zone):
        return self.path(os.path.join("policy", zone + ".rpz"))

    def resolver_values(self, listen=None, port=None, control_port=None, zones=None, tag=""):
        """Values for unbound.conf.in. The candidate and absent variants only change paths and ports."""
        zones = zones or {zone: self.zone_path(zone) for zone in ZONES}
        listen = listen or self.o.listen
        return {
            "workdir": self.workdir,
            "listen": listen,
            "port": port or self.o.port,
            "do_ip6": "yes" if ":" in listen else "no",
            "allow": '"%s"' % self.o.allow if ":" in self.o.allow else self.o.allow,
            "exceptions_zone": zones["exceptions"],
            "blocks_zone": zones["blocks"],
            "upstream": "%s@%d" % (self.upstream_host, self.o.upstream_port),
            "control_port": control_port or self.o.control_port,
            "logfile": self.path("resolver%s.log" % tag),
            "pidfile": self.path("resolver%s.pid" % tag),
            # Empty until Gatekeeper enrolls peers; it fills them when it
            # renders the views (ADR 0007, point 5).
            "peer_access": "",
            "peer_views": "",
        }

    def write_files(self):
        write(self.resolver_conf, render(template("unbound.conf.in"), self.resolver_values()))
        write(
            self.upstream_conf,
            render(
                template("upstream.conf.in"),
                {
                    "workdir": self.workdir,
                    "host": self.upstream_host,
                    "port": self.o.upstream_port,
                    "do_ip6": "yes" if ":" in self.upstream_host else "no",
                    "zone": self.path("test.zone"),
                    "control_port": self.o.control_port + 1,
                    "logfile": self.path("upstream.log"),
                    "pidfile": self.path("upstream.pid"),
                },
            ),
        )
        shutil.copy(os.path.join(HERE, "test.zone"), self.path("test.zone"))
        for zone in ZONES:
            shutil.copy(os.path.join(HERE, "policy", zone + ".rpz"), self.zone_path(zone))
        self.create_control_certificates()

    def run_openssl(self, *arguments, stdin=None):
        """Run one openssl command inside the work directory and return its standard output."""
        done = subprocess.run(
            [self.openssl] + list(arguments), cwd=self.workdir, input=stdin, capture_output=True, timeout=60
        )
        if done.returncode != 0:
            detail = " ".join(done.stderr.decode("utf-8", "replace").split())
            raise LabError("openssl %s failed: %s" % (arguments[0], detail[-300:] or "exit %d" % done.returncode))
        return done.stdout

    def create_control_certificates(self):
        """Create the control channel certificates with openssl alone, as unbound-control-setup.sh does.

        unbound-control-setup.cmd is not used. Each of its steps ends in `command || echo message
        && exit 1`, which cmd runs as (command || echo) && exit 1, so a successful step exits 1.
        """
        server_key, server_pem, control_key, control_pem = CONTROL_FILES
        if all(self.holds(name) for name in CONTROL_FILES):
            return
        if not self.openssl:
            raise LabError("openssl is not on PATH; the lab uses it to create the control certificates")
        trust = "unbound_server_trust.pem"
        write(self.path("server.cnf"), SERVER_REQUEST)
        write(self.path("client.cnf"), CLIENT_REQUEST)
        for key in (server_key, control_key):
            if not self.holds(key):
                self.run_openssl("genrsa", "-out", key, CONTROL_KEY_BITS)
        if not self.holds(server_pem):
            self.run_openssl(
                "req", "-new", "-x509", "-key", server_key, "-config", "server.cnf", "-days", CONTROL_DAYS, "-out", server_pem
            )
        if not self.holds(control_pem):
            self.run_openssl("x509", "-addtrust", "serverAuth", "-in", server_pem, "-out", trust)
            request = self.run_openssl("req", "-new", "-config", "client.cnf", "-key", control_key)
            self.run_openssl(
                "x509", "-req", "-days", CONTROL_DAYS, "-CA", trust, "-CAkey", server_key, "-CAcreateserial",
                "-sha256", "-extfile", "client.cnf", "-extensions", "v3_req", "-out", control_pem, stdin=request,
            )
            os.remove(self.path(trust))
            os.remove(self.path("unbound_server_trust.srl"))
        for key in (server_key, control_key):
            if os.name == "posix":
                os.chmod(self.path(key), 0o600)

    def environment(self):
        version = unbound_version(self.unbound)
        return [
            ("Resolver", "Unbound %s from %s" % (version, os.path.dirname(self.unbound))),
            ("Controlled upstream", "Unbound %s on %s port %d, authoritative for test." % (version, self.upstream_host, self.o.upstream_port)),
            ("Listener", "%s port %d, UDP and TCP; allowed clients %s" % (self.o.listen, self.o.port, self.o.allow)),
            ("Control channel", "127.0.0.1 port %d" % self.o.control_port),
            ("Host", "%s, %s" % (platform.platform(), platform.machine())),
            ("Python", platform.python_version()),
            ("Run at", time.strftime("%Y-%m-%d %H:%M %Z")),
        ]

    def launch(self, conf, ready):
        """Start unbound with conf and return once ready() succeeds.

        Raises LabError when the process exits or never becomes ready.
        """
        name = os.path.basename(conf)
        errors = tempfile.TemporaryFile("w+")
        process = subprocess.Popen([self.unbound, "-c", conf], stdout=subprocess.DEVNULL, stderr=errors)
        self.processes.append(process)
        self.started[conf] = process
        self.handles.append(errors)
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
        errors.seek(0)
        output = tidy(errors.read(), self.workdir)
        if process.returncode not in (None, 0):
            raise LabError("%s exited with code %d: %s" % (name, process.returncode, output))
        deadline = time.monotonic() + 8
        while True:
            try:
                ready()
                return
            except (OSError, dnswire.ProbeError, subprocess.CalledProcessError):
                if time.monotonic() >= deadline:
                    raise LabError("%s does not answer: %s" % (name, output or "nothing logged")) from None
                time.sleep(0.2)

    def control_command(self, conf, *arguments):
        command = [self.control, "-c", conf] + list(arguments)
        return subprocess.run(command, capture_output=True, universal_newlines=True, timeout=20)

    def control_ok(self, conf=None):
        """Raise unless the daemon that reads conf answers its control channel."""
        try:
            self.control_command(conf or self.resolver_conf, "status").check_returncode()
        except subprocess.TimeoutExpired:
            raise subprocess.CalledProcessError(1, "status") from None

    def wait_for_control(self, seconds):
        deadline = time.monotonic() + seconds
        while True:
            try:
                self.control_ok()
                return True
            except (OSError, subprocess.CalledProcessError):
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.2)

    def upstream_ok(self):
        dnswire.query(self.upstream_host, self.o.upstream_port, "otherexample.test", timeout=1)

    def start_upstream(self):
        self.launch(self.upstream_conf, self.upstream_ok)

    def start_resolver(self):
        self.launch(self.resolver_conf, self.control_ok)

    def stop(self, conf, probe):
        """Stop one daemon and wait until its probe stops succeeding.

        The probe can stop succeeding while the process is still exiting: a
        daemon closes its control channel before the process is gone, and on
        Windows the work directory stays in use until then. So the tracked
        process is waited out before this returns.
        """
        name = os.path.basename(conf)
        try:
            self.control_command(conf, "stop")
        except (OSError, subprocess.SubprocessError):
            pass
        deadline = time.monotonic() + STOP_SECONDS
        while time.monotonic() < deadline:
            try:
                probe()
            except (OSError, dnswire.ProbeError, subprocess.CalledProcessError):
                break
            time.sleep(0.2)
        else:
            raise LabError("%s did not stop" % name)
        self.wait_out(conf)

    def wait_out(self, conf):
        """Wait for the tracked process of conf to exit, if one is still running."""
        process = self.started.get(conf)
        if process is None or process.poll() is not None:
            return
        try:
            process.wait(timeout=STOP_SECONDS)
        except subprocess.TimeoutExpired:
            pass

    def stop_all(self):
        """Stop both daemons. Raises naming each one that still answers: unbound runs in the
        background on POSIX, so a daemon unbound-control could not stop stays on its ports."""
        stuck = []
        for conf, probe in ((self.resolver_conf, self.control_ok), (self.upstream_conf, self.upstream_ok)):
            try:
                self.stop(conf, probe)
            except LabError:
                stuck.append(os.path.basename(conf))
        for process in self.processes:
            if process.poll() is None:
                process.kill()
        for process in self.processes:
            try:
                process.wait(timeout=STOP_SECONDS)
            except subprocess.TimeoutExpired:
                pass
        for handle in self.handles:
            handle.close()
        if stuck:
            raise LabError("%s did not stop" % " and ".join(stuck))

    def read_log(self, name):
        try:
            return read(self.path(name))
        except OSError:
            return ""

    def forwarded(self, name, qtype="A"):
        """Queries the controlled upstream received for name and type."""
        return upstream_queries(self.read_log("upstream.log"), name, qtype)

    def validate(self, zones):
        """Run unbound-checkconf on a config that points at the given policy files."""
        candidate = self.path("candidate.conf")
        write(candidate, render(template("unbound.conf.in"), self.resolver_values(zones=zones, tag="-candidate")))
        done = subprocess.run([self.checkconf, candidate], capture_output=True, universal_newlines=True, timeout=60)
        detail = tidy(done.stdout + done.stderr, self.workdir)
        return checkconf_accepts(done.returncode, detail), "unbound-checkconf exit %d%s" % (done.returncode, ": %s" % detail if detail else "")

    def activate(self, texts):
        """The activation sequence Gatekeeper has to follow.

        Writes candidates under temporary names, validates them with
        unbound-checkconf, renames them into place and reloads. Nothing is
        renamed or reloaded when validation fails. Returns (accepted, detail).
        """
        candidates = {zone: self.zone_path(zone) + ".tmp" for zone in ZONES}
        for zone, text in zip(ZONES, texts):
            write(candidates[zone], text)
        accepted, detail = self.validate(candidates)
        if not accepted:
            return False, detail
        for zone in ZONES:
            os.replace(candidates[zone], self.zone_path(zone))
        done = self.control_command(self.resolver_conf, "reload")
        if done.returncode != 0:
            return False, "unbound-control reload exit %d: %s" % (done.returncode, " ".join((done.stdout + done.stderr).split()))
        if not self.wait_for_control(8):
            return False, "unbound-control reload exit 0, but the daemon does not answer afterwards"
        return True, "unbound-checkconf exit 0, files renamed, unbound-control reload exit 0"


def unbound_version(unbound):
    done = subprocess.run([unbound, "-V"], capture_output=True, universal_newlines=True, timeout=10)
    match = re.search(r"^Version (\S+)", done.stdout + done.stderr, re.M)
    return match.group(1) if match else "unknown version"


def other_addresses(listen):
    """Loopback addresses a resolver bound to listen must not answer on.

    A tunnel address is neither of them, so both are probed: a wildcard IPv4 bind answers on
    127.0.0.1 and would answer nothing on ::1.
    """
    return tuple(address for address in ("127.0.0.1", "::1") if address != listen)


def windows_sockets(pid):
    """Listening TCP and UDP endpoints of one process on Windows, as `protocol address:port`."""
    found = set()
    try:
        for protocol, cmdlet, option in (("TCP", "Get-NetTCPConnection", "-State Listen "), ("UDP", "Get-NetUDPEndpoint", "")):
            for row in winhost.query("%s %s-OwningProcess %d | Select-Object LocalAddress, LocalPort" % (cmdlet, option, pid)):
                found.add("%s %s:%s" % (protocol, row.get("LocalAddress"), row.get("LocalPort")))
    except winhost.QueryError as error:
        return "not listed: %s" % error
    return ", ".join(sorted(found)) or "none found"


def sockets(pid):
    """Listening sockets of one process: lsof where it is installed, PowerShell on Windows."""
    if not pid:
        return "not listed"
    if os.name == "nt":
        return windows_sockets(pid)
    lsof = shutil.which("lsof")
    if not lsof:
        return "not listed"
    done = subprocess.run([lsof, "-nP", "-a", "-p", str(pid), "-i"], capture_output=True, universal_newlines=True, timeout=30)
    found = set()
    for line in done.stdout.splitlines()[1:]:
        fields = line.split()
        listening = fields[-1] == "(LISTEN)"
        found.add("%s %s" % (fields[-3] if listening else fields[-2], fields[-2] if listening else fields[-1]))
    return ", ".join(found) or "none found"


def fail_closed(lab):
    """A resolver whose listen address is not assigned must exit instead of binding elsewhere."""
    conf, port = lab.path("absent.conf"), lab.o.port + 1
    values = lab.resolver_values(listen=ABSENT_ADDRESS, port=port, control_port=lab.o.control_port + 2, tag="-absent")
    write(conf, render(template("unbound.conf.in"), values))
    outcome = "unbound stayed up"
    try:
        lab.launch(conf, lambda: None)
    except LabError as error:
        outcome = str(error)
    else:
        lab.stop(conf, lambda: lab.control_ok(conf))
    answers = [(host, tcp, Target(host, port, 1.0).ask("otherexample.test", tcp=tcp)) for host in ("127.0.0.1", "::1") for tcp in (False, True)]
    observed = "%s; %s" % (
        outcome,
        "; ".join("%s %s: %s" % (host, "TCP" if tcp else "UDP", describe(result)) for host, tcp, result in answers),
    )
    ok = fails_closed(outcome, [result for _, _, result in answers])
    return "Listener fails closed when its address is absent", "unbound exits, no answer on port %d" % port, observed, ok


def fails_closed(outcome, answers):
    """Whether unbound exited because it could not open the listener, and nothing answers on the port.

    On macOS Unbound 1.22.0 names the absent address in that exit. On Windows, 1.26.3 reports
    only `could not open ports`. Another exit, over an unreadable config for example, proves
    nothing about the listen address.
    """
    about_the_listener = ABSENT_ADDRESS in outcome or "could not open ports" in outcome
    return about_the_listener and all(silent(result) for result in answers)


def checkconf_accepts(returncode, output):
    """Whether unbound-checkconf accepted a config: exit 0, and no error or warning in what it printed.

    Unbound 1.26.3 on Windows exits 0 on a malformed and on a missing policy file and reports
    it on standard error, where 1.22.0 and 1.24.2 exit 1.
    """
    return returncode == 0 and not re.search(r"\b(error|warning): ", output)


def wildcard(listing, port):
    """Whether a socket listing shows a listener on every address of that port."""
    for entry in listing.split(", "):
        _, _, endpoint = entry.partition(" ")
        address, _, number = endpoint.rpartition(":")
        if number == str(port) and address in ("*", "0.0.0.0", "::", "[::]"):
            return True
    return False


def listener_scope(lab):
    """The resolver must answer on its configured address and nowhere else on this host."""
    others = other_addresses(lab.host)
    probes = [(other, tcp) for other in others for tcp in (False, True)]
    results = [Target(other, lab.port, 1.0).ask("otherexample.test", tcp=tcp) for other, tcp in probes]
    observed = "; ".join("%s %s: %s" % (other, "TCP" if tcp else "UDP", describe(result)) for (other, tcp), result in zip(probes, results))
    listing = sockets(lab.resolver_pid())
    ok = all(silent(result) for result in results) and not wildcard(listing, lab.port)
    return (
        "Resolver listens on its configured address only",
        "no answer on %s, no wildcard socket" % " and ".join(others),
        "%s; resolver sockets: %s" % (observed, listing),
        ok,
    )


def forwarding_balance(lab):
    """Blocked names never reach the upstream, forwarded ones do."""
    blocked = ("example.test", "www.example.test", "deep.www.example.test")
    passed = ("otherexample.test", "safe.example.test", "a.safe.example.test")
    counts = {name: lab.forwarded(name) for name in blocked + passed}
    ok = not any(counts[name] for name in blocked) and all(counts[name] for name in passed)
    observed = ", ".join("%s %d" % item for item in counts.items())
    return "Blocked names never reach the upstream", "0 queries for blocked names, 1 or more for forwarded names", observed, ok


def cache_hit(lab):
    before = lab.forwarded("otherexample.test", "A")
    again = lab.ask("otherexample.test")
    after = lab.forwarded("otherexample.test", "A")
    ok = satisfies(again, ("NOERROR", "198.51.100.30")) and before == after
    return (
        "A repeated query is answered from the cache",
        "no new upstream query",
        "%s; upstream queries for otherexample.test A: %d before, %d after" % (describe(again), before, after),
        ok,
    )


def policy_scenario(lab, report):
    """Policy update, rollback, precedence and validation. Returns the blocks text in force at the end."""
    baseline = {zone: read(lab.zone_path(zone)) for zone in ZONES}

    allowed = lab.ask("later.test")
    seen, warm = lab.forwarded("later.test"), lab.forwarded("otherexample.test", "A")
    texts = (baseline["exceptions"], baseline["blocks"] + rule_records("blocks", "later.test"))
    accepted, detail = lab.activate(texts)
    report.check("A validated policy update is activated", "accepted", detail, accepted)
    observed, ok = lab.batch((("later.test", "A", False, "NXDOMAIN"), ("later.test", "A", True, "NXDOMAIN")))
    ok = ok and satisfies(allowed, ("NOERROR", "192.0.2.40"))
    report.check("The update blocks a name it just allowed", "NXDOMAIN over UDP and TCP", observed, ok)
    now = lab.forwarded("later.test")
    report.check(
        "The update removes the answer cached before it",
        "no new upstream query for the blocked name",
        "upstream queries for later.test A: %d before the update, %d after" % (seen, now),
        seen == 1 and now == seen,
    )
    lab.ask("otherexample.test")
    now = lab.forwarded("otherexample.test", "A")
    report.check(
        "Reload flushes the cache",
        "the next query for an allowed name reaches the upstream again",
        "upstream queries for otherexample.test A: %d before the update, %d after" % (warm, now),
        now == warm + 1,
    )

    accepted, detail = lab.activate(tuple(baseline[zone] for zone in ZONES))
    observed, ok = lab.batch((("later.test", "A", False, ("NOERROR", "192.0.2.40")),))
    report.check("Rollback restores the previous policy", "NOERROR 192.0.2.40", "%s (%s)" % (observed, detail), accepted and ok)

    bare = "".join(line for line in baseline["blocks"].splitlines(True) if not line.startswith("*."))
    accepted, detail = lab.activate((baseline["exceptions"], bare))
    observed, ok = lab.batch((("example.test", "A", False, "NXDOMAIN"), ("www.example.test", "A", False, ("NOERROR", "192.0.2.11"))))
    report.check(
        "A rule without its wildcard record leaves the children unblocked",
        "the name NXDOMAIN, the child forwarded",
        "%s; activation %s" % (observed, "accepted" if accepted else "rejected"),
        accepted and ok,
    )

    outside = baseline["blocks"] + BLOCK_RECORD % "outside.test." + BLOCK_RECORD % "*.outside.test."
    accepted, detail = lab.activate((baseline["exceptions"], outside))
    report.observe("A trigger outside its RPZ zone, offered for activation", "%s (%s)" % ("accepted" if accepted else "rejected", detail))
    observed, ok = lab.batch(
        (("example.test", "A", False, "NXDOMAIN"), ("outside.test", "A", False, "NXDOMAIN with SOA"), ("sub.outside.test", "A", False, "NXDOMAIN with SOA"))
    )
    report.check(
        "A trigger outside its RPZ zone never blocks",
        "the name and its child answered upstream, the policy in force intact",
        observed,
        ok,
    )

    texts = (baseline["exceptions"] + rule_records("exceptions", "othertest.test"), baseline["blocks"] + rule_records("blocks", "bad.othertest.test"))
    accepted, detail = lab.activate(texts)
    expected = ("NOERROR", "192.0.2.62")
    observed, ok = lab.batch((("bad.othertest.test", "A", False, expected), ("bad.othertest.test", "A", True, expected)))
    report.check("The exceptions zone wins over a more specific block", "forwarded", "%s (%s)" % (observed, detail), accepted and ok)
    report.observe("Precedence", "The exceptions zone is read before the blocks zone, whatever the specificity. Gatekeeper has to reject an exception that covers a blocked name.")

    malformed = (texts[0], texts[1] + MALFORMED_LINE)
    candidates = {zone: lab.zone_path(zone) + ".tmp" for zone in ZONES}
    for zone, text in zip(ZONES, malformed):
        write(candidates[zone], text)
    accepted, detail = lab.validate(candidates)
    report.check("Validation rejects a malformed policy file", "rejected", detail, not accepted)
    accepted, detail = lab.validate({"exceptions": lab.zone_path("exceptions"), "blocks": lab.zone_path("blocks") + ".missing"})
    report.check("Validation rejects a missing policy file", "rejected", detail, not accepted)
    accepted, detail = lab.activate(malformed)
    active = (
        ("later.test", "A", False, ("NOERROR", "192.0.2.40")),
        ("example.test", "A", False, "NXDOMAIN"),
        ("bad.othertest.test", "A", False, ("NOERROR", "192.0.2.62")),
    )
    observed, ok = lab.batch(active)
    report.check("Nothing changes while validation fails", "rejected, previous policy still active", "%s; activation %s" % (observed, "rejected" if not accepted else "accepted"), not accepted and ok and lab.wait_for_control(1))
    return texts[1]


def outage(lab, report):
    lab.stop(lab.upstream_conf, lab.upstream_ok)
    started = time.monotonic()
    # Unbound can spend about 18 seconds retrying the stopped forwarder.
    down = lab.ask("fresh.test", timeout=30)
    report.observe("First SERVFAIL after the upstream stops", "%.1f s" % (time.monotonic() - started))
    report.check("An upstream outage answers SERVFAIL", "SERVFAIL", describe(down), satisfies(down, "SERVFAIL"))
    observed, ok = lab.batch((("example.test", "A", False, "NXDOMAIN"), ("www.example.test", "A", False, "NXDOMAIN")))
    report.check("Blocked names still answer NXDOMAIN during the outage", "NXDOMAIN", observed, ok)
    lab.start_upstream()
    started = time.monotonic()
    expected = ("NOERROR", "192.0.2.50")
    back = lab.ask("fresh.test")
    while not satisfies(back, expected) and time.monotonic() - started < 30:
        time.sleep(1)
        back = lab.ask("fresh.test")
    waited = "%.1f s" % (time.monotonic() - started)
    report.observe("Time until forwarded names resolve again after the upstream returns", waited)
    report.check("Recovery needs no restart", "NOERROR 192.0.2.50 within 30 s", describe(back), satisfies(back, expected))


def log_review(lab, report):
    log = lab.read_log("resolver.log")
    lines = log.splitlines()
    if "start of service" not in log:
        report.check(
            LAST_CHECK,
            "a written resolver log without the probe names",
            "resolver log has %d lines and none from the start of service, so it may not have been written" % len(lines),
            False,
        )
        return
    found = sorted(name for name in lab.names if name.rstrip(".") in log)
    report.check(
        "Default resolver log holds no query names",
        "none of the %d probe names" % len(lab.names),
        "%d of %d probe names in %d log lines" % (len(found), len(lab.names), len(lines)),
        not found,
    )
    addressed = [line for line in lines if lab.o.listen in line]
    report.observe(
        "Log lines with the address %s" % lab.o.listen,
        "%d of %d. On loopback the client address equals the listener address." % (len(addressed), len(lines)),
    )
    for line in addressed[:3]:
        report.observe("Such a line", " ".join(line.split()[2:]))


def stats_review(lab, report):
    """What the resolver statistics expose, without resetting anything but the
    resolver's own counters. Gatekeeper feeds its aggregate counters from this
    output (ADR 0006), so the transcripts record which keys a version reports."""
    done = lab.control_command(lab.resolver_conf, "stats_noreset")
    if done.returncode != 0:
        report.observe("Resolver statistics", "stats_noreset failed: %s" % " ".join((done.stdout + done.stderr).split()))
        return
    keys = sorted(line.split("=", 1)[0] for line in (done.stdout + done.stderr).splitlines() if "=" in line)
    rpz = [key for key in keys if "rpz" in key]
    if rpz:
        report.observe("Resolver statistics", "%d keys; rpz counters: %s" % (len(keys), ", ".join(rpz)))
    else:
        report.observe("Resolver statistics", "%d keys; none of them carry rpz, so deny counts are unavailable" % len(keys))


def reasons(log, workdir):
    """The error and fatal lines of a log, without their process tags."""
    return [tidy(line, workdir) for line in log.splitlines() if "fatal" in line or "error:" in line]


def unvalidated_reload(lab, report, blocks):
    """What happens when Gatekeeper skips validation. Destructive, so it runs last."""
    write(lab.zone_path("blocks"), blocks + MALFORMED_LINE)
    done = lab.control_command(lab.resolver_conf, "reload")
    alive = lab.wait_for_control(5)
    messages = reasons(lab.read_log("resolver.log"), lab.workdir)
    summary = "unbound-control reload exit %d (%s); daemon answers afterwards: %s; %s" % (
        done.returncode,
        " ".join((done.stdout + done.stderr).split()) or "no output",
        "yes" if alive else "no",
        "; ".join(messages[-2:]) or "no error logged",
    )
    report.observe("Reload of a malformed file that skipped validation", tidy(summary, lab.workdir))
    report.observe("A blocked name after that reload", describe(lab.ask("example.test")))


def perform_local(options):
    """Run the whole lab on one host. The report is also returned when the lab itself fails."""
    lab = Lab(options)
    report = Report([])
    try:
        report.environment = lab.environment()
        lab.write_files()
        before = lab.ask("otherexample.test")
        report.check(FIRST_CHECK, "no answer", describe(before), silent(before))
        report.check(*fail_closed(lab))
        lab.start_upstream()
        lab.start_resolver()
        report.check(*listener_scope(lab))
        stateless_checks(lab, report)
        blocked, upstream = lab.ask("example.test"), lab.ask("nonexistent.otherexample.test")
        if isinstance(blocked, dnswire.Response) and isinstance(upstream, dnswire.Response):
            report.observe(
                "Authority records in a blocked NXDOMAIN and in an upstream NXDOMAIN",
                "%d and %d. Without an SOA a client has nothing to cache the block by." % (len(blocked.authority), len(upstream.authority)),
            )
        report.check(*forwarding_balance(lab))
        report.check(*cache_hit(lab))
        blocks = policy_scenario(lab, report)
        outage(lab, report)
        log_review(lab, report)
        stats_review(lab, report)
        unvalidated_reload(lab, report, blocks)
    except LabError as error:
        report.check("Lab runs to the end", "no lab error", str(error), False)
    finally:
        shut_down(lab, report)
        if lab.owns_workdir:
            if report.passed and not options.keep:
                lab.remove_workdir()
            else:
                print("lab files kept in %s" % lab.workdir)
    return report


def shut_down(lab, report):
    """Stop both daemons. One that keeps answering becomes a failed check instead of staying silent."""
    try:
        lab.stop_all()
    except LabError as error:
        report.check("Lab stops both daemons", "both stopped", str(error), False)


def perform_probe(host, port, silence=False, timeout=3.0, source=None, peer_block=None):
    target = Target(host, port, timeout, source)
    report = Report([])
    if silence:
        observed, ok = target.batch((("otherexample.test", "A", tcp, SILENT) for tcp in (False, True)))
        report.check("Target answers nothing", "no answer over UDP and TCP", observed, ok)
    elif peer_block is not None:
        for name, qtype, allowed in PEER_RECORDS:
            expected = "NXDOMAIN" if name == peer_block else allowed
            observed, ok = target.batch((name, qtype, tcp, expected) for tcp in (False, True))
            report.check(f"{name} {qtype} over UDP and TCP", str(expected), observed, ok)
    else:
        stateless_checks(target, report)
    return report


def print_report(report):
    for check in report.checks:
        print("%-4s %-4s %s" % (check.number, "PASS" if check.ok else "FAIL", check.name))
        if not check.ok:
            print("      expected: %s\n      observed: %s" % (check.expected, check.observed))
    for number, (name, value) in enumerate(report.observations, 1):
        print("O%-3d      %s: %s" % (number, name, value))
    print("%d of %d checks passed" % (len(report.checks) - len(report.failed()), len(report.checks)))


def local_command(options):
    report = perform_local(options)
    print_report(report)
    if options.transcript:
        write(options.transcript, render_transcript(template(os.path.join("transcripts", "TEMPLATE.md")), report, options.scope))
        print("transcript: %s" % options.transcript)
    return 0 if report.passed else 1


def serve_command(options):
    lab = Lab(options)
    try:
        lab.write_files()
        lab.start_upstream()
        lab.start_resolver()
        print("resolver %s port %d, controlled upstream %s port %d; Ctrl-C stops both" % (lab.host, lab.port, lab.upstream_host, options.upstream_port), flush=True)
        stopped = threading.Event()
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, lambda *_: stopped.set())
        stopped.wait()
    finally:
        lab.stop_all()
        lab.remove_workdir()
    return 0


def probe_command(options):
    host, _, port = options.target.rpartition(":")
    report = perform_probe(host.strip("[]"), int(port), options.expect_silence, options.timeout,
                           options.source, options.peer_block)
    print_report(report)
    return 0 if report.passed else 1


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="mode", required=True)
    for name in ("local", "serve"):
        command = commands.add_parser(name)
        command.add_argument("--sbindir", help="directory with unbound, unbound-control and unbound-checkconf")
        command.add_argument("--listen", default="127.0.0.1", help="address the resolver binds; never a wildcard (default: 127.0.0.1)")
        command.add_argument("--port", type=int, help="resolver port (local: automatic, serve: 5302)")
        command.add_argument("--allow", default="127.0.0.0/8", help="clients allowed to query, as a CIDR range (default: 127.0.0.0/8)")
        command.add_argument("--upstream-port", type=int, help="controlled upstream port on loopback")
        command.add_argument("--control-port", type=int, help="unbound-control port on loopback")
        command.add_argument("--workdir", help="keep every file here instead of a temporary directory")
        command.add_argument("--keep", action="store_true", help="keep the temporary directory after the run")
        command.add_argument("--timeout", type=float, default=3.0, help="seconds a probe waits for one answer (default: 3)")
        command.add_argument("--transcript", help="local only: write the transcript here")
        command.add_argument("--scope", default=LOCAL_SCOPE, help="local only: first line of the transcript, naming where the lab ran")
    probe = commands.add_parser("probe")
    probe.add_argument("--target", required=True, help="HOST:PORT of a served resolver")
    probe.add_argument("--source", help="local address to bind for both UDP and TCP")
    modes = probe.add_mutually_exclusive_group()
    modes.add_argument("--expect-silence", action="store_true", help="pass only when the target answers nothing over UDP and TCP")
    modes.add_argument("--peer-block", choices=("example.test", "otherexample.test", "none"),
                       help="probe the controlled peer policy or an untagged source; requires --source")
    probe.add_argument("--timeout", type=float, default=3.0, help="seconds a probe waits for one answer (default: 3)")
    options = parser.parse_args(argv)
    if options.mode == "probe" and options.peer_block and not options.source:
        probe.error("--peer-block requires --source")
    if options.mode == "serve" or (options.mode == "local" and any(
            port is not None for port in (options.port, options.upstream_port, options.control_port))):
        if options.port is None:
            options.port = 5302
        if options.upstream_port is None:
            options.upstream_port = 5301
        if options.control_port is None:
            options.control_port = 8953
    return options


def main(argv=None):
    options = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        if options.mode == "local":
            return local_command(options)
        if options.mode == "serve":
            return serve_command(options)
        return probe_command(options)
    except (LabError, ValueError) as error:
        print("lab error: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
