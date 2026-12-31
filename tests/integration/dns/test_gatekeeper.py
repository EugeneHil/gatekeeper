"""The gatekeeper CLI drives the real resolver, end to end.

This is the automated piece of the GK-3 resolver-side activation: the rendered
policy files go through unbound-checkconf, the rename, the reload and the
behaviour probe, on the platforms CI covers. Needs the built gatekeeper CLI in
GATEKEEPER_BIN and Unbound installed.

    GATEKEEPER_BIN=build/macos/gatekeeper python tests/integration/dns/run_tests.py
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

import dnswire
import run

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
EXPECTED_BEHAVIOUR = (
    ("example.test", "A", False, "NXDOMAIN"),
    ("www.example.test", "A", False, "NXDOMAIN"),
    ("safe.example.test", "A", False, ("NOERROR", "192.0.2.20")),
    ("otherexample.test", "AAAA", False, ("NOERROR", "2001:db8:1::30")),
)


def resolver_config(paths, template_values, probe):
    """The resolver JSON for the gatekeeper CLI. Pure, so it can be tested."""
    config = {
        "unbound": paths["unbound"],
        "unboundCheckconf": paths["checkconf"],
        "unboundControl": paths["control"],
        "resolverConf": paths["resolver_conf"],
        "confTemplate": paths["template"],
        "templateValues": template_values,
        "exceptionsZonePath": paths["exceptions"],
        "blocksZonePath": paths["blocks"],
        "candidateDir": paths["candidate_dir"],
    }
    if probe:
        config["probe"] = probe
    return config


def lab_resolver_config(lab):
    """The resolver JSON for one lab session. The lab renders the resolver
    config from the same template the CLI validates candidates against."""
    values = lab.resolver_values()
    return resolver_config(
        {
            "unbound": lab.unbound,
            "checkconf": lab.checkconf,
            "control": lab.control,
            "resolver_conf": lab.resolver_conf,
            "template": os.path.join(run.HERE, "unbound.conf.in"),
            "exceptions": lab.zone_path("exceptions"),
            "blocks": lab.zone_path("blocks"),
            "candidate_dir": os.path.join(lab.workdir, "candidates"),
        },
        {key: str(value) for key, value in values.items()
         if key not in ("exceptions_zone", "blocks_zone")},
        {"host": lab.host, "port": lab.port, "blockedName": "example.test"},
    )


class ResolverConfigTests(unittest.TestCase):
    def test_the_config_names_every_program_and_path(self):
        config = resolver_config(
            {"unbound": "u", "checkconf": "c", "control": "k", "resolver_conf": "r",
             "template": "t", "exceptions": "e", "blocks": "b", "candidate_dir": "d"},
            {"listen": "127.0.0.1"},
            None,
        )
        self.assertEqual(config["unbound"], "u")
        self.assertEqual(config["unboundCheckconf"], "c")
        self.assertEqual(config["unboundControl"], "k")
        self.assertEqual(config["resolverConf"], "r")
        self.assertEqual(config["confTemplate"], "t")
        self.assertEqual(config["exceptionsZonePath"], "e")
        self.assertEqual(config["blocksZonePath"], "b")
        self.assertEqual(config["candidateDir"], "d")
        self.assertEqual(config["templateValues"], {"listen": "127.0.0.1"})
        self.assertNotIn("probe", config)

    def test_the_zone_paths_of_the_template_are_not_template_values(self):
        values = {"listen": "127.0.0.1", "exceptions_zone": "a", "blocks_zone": "b"}
        config = resolver_config(
            {"unbound": "u", "checkconf": "c", "control": "k", "resolver_conf": "r",
             "template": "t", "exceptions": "e", "blocks": "b", "candidate_dir": "d"},
            {key: str(value) for key, value in values.items()
             if key not in ("exceptions_zone", "blocks_zone")},
            None,
        )
        self.assertEqual(config["templateValues"], {"listen": "127.0.0.1"})

    def test_the_probe_covers_host_port_and_blocked_name(self):
        config = resolver_config(
            {"unbound": "u", "checkconf": "c", "control": "k", "resolver_conf": "r",
             "template": "t", "exceptions": "e", "blocks": "b", "candidate_dir": "d"},
            {},
            {"host": "127.0.0.1", "port": 5302, "blockedName": "example.test"},
        )
        self.assertEqual(config["probe"], {"host": "127.0.0.1", "port": 5302, "blockedName": "example.test"})


class GatekeeperActivationTests(unittest.TestCase):
    """Every test here runs a real resolver and the real CLI."""

    def setUp(self):
        if not BIN:
            self.skipTest(REASON_CLI)
        if not UNBOUND_INSTALLED:
            self.skipTest(REASON_UNBOUND)

    def lab(self, tmp):
        return run.Lab(run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))

    def read_output(self, path):
        # The CLI's own children inherit the output file handles; the last of
        # them can outlive the CLI for a while, so reading waits for them.
        for attempt in range(70):
            try:
                with open(path, encoding="utf-8") as source:
                    return source.read()
            except PermissionError:
                time.sleep(1)
        return ""

    def run_cli(self, *arguments):
        # Output goes to files, not pipes: the CLI spawns children that would
        # otherwise inherit the pipe handles and keep communicate() alive after
        # a kill on Windows.
        output_dir = tempfile.mkdtemp(prefix="gatekeeper-cli-")
        stdout_path = os.path.join(output_dir, "stdout.txt")
        stderr_path = os.path.join(output_dir, "stderr.txt")
        try:
            with open(stdout_path, "w", encoding="utf-8") as output, open(stderr_path, "w", encoding="utf-8") as errors:
                done = subprocess.run(
                    [BIN] + list(arguments), stdout=output, stderr=errors, timeout=120
                )
            done.stdout = self.read_output(stdout_path)
            done.stderr = self.read_output(stderr_path)
            return done
        finally:
            shutil.rmtree(output_dir, ignore_errors=True)

    def write_json(self, path, document):
        with open(path, "w", encoding="utf-8") as target:
            json.dump(document, target)
        return path

    def activate(self, lab, policy_document):
        policy = self.write_json(os.path.join(lab.workdir, "policy.gk.json"), policy_document)
        config = self.write_json(
            os.path.join(lab.workdir, "resolver.gk.json"), lab_resolver_config(lab)
        )
        return self.run_cli("resolver", "activate", "--config", config, "--policy", policy)

    def assert_behaviour(self, lab):
        observed, ok = run.Target(lab.host, lab.port, 3.0).batch(EXPECTED_BEHAVIOUR)
        self.assertTrue(ok, observed)

    def start_lab(self, tmp):
        lab = self.lab(tmp)
        lab.write_files()
        lab.start_upstream()
        lab.start_resolver()
        return lab

    def test_an_activation_through_the_cli_puts_the_policy_in_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.start_lab(tmp)
            try:
                done = self.activate(lab, FIRST_POLICY)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn("accepted", done.stdout + done.stderr)
                # The zones on disk carry the renderer's serial now.
                with open(lab.zone_path("blocks"), encoding="utf-8") as zone:
                    self.assertIn("( 1 ", zone.read())
                self.assert_behaviour(lab)
                # The block keeps the upstream out of it.
                self.assertEqual(run.upstream_queries(lab.read_log("upstream.log"), "example.test", "A"), 0)
            finally:
                lab.stop_all()
                lab.remove_workdir()

    def test_a_second_activation_extends_the_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.start_lab(tmp)
            try:
                self.assertEqual(self.activate(lab, FIRST_POLICY).returncode, 0)
                done = self.activate(lab, WIDER_POLICY)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                observed, ok = run.Target(lab.host, lab.port, 3.0).batch(
                    (("later.test", "A", False, "NXDOMAIN"),)
                    + tuple(EXPECTED_BEHAVIOUR)
                )
                self.assertTrue(ok, observed)
            finally:
                lab.stop_all()
                lab.remove_workdir()

    def test_a_broken_config_template_is_rejected_and_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.start_lab(tmp)
            try:
                self.assertEqual(self.activate(lab, FIRST_POLICY).returncode, 0)
                # Break the template the next candidate is validated against.
                config = lab_resolver_config(lab)
                broken = os.path.join(lab.workdir, "broken.conf.in")
                with open(broken, "w", encoding="utf-8") as template:
                    template.write("server:\n  this is not unbound config\n{{listen}}\n")
                config["confTemplate"] = broken
                path = self.write_json(os.path.join(lab.workdir, "broken.gk.json"), config)
                policy = self.write_json(
                    os.path.join(lab.workdir, "wider.gk.json"), WIDER_POLICY
                )
                done = self.run_cli(
                    "resolver", "activate", "--config", path, "--policy", policy
                )
                self.assertNotEqual(done.returncode, 0)
                # The first policy is still in force.
                self.assert_behaviour(lab)
                observed, ok = run.Target(lab.host, lab.port, 3.0).batch(
                    (("later.test", "A", False, ("NOERROR", "192.0.2.40")),)
                )
                self.assertTrue(ok, observed)
                retry = self.activate(lab, WIDER_POLICY)
                self.assertEqual(retry.returncode, 0, retry.stdout + retry.stderr)
                observed, ok = run.Target(lab.host, lab.port).batch(
                    (("later.test", "A", False, "NXDOMAIN"),) + tuple(EXPECTED_BEHAVIOUR)
                )
                self.assertTrue(ok, observed)
            finally:
                lab.stop_all()
                lab.remove_workdir()

    def test_an_activation_brings_a_dead_resolver_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.start_lab(tmp)
            try:
                lab.stop(lab.resolver_conf, lab.control_ok)
                done = self.activate(lab, FIRST_POLICY)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assert_behaviour(lab)
            finally:
                lab.stop_all()
                lab.remove_workdir()

    def test_the_status_command_follows_the_resolver(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.start_lab(tmp)
            try:
                config = self.write_json(
                    os.path.join(lab.workdir, "resolver.gk.json"), lab_resolver_config(lab)
                )
                self.assertEqual(self.run_cli("resolver", "status", "--config", config).returncode, 0)
                lab.stop(lab.resolver_conf, lab.control_ok)
                self.assertNotEqual(
                    self.run_cli("resolver", "status", "--config", config).returncode, 0
                )
            finally:
                lab.stop_all()
                lab.remove_workdir()
