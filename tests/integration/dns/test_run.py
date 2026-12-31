"""Unit tests for the DNS lab fixture. The end-to-end tests need Unbound installed."""

import glob
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import dnswire
import run
from test_dnswire import ADDRESS, QUESTION, header, record
from test_winhost import Answer, powershell_on_path

SOA = (
    bytes.fromhex("03 6e7331 04 74657374 00")
    + bytes.fromhex("0a 686f73746d6173746572 04 74657374 00")
    + struct.pack("!5I", 1, 3600, 600, 86400, 60)
)

SBIN = os.environ.get("UNBOUND_SBIN") or ""
if not SBIN:
    try:
        SBIN = run.Lab.find_sbindir()
    except run.LabError:
        SBIN = ""
UNBOUND_INSTALLED = bool(SBIN) and os.path.isfile(os.path.join(SBIN, "unbound" + run.EXECUTABLE_SUFFIXES[0]))
OPENSSL_INSTALLED = bool(shutil.which("openssl"))


class DescribeTests(unittest.TestCase):
    def test_names_the_soa_that_tells_an_upstream_nxdomain_from_a_policy_one(self):
        wire = header(0x8183, authority=1) + QUESTION + record(6, 60, SOA, name=bytes.fromhex("04 74657374 00"))
        self.assertEqual(run.describe(dnswire.Response(wire)), "NXDOMAIN, no answer records, test. SOA in authority")

    def test_a_policy_nxdomain_carries_no_soa(self):
        self.assertEqual(run.describe(dnswire.Response(header(0x8183) + QUESTION)), "NXDOMAIN, no answer records")

    def test_a_failed_probe_reads_as_its_error(self):
        self.assertEqual(run.describe("no answer: Connection refused"), "no answer: Connection refused")


class PeerProbeTests(unittest.TestCase):
    def test_cli_selects_the_untagged_profile_and_propagates_a_failed_probe(self):
        args = ["probe", "--target", "127.0.0.1:53", "--source", "127.0.0.2", "--peer-block", "none"]
        with mock.patch("run.perform_probe", return_value=run.Report([])) as probe, mock.patch("run.print_report"):
            self.assertEqual(run.main(args), 1)
            probe.assert_called_once_with("127.0.0.1", 53, False, 3.0, "127.0.0.2", "none")

    def test_requires_an_explicit_source_and_excludes_silence_mode(self):
        args = ["probe", "--target", "127.0.0.1:53", "--peer-block", "example.test"]
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            run.parse_args(args)
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            run.parse_args(args + ["--source", "127.0.0.2", "--expect-silence"])

    def test_a_wrong_address_on_tcp_aaaa_fails_the_whole_probe(self):
        def answer(host, port, name, qtype, tcp, timeout, source):
            self.assertEqual(source, "127.0.0.2")
            if name == "example.test":
                return mock.Mock(spec=dnswire.Response, rcode="NXDOMAIN", answers=[], authority=[])
            address = {"A": "198.51.100.30", "AAAA": "2001:db8:1::30"}[qtype]
            if tcp and qtype == "AAAA":
                address = "2001:db8::99"
            return mock.Mock(spec=dnswire.Response, rcode="NOERROR", qtype=qtype, answers=[], authority=[],
                             addresses=mock.Mock(return_value=[address]))

        with mock.patch("dnswire.query", side_effect=answer) as query:
            report = run.perform_probe("127.0.0.1", 53, source="127.0.0.2", peer_block="example.test")
        self.assertEqual(query.call_count, 8)
        self.assertFalse(report.passed)


class OutsideProbeTests(unittest.TestCase):
    def test_partial_tcp_reply_is_not_silence(self):
        sock = mock.MagicMock()
        sock.__enter__.return_value = sock
        sock.recv.side_effect = [b"\x00\x10", b"\x01", TimeoutError("timed out")]
        with mock.patch("dnswire._socket", return_value=sock), \
                mock.patch("dnswire._exchange_udp", side_effect=TimeoutError("timed out")):
            self.assertFalse(run.perform_probe("127.0.0.1", 53, silence=True).passed)

    def test_unusable_replies_are_not_silence(self):
        for reply in (b"short", header(0x8180) + QUESTION):
            with self.subTest(reply=reply), mock.patch("dnswire._exchange_udp", return_value=reply), \
                    mock.patch("dnswire._exchange_tcp", side_effect=TimeoutError("timed out")):
                report = run.perform_probe("127.0.0.1", 53, silence=True)
                self.assertFalse(report.passed)

    def test_a_route_failure_is_not_silence(self):
        with mock.patch("dnswire._exchange_udp", side_effect=OSError("network unreachable")), \
                mock.patch("dnswire._exchange_tcp", side_effect=TimeoutError("timed out")):
            self.assertFalse(run.perform_probe("127.0.0.1", 53, silence=True).passed)

    def test_timeouts_on_both_transports_are_silence(self):
        with mock.patch("dnswire._exchange_udp", side_effect=TimeoutError("timed out")), \
                mock.patch("dnswire._exchange_tcp", side_effect=TimeoutError("timed out")):
            self.assertTrue(run.perform_probe("127.0.0.1", 53, silence=True).passed)


class OutageTests(unittest.TestCase):
    def test_slow_upstream_failure_must_still_return_servfail(self):
        lab = mock.Mock()
        lab.batch.return_value = ("NXDOMAIN", True)

        def answer(name, timeout=None):
            if lab.start_upstream.called:
                return dnswire.Response(header(0x8180, answers=1) + QUESTION +
                                        record(1, 60, bytes([192, 0, 2, 50])))
            if timeout < 18:
                return "no answer: timed out"
            return dnswire.Response(header(0x8182) + QUESTION)

        lab.ask.side_effect = answer
        report = run.Report([])
        run.outage(lab, report)
        self.assertTrue(report.checks[0].ok, report.checks[0].observed)


class TidyTests(unittest.TestCase):
    def test_drops_timestamps_process_tags_and_the_work_directory(self):
        text = "[1797014077] unbound-checkconf[26506:0] error: parse error /tmp/lab/policy/blocks.rpz.tmp 12:10: Syntax error"
        self.assertEqual(run.tidy(text, "/tmp/lab"), "error: parse error policy/blocks.rpz.tmp 12:10: Syntax error")

    def test_drops_a_process_tag_whose_program_path_contains_a_space(self):
        # Unbound on Windows names its program by its full path.
        text = "[1797017581] C:\\Program Files\\Unbound\\unbound.exe[8232:0] fatal error: could not open ports"
        self.assertEqual(run.tidy(text, "C:\\lab"), "fatal error: could not open ports")

    def test_reasons_keep_only_the_messages_of_failed_lines(self):
        log = (
            "[1797017581] C:\\Program Files\\Unbound\\unbound.exe[420:0] info: start of service (unbound 1.26.3).\n"
            "[1797017589] C:\\Program Files\\Unbound\\unbound.exe[420:0] error: parse error C:\\lab\\policy\\blocks.rpz 12:10: Syntax error\n"
            "[1797017589] C:\\Program Files\\Unbound\\unbound.exe[420:0] fatal error: auth_zones could not be setup\n"
        )
        self.assertEqual(run.reasons(log, "C:\\lab"), ["error: parse error policy\\blocks.rpz 12:10: Syntax error", "fatal error: auth_zones could not be setup"])


class CheckconfVerdictTests(unittest.TestCase):
    def test_exit_0_without_an_error_or_a_warning_is_accepted(self):
        self.assertTrue(run.checkconf_accepts(0, "unbound-checkconf: no errors in candidate.conf"))

    def test_an_error_reported_with_exit_0_is_a_rejection(self):
        # Unbound 1.26.3 on Windows: exit 0, the policy file error on standard error.
        output = "unbound-checkconf: no errors in candidate.conf error: parse error policy\\blocks.rpz.tmp 12:10: Syntax error"
        self.assertFalse(run.checkconf_accepts(0, output))

    def test_a_warning_reported_with_exit_0_is_a_rejection(self):
        output = "unbound-checkconf: no errors in candidate.conf warning: no zonefile policy\\blocks.rpz.missing for blocks.rpz.gatekeeper.test."
        self.assertFalse(run.checkconf_accepts(0, output))

    def test_a_nonzero_exit_is_a_rejection_whatever_it_said(self):
        self.assertFalse(run.checkconf_accepts(1, "unbound-checkconf: no errors"))


class RenderTests(unittest.TestCase):
    def test_fills_placeholders_from_the_values(self):
        self.assertEqual(run.render("port: {{port}} user: {{user}}\n", {"port": 53, "user": "lab"}), "port: 53 user: lab\n")

    def test_refuses_a_value_it_was_not_given(self):
        with self.assertRaises(KeyError):
            run.render("{{missing}}", {})

    def test_refuses_a_placeholder_it_did_not_fill(self):
        with self.assertRaises(ValueError):
            run.render("port: {{port}} {{ port }}", {"port": 53})


class UpstreamLogTests(unittest.TestCase):
    LOG = (
        "[1] unbound[7:0] info: start of service (unbound 1.22.0).\n"
        "[1] unbound[7:0] info: 127.0.0.1 otherexample.test. A IN\n"
        "[1] unbound[7:0] info: 127.0.0.1 otherexample.test. A IN NOERROR 0.000000 1 61\n"
        "[1] unbound[7:0] info: 127.0.0.1 otherexample.test. AAAA IN\n"
    )

    def test_counts_queries_but_not_replies(self):
        self.assertEqual(run.upstream_queries(self.LOG, "otherexample.test", "A"), 1)

    def test_matches_the_whole_name_and_type(self):
        self.assertEqual(run.upstream_queries(self.LOG, "example.test", "A"), 0)
        self.assertEqual(run.upstream_queries(self.LOG, "otherexample.test.", "AAAA"), 1)

    def test_an_empty_log_counts_nothing(self):
        self.assertEqual(run.upstream_queries("", "otherexample.test", "A"), 0)


class RuleRecordTests(unittest.TestCase):
    def test_a_block_rule_is_written_inside_the_rpz_zone(self):
        self.assertEqual(
            run.rule_records("blocks", "Example.test"),
            "example.test.blocks.rpz.gatekeeper.test.\t300\tIN\tCNAME\t.\n"
            "*.example.test.blocks.rpz.gatekeeper.test.\t300\tIN\tCNAME\t.\n",
        )

    def test_an_allow_rule_passes_the_query_through(self):
        self.assertEqual(
            run.rule_records("exceptions", "safe.example.test."),
            "safe.example.test.exceptions.rpz.gatekeeper.test.\t300\tIN\tCNAME\trpz-passthru.\n"
            "*.safe.example.test.exceptions.rpz.gatekeeper.test.\t300\tIN\tCNAME\trpz-passthru.\n",
        )

    def test_an_unknown_zone_is_refused(self):
        with self.assertRaises(KeyError):
            run.rule_records("other", "example.test")


class TranscriptTests(unittest.TestCase):
    def test_each_check_and_observation_becomes_a_table_row(self):
        report = run.Report([("Resolver", "Unbound 1.22.0")])
        report.check("Allowed name is forwarded", "NOERROR", "NOERROR A=198.51.100.30", True)
        report.check("Blocked name", "NXDOMAIN", "NOERROR", False)
        report.observe("First SERVFAIL", "1.56 s")
        text = run.render_transcript("{{summary}}\n{{environment}}\n{{checks}}\n{{observations}}\n", report, "loopback")
        self.assertEqual(
            text,
            "1 of 2 checks passed\n"
            "| Resolver | Unbound 1.22.0 |\n"
            "| L1 | Allowed name is forwarded | NOERROR | NOERROR A=198.51.100.30 | PASS |\n"
            "| L2 | Blocked name | NXDOMAIN | NOERROR | FAIL |\n"
            "| O1 | First SERVFAIL | 1.56 s |\n",
        )

    def test_the_scope_and_the_open_items_are_part_of_the_transcript(self):
        text = run.render_transcript("{{scope}}\n{{awaiting}}\n", run.Report([]), "loopback only")
        self.assertEqual(text.splitlines()[0], "loopback only")
        self.assertEqual(text.splitlines()[1], "- " + run.AWAITING_LIVE_LAB[0])

    def test_a_report_passes_only_when_every_check_passes(self):
        report = run.Report([])
        report.check("One", "", "", True)
        self.assertTrue(report.passed)
        report.check("Two", "", "", False)
        self.assertFalse(report.passed)


class SbindirTests(unittest.TestCase):
    @staticmethod
    def programs(directory, names, suffix=".exe"):
        os.makedirs(directory, exist_ok=True)
        for name in names:
            run.write(os.path.join(directory, name + suffix), "")

    def test_the_windows_suffix_is_found_when_it_applies(self):
        with tempfile.TemporaryDirectory() as tmp:
            sbin = os.path.join(tmp, "sbin")
            self.programs(sbin, ("unbound",))
            self.assertEqual(run.Lab.binary(sbin, "unbound", suffixes=(".exe",)), os.path.join(sbin, "unbound.exe"))

    def test_finds_a_directory_whose_resolver_has_the_windows_suffix(self):
        with tempfile.TemporaryDirectory() as tmp:
            sbin = os.path.join(tmp, "sbin")
            self.programs(sbin, ("unbound",))
            self.assertEqual(run.Lab.find_sbindir(candidates=[sbin], suffixes=(".exe",)), sbin)

    def test_a_directory_without_the_resolver_is_not_a_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            sbin = os.path.join(tmp, "sbin")
            self.programs(sbin, ("unbound-control",))
            with self.assertRaisesRegex(run.LabError, "pass --sbindir"):
                run.Lab.find_sbindir(candidates=[sbin], suffixes=(".exe",))

    def test_the_directory_of_the_resolver_on_path_comes_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            on_path, other = os.path.join(tmp, "on-path"), os.path.join(tmp, "other")
            self.programs(on_path, ("unbound",))
            self.programs(on_path, ("unbound",), "")
            self.programs(other, ("unbound",))
            os.chmod(os.path.join(on_path, "unbound"), 0o755)
            saved = os.environ["PATH"]
            os.environ["PATH"] = on_path
            try:
                found = run.Lab.find_sbindir(candidates=[other], suffixes=(".exe",))
            finally:
                os.environ["PATH"] = saved
            self.assertEqual(found, on_path)


class ListenerScopeTests(unittest.TestCase):
    def test_a_tunnel_listener_is_probed_on_both_loopback_addresses(self):
        self.assertEqual(run.other_addresses("192.168.137.1"), ("127.0.0.1", "::1"))

    def test_a_loopback_listener_is_probed_on_the_other_loopback_address_only(self):
        self.assertEqual(run.other_addresses("127.0.0.1"), ("::1",))
        self.assertEqual(run.other_addresses("::1"), ("127.0.0.1",))


@unittest.skipIf(os.name == "nt", "platform: the stand-in is a shell script, and Windows has PowerShell")
class WindowsSocketsTests(unittest.TestCase):
    LISTENING = "192.168.137.1:53"

    def sockets(self, pid, udp_error=None):
        answers = [
            Answer("Get-NetTCPConnection -State Listen -OwningProcess %d" % pid, out='[{"LocalAddress":"192.168.137.1","LocalPort":53}]'),
            Answer("Get-NetUDPEndpoint -OwningProcess %d" % pid, error=udp_error, out='[{"LocalAddress":"192.168.137.1","LocalPort":53}]'),
        ]
        with powershell_on_path(answers):
            return run.windows_sockets(pid)

    def test_listening_tcp_and_udp_endpoints_of_the_process_are_listed(self):
        self.assertEqual(self.sockets(4242), "TCP 192.168.137.1:53, UDP 192.168.137.1:53")

    def test_a_failed_query_is_not_shown_as_no_sockets(self):
        found = self.sockets(9999, udp_error="Get-NetUDPEndpoint : Access is denied")
        self.assertTrue(found.startswith("not listed: "), found)
        self.assertIn("Access is denied", found)


class FailClosedVerdictTests(unittest.TestCase):
    EXITED = "absent.conf exited with code 1: error: can't bind socket: %s"
    SILENT = [dnswire.NoReply("no answer: Connection refused")] * 4

    def test_an_exit_over_another_address_does_not_count_as_failing_closed(self):
        other = self.EXITED % "Address already in use for 127.0.0.1 port 8955"
        self.assertFalse(run.fails_closed(other, self.SILENT))
        self.assertFalse(run.fails_closed("unbound stayed up", self.SILENT))

    def test_an_exit_over_the_absent_address_with_no_answer_fails_closed(self):
        absent = self.EXITED % "Can't assign requested address for 192.0.2.1 port 5303"
        self.assertTrue(run.fails_closed(absent, self.SILENT))

    def test_the_exit_without_the_address_that_windows_reports_fails_closed(self):
        # Unbound 1.26.3 on Windows names neither the address nor the socket.
        windows = "absent.conf exited with code 1: [1797017581] unbound.exe[8232:0] fatal error: could not open ports"
        self.assertTrue(run.fails_closed(windows, self.SILENT))

    def test_an_exit_over_something_else_than_the_ports_does_not_count(self):
        unreadable = "absent.conf exited with code 1: error: Could not open absent.conf: Permission denied"
        self.assertFalse(run.fails_closed(unreadable, self.SILENT))

    def test_an_answer_on_the_port_fails_closed_even_when_unbound_exited(self):
        absent = self.EXITED % "Can't assign requested address for 192.0.2.1 port 5303"
        answered = dnswire.Response(header(0x8180, answers=1) + QUESTION + record(1, 60, ADDRESS))
        self.assertFalse(run.fails_closed(absent, self.SILENT[:3] + [answered]))


class WildcardTests(unittest.TestCase):
    def test_a_wildcard_listener_on_the_resolver_port_is_a_wildcard_bind(self):
        self.assertTrue(run.wildcard("TCP *:5302, UDP *:5302", 5302))
        self.assertTrue(run.wildcard("TCP 0.0.0.0:53, UDP 0.0.0.0:53", 53))
        self.assertTrue(run.wildcard("TCP [::]:53", 53))

    def test_wildcard_sockets_on_other_ports_do_not_count(self):
        self.assertFalse(run.wildcard("TCP 127.0.0.1:8953, UDP *:54321, TCP 127.0.0.1:5302", 5302))

    def test_an_unavailable_listing_is_not_taken_as_a_wildcard(self):
        self.assertFalse(run.wildcard("not listed", 5302))
        self.assertFalse(run.wildcard("not listed: Get-NetUDPEndpoint : Access is denied", 5302))


@unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
class LogReviewTests(unittest.TestCase):
    START = "[1] unbound[7:0] info: start of service (unbound 1.22.0).\n"

    def review(self, log):
        with tempfile.TemporaryDirectory() as tmp:
            lab = LabSetupTests.lab(tmp)
            lab.names = {"example.test."}
            if log is not None:
                run.write(lab.path("resolver.log"), log)
            report = run.Report([])
            run.log_review(lab, report)
            return report.checks[0]

    def test_a_missing_log_does_not_pass_as_a_log_without_query_names(self):
        self.assertFalse(self.review(None).ok)

    def test_a_log_without_the_start_of_service_line_does_not_pass(self):
        self.assertFalse(self.review("").ok)

    def test_a_log_with_a_query_name_fails(self):
        check = self.review(self.START + "[1] unbound[7:0] info: 127.0.0.1 example.test. A IN\n")
        self.assertFalse(check.ok)

    def test_a_started_log_without_query_names_passes(self):
        self.assertTrue(self.review(self.START).ok)


class ResolverPidTests(unittest.TestCase):
    @staticmethod
    def sleeper():
        return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])

    def test_a_pid_file_names_the_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = LabSetupTests.lab(tmp)
            run.write(lab.path("resolver.pid"), "4242\n")
            self.assertEqual(lab.resolver_pid(), 4242)

    def test_without_a_pid_file_the_started_process_stands_in_while_it_runs(self):
        # Unbound 1.26.3 on Windows as a console process left no pid file.
        with tempfile.TemporaryDirectory() as tmp:
            lab = LabSetupTests.lab(tmp)
            self.assertIsNone(lab.resolver_pid())
            started = lab.started[lab.resolver_conf] = self.sleeper()
            try:
                self.assertEqual(lab.resolver_pid(), started.pid)
                started.kill()
                started.wait()
                self.assertIsNone(lab.resolver_pid())
            finally:
                if started.poll() is None:
                    started.kill()


class ShutdownTests(unittest.TestCase):
    @staticmethod
    def lab(tmp, *arguments):
        return run.Lab(run.parse_args(list(arguments) + ["--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))

    @unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
    def test_a_daemon_that_keeps_answering_fails_the_lab(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.lab(tmp, "local")
            lab.write_files()
            lab.start_upstream()
            # The interpreter fails on "-c <path> status" and stops nothing.
            control, lab.control = lab.control, sys.executable
            try:
                with mock.patch.object(run, "STOP_SECONDS", 1):
                    report = run.Report([])
                    run.shut_down(lab, report)
            finally:
                lab.control = control
                lab.stop_all()
            self.assertEqual([check.name for check in report.checks], ["Lab stops both daemons"])
            self.assertFalse(report.checks[0].ok)
            self.assertIn("upstream.conf did not stop", report.checks[0].observed)

    @staticmethod
    def fake_control(lab):
        """A stand-in control channel: the stop command succeeds, everything else fails.

        The lab runs the control as `<control> -c <conf> <command>`, so with the
        interpreter in place of the control the conf argument is the program.
        """
        return (
            "import sys\n"
            "if sys.argv[-1] == 'stop':\n"
            "    open(%r, 'w').close()\n"
            "sys.exit(0 if sys.argv[-1] == 'stop' else 1)\n" % lab.path("stop.flag")
        )

    @staticmethod
    def slow_daemon(stop_flag):
        """A stand-in daemon that leaves a second after its stop flag appears."""
        return subprocess.Popen(
            [sys.executable, "-c",
             "import os, time\n"
             "while not os.path.exists(%r): time.sleep(0.05)\n"
             "time.sleep(1.0)\n" % stop_flag]
        )

    @unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
    def test_stop_waits_for_a_daemon_that_closed_its_channel_and_is_still_exiting(self):
        # The control channel can close before the process is gone; on Windows
        # the work directory stays in use until it is.
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.lab(tmp, "local")
            daemon = self.slow_daemon(lab.path("stop.flag"))
            lab.processes.append(daemon)
            conf = self.fake_control(lab)
            lab.started[conf] = daemon
            control, lab.control = lab.control, sys.executable
            try:
                with mock.patch.object(run, "STOP_SECONDS", 5):
                    lab.stop(conf, lambda: lab.control_ok(conf))
                self.assertEqual(daemon.poll(), 0, "stop() returned while the daemon was still exiting")
            finally:
                lab.control = control
                if daemon.poll() is None:
                    daemon.kill()
                daemon.wait()

    @unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
    def test_stop_all_waits_out_the_processes_it_kills(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.lab(tmp, "local")
            runaway = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            lab.processes.append(runaway)
            conf = self.fake_control(lab)
            control, lab.control = lab.control, sys.executable
            try:
                with mock.patch.object(run, "STOP_SECONDS", 2):
                    # Both probes fail at once, so nothing answers and the runaway is killed.
                    lab.stop_all()
                self.assertIsNotNone(runaway.poll(), "stop_all() returned while a killed process was still dying")
            finally:
                lab.control = control
                if runaway.poll() is None:
                    runaway.kill()
                runaway.wait()

    @unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
    def test_the_directory_the_lab_created_is_removed_with_its_keys(self):
        lab = run.Lab(run.parse_args(["serve", "--sbindir", SBIN]))
        workdir = lab.workdir
        try:
            lab.write_files()
            self.assertTrue(os.path.exists(os.path.join(workdir, "unbound_server.key")))
            lab.remove_workdir()
            self.assertFalse(os.path.exists(workdir))
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def test_a_directory_the_lab_was_given_stays(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.lab(tmp, "local")
            lab.remove_workdir()
            self.assertTrue(os.path.isdir(lab.workdir))

    def test_no_directory_is_left_behind_when_the_tools_are_not_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            pattern = os.path.join(tempfile.gettempdir(), "gatekeeper-dns-*")
            before = set(glob.glob(pattern))
            with self.assertRaisesRegex(run.LabError, "unbound not found"):
                run.Lab(run.parse_args(["local", "--sbindir", tmp]))
            self.assertEqual(set(glob.glob(pattern)), before)


class ListenAddressTests(unittest.TestCase):
    @unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
    def test_a_wildcard_listen_address_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            for address in ("0.0.0.0", "::"):
                with self.subTest(address=address):
                    options = run.parse_args(["serve", "--sbindir", SBIN, "--listen", address, "--workdir", os.path.join(tmp, "lab")])
                    with self.assertRaisesRegex(run.LabError, "wildcard"):
                        run.Lab(options)


class LabSetupTests(unittest.TestCase):
    def test_explicit_ports_and_serve_keep_the_fixed_defaults(self):
        for args in (["serve"], ["local", "--port", "5302"], ["local", "--control-port", "8953"]):
            options = run.parse_args(args)
            self.assertEqual((options.port, options.upstream_port, options.control_port), (5302, 5301, 8953))

    @unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
    def test_two_local_labs_use_disjoint_dns_and_control_ports(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            a, b = self.lab(first), self.lab(second)
            try:
                def ports(lab):
                    return {lab.port, lab.port + 1, lab.o.upstream_port,
                            lab.o.control_port, lab.o.control_port + 1, lab.o.control_port + 2}

                self.assertEqual(len(ports(a)), 6)
                self.assertEqual(len(ports(b)), 6)
                self.assertTrue(ports(a).isdisjoint(ports(b)))
            finally:
                a.remove_workdir()
                b.remove_workdir()

    @staticmethod
    def lab(tmp):
        return run.Lab(run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))

    @unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
    def test_the_lab_needs_only_the_resolver_and_its_two_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            sbin = os.path.join(tmp, "sbin")
            os.mkdir(sbin)
            for name in run.UNBOUND_PROGRAMS:
                source = run.Lab.binary(SBIN, name)
                shutil.copy(source, os.path.join(sbin, os.path.basename(source)))
            lab = run.Lab(run.parse_args(["local", "--sbindir", sbin, "--workdir", os.path.join(tmp, "lab")]))
            self.assertEqual(os.path.dirname(lab.control), sbin)

    @unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
    def test_without_openssl_the_lab_names_what_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = os.environ["PATH"]
            os.environ["PATH"] = ""
            try:
                lab = self.lab(tmp)
                with self.assertRaisesRegex(run.LabError, "openssl is not on PATH"):
                    lab.create_control_certificates()
            finally:
                os.environ["PATH"] = saved

    @unittest.skipUnless(UNBOUND_INSTALLED and OPENSSL_INSTALLED, "unbound or openssl is not installed")
    def test_a_failing_openssl_step_is_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.lab(tmp)
            os.mkdir(lab.path("unbound_server.key"))
            with self.assertRaisesRegex(run.LabError, "openssl genrsa failed"):
                lab.create_control_certificates()

    @unittest.skipIf(os.name == "nt", "platform: Windows has no POSIX permission bits")
    @unittest.skipUnless(UNBOUND_INSTALLED and OPENSSL_INSTALLED, "unbound or openssl is not installed")
    def test_the_control_keys_are_not_readable_by_others(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = self.lab(tmp)
            lab.create_control_certificates()
            for name in ("unbound_server.key", "unbound_control.key"):
                self.assertEqual(os.stat(lab.path(name)).st_mode & 0o007, 0, name)


@unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
class LocalRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        options = run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(cls.tmp.name, "lab")])
        cls.report = run.perform_local(options)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def failed(self):
        return ["%s %s: expected %s, observed %s" % (c.number, c.name, c.expected, c.observed) for c in self.report.checks if not c.ok]

    def test_starts_from_a_failing_private_resolution_probe(self):
        first = self.report.checks[0]
        self.assertEqual((first.number, first.name, first.ok), ("L1", run.FIRST_CHECK, True))

    def test_reaches_the_last_check(self):
        names = [check.name for check in self.report.checks]
        self.assertEqual(names[-1], run.LAST_CHECK, "\n".join(names))

    def test_every_check_passes(self):
        self.assertEqual([], self.failed(), "\n".join(self.failed()))


@unittest.skipUnless(UNBOUND_INSTALLED, "unbound is not installed")
class ProbeModeTests(unittest.TestCase):
    @unittest.skipUnless(dnswire.can_bind("127.0.0.2"), "platform: needs a second loopback source address")
    def test_explicit_peer_acl_distinguishes_sources_on_both_transports(self):
        with tempfile.TemporaryDirectory() as tmp:
            options = run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab"),
                                      "--allow", "127.0.0.1/32"])
            lab = run.Lab(options)
            try:
                lab.write_files()
                # Override Unbound's implicit loopback allowance for the second source only.
                config = run.read(lab.resolver_conf).replace(
                    "access-control: 0.0.0.0/0 refuse", "access-control: 127.0.0.2/32 refuse"
                )
                run.write(lab.resolver_conf, config)
                lab.start_upstream()
                lab.start_resolver()
                self.assertTrue(run.perform_probe(lab.host, lab.port, source="127.0.0.1").passed)
                for tcp in (False, True):
                    reply = dnswire.query_from("127.0.0.2", lab.host, lab.port, "otherexample.test", tcp=tcp)
                    self.assertEqual(reply.rcode, "REFUSED")
                self.assertFalse(run.perform_probe(lab.host, lab.port, silence=True, source="127.0.0.2").passed)
            finally:
                lab.stop_all()

    def test_probe_passes_against_a_served_lab_and_silence_mode_does_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            # The probe only needs a running resolver. Use the local lab's
            # isolated ports so simultaneous suites can probe independently.
            lab = run.Lab(run.parse_args(["local", "--sbindir", SBIN, "--workdir", os.path.join(tmp, "lab")]))
            try:
                lab.write_files()
                lab.start_upstream()
                lab.start_resolver()
                self.assertTrue(run.perform_probe("127.0.0.1", lab.port, source="127.0.0.1").passed)
                self.assertFalse(run.perform_probe("127.0.0.1", lab.port, silence=True).passed)
            finally:
                lab.stop_all()


if __name__ == "__main__":
    unittest.main()
