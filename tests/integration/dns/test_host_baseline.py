"""Tests for the host baseline collector. The PowerShell stand-in answers with recorded shapes."""

import io
import os
import re
import socket
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import host_baseline
from test_winhost import Answer, powershell_on_path


class PilotBindingsTests(unittest.TestCase):
    def test_pilot_checks_dns_and_the_panel_without_binding_herald(self):
        self.assertEqual(host_baseline.PILOT_BINDINGS, (("UDP", 53), ("TCP", 53), ("TCP", 9445)))
        self.assertIn("9445", host_baseline.TCP_PORTS.split(", "))


# Rows as Windows PowerShell prints them with -EnumsAsStrings. Synthetic values only.
ANSWERS = [
    Answer("Win32_OperatingSystem", out='[{"Caption":"Microsoft Windows Server 2022 Standard","Version":"10.0.20348","BuildNumber":"20348","OSArchitecture":"64-bit"}]'),
    Answer(
        "Win32_Service | Where-Object { $_.Name -match 'wireguard|wg-quick'",
        out='[{"Name":"WireGuardTunnel$wg-server","DisplayName":"WireGuard Tunnel: wg-server","State":"Running",'
        '"StartMode":"Auto","StartName":"LocalSystem","ProcessId":1180,'
        '"PathName":"C:\\\\Program Files\\\\WireGuard\\\\wireguard.exe /tunnelservice wg-server.conf"}]',
    ),
    Answer("Get-Process", out='[{"ProcessName":"wireguard","Id":1180,"Path":"C:\\\\Program Files\\\\WireGuard\\\\wireguard.exe"}]'),
    Answer("Get-NetAdapter", out='[{"Name":"wg-server","InterfaceDescription":"WireGuard Tunnel","Status":"Up","ifIndex":23}]'),
    Answer("Get-NetIPAddress", out='[{"InterfaceAlias":"wg-server","IPAddress":"192.168.137.1","PrefixLength":24}]'),
    Answer("Get-NetIPInterface", out='[{"InterfaceAlias":"wg-server","AddressFamily":"IPv4","Forwarding":"Enabled"}]'),
    Answer("Get-NetNat", out='[{"Name":"wg-nat","InternalIPInterfaceAddressPrefix":"192.168.137.0/24","Active":true}]'),
    Answer(
        "Get-NetTCPConnection",
        out='[{"LocalAddress":"0.0.0.0","LocalPort":8443,"OwningProcess":4112},'
        '{"LocalAddress":"192.168.137.1","LocalPort":9443,"OwningProcess":5176},'
        '{"LocalAddress":"0.0.0.0","LocalPort":53,"OwningProcess":777}]',
    ),
    Answer("Get-NetUDPEndpoint", out=""),
    Answer(
        "Win32_Service | Where-Object { $_.ProcessId }",
        out='[{"Name":"GuardianServer","DisplayName":"Guardian Server","ProcessId":4112}]',
    ),
    Answer(
        "Win32_Process",
        out='[{"ProcessId":4112,"Name":"GuardianServer.exe","ExecutablePath":"C:\\\\Guardian\\\\GuardianServer.exe"},'
        '{"ProcessId":5176,"Name":"node.exe","ExecutablePath":"C:\\\\node\\\\node.exe"}]',
    ),
    Answer("Get-DnsClientServerAddress", out='[{"InterfaceAlias":"Ethernet","ServerAddresses":["192.0.2.53","192.0.2.54"]}]'),
]


def run_collector(answers):
    """The report and exit code of main() with these answers behind the stand-in. None: no PowerShell at all."""
    stream = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        saved = os.environ["PATH"]
        if answers is None:
            os.environ["PATH"] = tmp
        try:
            if answers is not None:
                with powershell_on_path(answers), redirect_stdout(stream):
                    code = host_baseline.main()
            else:
                with redirect_stdout(stream):
                    code = host_baseline.main()
        finally:
            os.environ["PATH"] = saved
    return stream.buffer.getvalue().decode("utf-8"), code


class CoverageTests(unittest.TestCase):
    def test_bind_check_requires_the_approved_address_on_the_tunnel(self):
        result = [("Addresses in " + host_baseline.TUNNEL_NETWORK,
                   [{"InterfaceAlias": "Ethernet", "IPAddress": host_baseline.TUNNEL_ADDRESS}], None)]
        with patch("host_baseline.collect", return_value=result), patch("host_baseline.write"), \
                patch("host_baseline.check_bindings") as bind:
            self.assertEqual(host_baseline.main(check_bind=True), 1)
            bind.assert_not_called()

    def test_forwarding_must_be_explicit_on_the_tunnel_for_both_powershell_versions(self):
        for family, state in ((23, 0), ("IPv6", "Disabled")):
            rows = [{"InterfaceAlias": "wg-server", "AddressFamily": family, "Forwarding": state}]
            report = host_baseline.report([("Interface forwarding", rows, None)])
            self.assertNotIn("IPv6 forwarding", report.split("## Verification gaps")[1])
            rows[0]["InterfaceAlias"] = "Ethernet"
            report = host_baseline.report([("Interface forwarding", rows, None)])
            self.assertIn("IPv6 forwarding", report.split("## Verification gaps")[1])

    def test_queries_include_disabled_forwarding_and_ipv6_dns(self):
        queries = dict(host_baseline.QUERIES)
        self.assertNotIn("Where-Object", queries["Interface forwarding"])
        self.assertNotIn("-AddressFamily IPv4", queries["Host resolvers"])

    def test_missing_host_evidence_is_visible_even_when_queries_succeed(self):
        results = [(title, [], None) for title, _ in host_baseline.QUERIES]
        report = host_baseline.report(results)
        for item in ("Host resolvers", "IPv6 forwarding", "Client routes"):
            self.assertIn(item, report.split("## Verification gaps")[1])


@unittest.skipIf(os.name == "nt", "platform: the stand-in is a shell script, and Windows has PowerShell")
class ReportTests(unittest.TestCase):
    def test_each_query_becomes_a_table_of_its_rows(self):
        report, _ = run_collector(ANSWERS)
        self.assertIn(
            "## Operating system\n\n"
            "| Caption | Version | BuildNumber | OSArchitecture |\n"
            "| --- | --- | --- | --- |\n"
            "| Microsoft Windows Server 2022 Standard | 10.0.20348 | 20348 | 64-bit |\n",
            report,
        )

    def test_list_values_are_joined_in_one_cell(self):
        report, _ = run_collector(ANSWERS)
        self.assertIn("| Ethernet | 192.0.2.53, 192.0.2.54 |\n", report)

    def test_a_listener_names_its_service_or_process(self):
        report, _ = run_collector(ANSWERS)
        self.assertIn(
            "| LocalAddress | LocalPort | OwningProcess | Owner |\n"
            "| --- | --- | --- | --- |\n"
            "| 0.0.0.0 | 8443 | 4112 | service GuardianServer (Guardian Server), process 4112 |\n"
            "| 192.168.137.1 | 9443 | 5176 | node.exe (C:\\node\\node.exe), process 5176 |\n"
            "| 0.0.0.0 | 53 | 777 | no owner listed for process 777 |\n",
            report,
        )

    def test_numeric_enumeration_values_are_shown_as_names(self):
        # Windows PowerShell 5.1 prints AddressFamily and Forwarding as numbers.
        numeric = Answer("Get-NetIPInterface", out='[{"InterfaceAlias":"wg-server","AddressFamily":2,"Forwarding":1}]')
        report, _ = run_collector([numeric] + ANSWERS)
        self.assertIn("| wg-server | IPv4 | Enabled |\n", report)

    def test_a_query_without_a_result_says_so(self):
        report, _ = run_collector(ANSWERS)
        self.assertIn("## UDP listeners on port 53\n\nNothing was listed.\n", report)

    def test_every_query_ran_gives_exit_code_0(self):
        _, code = run_collector(ANSWERS)
        self.assertEqual(code, 0)


@unittest.skipIf(os.name == "nt", "platform: the stand-in is a shell script, and Windows has PowerShell")
class FailureTests(unittest.TestCase):
    def test_a_query_that_failed_is_reported_and_the_others_still_run(self):
        answers = [Answer("Get-NetNat", error="Get-NetNat : The term is not recognized")] + ANSWERS
        report, code = run_collector(answers)
        self.assertIn(
            "## Not recorded\n\n| Query | Why |\n| --- | --- |\n| NAT | Get-NetNat : The term is not recognized |\n", report
        )
        self.assertIn("## Operating system\n", report)
        self.assertEqual(code, 1)

    def test_without_powershell_nothing_is_recorded_and_the_command_exits_1(self):
        report, code = run_collector(None)
        self.assertEqual(code, 1)
        self.assertIn("| WireGuard services | PowerShell was not found on PATH |\n", report)
        self.assertNotIn("Nothing was listed.", report)


class SafetyTests(unittest.TestCase):
    READERS = {
        "Get-CimInstance",
        "Get-DnsClientServerAddress",
        "Get-NetAdapter",
        "Get-NetIPAddress",
        "Get-NetIPInterface",
        "Get-NetNat",
        "Get-NetTCPConnection",
        "Get-NetUDPEndpoint",
        "Get-Process",
        "Select-Object",
        "Where-Object",
    }

    def test_every_cmdlet_in_every_query_only_reads(self):
        for title, pipeline in host_baseline.QUERIES:
            for cmdlet in re.findall(r"\b[A-Z][a-z]+-[A-Z][A-Za-z]+\b", pipeline):
                self.assertIn(cmdlet, self.READERS, title)

    def test_no_query_reads_a_command_line(self):
        for title, pipeline in host_baseline.QUERIES:
            self.assertNotIn("CommandLine", pipeline, title)


@unittest.skipUnless(os.name == "nt", "platform: Windows exclusive socket binding")
class BindTests(unittest.TestCase):
    def test_conflict_is_reported_and_free_sockets_are_released(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
            occupied.bind(("127.0.0.1", 0))
            port = occupied.getsockname()[1]
            checks = (("TCP", port), ("UDP", port))
            results = host_baseline.check_bindings("127.0.0.1", checks)
            self.assertTrue(results[0]["Error"])
            self.assertFalse(results[1]["Error"])
            self.assertEqual(host_baseline.check_bindings("127.0.0.1", checks), results)
        self.assertFalse(any(row["Error"] for row in host_baseline.check_bindings("127.0.0.1", checks)))


class OutputTests(unittest.TestCase):
    def test_the_report_is_written_as_utf8_even_when_stdout_cannot_encode_it(self):
        stream = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
        host_baseline.write("# Служба\n", stream)
        self.assertEqual(stream.buffer.getvalue(), "# Служба\n".encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
