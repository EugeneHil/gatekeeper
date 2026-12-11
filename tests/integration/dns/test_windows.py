"""Tests against the real Windows tools. They run on Windows only, where PowerShell is present."""

import os
import socket
import unittest

import host_baseline
import run
import winhost

REASON = "platform: needs Windows PowerShell"


@unittest.skipUnless(os.name == "nt", REASON)
class RealQueryTests(unittest.TestCase):
    def test_a_pipeline_comes_back_as_rows(self):
        rows = winhost.query("Get-Date -Year 2026 -Month 1 -Day 1 | Select-Object Year")
        self.assertEqual(rows, [{"Year": 2026}])

    def test_a_cmdlet_that_does_not_exist_is_an_error(self):
        with self.assertRaises(winhost.QueryError):
            winhost.query("Get-NothingKnown | Select-Object Name")

    def test_an_error_inside_a_pipeline_that_ends_well_is_an_error(self):
        # Get-Item reports a missing path without ending the session. Select-Object then succeeds on nothing.
        with self.assertRaises(winhost.QueryError):
            winhost.query("Get-Item C:\\definitely-missing-for-the-lab | Select-Object Name")

    def test_enumerations_come_back_as_names(self):
        rows = winhost.query("Get-NetIPInterface -AddressFamily IPv4 | Select-Object -First 1 InterfaceAlias, AddressFamily, Forwarding")
        self.assertEqual(rows[0]["AddressFamily"], "IPv4")
        self.assertIn(rows[0]["Forwarding"], ("Enabled", "Disabled"))


@unittest.skipUnless(os.name == "nt", REASON)
class RealSocketsTests(unittest.TestCase):
    def test_the_listening_tcp_and_udp_endpoints_of_this_process_are_listed(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        datagrams = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        datagrams.bind(("127.0.0.1", 0))
        ports = {listener.getsockname()[1], datagrams.getsockname()[1]}
        try:
            found = run.windows_sockets(os.getpid())
        finally:
            listener.close()
            datagrams.close()
        listed = {int(entry.rpartition(":")[2]) for entry in found.split(", ")}
        self.assertTrue(ports <= listed, found)


@unittest.skipUnless(os.name == "nt", REASON)
class RealBaselineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = host_baseline.collect()

    def test_every_query_runs(self):
        self.assertEqual([(title, error) for title, _, error in self.results if error], [])

    def test_the_report_renders_the_real_rows(self):
        self.assertIn("## Operating system\n\n| Caption |", host_baseline.report(self.results))


if __name__ == "__main__":
    unittest.main()
