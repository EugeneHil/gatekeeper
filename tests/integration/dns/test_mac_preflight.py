import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

import mac_preflight as pilot


class PrivacyTests(unittest.TestCase):
    def test_summary_across_three_phases(self):
        state = {"connected": False}

        def command(*args):
            if args[0].endswith("scutil"):
                return "resolver #1\n nameserver[0] : 203.0.113.42\n"
            if args[0].endswith("route"):
                return "interface: utun3" if state["connected"] else "interface: en0"
            if args[0].endswith("ifconfig") and state["connected"]:
                return "utun3: flags\n inet 192.168.137.2 netmask 0xffffff00"
            return "ip_address: 203.0.113.11"

        def answer(prompt):
            if prompt.startswith("Activate"):
                state["connected"] = True
            elif prompt.startswith("Deactivate"):
                state["connected"] = False
            return "y" if "handshake" in prompt or prompt.startswith("Does") else ""

        output = StringIO()
        with patch.object(pilot.sys, "platform", "darwin"), patch.object(pilot.sys.stdin, "isatty", return_value=True), \
                patch.object(pilot, "command", command), patch("builtins.input", answer), \
                patch.object(pilot.getpass, "getpass", side_effect=["private.example", "0.0.0.0/0", "203.0.113.42"]), \
                redirect_stdout(output):
            pilot.main()
        report = output.getvalue()
        self.assertIn("Pilot address: utun3 192.168.137.2", report)
        self.assertIn("WireGuard Allowed IPs: 0.0.0.0/0", report)
        self.assertIn("WireGuard DNS servers: IPv4-1", report)
        self.assertIn("Handshake: yes", report)
        self.assertIn("DNS and routes match baseline: yes", report)
        self.assertNotIn("203.0.113", report)
        self.assertNotIn("private.example", report)

    def test_only_safe_fields_reach_the_report(self):
        labels = pilot.Labels()
        dns = """resolver #1
  domain : private.example
  nameserver[0] : 203.0.113.42
  nameserver[1] : fe80::abcd%en0
  if_index : 4 (en0)
"""
        report = pilot.resolvers(dns, labels, lambda address: "en0")
        self.assertIn("IPv4-1", report)
        self.assertIn("IPv6-1", report)
        for secret in ("private.example", "203.0.113.42", "abcd"):
            self.assertNotIn(secret, report)
        self.assertEqual(labels.address("192.168.137.1"), "192.168.137.1")

    def test_packet_summary_ignores_payload_and_source(self):
        packet = "12:00:00 IP 10.1.2.3.1234 > 203.0.113.42.53: UDP, secret.example"
        self.assertEqual(pilot.packets(packet, pilot.Labels()), "IPv4-1 UDP")

    def test_manual_fields_reject_free_text(self):
        self.assertEqual(pilot.profile("192.168.137.0/24, ::/0", pilot.Labels()), "192.168.137.0/24, ::/0")
        self.assertEqual(pilot.profile("secret.example", pilot.Labels()), "unknown")

    def test_domain_scope_change_is_detected_without_disclosure(self):
        labels = pilot.Labels()
        raw = "resolver #1\n domain : private.example\n nameserver[0] : 192.0.2.1"
        with patch.object(pilot, "command", return_value=raw), patch.object(pilot, "route", return_value="en0"):
            before = pilot.snapshot(labels, "")
        with patch.object(pilot, "command", return_value=raw.replace("private", "other")), \
                patch.object(pilot, "route", return_value="en0"):
            after = pilot.snapshot(labels, "")
        self.assertNotEqual(before["DNS"], after["DNS"])
        self.assertNotIn("private.example", before["DNS"])
