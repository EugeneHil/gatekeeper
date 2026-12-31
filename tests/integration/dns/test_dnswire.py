"""Unit tests for the DNS wire codec used by the lab probes."""

import socket
import struct
import threading
import unittest
from unittest.mock import patch

import dnswire


def header(flags, answers=0, authority=0):
    return struct.pack("!6H", 0x1234, flags, 1, answers, authority, 0)


def record(rtype, ttl, rdata, name=bytes.fromhex("c00c")):
    return name + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata


QUESTION = bytes.fromhex("07 6578616d706c65 04 74657374 00 0001 0001")
ADDRESS = socket.inet_aton("198.51.100.30")


class FakeUpstream(threading.Thread):
    """Answers one query over one transport and records what arrived."""

    def __init__(self, transport, silent=False, wrong_id=False):
        super().__init__(daemon=True)
        self.silent = silent
        self.wrong_id = wrong_id
        self.received = []
        kind = socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM
        self.udp = socket.socket(socket.AF_INET, kind)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.udp.getsockname()[1]
        if transport == "tcp":
            self.udp.listen(1)
        self.start()

    def run(self):
        self.udp.settimeout(5)
        try:
            if self.udp.type == socket.SOCK_DGRAM:
                wire, peer = self.udp.recvfrom(4096)
                self.received.append(wire)
                if not self.silent:
                    self.udp.sendto(self.reply(wire), peer)
            else:
                connection, _ = self.udp.accept()
                with connection:
                    length = struct.unpack("!H", connection.recv(2))[0]
                    wire = b""
                    while len(wire) < length:
                        wire += connection.recv(length - len(wire))
                    self.received.append(struct.pack("!H", length) + wire)
                    if not self.silent:
                        reply = self.reply(wire)
                        connection.sendall(struct.pack("!H", len(reply)) + reply)
        except OSError:
            pass
        self.udp.close()

    def reply(self, query):
        query_id = struct.unpack("!H", query[:2])[0]
        if self.wrong_id:
            query_id = (query_id + 1) & 0xFFFF
        return struct.pack("!H", query_id) + header(0x8180, answers=1)[2:] + query[12:] + record(1, 60, ADDRESS)


class EncodeQueryTests(unittest.TestCase):
    def test_encodes_one_question_with_recursion_desired(self):
        self.assertEqual(
            dnswire.encode_query("example.test", "A", qid=0x1234),
            bytes.fromhex("1234 0100 0001 0000 0000 0000 07 6578616d706c65 04 74657374 00 0001 0001"),
        )

    def test_lowercases_the_name_and_drops_the_trailing_dot(self):
        self.assertEqual(dnswire.encode_query("Example.Test.", "AAAA", qid=1), dnswire.encode_query("example.test", "AAAA", qid=1))

    def test_rejects_an_empty_label(self):
        with self.assertRaises(ValueError):
            dnswire.encode_query("example..test", "A")

    def test_rejects_a_label_longer_than_63_octets(self):
        with self.assertRaises(ValueError):
            dnswire.encode_query("a" * 64 + ".test", "A")

    def test_rejects_an_unknown_query_type(self):
        with self.assertRaises(ValueError):
            dnswire.encode_query("example.test", "NOTATYPE")


class DecodeTests(unittest.TestCase):
    def test_decodes_an_address_answer(self):
        response = dnswire.Response(header(0x8180, answers=1) + QUESTION + record(1, 60, ADDRESS))
        self.assertEqual(response.id, 0x1234)
        self.assertEqual(response.rcode, "NOERROR")
        self.assertEqual((response.name, response.qtype), ("example.test.", "A"))
        self.assertEqual(response.answers, [("example.test.", "A", 60, "198.51.100.30")])
        self.assertEqual(response.addresses(), ["198.51.100.30"])
        self.assertEqual(response.addresses("AAAA"), [])

    def test_reads_an_empty_answer_as_its_rcode(self):
        response = dnswire.Response(header(0x8183) + QUESTION)
        self.assertEqual((response.rcode, response.answers, response.authority), ("NXDOMAIN", [], []))

    def test_decodes_an_soa_in_the_authority_section(self):
        soa = (
            bytes.fromhex("03 6e7331 04 74657374 00")
            + bytes.fromhex("0a 686f73746d6173746572 04 74657374 00")
            + struct.pack("!5I", 1, 3600, 600, 86400, 60)
        )
        response = dnswire.Response(header(0x8183, authority=1) + QUESTION + record(6, 60, soa, name=bytes.fromhex("04 74657374 00")))
        self.assertEqual(response.authority, [("test.", "SOA", 60, "ns1.test. hostmaster.test. 1 3600 600 86400 60")])

    def test_follows_compression_pointers(self):
        response = dnswire.Response(header(0x8180, answers=1) + QUESTION + record(5, 60, bytes.fromhex("03 777777 c00c")))
        self.assertEqual(response.answers, [("example.test.", "CNAME", 60, "www.example.test.")])

    def test_lowercases_names_in_the_response(self):
        question = bytes.fromhex("07 4558414d504c45 04 54455354 00 0001 0001")
        response = dnswire.Response(header(0x8180, answers=1) + question + record(1, 60, ADDRESS))
        self.assertEqual(response.name, "example.test.")

    def test_reports_a_truncated_record(self):
        with self.assertRaises(dnswire.ProbeError):
            dnswire.Response(header(0x8180, answers=1) + QUESTION + record(1, 60, ADDRESS)[:-1])


class QueryTests(unittest.TestCase):
    def test_header_only_refusal_must_match_the_query_id(self):
        def refuse(host, port, wire, timeout, source):
            return wire[:2] + struct.pack("!5H", 0x8185, 0, 0, 0, 0)

        with patch("dnswire._exchange_udp", side_effect=refuse):
            answer = dnswire.query("127.0.0.1", 53, "otherexample.test")
            self.assertEqual(answer.rcode, "REFUSED")
        with patch("dnswire._exchange_udp", return_value=struct.pack("!6H", 0, 0x8185, 0, 0, 0, 0)):
            with self.assertRaisesRegex(dnswire.ProbeError, "does not match"):
                dnswire.query("127.0.0.1", 53, "otherexample.test")

    def test_tcp_can_use_the_same_source_as_udp(self):
        upstream = FakeUpstream("tcp")
        response = dnswire.query_from("127.0.0.1", "127.0.0.1", upstream.port, "otherexample.test", tcp=True)
        self.assertEqual(response.addresses(), ["198.51.100.30"])
        upstream.join()

    def test_udp_query_returns_the_answer(self):
        upstream = FakeUpstream("udp")
        response = dnswire.query("127.0.0.1", upstream.port, "otherexample.test", timeout=3)
        self.assertEqual(response.addresses(), ["198.51.100.30"])
        self.assertEqual(dnswire.Response(upstream.received[0]).name, "otherexample.test.")

    def test_tcp_query_prefixes_the_message_with_its_length(self):
        upstream = FakeUpstream("tcp")
        dnswire.query("127.0.0.1", upstream.port, "otherexample.test", tcp=True, timeout=3)
        wire = upstream.received[0]
        self.assertEqual(struct.unpack("!H", wire[:2])[0], len(wire) - 2)

    def test_times_out_when_the_server_stays_silent(self):
        upstream = FakeUpstream("udp", silent=True)
        with self.assertRaisesRegex(dnswire.ProbeError, "timed out"):
            dnswire.query("127.0.0.1", upstream.port, "otherexample.test", timeout=0.3)

    def test_fails_when_nothing_listens(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        with self.assertRaises(dnswire.ProbeError):
            dnswire.query("127.0.0.1", port, "otherexample.test", timeout=1)

    def test_rejects_a_response_that_belongs_to_another_query(self):
        upstream = FakeUpstream("udp", wrong_id=True)
        with self.assertRaisesRegex(dnswire.ProbeError, "does not match"):
            dnswire.query("127.0.0.1", upstream.port, "otherexample.test", timeout=3)


if __name__ == "__main__":
    unittest.main()
