"""Minimal DNS wire codec for the lab probes. Standard library only.

It writes one query and reads back the parts of a response that the probes
assert on: the header, the echoed question and A, AAAA, CNAME, NS, PTR and
SOA records.
"""

import os
import ipaddress
import socket
import struct

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 16: "TXT", 28: "AAAA"}
TYPE_CODES = {name: code for code, name in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
NAME_TYPES = {2, 5, 12}


class ProbeError(Exception):
    """A probe received no usable DNS response."""


class NoReply(ProbeError):
    """The target timed out or refused the connection without a DNS reply."""


def canonical(name):
    """Lowercase a domain name and give it its trailing dot."""
    return name.lower().rstrip(".") + "."


def encode_query(name, qtype, qid=0):
    """Encode one question with the recursion desired bit set."""
    if qtype not in TYPE_CODES:
        raise ValueError("unknown query type %r" % qtype)
    wire = struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0)
    for label in canonical(name)[:-1].split("."):
        if not 1 <= len(label) <= 63:
            raise ValueError("bad label in %r" % name)
        wire += bytes([len(label)]) + label.encode("ascii")
    return wire + b"\x00" + struct.pack("!HH", TYPE_CODES[qtype], 1)


class Response:
    """One decoded DNS response."""

    def __init__(self, wire):
        if len(wire) < 12:
            raise ProbeError("response shorter than a header")
        self.id, flags, questions, answers, authority, additional = struct.unpack("!6H", wire[:12])
        self.rcode = RCODES.get(flags & 0xF, "RCODE%d" % (flags & 0xF))
        self.tcp_truncated = bool(flags & 0x0200)
        # Unbound can refuse a source before echoing the question.
        if (len(wire) == 12 and flags & 0x8000 and self.rcode == "REFUSED"
                and not (questions or answers or authority or additional)):
            self.name = self.qtype = None
            self.answers = []
            self.authority = []
            return
        if questions != 1:
            raise ProbeError("response holds %d questions" % questions)
        self.name, offset = _read_name(wire, 12)
        qtype, _ = struct.unpack_from("!HH", wire, offset)
        self.qtype = TYPES.get(qtype, "TYPE%d" % qtype)
        self.answers, offset = _read_records(wire, offset + 4, answers)
        self.authority, _ = _read_records(wire, offset, authority)

    def addresses(self, qtype="A"):
        return [data for _, rtype, _, data in self.answers if rtype == qtype]


def query(host, port, name, qtype="A", tcp=False, timeout=3.0, source=None):
    """Send one query to host:port and return the decoded response.

    Raises ProbeError when nothing answers, the response is unreadable or it
    does not belong to this query.
    """
    qid = struct.unpack("!H", os.urandom(2))[0] or 1
    wire = encode_query(name, qtype, qid)
    try:
        if tcp:
            reply = _exchange_tcp(host, port, wire, timeout, source)
        else:
            reply = _exchange_udp(host, port, wire, timeout, source)
        response = Response(reply)
    except (TimeoutError, ConnectionRefusedError, ConnectionResetError) as error:
        raise NoReply(error.strerror or str(error) or error.__class__.__name__) from None
    except (OSError, struct.error) as error:
        raise ProbeError(error.strerror or str(error) or error.__class__.__name__) from None
    if response.id != qid or (response.name is not None and
                              (response.name != canonical(name) or response.qtype != qtype)):
        raise ProbeError("response does not match the query")
    return response


def _read_name(wire, offset, depth=0):
    """Return the name at offset and the offset after it, following pointers."""
    if depth > 32:
        raise ProbeError("name compression loop")
    labels = []
    while True:
        if offset >= len(wire):
            raise ProbeError("truncated name")
        length = wire[offset]
        offset += 1
        if length == 0:
            return _join(labels), offset
        if length & 0xC0 == 0xC0:
            if offset >= len(wire):
                raise ProbeError("truncated pointer")
            tail, _ = _read_name(wire, ((length & 0x3F) << 8) | wire[offset], depth + 1)
            return _labelled(labels) + tail, offset + 1
        if length & 0xC0 or offset + length > len(wire):
            raise ProbeError("bad label")
        labels.append(wire[offset:offset + length].decode("ascii", "replace").lower())
        offset += length


def _join(labels):
    return _labelled(labels) or "."


def _labelled(labels):
    return "".join(label + "." for label in labels)


def _read_records(wire, offset, count):
    records = []
    for _ in range(count):
        name, offset = _read_name(wire, offset)
        if offset + 10 > len(wire):
            raise ProbeError("truncated record")
        rtype, _, ttl, rdlength = struct.unpack_from("!HHIH", wire, offset)
        offset += 10
        if offset + rdlength > len(wire):
            raise ProbeError("truncated record")
        records.append((name, TYPES.get(rtype, "TYPE%d" % rtype), ttl, _read_data(wire, offset, rtype, rdlength)))
        offset += rdlength
    return records, offset


def _read_data(wire, offset, rtype, rdlength):
    if rtype == 1:
        return socket.inet_ntop(socket.AF_INET, wire[offset:offset + 4])
    if rtype == 28:
        return socket.inet_ntop(socket.AF_INET6, wire[offset:offset + 16])
    if rtype in NAME_TYPES:
        return _read_name(wire, offset)[0]
    if rtype == 6:
        mname, after = _read_name(wire, offset)
        rname, after = _read_name(wire, after)
        numbers = struct.unpack_from("!5I", wire, after)
        return "%s %s %s" % (mname, rname, " ".join(str(number) for number in numbers))
    return wire[offset:offset + rdlength].hex()


def query_from(source, host, port, name, qtype="A", timeout=3.0, tcp=False):
    """Probe the resolver from a specific local address on either transport."""
    return query(host, port, name, qtype, tcp=tcp, timeout=timeout, source=source)


def can_bind(address):
    """Whether this host owns the loopback address: Linux answers on all of
    127.0.0.0/8, macOS and Windows on 127.0.0.1 only."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((address, 0))
        return True
    except OSError:
        return False


def _exchange_udp(host, port, wire, timeout, source):
    with _socket(host, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        if source:
            sock.bind((source, 0))
        sock.connect((host, port))
        sock.send(wire)
        return sock.recv(65535)


def _exchange_tcp(host, port, wire, timeout, source):
    with _socket(host, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if source:
            sock.bind((source, 0))
        sock.connect((host, port))
        sock.sendall(struct.pack("!H", len(wire)) + wire)
        length = struct.unpack("!H", _read_exact(sock, 2))[0]
        return _read_exact(sock, length, started=True)


def _read_exact(sock, count, started=False):
    data = b""
    while len(data) < count:
        try:
            chunk = sock.recv(count - len(data))
        except (TimeoutError, ConnectionResetError) as error:
            if started or data:
                raise ProbeError("incomplete TCP response") from error
            raise
        if not chunk:
            if started or data:
                raise ProbeError("incomplete TCP response")
            raise NoReply("connection closed before the response arrived")
        data += chunk
    return data


def _socket(host, kind):
    family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    return socket.socket(family, kind)
