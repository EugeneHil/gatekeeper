#!/usr/bin/env python3
"""Read-only baseline of the Windows resolver host, for the rows ADR 0001 marks unverified.

    python tests/integration/dns/host_baseline.py > baseline.md

Every query is one PowerShell pipeline of Get-* cmdlets, run by winhost.py. The optional
--check-bind briefly reserves the three pilot sockets on wg-server. Nothing is read that can
hold a key or a credential: no command line, no WireGuard
profile. The report holds internal addresses, so it stays outside Git. ADR 0001 and the
transcripts take synthetic values only.
"""

import argparse
import socket
import sys
import time

import winhost

# The pilot values from the handoff. Gatekeeper needs 53 and 9445, Guardian listens on 8443,
# and 9443 was observed occupied.
TUNNEL_NETWORK = "192.168.137.0/24"
TUNNEL_ADDRESS = "192.168.137.1"
PILOT_BINDINGS = (("UDP", 53), ("TCP", 53), ("TCP", 9445))
TCP_PORTS = "53, 8443, 9443, 9444, 9445"
DNS_PORT = "53"

QUERIES = (
    ("Operating system", "Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture"),
    (
        "WireGuard services",
        "Get-CimInstance Win32_Service | Where-Object { $_.Name -match 'wireguard|wg-quick' -or $_.PathName -match 'wireguard|wg-quick' }"
        " | Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName",
    ),
    (
        "WireGuard processes",
        "Get-Process | Where-Object { $_.ProcessName -match 'wireguard|wg-quick' } | Select-Object ProcessName, Id, Path",
    ),
    (
        "Tunnel adapters",
        "Get-NetAdapter | Where-Object { $_.InterfaceDescription -match 'wireguard|wintun|tap|tun' -or $_.Name -match '^wg' }"
        " | Select-Object Name, InterfaceDescription, Status, ifIndex",
    ),
    (
        "Addresses in " + TUNNEL_NETWORK,
        "Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '" + TUNNEL_NETWORK[:-4] + "*' }"
        " | Select-Object InterfaceAlias, IPAddress, PrefixLength",
    ),
    (
        "Interface forwarding",
        "Get-NetIPInterface | Select-Object InterfaceAlias, AddressFamily, Forwarding",
    ),
    ("NAT", "Get-NetNat | Select-Object Name, InternalIPInterfaceAddressPrefix, Active"),
    (
        "TCP listeners on ports " + TCP_PORTS,
        "Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -in " + TCP_PORTS + " }"
        " | Select-Object LocalAddress, LocalPort, OwningProcess",
    ),
    (
        "UDP listeners on port " + DNS_PORT,
        "Get-NetUDPEndpoint | Where-Object { $_.LocalPort -eq " + DNS_PORT + " } | Select-Object LocalAddress, LocalPort, OwningProcess",
    ),
    (
        "Services with a process",
        "Get-CimInstance Win32_Service | Where-Object { $_.ProcessId } | Select-Object Name, DisplayName, ProcessId",
    ),
    ("Processes", "Get-CimInstance Win32_Process | Select-Object ProcessId, Name, ExecutablePath"),
    (
        "Host resolvers",
        "Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses }"
        " | Select-Object InterfaceAlias, ServerAddresses",
    ),
)

# Windows PowerShell 5.1 prints these two columns as numbers, PowerShell 7 as names.
NAMES = {"AddressFamily": {2: "IPv4", 23: "IPv6"}, "Forwarding": {0: "Disabled", 1: "Enabled"}}

READING = """## Reading the listeners

ADR 0001 expects nothing on UDP 53, TCP 53 and TCP 9445 at the tunnel address, and records Guardian on TCP 8443, Python on TCP 9443 and Herald on TCP 9444. "Nothing was listed" means free at the moment of the run. The exclusive bind is repeated before installation.
"""


def collect():
    """Run every query. Returns (title, rows, error) triples; rows is None when the query did not run."""
    results = []
    for title, pipeline in QUERIES:
        try:
            results.append((title, winhost.query(pipeline), None))
        except winhost.QueryError as error:
            results.append((title, None, str(error)))
    return results


def owner_names(results):
    """Name each process id that the service listing or the process listing knows."""
    names = {}
    for title, rows, _ in results:
        for row in rows or []:
            if title == "Services with a process":
                names.setdefault(row["ProcessId"], "service %s (%s), process %d" % (row["Name"], row.get("DisplayName"), row["ProcessId"]))
            elif title == "Processes":
                program = "%s (%s)" % (row["Name"], row["ExecutablePath"]) if row.get("ExecutablePath") else row["Name"]
                names.setdefault(row["ProcessId"], "%s, process %d" % (program, row["ProcessId"]))
    return names


def table(columns, rows):
    lines = ["| %s |" % " | ".join(columns), "| %s |" % " | ".join("---" for _ in columns)]
    for row in rows:
        cells = [", ".join(str(item) for item in value) if isinstance(value, list) else "" if value is None else str(value) for value in (row.get(column) for column in columns)]
        lines.append("| %s |" % " | ".join(cells))
    return "\n".join(lines)


def named(row):
    """The row with the values of NAMES columns replaced by their names."""
    return {column: NAMES[column].get(value, value) if column in NAMES else value for column, value in row.items()}


def report(results):
    names = owner_names(results)
    lines = [
        "# Host baseline",
        "",
        "Recorded %s UTC by host_baseline.py. Every query only reads. No command line, profile or key was read."
        % time.strftime("%Y-%m-%d %H:%M", time.gmtime()),
        "",
    ]
    missing = []
    for title, rows, error in results:
        if error:
            missing.append({"Query": title, "Why": error})
            continue
        lines += ["## " + title, ""]
        if not rows:
            lines += ["Nothing was listed.", ""]
            continue
        if "OwningProcess" in rows[0]:
            rows = [dict(row, Owner=names.get(row["OwningProcess"], "no owner listed for process %d" % row["OwningProcess"])) for row in rows]
        rows = [named(row) for row in rows]
        lines += [table(list(rows[0]), rows), ""]
    if missing:
        lines += ["## Not recorded", "", table(("Query", "Why"), missing), ""]
    evidence = {title: rows for title, rows, error in results if not error}
    lines += ["## Verification gaps", "", "- Client routes and DNS require a Bridger device check."]
    if not any(row.get("ServerAddresses") for row in evidence.get("Host resolvers", [])):
        lines.append("- Host resolvers have no recorded DNS addresses.")
    tunnel = [named(row) for row in evidence.get("Interface forwarding", [])
              if row.get("InterfaceAlias") == "wg-server"]
    if not any(row.get("AddressFamily") == "IPv6" for row in tunnel):
        lines.append("- IPv6 forwarding needs an explicit state check on the tunnel adapter.")
    elif any(row.get("AddressFamily") == "IPv6" and row.get("Forwarding") != "Disabled" for row in tunnel):
        lines.append("- IPv6 forwarding on wg-server differs from the disabled pilot baseline.")
    return "\n".join(lines) + "\n\n" + READING


def write(text, stream=None):
    """Write UTF-8, whatever the console or the redirect could encode."""
    stream = stream or sys.stdout
    stream.buffer.write(text.encode("utf-8", "replace"))


def check_bindings(address, bindings):
    """Try exclusive binds without listening or sending traffic. Release each socket immediately."""
    results = []
    for protocol, port in bindings:
        kind = socket.SOCK_DGRAM if protocol == "UDP" else socket.SOCK_STREAM
        error = ""
        try:
            with socket.socket(socket.AF_INET, kind) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                sock.bind((address, port))
        except OSError as failure:
            error = str(failure)
        results.append({"Protocol": protocol, "Address": address, "Port": port, "Error": error})
    return results


def main(check_bind=False):
    results = collect()
    write(report(results))
    if any(error for _, _, error in results):
        return 1
    if not check_bind:
        return 0
    addresses = {title: rows for title, rows, _ in results}["Addresses in " + TUNNEL_NETWORK]
    if not any(row.get("InterfaceAlias") == "wg-server" and row.get("IPAddress") == TUNNEL_ADDRESS
               for row in addresses):
        write("\nExclusive bind skipped: wg-server does not own the pilot address.\n")
        return 1
    bindings = check_bindings(TUNNEL_ADDRESS, PILOT_BINDINGS)
    write("\n## Exclusive binds\n\n" + table(list(bindings[0]), bindings) + "\n")
    return 1 if any(row["Error"] for row in bindings) else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-bind", action="store_true", help="also test exclusive pilot binds on Windows")
    sys.exit(main(parser.parse_args().check_bind))
