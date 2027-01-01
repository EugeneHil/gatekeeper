#!/usr/bin/env python3
"""Interactive WireGuard preflight for macOS. Run with python3 in Terminal, without sudo."""

import getpass
import ipaddress
import re
import signal
import subprocess
import sys
import time


GATEWAY = "192.168.137.1"
PILOT = ipaddress.ip_network("192.168.137.0/24")
INTERFACE = r"(?:utun|en|lo|bridge|awdl|llw|ipsec)\d{1,4}"


def command(*args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if result.returncode == 0 else ""


class Labels:
    def __init__(self):
        self.values = {}
        self.resolver_settings = {}

    def address(self, value):
        address = ipaddress.ip_address(value.split("%")[0])
        if address in PILOT:
            return str(address)
        if address not in self.values:
            count = sum(item.version == address.version for item in self.values)
            self.values[address] = f"IPv{address.version}-{count + 1}"
        return self.values[address]


def profile(value, labels):
    entries = []
    for token in re.split(r"[,\s]+", value.strip()):
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            return "unknown"
        if "/" not in token:
            entries.append(labels.address(token))
        elif network.prefixlen == 0 or (network.version == 4 and network.subnet_of(PILOT)):
            entries.append(str(network))
        else:
            entries.append(f"{labels.address(str(network.network_address))}/{network.prefixlen}")
    return ", ".join(entries)


def route(address):
    family = "-inet6" if ":" in address else "-inet"
    output = command("/sbin/route", "-n", "get", family, address)
    match = re.search(r"^\s*interface:\s*(" + INTERFACE + r")\s*$", output, re.M)
    return match.group(1) if match else "unknown"


def resolvers(output, labels, lookup):
    rows = []
    for block in re.split(r"^resolver #\d+", output, flags=re.M):
        scope = re.search(r"if_index\s*:\s*\d+ \((" + INTERFACE + r")\)", block)
        for value in re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", block):
            try:
                label = labels.address(value)
            except ValueError:
                continue
            row = f"{label} via {lookup(value)}"
            if scope:
                row += f" (scope {scope.group(1)})"
            if row not in rows:
                rows.append(row)
    return "; ".join(rows) or "unknown"


def packets(output, labels):
    seen = set()
    for destination, protocol in re.findall(r" > ([0-9a-fA-F:.]+)\.53: (UDP|TCP|tcp)\b", output):
        try:
            seen.add(f"{labels.address(destination)} {protocol.upper()}")
        except ValueError:
            continue
    return ", ".join(sorted(seen)) or "none observed"


def capture(interfaces, labels):
    if not interfaces:
        return "no interface detected"
    processes = {}
    try:
        for interface in sorted(interfaces):
            processes[interface] = subprocess.Popen(
                ["/usr/bin/sudo", "-n", "/usr/sbin/tcpdump", "-nql", "-i", interface,
                 "-c", "100", "dst port 53 and (udp or tcp)"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
        time.sleep(1)
        command("/usr/bin/dscacheutil", "-q", "host", "-a", "name", f"pilot-{time.time_ns()}.example.com")
        time.sleep(3)
    finally:
        for process in processes.values():
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
        for interface, process in processes.items():
            output, _ = process.communicate(timeout=8)
            processes[interface] = packets(output, labels) if process.returncode == 0 else "unavailable"
    return "; ".join(f"{name}: {result}" for name, result in processes.items())


def snapshot(labels, endpoint):
    raw = command("/usr/sbin/scutil", "--dns")
    dns = resolvers(raw, labels, route)
    if raw:
        settings = tuple(line.strip() for line in raw.splitlines() if line.strip())
        revision = labels.resolver_settings.setdefault(settings, len(labels.resolver_settings) + 1)
        dns += f" (settings {revision})"
    gateway = route(GATEWAY)
    peers = []
    for block in re.split(r"^(?=utun\d+:)", command("/sbin/ifconfig"), flags=re.M):
        interface = re.match(r"(utun\d{1,4}):", block)
        if interface:
            for value in re.findall(r"^\s+inet (192\.168\.137\.\d{1,3})\s", block, re.M):
                peers.append(f"{interface.group(1)} {value}")
    resolved = "not supplied"
    if endpoint:
        result = command("/usr/bin/dscacheutil", "-q", "host", "-a", "name", endpoint)
        resolved = "yes" if re.search(r"^ip(v6)?_address:", result, re.M) else "not confirmed"
    return {"DNS": dns, "Gateway interface": gateway, "Pilot address": ", ".join(peers) or "none observed",
            "Endpoint resolves": resolved, "Default IPv4": route("default"), "Default IPv6": route("::")}


def main():
    if sys.platform != "darwin" or not sys.stdin.isatty():
        sys.exit("Run interactively in macOS Terminal.")
    labels = Labels()
    version = command("/usr/bin/sw_vers", "-productVersion").strip()
    build = input("WireGuard version (optional): ").strip()
    endpoint = getpass.getpass("WireGuard endpoint hostname only (optional, hidden): ").strip()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", endpoint):
        endpoint = ""
    trace = input("Observe DNS packets with sudo during VPN? [y/N] ").lower() == "y"
    if trace:
        trace = subprocess.run(["/usr/bin/sudo", "-v"]).returncode == 0
    input("Deactivate the WireGuard tunnel, keep Wi-Fi connected, then press Enter. ")
    before = snapshot(labels, endpoint)
    input("Activate the WireGuard tunnel, wait for it to become active, then press Enter. ")
    connected = snapshot(labels, endpoint)
    allowed = getpass.getpass("WireGuard > Peer > Allowed IPs (optional, hidden): ")
    servers = getpass.getpass("WireGuard > Interface > DNS servers (optional, hidden): ")
    connected["WireGuard Allowed IPs"] = profile(allowed, labels)
    connected["WireGuard DNS servers"] = profile(servers, labels)
    handshake = input("WireGuard > Peer > Latest handshake: recent? [y/n/unknown] ").lower()
    connected["Handshake"] = {"y": "yes", "n": "no"}.get(handshake, "unknown")
    if trace:
        interfaces = set(re.findall(r"\b(?:utun|en)\d{1,4}\b", connected["DNS"]))
        interfaces.update(name for name in (before["Default IPv4"], before["Default IPv6"],
                                            connected["Gateway interface"]) if name.startswith(("en", "utun")))
        connected["DNS traffic"] = capture(interfaces, labels)
    else:
        connected["DNS traffic"] = "not tested"
    input("Deactivate the WireGuard tunnel, wait for Wi-Fi to recover, then press Enter. ")
    after = snapshot(labels, endpoint)
    after["DNS and routes match baseline"] = "yes" if all(
        before[key] == after[key] and "unknown" not in before[key]
        for key in ("DNS", "Gateway interface", "Default IPv4", "Default IPv6")
    ) else "changed or unknown"
    after["Website opens"] = {"y": "yes", "n": "no"}.get(input("Does a website open? [y/n] ").lower(), "unknown")
    print("\n--- Pilot summary ---")
    print("macOS", version if re.fullmatch(r"[0-9.]{1,16}", version) else "unknown")
    print("WireGuard", build if re.fullmatch(r"[0-9.]{1,16}", build) else "unknown")
    for phase, data in (("Before", before), ("Connected", connected), ("After", after)):
        print(f"\n{phase}")
        for key, value in data.items():
            print(f"{key}: {value}")
    print("--- End summary ---")


if __name__ == "__main__":
    main()
