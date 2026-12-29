"""SYN scan a lab network with Scapy, read each banner, and record the traffic.

Needs raw sockets (root). Only private and loopback addresses are accepted.
"""

import argparse
import ipaddress
import json
import random
import socket
import time
from pathlib import Path

from scapy.all import ARP, IP, TCP, AsyncSniffer, Ether, L3RawSocket, conf, sr, srp, wrpcap

from .capture import SERVICES, printable

PROBES = {
    80: b"HEAD / HTTP/1.0\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    6379: b"PING\r\n",
    11211: b"version\r\n",
    # MQTT CONNECT, client id "portwatch"
    1883: b"\x10\x15\x00\x04MQTT\x04\x02\x00\x3c\x00\x09portwatch",
    # PostgreSQL SSLRequest
    5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
}


def targets(spec: str) -> list[str]:
    """'10.0.0.5' or '10.0.0.10-20', private addresses only."""
    start, _, last = spec.partition("-")
    first = ipaddress.ip_address(start)
    count = int(last) - int(start.rsplit(".", 1)[1]) + 1 if last else 1
    hosts = [first + i for i in range(count)]
    if not hosts or len(hosts) > 256 or not all(h.is_private for h in hosts):
        raise ValueError("PortWatch only scans up to 256 private or loopback addresses")
    return [str(h) for h in hosts]


def neighbours(hosts: list[str], iface: str) -> dict[str, str]:
    """ARP for the targets on the local segment: address to MAC for those that are up."""
    ask = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=hosts)
    answered, _ = srp(ask, iface=iface, timeout=2, retry=1, verbose=False)
    return {reply[ARP].psrc: reply[ARP].hwsrc for _, reply in answered}


def syn_scan(host: str, ports: list[int], mac: str | None, iface: str, timeout: float = 1.0) -> list[int]:
    probe = IP(dst=host) / TCP(sport=random.randint(30000, 60000), dport=ports, flags="S")
    if mac:
        answered, _ = srp(Ether(dst=mac) / probe, iface=iface, timeout=timeout, verbose=False)
    else:
        answered, _ = sr(probe, timeout=timeout, verbose=False)
    return sorted(
        {reply[TCP].sport for _, reply in answered if TCP in reply and reply[TCP].flags & 0x12 == 0x12}
    )


def banner(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=2) as sock:
            if port in PROBES:
                sock.sendall(PROBES[port])
            return printable(sock.recv(300), 300)
    except OSError:
        return ""


def scan(hosts: list[str], ports: list[int], names: dict, iface: str) -> tuple[list[dict], list]:
    loopback = all(ipaddress.ip_address(h).is_loopback for h in hosts)
    if loopback:
        conf.L3socket = L3RawSocket
    wanted = set(hosts)
    sniffer = AsyncSniffer(
        iface=iface,
        store=True,
        lfilter=lambda p: TCP in p and IP in p and (p[IP].src in wanted or p[IP].dst in wanted),
    )
    sniffer.start()
    time.sleep(0.5)
    found = []
    # On a local network only the machines that answer ARP are probed. Routed targets are all probed.
    macs = {} if loopback else neighbours(hosts, iface)
    for host in [h for h in hosts if h in macs] if macs else hosts:
        opened = syn_scan(host, ports, macs.get(host), iface)
        if opened:
            found.append(
                {
                    "ip": host,
                    "name": names.get(host, host),
                    "open": [{"port": p, "banner": banner(host, p)} for p in opened],
                }
            )
    time.sleep(0.5)
    return found, sniffer.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("targets", help="address or range, for example 172.30.0.10-20")
    parser.add_argument("--name", required=True, help="label for this snapshot")
    parser.add_argument("--out", required=True, type=Path, help="path without extension")
    parser.add_argument("--iface", default=None, help="interface to record from")
    parser.add_argument("--names", type=Path, help="JSON file of address to host name")
    parser.add_argument("--order", type=int, default=0, help="position in the snapshot list")
    args = parser.parse_args()
    names = json.loads(args.names.read_text()) if args.names else {}
    hosts, packets = scan(targets(args.targets), sorted(SERVICES), names, args.iface or conf.iface)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(args.out.with_suffix(".pcap")), packets)
    args.out.with_suffix(".json").write_text(
        json.dumps({"name": args.name, "order": args.order, "hosts": hosts}, indent=1)
    )
    open_count = sum(len(h["open"]) for h in hosts)
    print(f"{args.name}: {len(hosts)} hosts, {open_count} open ports, {len(packets)} packets")


if __name__ == "__main__":
    main()
