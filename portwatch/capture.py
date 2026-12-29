"""Turn a packet capture into hosts, open ports and the conversation on each port."""

from collections import defaultdict

from scapy.all import IP, TCP, UDP, IPv6, PcapReader

SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 80: "http", 110: "pop3",
    143: "imap", 443: "https", 445: "smb", 587: "submission", 993: "imaps", 1883: "mqtt",
    3000: "web app", 3306: "mysql", 5000: "registry", 5060: "sip", 5432: "postgres", 6379: "redis",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 9000: "app", 9200: "elasticsearch",
    11211: "memcached", 16379: "redis bus",
}  # fmt: skip
PACKET_LIMIT = 200_000
ROWS_PER_PORT = 120


def service(port: int) -> str:
    return SERVICES.get(port, "unknown")


def printable(data: bytes, limit: int = 160) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])


def read(source) -> list[dict]:
    """The IP packets of a capture file (path or file object) that carry TCP or UDP."""
    rows, first = [], None
    with PcapReader(source) as packets:
        for number, packet in enumerate(packets):
            if number >= PACKET_LIMIT:
                break
            ip = packet.getlayer(IP) or packet.getlayer(IPv6)
            layer = packet.getlayer(TCP) or packet.getlayer(UDP)
            if ip is None or layer is None:
                continue
            tcp = isinstance(layer, TCP)
            first = float(packet.time) if first is None else first
            payload = bytes(layer.payload)
            if tcp and IP in packet:
                # Ethernet pads short frames; trust the IP length, not the trailing bytes.
                payload = payload[: max(packet[IP].len - packet[IP].ihl * 4 - layer.dataofs * 4, 0)]
            rows.append(
                {
                    "t": round(float(packet.time) - first, 4),
                    "proto": "tcp" if tcp else "udp",
                    "src": ip.src,
                    "sport": int(layer.sport),
                    "dst": ip.dst,
                    "dport": int(layer.dport),
                    "flags": str(layer.flags) if tcp else "",
                    "size": len(payload),
                    "text": printable(payload),
                }
            )
    return rows


def open_ports(rows: list[dict]) -> set[tuple[str, str, int]]:
    """Ports seen answering: a SYN-ACK, or a reply from a well known port."""
    found = set()
    for r in rows:
        if r["proto"] == "tcp" and "S" in r["flags"] and "A" in r["flags"]:
            found.add((r["src"], "tcp", r["sport"]))
        elif r["size"] and r["sport"] in SERVICES and r["dport"] not in SERVICES and r["dport"] >= 1024:
            found.add((r["src"], r["proto"], r["sport"]))
    return found


def conversations(rows: list[dict], ports: set[tuple[str, str, int]]) -> dict:
    """Packets to and from each listed port, from the server's point of view."""
    talk = defaultdict(list)
    for r in rows:
        for direction, host, port, peer, peer_port in (
            ("in", r["dst"], r["dport"], r["src"], r["sport"]),
            ("out", r["src"], r["sport"], r["dst"], r["dport"]),
        ):
            key = (host, r["proto"], port)
            if key in ports:
                talk[key].append(
                    {
                        "t": r["t"],
                        "direction": direction,
                        "peer": f"{peer}:{peer_port}",
                        "flags": r["flags"],
                        "size": r["size"],
                        "text": r["text"],
                    }
                )
    return talk
