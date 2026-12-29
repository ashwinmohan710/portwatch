"""SQLite storage for snapshots of a network, and the comparison between two of them."""

import re
import sqlite3
import threading

from .capture import ROWS_PER_PORT, conversations, open_ports, service

SCHEMA = """
create table if not exists snapshot (id text primary key, name text, source text, packets int);
create table if not exists host (snapshot text, ip text, name text, primary key (snapshot, ip));
create table if not exists port (snapshot text, ip text, proto text, port int, banner text,
    packets int, primary key (snapshot, ip, proto, port));
create table if not exists packet (snapshot text, ip text, proto text, port int, t real,
    direction text, peer text, flags text, size int, text text);
create index if not exists packet_port on packet (snapshot, ip, proto, port);
"""
HOSTS_PER_SNAPSHOT = 60
PORTS_PER_HOST = 48


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.lock = threading.RLock()

    def add(self, key: str, name: str, source: str, rows: list[dict], scanned: list[dict] | None = None):
        """Save a snapshot. `scanned` holds active scan results; without it ports come from the traffic."""
        names = {h["ip"]: h["name"] for h in scanned or []}
        banners = {(h["ip"], "tcp", p["port"]): p["banner"] for h in scanned or [] for p in h["open"]}
        ports = set(banners) if scanned is not None else open_ports(rows)
        kept, per_host = [], {}
        for ip, proto, port in sorted(ports, key=lambda k: (k[0], k[2], k[1])):
            if ip not in per_host and len(per_host) >= HOSTS_PER_SNAPSHOT:
                continue
            per_host[ip] = per_host.get(ip, 0) + 1
            if per_host[ip] <= PORTS_PER_HOST:
                kept.append((ip, proto, port))
        talk = conversations(rows, set(kept))
        with self.lock, self.db:
            self.remove(key)
            self.db.execute("insert into snapshot values (?,?,?,?)", (key, name, source, len(rows)))
            for ip in per_host:
                self.db.execute("insert into host values (?,?,?)", (key, ip, names.get(ip, ip)))
            for ip, proto, port in kept:
                said = talk.get((ip, proto, port), [])
                banner = banners.get((ip, proto, port))
                if banner is None:
                    banner = next((p["text"] for p in said if p["direction"] == "out" and p["size"]), "")
                self.db.execute(
                    "insert into port values (?,?,?,?,?,?)", (key, ip, proto, port, banner, len(said))
                )
                # Keep the packets that carry data first, so long captures still show what was said.
                chosen = sorted(said, key=lambda p: (not p["size"], p["t"]))[:ROWS_PER_PORT]
                self.db.executemany(
                    "insert into packet values (?,?,?,?,?,?,?,?,?,?)",
                    [
                        (
                            key,
                            ip,
                            proto,
                            port,
                            p["t"],
                            p["direction"],
                            p["peer"],
                            p["flags"],
                            p["size"],
                            p["text"],
                        )
                        for p in sorted(chosen, key=lambda p: p["t"])
                    ],
                )

    def remove(self, key: str):
        for table in ("host", "port", "packet"):
            self.db.execute(f"delete from {table} where snapshot = ?", (key,))
        self.db.execute("delete from snapshot where id = ?", (key,))

    def snapshots(self) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute("select * from snapshot order by rowid")]

    def rack(self, key: str) -> list[dict]:
        with self.lock:
            hosts = self.db.execute("select ip, name from host where snapshot = ?", (key,)).fetchall()
            out = []
            for h in sorted(hosts, key=address_order):
                ports = self.db.execute(
                    "select proto, port, banner, packets from port "
                    "where snapshot = ? and ip = ? order by port",
                    (key, h["ip"]),
                )
                out.append({**dict(h), "ports": [{**dict(p), "service": service(p["port"])} for p in ports]})
            return out

    def traffic(self, key: str, ip: str, proto: str, port: int) -> list[dict]:
        with self.lock:
            rows = self.db.execute(
                "select t, direction, peer, flags, size, text from packet "
                "where snapshot = ? and ip = ? and proto = ? and port = ? order by t, rowid",
                (key, ip, proto, port),
            )
            return [dict(r) for r in rows]


def address_order(host: dict) -> list[int]:
    return [int(n) if n.isdigit() else 0 for n in host["ip"].split(".")]


def steady(banner: str) -> str:
    """A banner with the parts that change on every connection taken out."""
    banner = re.sub(r"(Date|Last-Modified|ETag|Set-Cookie): .*?(\.\.|$)", "", banner)
    return re.sub(r"(uptime\w*|_time\w*|run_id|process_id|tcp_port)[:=]\S+", "", banner)


def compare(before: list[dict], after: list[dict]) -> list[dict]:
    """One rack holding both days, with each port marked same, opened, closed or changed."""
    old = {h["ip"]: h for h in before}
    new = {h["ip"]: h for h in after}
    merged = []
    for ip in [*new, *(ip for ip in old if ip not in new)]:
        was = {(p["proto"], p["port"]): p for p in old.get(ip, {}).get("ports", [])}
        now = {(p["proto"], p["port"]): p for p in new.get(ip, {}).get("ports", [])}
        ports = []
        for key in sorted(set(was) | set(now), key=lambda k: (k[1], k[0])):
            if key not in was:
                ports.append({**now[key], "change": "opened"})
            elif key not in now:
                ports.append({**was[key], "change": "closed"})
            elif steady(was[key]["banner"]) != steady(now[key]["banner"]):
                ports.append({**now[key], "change": "changed", "was": was[key]["banner"]})
            else:
                ports.append({**now[key], "change": "same"})
        host = new.get(ip) or old[ip]
        state = "new" if ip not in old else "gone" if ip not in new else "kept"
        merged.append({"ip": ip, "name": host["name"], "state": state, "ports": ports})
    return sorted(merged, key=address_order)
