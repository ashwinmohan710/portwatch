import io

import pytest
from fastapi.testclient import TestClient
from scapy.all import IP, TCP, Ether, Raw, wrpcap

from portwatch.capture import open_ports, read
from portwatch.scan import targets
from portwatch.server import create_app
from portwatch.store import Store, compare, steady


def session(path, port=80, reply=b"HTTP/1.1 200 OK\r\nServer: demo/1.0\r\n"):
    client = Ether() / IP(src="10.0.0.2", dst="10.0.0.9") / TCP(sport=40000, dport=port, flags="S")
    server = Ether() / IP(src="10.0.0.9", dst="10.0.0.2") / TCP(sport=port, dport=40000, flags="SA")
    data = (
        Ether() / IP(src="10.0.0.9", dst="10.0.0.2") / TCP(sport=port, dport=40000, flags="PA") / Raw(reply)
    )
    wrpcap(str(path), [client, server, data])
    return path


def test_a_syn_ack_marks_the_port_open(tmp_path):
    rows = read(str(session(tmp_path / "a.pcap")))
    assert open_ports(rows) == {("10.0.0.9", "tcp", 80)}
    assert rows[2]["text"].startswith("HTTP/1.1 200 OK..Server")


def test_compare_marks_opened_closed_and_changed(tmp_path):
    store = Store()

    def scan(ports):
        return [{"ip": "10.0.0.9", "name": "web", "open": [{"port": p, "banner": b} for p, b in ports]}]

    store.add("a", "Monday", "lab scan", [], scan([(22, "SSH-2.0-a"), (80, "Server: x/1"), (6379, "+PONG")]))
    store.add("b", "Friday", "lab scan", [], scan([(23, ""), (80, "Server: x/2"), (6379, "+PONG")]))
    [host] = compare(store.rack("a"), store.rack("b"))
    assert {p["port"]: p["change"] for p in host["ports"]} == {
        22: "closed",
        23: "opened",
        80: "changed",
        6379: "same",
    }


def test_dates_in_banners_are_not_a_change():
    a = "Server: nginx..Date: Mon, 1 Jan 2026 10:00:00 GMT..Content-Type: text/html.."
    assert steady(a) == steady(a.replace("10:00:00", "11:30:00"))


def test_only_private_targets_are_accepted():
    assert targets("172.30.0.10-12") == ["172.30.0.10", "172.30.0.11", "172.30.0.12"]
    for bad in ("8.8.8.8", "10.0.0.0-999"):
        with pytest.raises(ValueError):
            targets(bad)


def test_upload_builds_a_rack(tmp_path):
    client = TestClient(create_app(Store()))
    body = session(tmp_path / "a.pcap", 6379, b"+PONG\r\n").read_bytes()
    key = client.post("/api/upload", content=body).json()["id"]
    [host] = client.get(f"/api/rack/{key}").json()
    assert host["ports"][0]["service"] == "redis"
    packets = client.get(f"/api/traffic/{key}/10.0.0.9/tcp/6379").json()
    assert [p["direction"] for p in packets] == ["in", "out", "out"]
    assert client.post("/api/upload", content=io.BytesIO(b"not a capture").read()).status_code == 422
