# PortWatch

A network inventory you can read at a glance. It scans a lab network with Scapy, draws every machine as a unit in a server rack with a jack for each open port, and compares two days so new, closed and changed ports are circled. Click a port to read the traffic behind it.

![Rack comparing two days of the lab network](docs/compare.png)

## Run it

Python 3.10 or newer and Node 22.

```
pip install -r requirements.txt
python -m portwatch.samples          # optional: fetch three Wireshark test captures
cd web && npm ci && npm run build && cd ..
uvicorn portwatch.server:app
```

Open http://localhost:8000. You can also open your own pcap or pcapng file (up to 5 MB). Ports are then worked out from the traffic, with no scanning.

## The lab

`lab/monday.yml` and `lab/friday.yml` describe a small Docker network on 172.30.0.0/24. Between the two, a web server is upgraded, a file server moves port and an unexplained machine with telnet shows up. `lab/record.sh` brings up each day, scans it and saves the results to `recordings/`. CI runs it on a GitHub runner, so the two scans in the repository are real traffic from real containers.

To scan your own lab (needs root for raw sockets):

```
sudo python -m portwatch.scan 192.168.56.10-20 --name "My lab" --out recordings/mylab
```

The scanner refuses public addresses. Only scan machines you own or have permission to test.

## Limits

- It is a TCP SYN scan of a short list of common ports, one host at a time. It is not a replacement for Nmap.
- "Changed" means the first reply on a port differs, after timestamps are removed. It does not detect vulnerabilities.
- For uploaded captures, a port counts as open only if the capture shows it answering.
- Packet text shows printable characters only. Encrypted traffic stays unreadable.
- The Wireshark captures are downloaded from the Wireshark source repository and are not copied into this one.

## Tests

```
pip install -r requirements-dev.txt
pytest
cd web && npm test
```
