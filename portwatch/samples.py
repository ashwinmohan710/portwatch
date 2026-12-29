"""Download a few of Wireshark's own test captures into data/."""

import hashlib
import urllib.request
from pathlib import Path

BASE = "https://gitlab.com/wireshark/wireshark/-/raw/master/test/captures/"
SAMPLES = {
    "redis_cluster.pcap": "Wireshark sample: Redis cluster",
    "ssh-mlkem-hybrid.pcap": "Wireshark sample: SSH login",
    "smtp_two_messages.pcap.gz": "Wireshark sample: sending mail",
}
DATA = Path(__file__).resolve().parent.parent / "data"


def main():
    DATA.mkdir(exist_ok=True)
    for name in SAMPLES:
        with urllib.request.urlopen(BASE + name, timeout=60) as response:
            body = response.read(5_000_000)
        (DATA / name).write_bytes(body)
        print(name, len(body), hashlib.sha256(body).hexdigest()[:16])


if __name__ == "__main__":
    main()
