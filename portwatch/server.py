"""Web API over the snapshots, plus the built rack view."""

import io
import json
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles

from .capture import open_ports, read
from .samples import DATA, SAMPLES
from .store import Store, compare

ROOT = Path(__file__).resolve().parent.parent
UPLOAD_LIMIT = 5_000_000
UPLOADS_KEPT = 5


def load(store: Store):
    """Recorded lab scans first, then any downloaded sample captures."""
    scans = [(p, json.loads(p.read_text())) for p in (ROOT / "recordings").glob("*.json")]
    for path, scan in sorted(scans, key=lambda item: item[1]["order"]):
        store.add(path.stem, scan["name"], "lab scan", read(str(path.with_suffix(".pcap"))), scan["hosts"])
    for filename, title in SAMPLES.items():
        if (DATA / filename).exists():
            store.add(filename.split(".")[0], title, "capture", read(str(DATA / filename)))


def create_app(store: Store | None = None) -> FastAPI:
    app = FastAPI(title="PortWatch")
    if store is None:
        store = Store()
        load(store)
    uploads: list[str] = []

    def known(key: str) -> dict:
        for snapshot in store.snapshots():
            if snapshot["id"] == key:
                return snapshot
        raise HTTPException(404, "unknown snapshot")

    @app.get("/api/snapshots")
    def snapshots() -> list[dict]:
        return store.snapshots()

    @app.get("/api/rack/{key}")
    def rack(key: str, since: str | None = None) -> list[dict]:
        known(key)
        if since is None:
            return store.rack(key)
        known(since)
        return compare(store.rack(since), store.rack(key))

    @app.get("/api/traffic/{key}/{ip}/{proto}/{port}")
    def traffic(key: str, ip: str, proto: str, port: int) -> list[dict]:
        known(key)
        return store.traffic(key, ip, proto, port)

    @app.post("/api/upload")
    async def upload(request: Request) -> dict:
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > UPLOAD_LIMIT:
                raise HTTPException(413, "Captures up to 5 MB, please.")
        try:
            rows = read(io.BytesIO(bytes(body)))
        except Exception as error:  # Scapy raises many types for damaged files
            raise HTTPException(422, "That does not look like a pcap or pcapng file.") from error
        if not open_ports(rows):
            raise HTTPException(422, "No answering ports found in that capture.")
        number = int(uploads[-1].split("-")[1]) + 1 if uploads else 1
        key = f"upload-{number}"
        store.add(key, f"Your capture {number}", "capture", rows)
        uploads.append(key)
        while len(uploads) > UPLOADS_KEPT:
            with store.lock, store.db:
                store.remove(uploads.pop(0))
        return {"id": key}

    web = ROOT / "web" / "dist"
    if web.exists():
        app.mount("/", StaticFiles(directory=web, html=True), name="web")
    return app


app = create_app()
