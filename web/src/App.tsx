import { useEffect, useRef, useState } from "react";
import { describe, tally, type Host, type Packet, type Port, type Snapshot } from "./rack.ts";

async function get<T>(url: string): Promise<T> {
  const response = await fetch(url);
  if (!response.ok) throw new Error("The server could not load that.");
  return response.json();
}

type Picked = { host: Host; port: Port };

function Jack({ host, port, picked, onPick }: { host: Host; port: Port; picked: boolean; onPick: () => void }) {
  const change = port.change && port.change !== "same" ? port.change : "";
  const label = { opened: "NEW", closed: "GONE", changed: "CHANGED", "": "" }[change];
  // Busier ports blink faster.
  const rate = `${Math.max(0.25, 1.8 - Math.log10(port.packets + 1) * 0.7)}s`;
  return (
    <button
      className={`jack ${change} ${picked ? "picked" : ""}`}
      onClick={onPick}
      aria-pressed={picked}
      aria-label={`${host.name} port ${port.port} ${port.service} ${label.toLowerCase()}`}
    >
      <span className="lights">
        <i className="link" />
        <i className="activity" style={{ animationDuration: rate }} />
      </span>
      <span className="socket" />
      <b>{port.port}</b>
      <small>{port.service}</small>
      {label && <em>{label}</em>}
    </button>
  );
}

export function App() {
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [current, setCurrent] = useState("");
  const [since, setSince] = useState("");
  const [hosts, setHosts] = useState<Host[]>([]);
  const [picked, setPicked] = useState<Picked | null>(null);
  const [packets, setPackets] = useState<Packet[]>([]);
  const [message, setMessage] = useState("");
  const inspector = useRef<HTMLElement>(null);

  const open = (list: Snapshot[], id?: string) => {
    const lab = list.filter((s) => s.source === "lab scan");
    const chosen = id ?? lab.at(-1)?.id ?? list[0]?.id ?? "";
    setSnapshots(list);
    setCurrent(chosen);
    setSince(!id && lab.length > 1 ? lab[lab.length - 2].id : "");
  };

  useEffect(() => {
    get<Snapshot[]>("/api/snapshots").then(open, (e) => setMessage(e.message));
  }, []);

  useEffect(() => {
    if (!current) return;
    let live = true;
    setPicked(null);
    get<Host[]>(`/api/rack/${current}${since ? `?since=${since}` : ""}`).then(
      (result) => live && setHosts(result),
      (e) => live && setMessage(e.message),
    );
    return () => {
      live = false;
    };
  }, [current, since]);

  useEffect(() => {
    if (!picked) return;
    let live = true;
    setPackets([]);
    const { host, port } = picked;
    // A closed port only has traffic in the earlier snapshot.
    const snapshot = port.change === "closed" ? since : current;
    get<Packet[]>(`/api/traffic/${snapshot}/${encodeURIComponent(host.ip)}/${port.proto}/${port.port}`).then(
      (result) => live && setPackets(result),
      (e) => live && setMessage(e.message),
    );
    if (window.innerWidth <= 900) inspector.current?.scrollIntoView({ behavior: "smooth" });
    return () => {
      live = false;
    };
  }, [picked]);

  const upload = async (file?: File) => {
    if (!file) return;
    setMessage("Reading the capture...");
    const response = await fetch("/api/upload", { method: "POST", body: file });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) return setMessage(body.detail ?? "That file could not be read.");
    setMessage("");
    open(await get<Snapshot[]>("/api/snapshots"), body.id);
  };

  const counts = tally(hosts);

  return (
    <main>
      <header>
        <h1>PortWatch</h1>
        <p>What is listening on the network, what changed, and what was said.</p>
      </header>
      <nav aria-label="Snapshots">
        <label>
          Showing
          <select value={current} onChange={(e) => { setCurrent(e.target.value); setSince(""); }}>
            {snapshots.map((s) => (
              <option key={s.id} value={s.id}>{s.name}</option>
            ))}
          </select>
        </label>
        <label>
          Compared with
          <select value={since} onChange={(e) => setSince(e.target.value)}>
            <option value="">nothing</option>
            {snapshots.filter((s) => s.id !== current).map((s) => (
              <option key={s.id} value={s.id}>{s.name}</option>
            ))}
          </select>
        </label>
        <label className="upload">
          Open your own capture
          <input type="file" accept=".pcap,.pcapng,.cap,.gz" onChange={(e) => { upload(e.target.files?.[0]); e.target.value = ""; }} />
        </label>
      </nav>
      <p className="summary" role="status">
        {message || (
          <>
            {counts.hosts} hosts, {counts.open} open ports
            {since && (
              <>
                : <span className="opened">{counts.opened} new</span>, <span className="closed">{counts.closed} gone</span>,{" "}
                <span className="changed">{counts.changed} changed</span>
              </>
            )}
          </>
        )}
      </p>
      <div className="room">
        <section className="rack" aria-label="Server rack">
          {hosts.map((host) => (
            <article key={host.ip} className={`unit ${host.state ?? ""}`}>
              <div className="plate">
                <h2>{host.name}</h2>
                {host.name !== host.ip && <span>{host.ip}</span>}
                {host.state === "new" && <em>New machine</em>}
                {host.state === "gone" && <em>No longer answering</em>}
              </div>
              <div className="jacks">
                {host.ports.map((port) => (
                  <Jack
                    key={`${port.proto}${port.port}`}
                    host={host}
                    port={port}
                    picked={picked?.host.ip === host.ip && picked.port.port === port.port && picked.port.proto === port.proto}
                    onPick={() => setPicked({ host, port })}
                  />
                ))}
              </div>
            </article>
          ))}
          <div className="blank" />
          <div className="blank" />
        </section>
        <aside ref={inspector} aria-live="polite">
          {!picked ? (
            <p className="hint">Click a port to read its traffic.</p>
          ) : (
            <>
              <h3>
                {picked.host.name} <span>{picked.port.proto.toUpperCase()} {picked.port.port}</span>
              </h3>
              {picked.port.was !== undefined && (
                <>
                  <h4>Answered before</h4>
                  <pre className="old">{picked.port.was || "(nothing)"}</pre>
                </>
              )}
              <h4>{picked.port.change === "closed" ? "Used to answer" : "Answers"}</h4>
              <pre>{picked.port.banner || "(says nothing until spoken to)"}</pre>
              <h4>Traffic</h4>
              <ol>
                {packets.map((p, i) => (
                  <li key={i} className={p.direction}>
                    <time>{p.t.toFixed(3)}s</time>
                    <b>{p.direction === "in" ? "to server" : "from server"}</b>
                    <span>{describe(p)}</span>
                    {p.size > 0 && <code>{p.text}</code>}
                  </li>
                ))}
              </ol>
            </>
          )}
        </aside>
      </div>
    </main>
  );
}
