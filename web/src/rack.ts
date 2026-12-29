export type Change = "same" | "opened" | "closed" | "changed";
export type Port = {
  proto: "tcp" | "udp";
  port: number;
  service: string;
  banner: string;
  packets: number;
  change?: Change;
  was?: string;
};
export type Host = { ip: string; name: string; state?: "new" | "gone" | "kept"; ports: Port[] };
export type Snapshot = { id: string; name: string; source: string; packets: number };
export type Packet = { t: number; direction: "in" | "out"; peer: string; flags: string; size: number; text: string };

export function tally(hosts: Host[]) {
  const ports = hosts.flatMap((h) => h.ports);
  const count = (change: Change) => ports.filter((p) => p.change === change).length;
  return {
    hosts: hosts.filter((h) => h.state !== "gone").length,
    open: ports.filter((p) => p.change !== "closed").length,
    opened: count("opened"),
    closed: count("closed"),
    changed: count("changed"),
  };
}

const FLAGS: Record<string, string> = {
  S: "asks to connect",
  SA: "accepts",
  A: "acknowledges",
  PA: "sends data",
  FA: "says goodbye",
  R: "hangs up",
  RA: "hangs up",
};

export function describe(p: Packet): string {
  if (p.size) return `${p.size} bytes`;
  return FLAGS[p.flags] ?? (p.flags || "datagram");
}
