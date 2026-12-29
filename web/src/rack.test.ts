import assert from "node:assert/strict";
import { test } from "node:test";
import { describe, tally, type Host } from "./rack.ts";

test("closed ports are not counted as open", () => {
  const hosts: Host[] = [
    {
      ip: "10.0.0.1",
      name: "a",
      ports: [
        { proto: "tcp", port: 22, service: "ssh", banner: "", packets: 0, change: "closed" },
        { proto: "tcp", port: 23, service: "telnet", banner: "", packets: 0, change: "opened" },
      ],
    },
  ];
  assert.deepEqual(tally(hosts), { hosts: 1, open: 1, opened: 1, closed: 1, changed: 0 });
});

test("empty packets are described by their flags", () => {
  assert.equal(describe({ t: 0, direction: "in", peer: "", flags: "S", size: 0, text: "" }), "asks to connect");
});
