"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { parsePreference, resolveChain, HopChain } = require("../src/chain");
const { sampleExits } = require("../src/catalog");

const EXITS = [
  { id: "mock-vn-hcm", name: "Vietnam - Ho Chi Minh", region: "vn", latency_ms: 28, load: 0.22, protocol: "socks5", host: "127.0.0.1", port: 17890 },
  { id: "mock-vn-hn", name: "Vietnam - Hanoi", region: "vn", latency_ms: 32, load: 0.3, protocol: "socks5", host: "127.0.0.1", port: 17890 },
  { id: "mock-sg-1", name: "Singapore", region: "sg", latency_ms: 45, load: 0.18, protocol: "http-connect", host: "127.0.0.1", port: 17891 },
  { id: "direct-local", name: "Direct", region: "local", latency_ms: 1, load: 0, protocol: "direct" }
];

/** A clock the tests move by hand - no sleeping for cooldowns. */
function clock(start = 1_000_000) {
  let t = start;
  const now = () => t;
  now.advance = (ms) => {
    t += ms;
  };
  return now;
}

describe("preference parsing", () => {
  it("accepts a list, a comma string and a bare token alike", () => {
    assert.deepEqual(parsePreference(["sg", "vn"]), ["sg", "vn"]);
    assert.deepEqual(parsePreference("sg, vn"), ["sg", "vn"]);
    assert.deepEqual(parsePreference("sg"), ["sg"]);
    assert.deepEqual(parsePreference(""), []);
    assert.deepEqual(parsePreference(null), []);
  });

  it("drops blanks and repeats so a hop cannot be listed twice", () => {
    assert.deepEqual(parsePreference("sg,,  ,SG , vn"), ["sg", "vn"]);
  });
});

describe("chain resolution", () => {
  it("orders hops by the preference list, ids and regions alike", () => {
    const { hops } = resolveChain(EXITS, "mock-sg-1, vn");
    assert.deepEqual(hops.slice(0, 3).map((h) => h.id), ["mock-sg-1", "mock-vn-hcm", "mock-vn-hn"]);
  });

  it("fills the tail with the rest of the catalog so a chain of one cannot happen", () => {
    const { hops } = resolveChain(EXITS, "mock-sg-1");
    assert.equal(hops.length, 4);
    assert.deepEqual(hops.map((h) => h.source), ["preference", "auto", "auto", "fallback"]);
  });

  it("keeps direct last even though it reports the lowest latency", () => {
    const { hops } = resolveChain(EXITS, "auto");
    assert.equal(hops[hops.length - 1].id, "direct-local");
    assert.ok(hops[hops.length - 1].last_resort);
  });

  it("honours direct when it is asked for by name", () => {
    const { hops } = resolveChain(EXITS, "direct-local, sg");
    assert.equal(hops[0].id, "direct-local");
  });

  it("drops the direct tail when the config forbids it", () => {
    const { hops } = resolveChain(EXITS, "vn", { allowDirect: false });
    assert.ok(!hops.some((h) => h.id === "direct-local"));
  });

  it("reports a preference token nothing matched instead of shrinking the chain", () => {
    const { hops, unresolved } = resolveChain(EXITS, "mock-sg-1, nope-typo");
    assert.deepEqual(unresolved, ["nope-typo"]);
    assert.equal(hops[0].id, "mock-sg-1");
  });

  it("resolves against the shipped sample catalog", () => {
    const { hops } = resolveChain(sampleExits(), "sg,vn");
    assert.equal(hops[0].id, "mock-sg-1");
    assert.ok(hops.length >= 5);
  });

  it("survives an empty or junk catalog", () => {
    assert.deepEqual(resolveChain([], "vn").hops, []);
    assert.deepEqual(resolveChain(null, "vn").hops, []);
    assert.deepEqual(resolveChain([{ name: "no id" }], "vn").hops, []);
  });
});

describe("failover", () => {
  /** connect() stub: succeeds for every exit id except those in `down`. */
  function dialer(down = new Set(), served = []) {
    return async (exit) => {
      if (down.has(exit.id)) {
        throw new Error(`upstream connect timeout (${exit.id})`);
      }
      served.push(exit.id);
      return { socket: exit.id };
    };
  }

  it("moves traffic to the next hop when the active share node dies", async () => {
    const now = clock();
    const chain = HopChain.from(EXITS, "mock-vn-hcm, mock-sg-1", { now });
    const served = [];

    assert.equal(chain.activeExit().id, "mock-vn-hcm");
    await chain.dial("example.com", 443, { connect: dialer(new Set(), served) });
    assert.deepEqual(served, ["mock-vn-hcm"]);

    // The share node goes away mid-session.
    const down = new Set(["mock-vn-hcm"]);
    const socket = await chain.dial("example.com", 443, { connect: dialer(down, served) });
    assert.equal(socket.socket, "mock-sg-1", "traffic must move to the next hop in the preference list");
    assert.equal(chain.activeExit().id, "mock-sg-1");
    assert.equal(chain.snapshot().active_hop.id, "mock-sg-1");
  });

  it("stops retrying a dead hop while it is cooling down", async () => {
    const now = clock();
    const chain = HopChain.from(EXITS, "mock-vn-hcm, mock-vn-hn", { now, cooldownMs: 15_000 });
    const down = new Set(["mock-vn-hcm"]);
    const served = [];

    await chain.dial("example.com", 443, { connect: dialer(down, served) });
    await chain.dial("example.com", 443, { connect: dialer(down, served) });

    // Second dial went straight to the healthy hop - the dead one was not
    // dialed again, which is the difference between a cooldown and a retry.
    assert.deepEqual(served, ["mock-vn-hn", "mock-vn-hn"]);
    const dead = chain.snapshot().hops.find((h) => h.id === "mock-vn-hcm");
    assert.equal(dead.state, "cooldown");
    assert.ok(dead.cooldown_ms_left > 0);
    assert.match(dead.last_error, /upstream connect timeout/);
  });

  it("returns to the preferred hop once its cooldown expires", async () => {
    const now = clock();
    const chain = HopChain.from(EXITS, "mock-vn-hcm, mock-vn-hn", { now, cooldownMs: 15_000 });
    await chain.dial("example.com", 443, { connect: dialer(new Set(["mock-vn-hcm"])) });
    assert.equal(chain.activeExit().id, "mock-vn-hn");

    now.advance(15_001);
    const served = [];
    await chain.dial("example.com", 443, { connect: dialer(new Set(), served) });
    assert.deepEqual(served, ["mock-vn-hcm"]);
    assert.equal(chain.activeExit().id, "mock-vn-hcm");
  });

  it("backs a repeatedly failing hop off further each time, up to the ceiling", async () => {
    const now = clock();
    const chain = HopChain.from(EXITS, "mock-vn-hcm, mock-vn-hn", {
      now,
      cooldownMs: 1000,
      maxCooldownMs: 4000
    });
    const down = new Set(["mock-vn-hcm"]);
    const cooldownAfterFailure = async () => {
      await chain.dial("example.com", 443, { connect: dialer(down) });
      return chain.snapshot().hops.find((h) => h.id === "mock-vn-hcm").cooldown_ms_left;
    };

    assert.equal(await cooldownAfterFailure(), 1000);
    now.advance(1001);
    assert.equal(await cooldownAfterFailure(), 2000);
    now.advance(2001);
    assert.equal(await cooldownAfterFailure(), 4000);
    now.advance(4001);
    assert.equal(await cooldownAfterFailure(), 4000, "cooldown must not grow past maxCooldownMs");
  });

  it("falls through to direct only after every share exit has failed", async () => {
    const now = clock();
    const chain = HopChain.from(EXITS, "vn, sg", { now });
    const served = [];
    const down = new Set(["mock-vn-hcm", "mock-vn-hn", "mock-sg-1"]);

    const socket = await chain.dial("example.com", 443, { connect: dialer(down, served) });
    assert.equal(socket.socket, "direct-local");
    assert.deepEqual(served, ["direct-local"]);
    assert.equal(chain.snapshot().active_hop.id, "direct-local");
  });

  it("reports every hop it tried when the whole chain is down", async () => {
    const now = clock();
    const chain = HopChain.from(EXITS, "vn", { now });
    const down = new Set(EXITS.map((e) => e.id));
    await assert.rejects(
      () => chain.dial("example.com", 443, { connect: dialer(down) }),
      /all exits in chain failed .*mock-vn-hcm.*direct-local/
    );
  });

  it("dials each hop at most once per request so a dead chain fails fast", async () => {
    const now = clock();
    const chain = HopChain.from(EXITS, "vn", { now });
    const attempts = [];
    await assert.rejects(() =>
      chain.dial("example.com", 443, {
        connect: async (exit) => {
          attempts.push(exit.id);
          throw new Error("down");
        }
      })
    );
    assert.equal(attempts.length, new Set(attempts).size, `hop dialed twice: ${attempts.join(", ")}`);
    assert.equal(attempts.length, 4);
  });

  it("leaves the dial timeout alone unless one was configured", async () => {
    const seen = [];
    const record = async (exit, host, port, opts) => {
      seen.push(opts);
      return { socket: exit.id };
    };

    for (const dialTimeoutMs of [null, undefined, "", 0, "abc"]) {
      const chain = HopChain.from(EXITS, "vn", { now: clock(), dialTimeoutMs });
      await chain.dial("example.com", 443, { connect: record });
    }
    assert.deepEqual(
      seen.map((o) => o.timeoutMs),
      [undefined, undefined, undefined, undefined, undefined],
      "an unset timeout must not become a 0ms one that rejects every dial"
    );

    const configured = HopChain.from(EXITS, "vn", { now: clock(), dialTimeoutMs: 2500 });
    await configured.dial("example.com", 443, { connect: record });
    assert.equal(seen.at(-1).timeoutMs, 2500);
  });

  it("refuses to pretend a chain exists when the catalog is empty", async () => {
    const chain = HopChain.from([], "vn");
    assert.equal(chain.length, 0);
    assert.equal(chain.activeExit(), null);
    await assert.rejects(() => chain.dial("example.com", 443, { connect: dialer() }), /no exits available/);
  });
});

describe("status snapshot", () => {
  it("names the active hop and the state of every standby", async () => {
    const now = clock();
    const chain = HopChain.from(EXITS, "mock-vn-hcm, mock-sg-1", { now });
    await chain.dial("example.com", 443, {
      connect: async (exit) => {
        if (exit.id === "mock-vn-hcm") {
          throw new Error("share node gone");
        }
        return { socket: exit.id };
      }
    });

    const snap = chain.snapshot();
    assert.equal(snap.active_hop.id, "mock-sg-1");
    assert.equal(snap.active_hop.state, "active");
    assert.equal(snap.length, 4);
    assert.deepEqual(
      snap.hops.map((h) => [h.id, h.state]),
      [
        ["mock-vn-hcm", "cooldown"],
        ["mock-sg-1", "active"],
        ["mock-vn-hn", "standby"],
        ["direct-local", "standby"]
      ]
    );
    assert.deepEqual(snap.switches.at(-1).to, "mock-sg-1");
  });

  it("carries unresolved preference tokens through to status", () => {
    const chain = HopChain.from(EXITS, "sg, typo-here");
    assert.deepEqual(chain.snapshot().unresolved, ["typo-here"]);
  });
});
