"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");

const { buildFirewallPlan, executePlan, formatPlan, selectTargets, resolveHost } = require("../src/firewall");

const EXIT = { id: "mock-vn-hcm", label: "Vietnam", host: "share.example.test", port: 17890 };
const lookup = async (host) => {
  if (host === "share.example.test") {
    return [{ address: "203.0.113.7" }];
  }
  if (host === "dual.example.test") {
    return [{ address: "203.0.113.8" }, { address: "2001:db8::1" }];
  }
  throw new Error("ENOTFOUND");
};

async function plan(overrides = {}) {
  return buildFirewallPlan({ platform: "linux", targets: [EXIT], lookup, ...overrides });
}

describe("firewall plan", () => {
  it("resolves a hostname to literal addresses (rules cannot take names)", async () => {
    assert.deepEqual(await resolveHost("127.0.0.1"), ["127.0.0.1"]);
    assert.deepEqual(await resolveHost("::1"), ["::1"]);
    assert.deepEqual(await resolveHost("share.example.test", lookup), ["203.0.113.7"]);
    assert.deepEqual(await resolveHost("nope.example.test", lookup), []);
    assert.deepEqual(await resolveHost(""), []);
  });

  it("never executes anything - it only returns commands", async () => {
    const p = await plan();
    assert.ok(p.apply.length > 0);
    assert.ok(p.revert.length > 0);
    assert.equal(p.requires_admin, true);
    assert.equal(p.complete, true);
  });

  it("linux: default drop, loopback allowed, exit allowed by address and port", async () => {
    const p = await plan();
    const cmds = p.apply.map((s) => s.command);
    assert.ok(cmds.some((c) => /policy drop/.test(c)), "outbound must default to drop");
    assert.ok(cmds.some((c) => /oifname "lo" accept/.test(c)), "loopback must survive");
    assert.ok(cmds.some((c) => /ip daddr 203\.0\.113\.7 tcp dport 17890 accept/.test(c)));
    assert.deepEqual(
      p.revert.map((s) => s.command),
      ["nft delete table inet trucvpn_killswitch"]
    );
  });

  it("linux: an IPv6 address gets an ip6 rule, not an ip rule", async () => {
    const p = await plan({ targets: [{ id: "dual", host: "dual.example.test", port: 443 }] });
    const cmds = p.apply.map((s) => s.command);
    assert.ok(cmds.some((c) => c.includes("ip daddr 203.0.113.8")));
    assert.ok(cmds.some((c) => c.includes("ip6 daddr 2001:db8::1")));
  });

  it("windows: one shared rule name so --revert works from a fresh shell", async () => {
    const p = await plan({ platform: "win32" });
    const cmds = p.apply.map((s) => s.command);
    assert.ok(cmds[0].includes("blockinbound,blockoutbound"));
    assert.ok(cmds.every((c) => !c.includes("name=all")), "must never touch every firewall rule");
    const named = cmds.filter((c) => c.includes("add rule"));
    assert.ok(named.length >= 2);
    assert.ok(named.every((c) => c.includes('name="TrucVPN-KillSwitch"')));
    const revert = p.revert.map((s) => s.command);
    assert.ok(revert[0].includes('delete rule name="TrucVPN-KillSwitch"'));
    assert.ok(revert.some((c) => c.includes("blockinbound,allowoutbound")), "policy must be restored");
  });

  it("darwin: rules go into a private pf anchor, not into pf.conf", async () => {
    const p = await plan({ platform: "darwin" });
    assert.equal(p.files.length, 1);
    assert.equal(p.files[0].path, "/etc/pf.anchors/trucvpn-killswitch");
    assert.match(p.files[0].content, /block drop out all/);
    assert.match(p.files[0].content, /pass out on lo0 all/);
    assert.match(p.files[0].content, /pass out proto tcp from any to 203\.0\.113\.7 port 17890/);
    assert.ok(p.revert.some((s) => s.command.includes("-F rules")));
  });

  it("opt-in holes are absent unless asked for, and are labelled as leaks", async () => {
    const strict = await plan();
    assert.ok(!strict.apply.some((s) => /dport 53/.test(s.command)));
    const loose = await plan({ allowDns: true, allowLan: true });
    const dns = loose.apply.find((s) => /dport 53/.test(s.command));
    assert.ok(dns);
    assert.match(dns.description, /leak/i);
    assert.ok(loose.apply.some((s) => /10\.0\.0\.0\/8/.test(s.command)));
  });

  it("an exit that will not resolve makes the plan incomplete instead of blocking everything", async () => {
    const p = await plan({ targets: [{ id: "gone", host: "nope.example.test", port: 1080 }] });
    assert.equal(p.complete, false);
    assert.ok(p.warnings.some((w) => /could not resolve/.test(w)));
    // ...but you can still unblock a machine whose session is long gone
    assert.ok(p.revert.length > 0);
    assert.equal(p.apply.length, 0);
  });

  it("an unknown platform is reported, not guessed at", async () => {
    const p = await plan({ platform: "sunos" });
    assert.equal(p.complete, false);
    assert.ok(p.warnings.some((w) => /no rule template/.test(w)));
    assert.equal(p.apply.length, 0);
  });

  it("formatPlan prints the commands and the caveats", async () => {
    const text = formatPlan(await plan(), { mode: "apply" });
    assert.match(text, /kill switch firewall plan \(linux\)/);
    assert.match(text, /203\.0\.113\.7/);
    assert.match(text, /revert/);
    const revertText = formatPlan(await plan(), { mode: "revert" });
    assert.match(revertText, /nft delete table/);
    assert.ok(!revertText.includes("policy drop"));
  });
});

describe("executing a plan", () => {
  const fakeRunner = (log) => async (command) => {
    log.push(command);
    return { stdout: "" };
  };

  it("does nothing without explicit confirmation", async () => {
    const log = [];
    const result = await executePlan(await plan(), { confirm: false, runner: fakeRunner(log) });
    assert.equal(result.ok, false);
    assert.equal(log.length, 0);
    assert.match(result.error, /confirmation/);
  });

  it("refuses to apply an incomplete plan (that would block the exit too)", async () => {
    const bad = await plan({ targets: [{ id: "gone", host: "nope.example.test", port: 1080 }] });
    const log = [];
    const result = await executePlan(bad, { confirm: true, runner: fakeRunner(log) });
    assert.equal(result.ok, false);
    assert.equal(log.length, 0, "not a single command may run");
    assert.match(result.error, /incomplete/);
  });

  it("revert still runs on an incomplete plan - you must be able to unblock", async () => {
    const bad = await plan({ targets: [{ id: "gone", host: "nope.example.test", port: 1080 }] });
    const log = [];
    const result = await executePlan(bad, { mode: "revert", confirm: true, runner: fakeRunner(log) });
    assert.equal(result.ok, true);
    assert.deepEqual(log, ["nft delete table inet trucvpn_killswitch"]);
  });

  it("runs apply steps in order and writes plan files first", async () => {
    const log = [];
    const written = [];
    const result = await executePlan(await plan({ platform: "darwin" }), {
      confirm: true,
      runner: fakeRunner(log),
      writeFile: async (path, content) => written.push({ path, content })
    });
    assert.equal(result.ok, true);
    assert.equal(written.length, 1);
    assert.equal(written[0].path, "/etc/pf.anchors/trucvpn-killswitch");
    assert.ok(log[log.length - 1].startsWith("pfctl -E"));
  });

  it("stops at the first failing step and tells you how to get back", async () => {
    const log = [];
    const runner = async (command) => {
      log.push(command);
      if (/policy drop/.test(command)) {
        throw new Error("Operation not permitted");
      }
      return { stdout: "" };
    };
    const result = await executePlan(await plan(), { confirm: true, runner });
    assert.equal(result.ok, false);
    assert.equal(log.length, 2, "must not keep going after a failure");
    assert.match(result.hint, /--revert/);
    assert.equal(result.executed.at(-1).ok, false);
    assert.match(result.executed.at(-1).error, /not permitted/);
  });
});

describe("choosing what stays reachable", () => {
  const config = { shareDiscoveryUrl: "http://127.0.0.1:17890" };
  const exits = [
    { id: "a", name: "A", protocol: "socks5", host: "10.0.0.1", port: 1080 },
    { id: "b", name: "B", protocol: "http-connect", host: "10.0.0.2", port: 8080 },
    { id: "direct-local", protocol: "direct" }
  ];

  it("always keeps share discovery reachable, or the catalog can never refresh", () => {
    const targets = selectTargets({ config, exits });
    assert.equal(targets[0].id, "share-discovery");
    assert.equal(targets[0].port, 17890);
  });

  it("prefers the exit that is actually carrying traffic", () => {
    const targets = selectTargets({ config, exits, activeExit: exits[1] });
    assert.deepEqual(targets.map((t) => t.id), ["share-discovery", "b"]);
  });

  it("--all-exits widens the hole to the whole catalog", () => {
    const targets = selectTargets({ config, exits, activeExit: exits[1], allExits: true });
    assert.deepEqual(targets.map((t) => t.id), ["share-discovery", "a", "b"]);
  });

  it("skips exits with nothing to allow (direct has no host)", () => {
    const targets = selectTargets({ config, exits, activeExit: exits[2] });
    assert.ok(!targets.some((t) => t.id === "direct-local"));
    assert.deepEqual(targets.map((t) => t.id), ["share-discovery", "a", "b"]);
  });

  it("an unknown --exit is an error, not a silent full-catalog rule set", () => {
    assert.throws(() => selectTargets({ config, exits, exitId: "nope" }), /unknown exit/);
  });

  it("survives a share URL that is not a URL", () => {
    const targets = selectTargets({ config: { shareDiscoveryUrl: "not a url" }, exits });
    assert.deepEqual(targets.map((t) => t.id), ["a", "b"]);
  });
});
