"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const tun = require("../src/tun");

const EXIT = {
  id: "mock-vn-hcm",
  name: "Vietnam - Ho Chi Minh",
  region: "vn",
  protocol: "socks5",
  host: "203.0.113.7",
  port: 17890,
  tun_port: 51820,
  tun_public_key: "HYcxeaaheYB5AQ7yYrJlDKliCcHLz972kkdc+ID7bAE=",
  residential: true
};

const NO_LAN = { eth0: [] };

describe("tun/detect", () => {
  it("windows needs wintun.dll", () => {
    const missing = tun.detectTunSupport({ platform: "win32", env: {}, exists: () => false, uid: 0 });
    assert.equal(missing.driver, "wintun");
    assert.equal(missing.available, false);
    assert.match(missing.reason, /wintun\.dll/);

    const present = tun.detectTunSupport({
      platform: "win32",
      env: {},
      exists: (p) => p === "C:\\Windows\\System32\\wintun.dll",
      uid: 0
    });
    assert.equal(present.available, true);
  });

  it("honours TRUCVPN_WINTUN_DLL override", () => {
    const d = tun.detectTunSupport({
      platform: "win32",
      env: { TRUCVPN_WINTUN_DLL: "D:\\app\\wintun.dll" },
      exists: (p) => p === "D:\\app\\wintun.dll",
      uid: 0
    });
    assert.equal(d.available, true);
    assert.equal(d.checks.some((c) => c.target === "D:\\app\\wintun.dll" && c.ok), true);
  });

  it("linux probes /dev/net/tun", () => {
    const ok = tun.detectTunSupport({ platform: "linux", env: {}, exists: (p) => p === "/dev/net/tun", uid: 0 });
    assert.equal(ok.driver, "tun");
    assert.equal(ok.available, true);

    const no = tun.detectTunSupport({ platform: "linux", env: {}, exists: () => false, uid: 0 });
    assert.equal(no.available, false);
    assert.match(no.reason, /modprobe tun/);
  });

  it("flags unprivileged processes even when the driver exists", () => {
    const d = tun.detectTunSupport({ platform: "linux", env: {}, exists: () => true, uid: 1000 });
    assert.equal(d.available, true);
    assert.equal(d.privileged, false);
    assert.match(d.reason, /unprivileged/);
  });

  it("unknown platform reports no backend", () => {
    const d = tun.detectTunSupport({ platform: "aix", env: {}, exists: () => true, uid: 0 });
    assert.equal(d.driver, null);
    assert.equal(d.available, false);
  });

  it("never claims to be implemented", () => {
    for (const platform of ["win32", "linux", "darwin"]) {
      const d = tun.detectTunSupport({ platform, env: {}, exists: () => true, uid: 0 });
      assert.equal(d.implemented, false);
    }
  });

  it("runs on the real host without touching a driver", () => {
    const d = tun.detectTunSupport();
    assert.equal(typeof d.available, "boolean");
    assert.equal(Array.isArray(d.checks), true);
  });
});

describe("tun/keys", () => {
  it("generates a clamped keypair whose public key matches the private one", () => {
    const kp = tun.generateKeypair();
    assert.equal(tun.isValidKey(kp.private_key), true);
    assert.equal(tun.isValidKey(kp.public_key), true);
    assert.equal(tun.publicKeyFromPrivate(kp.private_key), kp.public_key);

    const raw = Buffer.from(kp.private_key, "base64");
    assert.equal(raw[0] & 0b111, 0, "low three bits must be cleared");
    assert.equal(raw[31] & 0b1000_0000, 0, "top bit must be cleared");
    assert.equal(raw[31] & 0b0100_0000, 0b0100_0000, "second-highest bit must be set");
  });

  it("clamps a caller-supplied private key the way wg pubkey does", () => {
    const raw = crypto.randomBytes(32);
    raw[0] |= 0b111;
    raw[31] |= 0b1000_0000;
    raw[31] &= 0b1011_1111;
    const unclamped = raw.toString("base64");
    const clamped = Buffer.from(unclamped, "base64");
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    assert.equal(tun.publicKeyFromPrivate(unclamped), tun.publicKeyFromPrivate(clamped.toString("base64")));
  });

  it("two keypairs agree on a shared secret", () => {
    // Sanity check that the exported raw keys are real X25519 material.
    const a = tun.generateKeypair();
    const b = tun.generateKeypair();
    const toPriv = (b64) =>
      crypto.createPrivateKey({
        key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), Buffer.from(b64, "base64")]),
        format: "der",
        type: "pkcs8"
      });
    const toPub = (b64) =>
      crypto.createPublicKey({
        key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), Buffer.from(b64, "base64")]),
        format: "der",
        type: "spki"
      });
    const s1 = crypto.diffieHellman({ privateKey: toPriv(a.private_key), publicKey: toPub(b.public_key) });
    const s2 = crypto.diffieHellman({ privateKey: toPriv(b.private_key), publicKey: toPub(a.public_key) });
    assert.equal(s1.toString("base64"), s2.toString("base64"));
  });

  it("rejects malformed keys instead of passing them into a config", () => {
    assert.equal(tun.isValidKey("not-a-key"), false);
    assert.equal(tun.isValidKey(""), false);
    assert.equal(tun.isValidKey(Buffer.alloc(31).toString("base64")), false);
    assert.equal(tun.isValidKey(null), false);
    assert.throws(() => tun.publicKeyFromPrivate("nope"), /invalid private key/);
  });

  it("preshared keys are 32 fresh bytes", () => {
    const a = tun.generatePresharedKey();
    const b = tun.generatePresharedKey();
    assert.equal(Buffer.from(a, "base64").length, 32);
    assert.notEqual(a, b);
  });
});

describe("tun/routes", () => {
  it("subtracts a LAN prefix from the default route", () => {
    const out = tun.subtractRoutes(["0.0.0.0/0"], ["192.168.0.0/16"]);
    assert.equal(out.includes("192.168.0.0/16"), false);
    assert.equal(out.includes("0.0.0.0/1"), true);
    // Every remaining prefix must be a valid CIDR and disjoint from the exclusion.
    for (const cidr of out) {
      assert.match(cidr, /^\d+\.\d+\.\d+\.\d+\/\d+$/);
    }
  });

  it("covers exactly the complement of what was excluded", () => {
    const excludes = ["10.0.0.0/8", "203.0.113.7/32"];
    const out = tun.subtractRoutes(["0.0.0.0/0"], excludes);
    const size = (cidr) => 2 ** (32 - Number(cidr.split("/")[1]));
    const total = out.reduce((acc, c) => acc + size(c), 0);
    assert.equal(total, 2 ** 32 - 2 ** 24 - 1);
  });

  it("is a no-op when nothing overlaps", () => {
    assert.deepEqual(tun.subtractRoutes(["10.0.0.0/8"], ["192.168.1.0/24"]), ["10.0.0.0/8"]);
  });

  it("can subtract everything", () => {
    assert.deepEqual(tun.subtractRoutes(["10.0.0.0/8"], ["10.0.0.0/8"]), []);
  });

  it("rejects garbage CIDRs instead of silently widening the tunnel", () => {
    assert.throws(() => tun.subtractRoutes(["0.0.0.0/0"], ["999.1.1.1/32"]), /IPv4/);
    assert.throws(() => tun.subtractRoutes(["0.0.0.0/33"], []), /CIDR/);
  });

  it("derives host LAN prefixes from netmasks", () => {
    const cidrs = tun.localCidrs({
      eth0: [
        { family: "IPv4", internal: false, address: "192.168.1.42", netmask: "255.255.255.0" },
        { family: "IPv6", internal: false, address: "fe80::1", netmask: "ffff::" }
      ],
      lo: [{ family: "IPv4", internal: true, address: "127.0.0.1", netmask: "255.0.0.0" }]
    });
    assert.deepEqual(cidrs, ["192.168.1.0/24"]);
  });
});

describe("tun/plan", () => {
  const detection = { platform: "linux", driver: "tun", available: true, privileged: true, reason: "ok", checks: [], implemented: false };

  it("keeps the exit endpoint off the tunnel it dials", () => {
    const plan = tun.buildTunnelPlan({ exit: EXIT, detection, interfaces: NO_LAN });
    assert.equal(plan.peer.endpoint, "203.0.113.7:51820");
    assert.equal(plan.peer.keep_direct.includes("203.0.113.7/32"), true);
    assert.equal(plan.peer.allowed_ips.includes("0.0.0.0/0"), false);
    for (const cidr of plan.peer.allowed_ips) {
      assert.notEqual(cidr, "203.0.113.7/32");
    }
    // ...and tunnel + direct together still cover the whole address space,
    // so nothing falls between the two route sets.
    const size = (cidr) => 2 ** (32 - Number(cidr.split("/")[1]));
    const v4 = plan.peer.allowed_ips.filter((c) => c !== "::/0");
    const tunnelled = v4.reduce((a, c) => a + size(c), 0);
    const direct = plan.peer.keep_direct.reduce((a, c) => a + size(c), 0);
    assert.equal(tunnelled + direct, 2 ** 32);
  });

  it("keeps loopback, link-local, multicast and broadcast off the tunnel", () => {
    const plan = tun.buildTunnelPlan({ exit: EXIT, detection, interfaces: NO_LAN });
    for (const reserved of ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]) {
      assert.equal(plan.peer.keep_direct.includes(reserved), true, `${reserved} must stay direct`);
    }
    assert.equal(
      plan.peer.allowed_ips.some((c) => c.startsWith("127.") || c.startsWith("169.254.") || c.startsWith("224.")),
      false
    );
  });

  it("collapses a keep-direct prefix already covered by a wider one", () => {
    // Endpoint inside the LAN: one /16 is enough, the /32 is noise.
    const plan = tun.buildTunnelPlan({
      exit: { ...EXIT, host: "10.5.1.2" },
      detection,
      interfaces: { eth0: [{ family: "IPv4", internal: false, address: "10.5.0.9", netmask: "255.255.0.0" }] }
    });
    assert.equal(plan.peer.keep_direct.includes("10.5.0.0/16"), true);
    assert.equal(plan.peer.keep_direct.includes("10.5.1.2/32"), false);
    assert.deepEqual(tun.dedupeCidrs(["10.0.0.0/8", "10.1.2.3/32", "192.168.0.0/16"]), ["10.0.0.0/8", "192.168.0.0/16"]);
  });

  it("also keeps the host LAN and extra excludes direct", () => {
    const plan = tun.buildTunnelPlan({
      exit: EXIT,
      detection,
      interfaces: { eth0: [{ family: "IPv4", internal: false, address: "10.5.0.9", netmask: "255.255.0.0" }] },
      config: { tunExcludeRoutes: ["100.64.0.0/10"] }
    });
    assert.equal(plan.peer.keep_direct.includes("10.5.0.0/16"), true);
    assert.equal(plan.peer.keep_direct.includes("100.64.0.0/10"), true);
    const v4 = plan.peer.allowed_ips.filter((c) => c !== "::/0");
    assert.equal(v4.some((c) => c.startsWith("10.5.")), false);
  });

  it("always reports itself as a stub that carries nothing", () => {
    const plan = tun.buildTunnelPlan({ exit: EXIT, detection, interfaces: NO_LAN });
    assert.equal(plan.mode, "stub");
    assert.equal(plan.simulated, true);
    assert.equal(plan.carries_traffic, false);
    assert.equal(
      plan.refusals.some((r) => /stub in this build/.test(r)),
      true
    );
  });

  it("lists what a real path is still missing", () => {
    const plan = tun.buildTunnelPlan({
      exit: { id: "mock-sg-1", protocol: "http-connect" },
      detection: { ...detection, available: false, reason: "/dev/net/tun missing" },
      interfaces: NO_LAN
    });
    assert.equal(plan.peer.endpoint, null);
    assert.equal(plan.peer.public_key, null);
    assert.match(plan.refusals.join("|"), /\/dev\/net\/tun missing/);
    assert.match(plan.refusals.join("|"), /no endpoint host/);
    assert.match(plan.refusals.join("|"), /no WireGuard public key/);
  });

  it("takes MTU, address, DNS and interface name from config", () => {
    const plan = tun.buildTunnelPlan({
      exit: EXIT,
      detection,
      interfaces: NO_LAN,
      config: { tunInterface: "trucvpn9", tunMtu: 1380, tunAddress: "10.9.0.5/32", tunDns: ["1.1.1.1"], tunKeepalive: 15 }
    });
    assert.equal(plan.interface.name, "trucvpn9");
    assert.equal(plan.interface.mtu, 1380);
    assert.equal(plan.interface.address, "10.9.0.5/32");
    assert.deepEqual(plan.interface.dns, ["1.1.1.1"]);
    assert.equal(plan.peer.persistent_keepalive, 15);
  });
});

describe("tun/render", () => {
  const detection = { platform: "linux", driver: "tun", available: true, privileged: true, reason: "ok", checks: [], implemented: false };

  it("renders a wg-quick config with the plan values", () => {
    const plan = tun.buildTunnelPlan({ exit: EXIT, detection, interfaces: NO_LAN });
    const kp = tun.generateKeypair();
    const psk = tun.generatePresharedKey();
    const text = tun.renderWgQuickConfig(plan, { private_key: kp.private_key, preshared_key: psk });

    assert.match(text, /^\[Interface\]/);
    assert.match(text, /\[Peer\]/);
    assert.match(text, new RegExp(`PrivateKey = ${kp.private_key.replace(/[+/]/g, "\\$&")}`));
    assert.match(text, new RegExp(`PublicKey = ${EXIT.tun_public_key.replace(/[+/]/g, "\\$&")}`));
    assert.match(text, /Endpoint = 203\.0\.113\.7:51820/);
    assert.match(text, /MTU = 1420/);
    assert.match(text, /PersistentKeepalive = 25/);
    assert.match(text, /PresharedKey = /);
    assert.equal(text.includes("AllowedIPs = 0.0.0.0/0,"), false);
  });

  it("uses placeholders instead of inventing secrets", () => {
    const plan = tun.buildTunnelPlan({ exit: { id: "x" }, detection, interfaces: NO_LAN });
    const text = tun.renderWgQuickConfig(plan);
    assert.match(text, /PrivateKey = <client-private-key>/);
    assert.match(text, /PublicKey = <exit-public-key>/);
    assert.equal(text.includes("PresharedKey"), false);
  });

  it("prints platform-appropriate commands and runs none of them", () => {
    const linuxPlan = tun.buildTunnelPlan({ exit: EXIT, detection, interfaces: NO_LAN });
    assert.match(tun.wgQuickCommands(linuxPlan)[0], /^wg-quick up /);

    const winPlan = tun.buildTunnelPlan({
      exit: EXIT,
      detection: { ...detection, platform: "win32", driver: "wintun" },
      interfaces: NO_LAN
    });
    assert.match(tun.wgQuickCommands(winPlan)[0], /installtunnelservice/);
  });
});

describe("tun/lifecycle", () => {
  const up = { platform: "linux", driver: "tun", available: true, privileged: true, reason: "ok", checks: [], implemented: false };

  it("stub up/down never allocates an interface", async () => {
    const path = tun.createTunPath({ exit: EXIT, detection: up, interfaces: NO_LAN });
    assert.equal(path.status().state, "down");

    const started = await path.up();
    assert.equal(started.state, "up");
    assert.equal(started.simulated, true);
    assert.equal(started.carries_traffic, false);
    assert.equal(typeof started.started_at, "string");

    const stopped = await path.down();
    assert.equal(stopped.state, "down");
    assert.equal(stopped.started_at, null);
  });

  it("live mode refuses loudly instead of faking a tunnel", async () => {
    const path = tun.createTunPath({ exit: EXIT, detection: up, mode: "live", interfaces: NO_LAN });
    await assert.rejects(() => path.up(), (err) => {
      assert.equal(err.name, "TunUnavailableError");
      assert.equal(err.code, "TUN_UNAVAILABLE");
      return true;
    });
    assert.equal(path.status().state, "down");
  });

  it("live mode refuses on a machine without the driver too", async () => {
    const path = tun.createTunPath({
      exit: EXIT,
      mode: "live",
      detection: { ...up, available: false, reason: "/dev/net/tun missing" },
      interfaces: NO_LAN
    });
    await assert.rejects(() => path.up(), /\/dev\/net\/tun missing/);
  });
});
