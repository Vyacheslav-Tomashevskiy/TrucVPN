"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const net = require("node:net");

const { createKillSwitch, isDirectExit, PASSTHROUGH } = require("../src/killswitch");
const { createSocks5Server } = require("../src/proxy/socks5");
const { createHttpProxyServer } = require("../src/proxy/http");

const RESIDENTIAL = { id: "mock-vn-hcm", protocol: "socks5", host: "127.0.0.1", port: 17890 };
const DIRECT = { id: "direct-local", protocol: "direct" };
const FALLBACK = {
  id: "mock-vn-hcm+direct-fallback",
  protocol: "direct",
  source: "direct-fallback",
  parent_exit: "mock-vn-hcm"
};

/* ------------------------------------------------------------------ policy */

describe("kill switch policy", () => {
  it("is off by default and allows everything", () => {
    const ks = createKillSwitch();
    assert.equal(ks.enabled, false);
    assert.equal(ks.enforcing, false);
    assert.equal(ks.check(DIRECT).allowed, true);
    assert.equal(ks.check(null).allowed, true);
    assert.equal(ks.check(RESIDENTIAL).allowed, true);
  });

  it("armed: residential exits still pass", () => {
    const ks = createKillSwitch({ enabled: true });
    assert.equal(ks.check(RESIDENTIAL).allowed, true);
    assert.equal(ks.check({ protocol: "http-connect", host: "h", port: 1 }).allowed, true);
  });

  it("armed: a direct exit is refused", () => {
    const ks = createKillSwitch({ enabled: true });
    const v = ks.check(DIRECT);
    assert.equal(v.allowed, false);
    assert.equal(v.reason, "direct_exit");
    assert.match(v.message, /refusing to dial/);
  });

  it("armed: the silent direct fallback is refused and named as such", () => {
    const ks = createKillSwitch({ enabled: true });
    const v = ks.check(FALLBACK);
    assert.equal(v.allowed, false);
    assert.equal(v.reason, "direct_fallback");
  });

  it("armed: a missing exit is refused (no exit means no tunnel)", () => {
    const ks = createKillSwitch({ enabled: true });
    assert.equal(ks.check(null).reason, "no_exit");
    assert.equal(ks.check(undefined).reason, "no_exit");
  });

  it("--allow-direct is an explicit override, and status says so", () => {
    const ks = createKillSwitch({ enabled: true, allowDirect: true });
    assert.equal(ks.check(DIRECT).allowed, true);
    assert.equal(ks.enabled, true);
    assert.equal(ks.enforcing, false);
    assert.equal(ks.snapshot().allow_direct, true);
  });

  it("counts what it blocked (guard) but not what it only inspected (check)", () => {
    const ks = createKillSwitch({ enabled: true });
    ks.check(DIRECT);
    assert.equal(ks.snapshot().blocked_connections, 0);
    ks.guard(DIRECT);
    ks.guard(FALLBACK);
    ks.guard(RESIDENTIAL);
    const snap = ks.snapshot();
    assert.equal(snap.blocked_connections, 2);
    assert.equal(snap.last_block_reason, "direct_fallback");
    assert.ok(snap.last_block_at);
  });

  it("treats an exit with no protocol as direct", () => {
    assert.equal(isDirectExit({ id: "x" }), true);
    assert.equal(isDirectExit({ id: "x", protocol: "SOCKS5" }), false);
    assert.equal(isDirectExit(null), true);
  });

  it("PASSTHROUGH never blocks (used when a caller passes no switch)", () => {
    assert.equal(PASSTHROUGH.guard(null).allowed, true);
    assert.equal(PASSTHROUGH.enabled, false);
  });
});

/* -------------------------------------------------------------- data path */

function socksRequest(port, host, targetPort) {
  return new Promise((resolve, reject) => {
    const c = net.connect(port, "127.0.0.1", () => c.write(Buffer.from([0x05, 0x01, 0x00])));
    let stage = 0;
    const timer = setTimeout(() => {
      c.destroy();
      reject(new Error("socks timeout"));
    }, 5000);
    c.on("data", (b) => {
      if (stage === 0) {
        const hb = Buffer.from(host, "utf8");
        const req = Buffer.alloc(7 + hb.length);
        req[0] = 0x05;
        req[1] = 0x01;
        req[3] = 0x03;
        req[4] = hb.length;
        hb.copy(req, 5);
        req.writeUInt16BE(targetPort, 5 + hb.length);
        c.write(req);
        stage = 1;
        return;
      }
      clearTimeout(timer);
      c.destroy();
      resolve({ version: b[0], code: b[1] });
    });
    c.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function httpConnectRequest(port, target) {
  return new Promise((resolve, reject) => {
    const c = net.connect(port, "127.0.0.1", () =>
      c.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`)
    );
    let buf = "";
    const timer = setTimeout(() => {
      c.destroy();
      reject(new Error("http timeout"));
    }, 5000);
    c.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.includes("\r\n\r\n")) {
        clearTimeout(timer);
        c.destroy();
        resolve(buf);
      }
    });
    c.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

/** A stand-in for "the site you visit" - if it gets a connection, traffic left. */
function originServer() {
  return new Promise((resolve) => {
    let hits = 0;
    const srv = net.createServer((s) => {
      hits += 1;
      s.end("ok");
    });
    srv.listen(0, "127.0.0.1", () => resolve({ srv, port: srv.address().port, hits: () => hits }));
  });
}

describe("kill switch on the data path", () => {
  it("SOCKS5: armed + direct exit -> 0x02 refusal and the target is never dialed", async () => {
    const origin = await originServer();
    const ks = createKillSwitch({ enabled: true });
    const server = await createSocks5Server({
      host: "127.0.0.1",
      port: 0,
      getExit: () => DIRECT,
      killSwitch: ks
    });
    const { port } = server.address();
    const reply = await socksRequest(port, "127.0.0.1", origin.port);
    assert.equal(reply.version, 0x05);
    assert.equal(reply.code, 0x02, "0x02 = connection not allowed by ruleset");
    assert.equal(origin.hits(), 0, "nothing must reach the target");
    assert.equal(ks.snapshot().blocked_connections, 1);
    server.close();
    origin.srv.close();
  });

  it("SOCKS5: without a kill switch the same request goes through (unchanged default)", async () => {
    const origin = await originServer();
    const server = await createSocks5Server({ host: "127.0.0.1", port: 0, getExit: () => DIRECT });
    const { port } = server.address();
    const reply = await socksRequest(port, "127.0.0.1", origin.port);
    assert.equal(reply.code, 0x00);
    assert.equal(origin.hits(), 1);
    server.close();
    origin.srv.close();
  });

  it("SOCKS5: armed + residential exit is not touched by the guard", async () => {
    // The upstream is a real SOCKS5 mock, so a pass through the guard is visible
    // as a successful handshake rather than as a 0x02.
    const upstream = await mockSocks5Upstream();
    const ks = createKillSwitch({ enabled: true });
    const server = await createSocks5Server({
      host: "127.0.0.1",
      port: 0,
      getExit: () => ({ id: "mock", protocol: "socks5", host: "127.0.0.1", port: upstream.port }),
      killSwitch: ks
    });
    const reply = await socksRequest(server.address().port, "example.test", 80);
    assert.equal(reply.code, 0x00);
    assert.equal(ks.snapshot().blocked_connections, 0);
    server.close();
    upstream.srv.close();
  });

  it("HTTP CONNECT: armed + direct exit -> 403 with an explanation", async () => {
    const origin = await originServer();
    const ks = createKillSwitch({ enabled: true });
    const server = await createHttpProxyServer({
      host: "127.0.0.1",
      port: 0,
      getExit: () => FALLBACK,
      killSwitch: ks
    });
    const head = await httpConnectRequest(server.address().port, `127.0.0.1:${origin.port}`);
    assert.match(head, /^HTTP\/1\.1 403 Forbidden/);
    assert.match(head, /kill switch/i);
    assert.equal(origin.hits(), 0);
    server.close();
    origin.srv.close();
  });

  it("HTTP CONNECT: --allow-direct lets the same request through", async () => {
    const origin = await originServer();
    const ks = createKillSwitch({ enabled: true, allowDirect: true });
    const server = await createHttpProxyServer({
      host: "127.0.0.1",
      port: 0,
      getExit: () => DIRECT,
      killSwitch: ks
    });
    const head = await httpConnectRequest(server.address().port, `127.0.0.1:${origin.port}`);
    assert.match(head, /^HTTP\/1\.1 200/);
    assert.equal(origin.hits(), 1);
    server.close();
    origin.srv.close();
  });

  it("the exit can go bad mid-session: the guard is consulted per request", async () => {
    const origin = await originServer();
    const ks = createKillSwitch({ enabled: true });
    const upstream = await mockSocks5Upstream();
    let exit = { id: "mock", protocol: "socks5", host: "127.0.0.1", port: upstream.port };
    const server = await createSocks5Server({
      host: "127.0.0.1",
      port: 0,
      getExit: () => exit,
      killSwitch: ks
    });
    const port = server.address().port;
    assert.equal((await socksRequest(port, "example.test", 80)).code, 0x00);
    exit = FALLBACK; // share node died and something re-pointed us at a direct dial
    assert.equal((await socksRequest(port, "127.0.0.1", origin.port)).code, 0x02);
    assert.equal(origin.hits(), 0);
    server.close();
    upstream.srv.close();
    origin.srv.close();
  });
});

/** Minimal SOCKS5 server that accepts CONNECT and answers success. */
function mockSocks5Upstream() {
  return new Promise((resolve) => {
    const srv = net.createServer((s) => {
      let stage = 0;
      s.on("data", () => {
        if (stage === 0) {
          s.write(Buffer.from([0x05, 0x00]));
          stage = 1;
          return;
        }
        s.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      });
      s.on("error", () => {});
    });
    srv.listen(0, "127.0.0.1", () => resolve({ srv, port: srv.address().port }));
  });
}
