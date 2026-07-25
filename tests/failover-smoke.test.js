"use strict";

/**
 * End-to-end failover: real sockets, two mock share nodes, one live session.
 *
 * The first share node is killed while the local SOCKS5 proxy stays up, which
 * is exactly what happens when a sharer closes their laptop. Before the exit
 * chain the session kept dialing the dead node and answered SOCKS 0x05 to
 * every request until the user reconnected by hand - the control case at the
 * bottom of this file still reproduces that.
 */

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const net = require("node:net");
const { createSocks5Server } = require("../src/proxy/socks5");
const { connectViaExit } = require("../src/proxy/upstream");
const { HopChain } = require("../src/chain");

function getFreePort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

async function startTarget(body) {
  const port = await getFreePort();
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(body);
  });
  await new Promise((r) => server.listen(port, "127.0.0.1", r));
  return { server, port };
}

/** A mock MRGMinner share node: a plain SOCKS5 server dialing out directly. */
async function startShare() {
  const port = await getFreePort();
  const server = await createSocks5Server({
    host: "127.0.0.1",
    port,
    getExit: () => null,
    meter: null
  });
  return { server, port };
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    // Any keep-alive sockets would hold the close open; the mocks have none.
    setTimeout(resolve, 250).unref();
  });
}

function fetchViaSocks5(proxyPort, targetHost, targetPort, expected) {
  return new Promise((resolve, reject) => {
    const client = net.connect({ host: "127.0.0.1", port: proxyPort });
    const timeout = setTimeout(() => {
      client.destroy();
      reject(new Error("SOCKS5 timeout"));
    }, 5000);
    let stage = "greeting";
    let buf = Buffer.alloc(0);
    let response = "";

    const done = (err, value) => {
      clearTimeout(timeout);
      client.destroy();
      if (err) {
        reject(err);
      } else {
        resolve(value);
      }
    };

    client.on("connect", () => client.write(Buffer.from([0x05, 0x01, 0x00])));
    client.on("data", (chunk) => {
      if (stage === "http") {
        response += chunk.toString("utf8");
        if (response.includes(expected)) {
          done(null, response);
        }
        return;
      }
      buf = Buffer.concat([buf, chunk]);
      if (stage === "greeting") {
        if (buf.length < 2) {
          return;
        }
        buf = buf.subarray(2);
        stage = "connect";
        const octets = targetHost.split(".").map(Number);
        const req = Buffer.from([0x05, 0x01, 0x00, 0x01, ...octets, 0x00, 0x00]);
        req.writeUInt16BE(targetPort, req.length - 2);
        client.write(req);
      }
      if (stage === "connect") {
        if (buf.length < 10) {
          return;
        }
        if (buf[1] !== 0x00) {
          return done(new Error(`SOCKS5 refused, reply code 0x0${buf[1]}`));
        }
        stage = "http";
        buf = Buffer.alloc(0);
        client.write(`GET / HTTP/1.1\r\nHost: ${targetHost}\r\nConnection: close\r\n\r\n`);
      }
    });
    client.on("error", (err) => done(err));
    client.on("close", () => {
      if (stage !== "http" || response.includes(expected)) {
        return;
      }
      done(new Error("closed before response"));
    });
  });
}

describe("session failover over real sockets", () => {
  it("keeps traffic flowing after the active share node dies mid-session", async () => {
    const target = await startTarget("hello-after-failover");
    const shareA = await startShare();
    const shareB = await startShare();
    const logs = [];

    const chain = new HopChain(
      [
        { id: "share-a", exit: { id: "share-a", protocol: "socks5", host: "127.0.0.1", port: shareA.port }, source: "preference", protocol: "socks5" },
        { id: "share-b", exit: { id: "share-b", protocol: "socks5", host: "127.0.0.1", port: shareB.port }, source: "preference", protocol: "socks5" }
      ],
      { onSwitch: (e) => logs.push(`${e.from} -> ${e.to}`) }
    );

    const proxyPort = await getFreePort();
    const proxy = await createSocks5Server({
      host: "127.0.0.1",
      port: proxyPort,
      getExit: () => chain.activeExit(),
      dial: (host, port) => chain.dial(host, port, { connect: connectViaExit }),
      meter: null
    });

    try {
      const first = await fetchViaSocks5(proxyPort, "127.0.0.1", target.port, "hello-after-failover");
      assert.match(first, /hello-after-failover/);
      assert.equal(chain.snapshot().active_hop.id, "share-a");

      // The sharer closes their laptop.
      await closeServer(shareA.server);

      const second = await fetchViaSocks5(proxyPort, "127.0.0.1", target.port, "hello-after-failover");
      assert.match(second, /hello-after-failover/, "request must survive the death of the active hop");

      const snap = chain.snapshot();
      assert.equal(snap.active_hop.id, "share-b");
      assert.equal(snap.hops.find((h) => h.id === "share-a").state, "cooldown");
      assert.deepEqual(logs, ["share-a -> share-b"]);
    } finally {
      proxy.close();
      await closeServer(shareB.server);
      target.server.close();
    }
  });

  it("control: a session pinned to one exit fails every request once it dies", async () => {
    const target = await startTarget("never-arrives");
    const shareA = await startShare();
    const deadExit = { id: "share-a", protocol: "socks5", host: "127.0.0.1", port: shareA.port };

    const proxyPort = await getFreePort();
    const proxy = await createSocks5Server({
      host: "127.0.0.1",
      port: proxyPort,
      getExit: () => deadExit,
      meter: null
    });

    try {
      await closeServer(shareA.server);
      await assert.rejects(
        () => fetchViaSocks5(proxyPort, "127.0.0.1", target.port, "never-arrives"),
        /SOCKS5 refused|closed before response/,
        "the pinned-exit path is the behaviour the chain replaces"
      );
    } finally {
      proxy.close();
      target.server.close();
    }
  });
});
