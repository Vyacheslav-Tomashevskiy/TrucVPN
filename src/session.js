"use strict";

const { BandwidthMeter } = require("./meter");
const { createSocks5Server } = require("./proxy/socks5");
const { createHttpProxyServer } = require("./proxy/http");
const { loadConfig, saveSession, loadSession } = require("./config");
const { listExits, findExit } = require("./catalog");
const { HopChain, parsePreference } = require("./chain");
const { connectViaExit } = require("./proxy/upstream");

/** In-process active VPN session (one per CLI process). */
let active = null;

function getActive() {
  return active;
}

/**
 * Preference tokens for this connect, most preferred first.
 * An explicit `--exit` still wins; what used to be the only choice is now just
 * the head of the chain, with everything else behind it as failover.
 */
function buildPreference({ exitId, region, prefer, config }) {
  const tokens = [];
  if (exitId) {
    tokens.push(String(exitId));
  }
  if (region && String(region) !== "auto") {
    tokens.push(String(region));
  }
  tokens.push(...parsePreference(prefer));
  if (!prefer) {
    tokens.push(...parsePreference(config.exitPreference));
  }
  if (!region && config.preferredRegion && config.preferredRegion !== "auto") {
    tokens.push(String(config.preferredRegion));
  }
  return parsePreference(tokens);
}

/**
 * Walk the chain at connect time and settle on the first hop that answers.
 * Unreachable share nodes go straight onto a cooldown, so the first request
 * does not have to rediscover what the probe already knows.
 */
async function probeChain(chain, { probe = probeShare, onLog = () => {} } = {}) {
  const checks = [];
  for (const hop of chain.hops) {
    if (String(hop.protocol).toLowerCase() === "direct") {
      // The local direct exit has nothing to probe - it is reachable by
      // definition, and it is the tail of the chain.
      chain.markUp(hop.id);
      chain.activeId = hop.id;
      checks.push({ id: hop.id, ok: true, probed: false });
      break;
    }
    const ok = await probe(hop.exit);
    checks.push({ id: hop.id, ok, probed: true });
    if (ok) {
      chain.markUp(hop.id);
      chain.activeId = hop.id;
      break;
    }
    onLog(`exit ${hop.id} unreachable at connect - skipping to next hop`);
    chain.markDown(hop.id, "share node unreachable at connect");
  }
  if (!chain.active() && chain.hops.length) {
    // Every hop failed its probe and there is no direct tail: keep the most
    // preferred one active so per-request failover can still recover it.
    chain.activeId = chain.hops[0].id;
  }
  return checks;
}

/**
 * What `status` and the logs should call the current exit.
 *
 * When traffic is riding the direct tail because the share nodes are down,
 * that is reported the way it always was - as a fallback off the preferred
 * exit, not as a healthy "direct" connection.
 */
function describeExit(chain) {
  const hop = chain.active();
  if (!hop) {
    return null;
  }
  const head = chain.hops[0];
  if (hop.source === "fallback" && head && head.id !== hop.id) {
    return {
      id: `${head.id}+direct-fallback`,
      name: `${head.exit.name || head.id} (direct fallback)`,
      protocol: "direct",
      region: head.region,
      residential: false,
      source: "direct-fallback",
      parent_exit: head.id
    };
  }
  return { ...hop.exit };
}

async function connect({ exitId, region, prefer, json } = {}) {
  if (active) {
    throw new Error("already connected - disconnect first");
  }
  const config = loadConfig();
  const exits = await listExits(config);
  if (!exits.length) {
    throw new Error("no exits available");
  }
  if (exitId && !findExit(exits, exitId)) {
    throw new Error(`unknown exit: ${exitId}`);
  }

  const logs = [];
  const onLog = (line) => {
    logs.push({ t: Date.now(), line: String(line) });
    if (logs.length > 200) {
      logs.shift();
    }
  };

  const chain = HopChain.from(exits, buildPreference({ exitId, region, prefer, config }), {
    cooldownMs: Number(config.failoverCooldownMs) || undefined,
    dialTimeoutMs: config.dialTimeoutMs,
    allowDirect: config.allowDirectFallback !== false,
    onSwitch: (event) =>
      onLog(`exit failover ${event.from || "(none)"} -> ${event.to} (${event.reason})`)
  });
  if (!chain.length) {
    throw new Error("no exit selected");
  }
  for (const token of chain.unresolved || []) {
    onLog(`exit preference "${token}" matched no exit in the catalog - ignored`);
  }

  await probeChain(chain, { onLog });
  const effectiveExit = describeExit(chain);
  const requestedExit = chain.hops[0].exit;

  const meter = new BandwidthMeter();

  // The proxies ask for the exit only to label their logs now; the chain is
  // what actually opens the upstream, and it may answer from a different hop
  // than the previous request used.
  const getExit = () => describeExit(chain) || effectiveExit;
  const dial = (targetHost, targetPort) =>
    chain.dial(targetHost, targetPort, { connect: connectViaExit });

  const socks = await createSocks5Server({
    host: config.localSocksHost,
    port: config.localSocksPort,
    getExit,
    dial,
    meter,
    onLog
  });
  const httpProxy = await createHttpProxyServer({
    host: config.localHttpHost,
    port: config.localHttpPort,
    getExit,
    dial,
    meter,
    onLog
  });

  const session = {
    id: `sess_${Date.now().toString(36)}`,
    connected_at: new Date().toISOString(),
    exit: effectiveExit,
    requested_exit: requestedExit,
    chain,
    socks: { host: config.localSocksHost, port: config.localSocksPort },
    http: { host: config.localHttpHost, port: config.localHttpPort },
    kill_switch: Boolean(config.killSwitch),
    split_tunnel: config.splitTunnel || [],
    consumer_mrg_per_gb: config.consumerMrgPerGb,
    meter,
    logs,
    servers: { socks, http: httpProxy },
    status() {
      const snapshot = this.chain.snapshot();
      return {
        id: this.id,
        connected: true,
        connected_at: this.connected_at,
        // Live, not the exit we started on: after a failover this is the hop
        // carrying traffic right now.
        exit: describeExit(this.chain) || this.exit,
        requested_exit: this.requested_exit,
        active_hop: snapshot.active_hop,
        chain: snapshot,
        socks: this.socks,
        http: this.http,
        kill_switch: this.kill_switch,
        split_tunnel: this.split_tunnel,
        traffic: this.meter.snapshot(this.consumer_mrg_per_gb),
        recent_logs: this.logs.slice(-10)
      };
    }
  };

  active = session;
  saveSession({
    id: session.id,
    connected_at: session.connected_at,
    exit: session.exit,
    socks: session.socks,
    http: session.http
  });

  if (!json) {
    console.log(`TrucVPN connected via ${effectiveExit.id} (${effectiveExit.protocol})`);
    console.log(`  SOCKS5  ${config.localSocksHost}:${config.localSocksPort}`);
    console.log(`  HTTP    ${config.localHttpHost}:${config.localHttpPort}`);
    if (chain.length > 1) {
      console.log(`  chain   ${chain.hops.map((h) => h.id).join(" -> ")}`);
    }
    if (effectiveExit.source === "direct-fallback") {
      console.log("  Note: MRGMinner share offline - using direct dial. Run: mrgminner share start");
    }
  }
  return session;
}

async function disconnect() {
  if (!active) {
    return { connected: false };
  }
  const snap = active.status();
  try {
    active.servers.socks.close();
  } catch {
    /* ignore */
  }
  try {
    active.servers.http.close();
  } catch {
    /* ignore */
  }
  active = null;
  saveSession(null);
  return { connected: false, last: snap };
}

async function status() {
  if (active) {
    return active.status();
  }
  const disk = loadSession();
  return {
    connected: false,
    session_file: disk,
    hint: "run: trucvpn connect"
  };
}

async function probeShare(exit) {
  if (!exit || !exit.host || !exit.port) {
    return false;
  }
  // Try share HTTP control plane first
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 800);
    const res = await fetch(`http://${exit.host}:${exit.port}/v1/health`, {
      signal: controller.signal
    }).catch(() => null);
    clearTimeout(t);
    if (res && res.ok) {
      return true;
    }
  } catch {
    /* fall through */
  }
  // TCP open on port is enough for raw socks share
  return await tcpOpen(exit.host, Number(exit.port), 600);
}

function tcpOpen(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const net = require("node:net");
    const socket = net.connect({ host, port }, () => {
      socket.destroy();
      resolve(true);
    });
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve(false);
    });
    socket.on("error", () => resolve(false));
  });
}

module.exports = {
  getActive,
  connect,
  disconnect,
  status,
  listExits,
  buildPreference,
  probeChain,
  describeExit
};
