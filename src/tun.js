"use strict";

/**
 * Optional kernel TUN path (Wintun / WireGuard) - design stub.
 *
 * The shipping data path stays SOCKS5 + HTTP CONNECT (src/proxy/*). This module
 * only prepares what a kernel path would need: driver detection, key material,
 * an AllowedIPs plan that cannot loop through the tunnel it is dialing, and a
 * wg-quick config render. Nothing here loads a driver, opens an interface or
 * touches routing, so it runs the same on a CI runner as on a user machine.
 *
 * Anything that would need a driver reports `simulated: true` instead of
 * pretending it worked - a tunnel that lies about being up is worse than no
 * tunnel, same rule as the kill switch.
 *
 * See docs/design-tun.md.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");

/** 1500 - 60 (worst case IPv6 + WG header). wg-quick uses the same default. */
const DEFAULT_MTU = 1420;
const DEFAULT_ADDRESS = "10.77.0.2/32";
const DEFAULT_DNS = ["10.77.0.1"];
const DEFAULT_KEEPALIVE = 25;
const DEFAULT_IFACE = os.platform() === "win32" ? "TrucVPN" : "trucvpn0";

/** Never route these into a tunnel: loopback, link-local, multicast, broadcast. */
const RESERVED_DIRECT = ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"];

const PKCS8_X25519_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

class TunUnavailableError extends Error {
  constructor(message, detection) {
    super(message);
    this.name = "TunUnavailableError";
    this.code = "TUN_UNAVAILABLE";
    this.detection = detection || null;
  }
}

/* ------------------------------------------------------------------ *
 * Driver detection (read-only: fs.existsSync + os, never a dlopen)
 * ------------------------------------------------------------------ */

/**
 * Report whether a kernel TUN path could be opened on this machine.
 * Pure: platform / env / exists are injectable so tests cover every OS.
 */
function detectTunSupport(opts = {}) {
  const platform = opts.platform || process.platform;
  const env = opts.env || process.env;
  const exists = opts.exists || ((p) => fs.existsSync(p));
  const uid = opts.uid !== undefined ? opts.uid : typeof process.getuid === "function" ? process.getuid() : null;

  const checks = [];
  const check = (name, target, ok) => {
    checks.push({ name, target, ok: Boolean(ok) });
    return Boolean(ok);
  };

  let driver = null;
  let available = false;
  let reason = "";

  if (platform === "win32") {
    driver = "wintun";
    const candidates = [env.TRUCVPN_WINTUN_DLL, env.WINTUN_DLL, "C:\\Windows\\System32\\wintun.dll", "wintun.dll"].filter(
      Boolean
    );
    available = candidates.some((c) => check("wintun.dll", c, exists(c)));
    reason = available ? "wintun.dll present" : "wintun.dll not found - ship it next to the binary or set TRUCVPN_WINTUN_DLL";
  } else if (platform === "linux") {
    driver = "tun";
    available = check("/dev/net/tun", "/dev/net/tun", exists("/dev/net/tun"));
    reason = available ? "/dev/net/tun present" : "/dev/net/tun missing - load the tun module (modprobe tun)";
  } else if (platform === "darwin") {
    driver = "utun";
    // utun is in the kernel: no device node to probe, the gate is entitlement + root.
    available = check("kernel utun", "PF_SYSTEM/utun", true);
    reason = "utun is built into the kernel; opening it still needs root or a NetworkExtension entitlement";
  } else {
    driver = null;
    available = false;
    reason = `no kernel TUN backend wired for platform ${platform}`;
  }

  const privileged = uid === null ? null : uid === 0;
  if (available && privileged === false) {
    reason += "; current process is unprivileged, an elevated helper would have to open the interface";
  }

  return {
    platform,
    driver,
    available,
    privileged,
    reason,
    checks,
    // Even where the driver exists, this build never opens it.
    implemented: false
  };
}

/* ------------------------------------------------------------------ *
 * Key material (pure node:crypto - no wg binary, no native module)
 * ------------------------------------------------------------------ */

function clamp(raw) {
  const k = Buffer.from(raw);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return k;
}

function rawFromPkcs8(der) {
  return Buffer.from(der.subarray(der.length - 32));
}

function rawFromSpki(der) {
  return Buffer.from(der.subarray(der.length - 32));
}

/** Public key for a base64 X25519 private key, the way `wg pubkey` does it. */
function publicKeyFromPrivate(privateKeyB64) {
  const raw = decodeKey(privateKeyB64, "private key");
  const keyObject = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_X25519_PREFIX, clamp(raw)]),
    format: "der",
    type: "pkcs8"
  });
  const spki = crypto.createPublicKey(keyObject).export({ type: "spki", format: "der" });
  return rawFromSpki(spki).toString("base64");
}

/** WireGuard-style keypair: clamped private key + its matching public key. */
function generateKeypair() {
  const { privateKey } = crypto.generateKeyPairSync("x25519");
  const raw = clamp(rawFromPkcs8(privateKey.export({ type: "pkcs8", format: "der" })));
  const privateKeyB64 = raw.toString("base64");
  return { private_key: privateKeyB64, public_key: publicKeyFromPrivate(privateKeyB64) };
}

/** Optional symmetric layer on top of the handshake (`wg genpsk`). */
function generatePresharedKey() {
  return crypto.randomBytes(32).toString("base64");
}

function decodeKey(value, label) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(value)) {
    throw new Error(`invalid ${label}: expected 44-char base64 of 32 bytes`);
  }
  const raw = Buffer.from(value, "base64");
  if (raw.length !== 32) {
    throw new Error(`invalid ${label}: decodes to ${raw.length} bytes, expected 32`);
  }
  return raw;
}

function isValidKey(value) {
  try {
    decodeKey(value, "key");
    return true;
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ *
 * IPv4 route math - AllowedIPs that exclude what must stay off-tunnel
 * ------------------------------------------------------------------ */

function ipToInt(ip) {
  const parts = String(ip).split(".");
  if (parts.length !== 4) {
    throw new Error(`not an IPv4 address: ${ip}`);
  }
  return parts.reduce((acc, p) => {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      throw new Error(`not an IPv4 address: ${ip}`);
    }
    return acc * 256 + n;
  }, 0);
}

function intToIp(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

function cidrToRange(cidr) {
  const [ip, bitsRaw] = String(cidr).split("/");
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) {
    throw new Error(`bad IPv4 CIDR: ${cidr}`);
  }
  const base = ipToInt(ip);
  const size = 2 ** (32 - bits);
  const start = base - (base % size);
  return [start, start + size - 1];
}

function rangeToCidrs(start, end) {
  const out = [];
  let cur = start;
  while (cur <= end) {
    let bits = 32;
    while (bits > 0) {
      const size = 2 ** (32 - (bits - 1));
      if (cur % size !== 0 || cur + size - 1 > end) {
        break;
      }
      bits -= 1;
    }
    out.push(`${intToIp(cur)}/${bits}`);
    cur += 2 ** (32 - bits);
    if (cur === 0) {
      break; // wrapped past 255.255.255.255
    }
  }
  return out;
}

/**
 * base CIDRs minus excluded CIDRs, as a minimal CIDR list.
 * This is what keeps the endpoint (and the LAN) reachable off-tunnel: routing
 * the endpoint into the tunnel that dials it is the classic WireGuard loop.
 */
function subtractRoutes(baseCidrs, excludeCidrs) {
  let ranges = baseCidrs.map(cidrToRange);
  for (const ex of excludeCidrs) {
    const [exStart, exEnd] = cidrToRange(ex);
    const next = [];
    for (const [start, end] of ranges) {
      if (exEnd < start || exStart > end) {
        next.push([start, end]);
        continue;
      }
      if (exStart > start) {
        next.push([start, exStart - 1]);
      }
      if (exEnd < end) {
        next.push([exEnd + 1, end]);
      }
    }
    ranges = next;
  }
  return ranges.flatMap(([s, e]) => rangeToCidrs(s, e));
}

/** Drop prefixes already covered by a wider one, keeping the widest. */
function dedupeCidrs(cidrs) {
  const ranges = cidrs.map((c) => [c, cidrToRange(c)]);
  const out = [];
  for (const [cidr, [start, end]] of ranges) {
    const covered = ranges.some(
      ([other, [oStart, oEnd]]) => other !== cidr && oStart <= start && oEnd >= end && oEnd - oStart > end - start
    );
    if (!covered && !out.includes(cidr)) {
      out.push(cidr);
    }
  }
  return out;
}

function isIpv4(value) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(String(value || ""));
}

/** LAN prefixes of this host - traffic to them should not enter the tunnel. */
function localCidrs(interfaces) {
  const ifaces = interfaces || os.networkInterfaces();
  const out = [];
  for (const list of Object.values(ifaces || {})) {
    for (const entry of list || []) {
      if (entry.family !== "IPv4" && entry.family !== 4) {
        continue;
      }
      if (entry.internal) {
        continue;
      }
      try {
        const bits = prefixLength(entry.netmask);
        const [start] = cidrToRange(`${entry.address}/${bits}`);
        const cidr = `${intToIp(start)}/${bits}`;
        if (!out.includes(cidr)) {
          out.push(cidr);
        }
      } catch {
        /* skip odd entries */
      }
    }
  }
  return out;
}

function prefixLength(netmask) {
  const n = ipToInt(netmask);
  let bits = 0;
  for (let i = 31; i >= 0; i--) {
    if ((n >>> i) & 1) {
      bits += 1;
    } else {
      break;
    }
  }
  return bits;
}

/* ------------------------------------------------------------------ *
 * Tunnel plan
 * ------------------------------------------------------------------ */

/**
 * Everything a kernel path would need for one exit, computed offline.
 * `endpoint` comes from the exit descriptor (catalog.js shape).
 */
function buildTunnelPlan(opts = {}) {
  const exit = opts.exit || null;
  const config = opts.config || {};
  const detection = opts.detection || detectTunSupport();
  const iface = opts.interfaceName || config.tunInterface || DEFAULT_IFACE;
  const mtu = Number(opts.mtu || config.tunMtu || DEFAULT_MTU);
  const address = opts.address || config.tunAddress || DEFAULT_ADDRESS;
  const dns = opts.dns || config.tunDns || DEFAULT_DNS;

  const endpointHost = exit && exit.tun_host ? exit.tun_host : exit ? exit.host : null;
  const endpointPort = exit && exit.tun_port ? Number(exit.tun_port) : 51820;
  const endpoint = endpointHost ? `${endpointHost}:${endpointPort}` : null;

  const keepDirect = [...RESERVED_DIRECT];
  if (endpointHost && isIpv4(endpointHost)) {
    keepDirect.push(`${endpointHost}/32`);
  }
  keepDirect.push(...(opts.localCidrs || localCidrs(opts.interfaces)));
  keepDirect.push(...(config.tunExcludeRoutes || []));

  const keepDirectMinimal = dedupeCidrs(keepDirect);
  const allowedIpsV4 = subtractRoutes(["0.0.0.0/0"], keepDirectMinimal);

  const refusals = [];
  if (!detection.available) {
    refusals.push(detection.reason);
  }
  if (detection.privileged === false) {
    refusals.push("interface creation needs an elevated helper");
  }
  if (!endpoint) {
    refusals.push("exit has no endpoint host - share catalog does not advertise a WireGuard listener yet");
  }
  if (!exit || !exit.tun_public_key) {
    refusals.push("exit advertises no WireGuard public key (tun_public_key)");
  }
  refusals.push("kernel path is a stub in this build - SOCKS5/HTTP remains the data path");

  return {
    mode: "stub",
    simulated: true,
    carries_traffic: false,
    driver: detection.driver,
    interface: {
      name: iface,
      address,
      dns,
      mtu,
      listen_port: Number(opts.listenPort || config.tunListenPort || 0)
    },
    peer: {
      public_key: (exit && exit.tun_public_key) || null,
      endpoint,
      allowed_ips: [...allowedIpsV4, "::/0"],
      keep_direct: keepDirectMinimal,
      persistent_keepalive: Number(opts.keepalive || config.tunKeepalive || DEFAULT_KEEPALIVE)
    },
    exit_id: exit ? exit.id : null,
    refusals
  };
}

/** wg-quick style config text for a plan. Secrets stay in the caller's hands. */
function renderWgQuickConfig(plan, keys = {}) {
  const lines = ["[Interface]"];
  lines.push(`# TrucVPN ${plan.exit_id || "exit"} - generated by src/tun.js (stub, not applied)`);
  lines.push(`Address = ${plan.interface.address}`);
  if (plan.interface.dns && plan.interface.dns.length) {
    lines.push(`DNS = ${plan.interface.dns.join(", ")}`);
  }
  lines.push(`MTU = ${plan.interface.mtu}`);
  if (plan.interface.listen_port) {
    lines.push(`ListenPort = ${plan.interface.listen_port}`);
  }
  lines.push(`PrivateKey = ${keys.private_key || "<client-private-key>"}`);
  lines.push("");
  lines.push("[Peer]");
  lines.push(`PublicKey = ${plan.peer.public_key || "<exit-public-key>"}`);
  if (keys.preshared_key) {
    lines.push(`PresharedKey = ${keys.preshared_key}`);
  }
  lines.push(`Endpoint = ${plan.peer.endpoint || "<exit-host>:51820"}`);
  lines.push(`AllowedIPs = ${plan.peer.allowed_ips.join(", ")}`);
  lines.push(`PersistentKeepalive = ${plan.peer.persistent_keepalive}`);
  return lines.join("\n") + "\n";
}

/** Commands an operator would run for this plan. Printed, never executed. */
function wgQuickCommands(plan, { configPath } = {}) {
  const file = configPath || `/etc/wireguard/${plan.interface.name}.conf`;
  if (plan.driver === "wintun") {
    return [
      `wireguard.exe /installtunnelservice ${configPath || `C:\\ProgramData\\TrucVPN\\${plan.interface.name}.conf`}`,
      `netsh interface ipv4 show route | findstr ${plan.interface.name}`,
      `wireguard.exe /uninstalltunnelservice ${plan.interface.name}`
    ];
  }
  return [`wg-quick up ${file}`, `wg show ${plan.interface.name}`, `wg-quick down ${file}`];
}

/* ------------------------------------------------------------------ *
 * Lifecycle stub
 * ------------------------------------------------------------------ */

/**
 * Stub tunnel handle. `up()` in stub mode allocates nothing and reports
 * simulated; in live mode it refuses loudly instead of faking an interface.
 */
function createTunPath(opts = {}) {
  const detection = opts.detection || detectTunSupport();
  const mode = opts.mode === "live" ? "live" : "stub";
  const plan = buildTunnelPlan({ ...opts, detection });
  let state = "down";
  let startedAt = null;

  return {
    mode,
    detection,
    plan() {
      return plan;
    },
    async up() {
      if (mode === "live") {
        throw new TunUnavailableError(
          `kernel TUN path is not implemented in this build (${detection.driver || "no driver"}): ${detection.reason}`,
          detection
        );
      }
      state = "up";
      startedAt = new Date().toISOString();
      return this.status();
    },
    async down() {
      state = "down";
      startedAt = null;
      return this.status();
    },
    status() {
      return {
        state,
        mode,
        simulated: true,
        carries_traffic: false,
        driver: detection.driver,
        driver_available: detection.available,
        started_at: startedAt,
        exit_id: plan.exit_id,
        interface: plan.interface.name,
        refusals: plan.refusals
      };
    }
  };
}

module.exports = {
  DEFAULT_MTU,
  DEFAULT_ADDRESS,
  DEFAULT_DNS,
  DEFAULT_KEEPALIVE,
  TunUnavailableError,
  detectTunSupport,
  generateKeypair,
  generatePresharedKey,
  publicKeyFromPrivate,
  isValidKey,
  subtractRoutes,
  dedupeCidrs,
  localCidrs,
  buildTunnelPlan,
  renderWgQuickConfig,
  wgQuickCommands,
  createTunPath
};
