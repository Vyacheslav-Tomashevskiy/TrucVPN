"use strict";

const { loadConfig, saveConfig } = require("./config");
const { listExits, pickExit, findExit, sampleExits, summarizeRegions } = require("./catalog");
const { resolveChain, parsePreference } = require("./chain");
const session = require("./session");
const { startControlDaemon } = require("./dashboard");
const { formatBytes } = require("./meter");
const pkg = require("../package.json");

async function main(argv) {
  const [command = "help", ...rest] = argv;
  const flags = parseFlags(rest);
  switch (command) {
    case "version":
      console.log(JSON.stringify({ name: "trucvpn", version: pkg.version }, null, 2));
      return;
    case "help":
    case "--help":
    case "-h":
      return help();
    case "configure":
      return configure(flags);
    case "list":
    case "exits":
      return listCommand(flags);
    case "regions":
      return regionsCommand(flags);
    case "chain":
      return chainCommand(flags);
    case "connect":
      return connectCommand(flags);
    case "disconnect":
      return disconnectCommand(flags);
    case "status":
      return statusCommand(flags);
    case "demo":
      return demoCommand(flags);
    case "daemon":
    case "serve":
    case "dashboard":
    case "gui":
      return daemonCommand(flags);
    case "doctor":
      return doctorCommand(flags);
    default:
      throw new Error(`unknown command: ${command}`);
  }
}

function help() {
  console.log(`TrucVPN ${pkg.version} - residential VPN client (MRGMinner share exits)

Usage:
  trucvpn version
  trucvpn configure [--socks-port N] [--http-port N] [--dashboard-host HOST] [--dashboard-port N] [--share-url URL] [--region CODE]
                    [--prefer LIST] [--failover-cooldown MS] [--dial-timeout MS] [--direct-fallback true|false]
  trucvpn list [--json]
  trucvpn regions [--json]
  trucvpn chain [--prefer LIST] [--json]
  trucvpn connect [--exit ID] [--region CODE] [--prefer LIST] [--json]
  trucvpn disconnect [--json]
  trucvpn status [--json]
  trucvpn doctor
  trucvpn demo
  trucvpn daemon [--host HOST] [--port N]

Exit chain:
  --prefer takes an ordered list, most preferred first: exit ids, region codes,
  name fragments, or the wildcards auto / direct. Example:
    trucvpn connect --prefer "mock-sg-1,vn,auto"
  Traffic rides the first hop that answers. If that share node dies mid-session
  the next hop takes over per connection; when the preferred one comes back,
  traffic returns to it. See docs/multihop.md.

Architecture:
  Native apps/extensions -> TrucVPN control daemon -> local SOCKS5/HTTP -> MRGMinner share exit -> Internet
  Sharers earn MRG for bandwidth via: mrgminner share start

MergeOS: https://github.com/mergeos-bounties - Token: MRG
`);
}

function configure(flags) {
  const updates = {};
  if (flags["socks-port"]) {
    updates.localSocksPort = Number(flags["socks-port"]);
  }
  if (flags["http-port"]) {
    updates.localHttpPort = Number(flags["http-port"]);
  }
  if (flags["dashboard-host"]) {
    updates.dashboardHost = String(flags["dashboard-host"]);
  }
  if (flags["dashboard-port"]) {
    updates.dashboardPort = Number(flags["dashboard-port"]);
  }
  if (flags["share-url"]) {
    updates.shareDiscoveryUrl = String(flags["share-url"]);
  }
  if (flags.region) {
    updates.preferredRegion = String(flags.region);
  }
  if (flags["kill-switch"] === true || flags["kill-switch"] === "true") {
    updates.killSwitch = true;
  }
  if (flags["kill-switch"] === "false") {
    updates.killSwitch = false;
  }
  if (flags.prefer !== undefined && flags.prefer !== true) {
    updates.exitPreference = parsePreference(flags.prefer);
  }
  if (flags["failover-cooldown"]) {
    updates.failoverCooldownMs = Number(flags["failover-cooldown"]);
  }
  if (flags["dial-timeout"]) {
    updates.dialTimeoutMs = Number(flags["dial-timeout"]);
  }
  if (flags["direct-fallback"] === "false") {
    updates.allowDirectFallback = false;
  }
  if (flags["direct-fallback"] === true || flags["direct-fallback"] === "true") {
    updates.allowDirectFallback = true;
  }
  const cfg = saveConfig(updates);
  console.log(JSON.stringify({ ok: true, config: redact(cfg) }, null, 2));
}

async function regionsCommand(flags) {
  const cfg = loadConfig();
  const exits = await listExits(cfg);
  const regions = summarizeRegions(exits);
  if (flags.json) {
    console.log(JSON.stringify({ regions }, null, 2));
    return;
  }
  console.log(`Regions (${regions.length})  exits=${exits.length}`);
  for (const region of regions) {
    console.log(
      `  ${region.region.padEnd(8)}  ${String(region.exits).padStart(3)} exits  ${String(region.residential).padStart(3)} residential`
    );
  }
}

/**
 * Show the exit chain a connect would build, without connecting.
 * Lets a preference list be checked - including typos, which are reported
 * instead of silently shortening the chain.
 */
async function chainCommand(flags) {
  const cfg = loadConfig();
  const exits = await listExits(cfg);
  const preference = parsePreference(
    flags.prefer === true || flags.prefer === undefined ? cfg.exitPreference : flags.prefer
  );
  const { hops, unresolved } = resolveChain(exits, preference, {
    allowDirect: cfg.allowDirectFallback !== false
  });
  if (flags.json) {
    console.log(JSON.stringify({ preference, hops: hops.map(hopSummary), unresolved }, null, 2));
    return;
  }
  console.log(`Exit chain (${hops.length} hops)  preference=${preference.join(", ") || "(none)"}`);
  hops.forEach((hop, index) => {
    const role = index === 0 ? "preferred" : hop.last_resort ? "last resort" : "failover";
    console.log(
      `  ${String(index + 1).padStart(2)}. ${hop.id.padEnd(18)}  ${String(hop.region || "-").padEnd(6)}  ${String(hop.protocol).padEnd(12)}  ${role}  (${hop.source})`
    );
  });
  for (const token of unresolved) {
    console.log(`  ! "${token}" matched no exit in the catalog - it will be ignored`);
  }
}

function hopSummary(hop) {
  return {
    position: hop.position,
    id: hop.id,
    region: hop.region,
    protocol: hop.protocol,
    source: hop.source,
    token: hop.token,
    last_resort: hop.last_resort
  };
}

async function listCommand(flags) {
  const cfg = loadConfig();
  const exits = await listExits(cfg);
  if (flags.json) {
    console.log(JSON.stringify({ exits }, null, 2));
    return;
  }
  console.log(`Exits (${exits.length})  share=${cfg.shareDiscoveryUrl}`);
  for (const e of exits) {
    const res = e.residential ? "residential" : "local";
    console.log(
      `  ${e.id.padEnd(18)}  ${String(e.region || "-").padEnd(6)}  ${String(e.protocol).padEnd(12)}  ${res}  ${e.latency_ms ?? "?"}ms  ${e.name || ""}`
    );
  }
}

async function connectCommand(flags) {
  const s = await session.connect({
    exitId: flags.exit || flags.e,
    region: flags.region,
    prefer: flags.prefer === true ? undefined : flags.prefer,
    json: Boolean(flags.json)
  });
  if (flags.json) {
    console.log(JSON.stringify(s.status(), null, 2));
  }
}

async function disconnectCommand(flags) {
  const r = await session.disconnect();
  if (flags.json) {
    console.log(JSON.stringify(r, null, 2));
  } else {
    console.log("TrucVPN disconnected");
    if (r.last && r.last.traffic) {
      console.log(`  traffic ${formatBytes(r.last.traffic.bytes_total)}  est_mrg ${r.last.traffic.estimated_mrg_cost}`);
    }
  }
}

async function statusCommand(flags) {
  const s = await session.status();
  if (flags.json) {
    console.log(JSON.stringify(s, null, 2));
    return;
  }
  if (!s.connected) {
    console.log("status: disconnected");
    if (s.hint) {
      console.log(`  ${s.hint}`);
    }
    return;
  }
  console.log("status: connected");
  console.log(`  exit   ${s.exit.id} (${s.exit.protocol})`);
  if (s.active_hop) {
    console.log(`  hop    ${s.active_hop.position + 1}/${s.chain.length} ${s.active_hop.id} [${s.active_hop.state}]`);
  }
  console.log(`  socks  ${s.socks.host}:${s.socks.port}`);
  console.log(`  http   ${s.http.host}:${s.http.port}`);
  if (s.chain && s.chain.hops.length > 1) {
    console.log("  chain");
    for (const hop of s.chain.hops) {
      const mark = hop.state === "active" ? ">" : " ";
      const cooldown = hop.cooldown_ms_left ? ` cooldown ${Math.ceil(hop.cooldown_ms_left / 1000)}s` : "";
      const err = hop.last_error ? ` (${hop.last_error})` : "";
      console.log(`   ${mark} ${hop.id.padEnd(18)} ${hop.state.padEnd(9)}${cooldown}${err}`);
    }
  }
  console.log(
    `  traffic in=${formatBytes(s.traffic.bytes_in)} out=${formatBytes(s.traffic.bytes_out)} mrg~${s.traffic.estimated_mrg_cost}`
  );
}

async function doctorCommand() {
  const cfg = loadConfig();
  const sample = sampleExits();
  const live = await listExits(cfg);
  const report = {
    version: pkg.version,
    config: redact(cfg),
    sample_exits: sample.length,
    listed_exits: live.length,
    residential: live.filter((e) => e.residential).length,
    share_url: cfg.shareDiscoveryUrl,
    ok: true
  };
  console.log(JSON.stringify(report, null, 2));
}

async function demoCommand(flags) {
  const cfg = loadConfig();
  const exits = await listExits(cfg);
  const pick = pickExit(exits, "local") || exits[0];
  const direct = findExit(exits, "direct-local") || pick;
  console.log("TrucVPN demo");
  console.log(`  catalog exits: ${exits.length}`);
  console.log(`  connecting via ${direct.id} ...`);
  const s = await session.connect({ exitId: direct.id, json: true });
  const st = s.status();
  console.log(`  SOCKS5 ${st.socks.host}:${st.socks.port}`);
  console.log(`  HTTP   ${st.http.host}:${st.http.port}`);
  if (!flags.keep) {
    await session.disconnect();
    console.log("  demo complete (disconnected). For live share: mrgminner share start && trucvpn connect");
  } else {
    console.log("  keeping session (--keep). Ctrl+C to stop after daemon if needed.");
  }
}

async function daemonCommand(flags) {
  const host = flags.host ? String(flags.host) : undefined;
  const port = flags.port ? Number(flags.port) : undefined;
  const { url } = await startControlDaemon({ host, port });
  console.log(`TrucVPN control daemon: ${url}`);
  console.log("Native apps and browser extensions use this local API.");
  console.log("Press Ctrl+C to stop.");
  await new Promise(() => {});
}

function redact(cfg) {
  return { ...cfg };
}

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) {
      if (!flags._) {
        flags._ = [];
      }
      flags._.push(a);
      continue;
    }
    const key = a.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      flags[key] = true;
    } else {
      flags[key] = next;
      i += 1;
    }
  }
  return flags;
}

module.exports = { main };
