"use strict";

const { loadConfig, saveConfig } = require("./config");
const { listExits, pickExit, findExit, sampleExits, summarizeRegions } = require("./catalog");
const session = require("./session");
const { startControlDaemon } = require("./dashboard");
const { formatBytes } = require("./meter");
const { buildFirewallPlan, executePlan, formatPlan, selectTargets, DEFAULT_RULE_NAME } = require("./firewall");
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
    case "kill-switch":
    case "killswitch":
      return killSwitchCommand(flags);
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
  trucvpn list [--json]
  trucvpn regions [--json]
  trucvpn connect [--exit ID] [--region CODE] [--allow-direct] [--json]
  trucvpn disconnect [--json]
  trucvpn status [--json]
  trucvpn kill-switch [--apply|--revert] [--platform NAME] [--allow-lan] [--allow-dns] [--json]
  trucvpn doctor
  trucvpn demo [--allow-direct]
  trucvpn daemon [--host HOST] [--port N]

Kill switch (default off):
  trucvpn configure --kill-switch true    refuse direct dials through the local proxies
  trucvpn kill-switch                     print the OS firewall rules (changes nothing)
  trucvpn kill-switch --apply             run them (needs admin/root)
  trucvpn kill-switch --revert            remove them
  Limitations and caveats: docs/kill-switch.md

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
  if (flags["kill-switch"] !== undefined) {
    updates.killSwitch = isTrue(flags["kill-switch"]);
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
    allowDirect: isTrue(flags["allow-direct"]),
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
    console.log(`  kill switch (proxy guard): ${s.kill_switch ? "armed" : "off"}`);
    if (s.hint) {
      console.log(`  ${s.hint}`);
    }
    return;
  }
  console.log("status: connected");
  console.log(`  exit   ${s.exit.id} (${s.exit.protocol})`);
  const ks = s.kill_switch_state || { enforcing: s.kill_switch, blocked_connections: 0 };
  console.log(
    `  kill   ${ks.enforcing ? "armed" : s.kill_switch ? "armed (overridden by --allow-direct)" : "off"}` +
      `  blocked=${ks.blocked_connections || 0}`
  );
  console.log(`  socks  ${s.socks.host}:${s.socks.port}`);
  console.log(`  http   ${s.http.host}:${s.http.port}`);
  console.log(
    `  traffic in=${formatBytes(s.traffic.bytes_in)} out=${formatBytes(s.traffic.bytes_out)} mrg~${s.traffic.estimated_mrg_cost}`
  );
}

async function killSwitchCommand(flags) {
  const cfg = loadConfig();
  const mode = isTrue(flags.revert) ? "revert" : "apply";
  const run = isTrue(flags.apply) || isTrue(flags.revert);
  const platform = flags.platform ? String(flags.platform) : process.platform;

  const targets = await killSwitchTargets(cfg, flags);
  const plan = await buildFirewallPlan({
    platform,
    targets,
    ruleName: flags["rule-name"] ? String(flags["rule-name"]) : DEFAULT_RULE_NAME,
    allowLan: isTrue(flags["allow-lan"]),
    allowDns: isTrue(flags["allow-dns"])
  });

  if (!run) {
    if (flags.json) {
      console.log(JSON.stringify({ armed: Boolean(cfg.killSwitch), mode, plan }, null, 2));
      return;
    }
    console.log(`proxy guard: ${cfg.killSwitch ? "armed" : "off"}  (trucvpn configure --kill-switch true|false)`);
    console.log(formatPlan(plan, { mode }));
    console.log("");
    console.log(`nothing was changed. To run these: trucvpn kill-switch --${mode === "revert" ? "revert" : "apply"}`);
    return;
  }

  const result = await executePlan(plan, { mode, confirm: true });
  if (flags.json) {
    console.log(JSON.stringify({ mode, plan, result }, null, 2));
  } else {
    for (const s of result.executed) {
      console.log(`${s.ok ? "ok  " : "FAIL"} ${s.command}`);
      if (s.error) {
        console.log(`     ${s.error}`);
      }
    }
    if (!result.ok) {
      console.log(`error: ${result.error}`);
      if (result.hint) {
        console.log(`  ${result.hint}`);
      }
    } else if (mode === "apply") {
      console.log("kill switch rules are in force. They survive TrucVPN exiting.");
      console.log("Remove them with: trucvpn kill-switch --revert");
    } else {
      console.log("kill switch rules removed.");
    }
  }
  if (!result.ok) {
    process.exitCode = 1;
  }
}

/** Which endpoints must stay reachable while everything else is blocked. */
async function killSwitchTargets(cfg, flags) {
  const exits = await listExits(cfg);
  const st = await session.status();
  const activeExit = st.connected ? st.exit : st.session_file && st.session_file.exit;
  return selectTargets({
    config: cfg,
    exits,
    activeExit,
    exitId: flags.exit || flags.e ? String(flags.exit || flags.e) : null,
    allExits: isTrue(flags["all-exits"])
  });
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
  const s = await session.connect({
    exitId: direct.id,
    allowDirect: isTrue(flags["allow-direct"]),
    json: true
  });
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

/** `--flag`, `--flag true`, `--flag 1`, `--flag yes` are all true; `--flag false` is not. */
function isTrue(value) {
  if (value === true) {
    return true;
  }
  if (typeof value !== "string") {
    return false;
  }
  return ["true", "1", "yes", "on"].includes(value.trim().toLowerCase());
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
