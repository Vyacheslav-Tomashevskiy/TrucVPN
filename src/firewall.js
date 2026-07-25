"use strict";

const dns = require("node:dns").promises;
const net = require("node:net");

/**
 * OS firewall rules for the kill switch.
 *
 * The proxy-level guard (src/killswitch.js) can only speak for traffic that
 * goes through TrucVPN. Anything that ignores the proxy - a QUIC connection,
 * an app with its own network stack, the OS itself - never reaches us. Only
 * the OS firewall can stop that, and only with administrator rights.
 *
 * So this module does not silently run anything. It BUILDS a plan: the exact
 * commands that would block all outbound traffic except loopback and the exit
 * you are connected to, plus the exact commands that undo it. `trucvpn
 * kill-switch` prints that plan; `--apply` is the only path that executes it.
 */

const DEFAULT_RULE_NAME = "TrucVPN-KillSwitch";

/** Resolve a host to literal addresses (a rule cannot take a hostname). */
async function resolveHost(host, lookup = dns.lookup) {
  const value = String(host || "").trim();
  if (!value) {
    return [];
  }
  if (net.isIP(value)) {
    return [value];
  }
  try {
    const found = await lookup(value, { all: true });
    return [...new Set(found.map((r) => r.address))];
  } catch {
    return [];
  }
}

function normalizeTargets(targets) {
  const seen = new Set();
  const out = [];
  for (const t of targets || []) {
    if (!t || !t.host || !t.port) {
      continue;
    }
    const key = `${t.host}:${t.port}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push({ id: t.id || key, label: t.label || t.id || key, host: String(t.host), port: Number(t.port) });
  }
  return out;
}

/**
 * @returns {Promise<object>} plan - never executed by this call
 */
async function buildFirewallPlan({
  platform = process.platform,
  targets = [],
  ruleName = DEFAULT_RULE_NAME,
  allowLan = false,
  allowDns = false,
  lookup
} = {}) {
  const wanted = normalizeTargets(targets);
  const resolved = [];
  const warnings = [];

  for (const t of wanted) {
    const addresses = await resolveHost(t.host, lookup);
    if (!addresses.length) {
      warnings.push(
        `could not resolve ${t.host} (${t.label}) - no rule generated for it; applying now would cut this exit off too`
      );
    }
    resolved.push({ ...t, addresses });
  }

  const plan = {
    platform,
    rule_name: ruleName,
    requires_admin: true,
    allow_lan: Boolean(allowLan),
    allow_dns: Boolean(allowDns),
    targets: resolved,
    files: [],
    apply: [],
    revert: [],
    notes: [],
    warnings,
    complete: false
  };

  const usable = resolved.filter((t) => t.addresses.length);
  if (!usable.length) {
    // Revert steps are still generated below - you must be able to unblock a
    // machine whose session is already gone.
    plan.warnings.push("no reachable exit address to allow - a plan without one would block the exit as well");
    plan.notes.push("connect first (trucvpn connect), then run trucvpn kill-switch again");
  }

  if (platform === "win32") {
    buildWindows(plan, usable);
  } else if (platform === "linux") {
    buildLinux(plan, usable);
  } else if (platform === "darwin") {
    buildDarwin(plan, usable);
  } else {
    plan.warnings.push(`no rule template for platform "${platform}" - see docs/kill-switch.md to write rules by hand`);
    return plan;
  }

  plan.complete = plan.apply.length > 0 && usable.length > 0 && !plan.warnings.length;
  plan.notes.push("rules stay in force after TrucVPN exits - that is the point; revert with: trucvpn kill-switch --revert");
  plan.notes.push("run trucvpn kill-switch --revert before rebooting into a network you need unfiltered");
  return plan;
}

function step(description, command) {
  return { description, command };
}

function buildWindows(plan, targets) {
  const name = plan.rule_name;
  // Every rule carries the SAME name on purpose: netsh allows duplicates and
  // `delete rule name="..."` removes all of them in one call, so --revert works
  // even from a fresh shell that knows nothing about the exits that were open.
  if (targets.length) {
    plan.apply.push(
      step(
        "block every outbound connection by default (inbound policy untouched)",
        "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound"
      ),
      step(
        "allow loopback so the local SOCKS5/HTTP proxies and the dashboard keep working",
        `netsh advfirewall firewall add rule name="${name}" dir=out action=allow remoteip=127.0.0.1`
      )
    );
    for (const t of targets) {
      plan.apply.push(
        step(
          `allow the exit ${t.label}`,
          `netsh advfirewall firewall add rule name="${name}" dir=out action=allow protocol=TCP ` +
            `remoteip=${t.addresses.join(",")} remoteport=${t.port}`
        )
      );
    }
    if (plan.allow_lan) {
      plan.apply.push(
        step(
          "allow the local subnet (printers, NAS, remote desktop into this machine)",
          `netsh advfirewall firewall add rule name="${name}" dir=out action=allow remoteip=LocalSubnet`
        )
      );
    }
    if (plan.allow_dns) {
      plan.apply.push(
        step(
          "allow plain DNS (this is a DNS leak - your resolver sees every lookup)",
          `netsh advfirewall firewall add rule name="${name}" dir=out action=allow protocol=UDP remoteport=53`
        )
      );
    }
  }
  plan.revert.push(
    step("delete every TrucVPN kill switch rule", `netsh advfirewall firewall delete rule name="${name}"`),
    step(
      "restore the default outbound policy",
      "netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"
    )
  );
  plan.notes.push("run these from an elevated Command Prompt or PowerShell (Run as administrator)");
}

function buildLinux(plan, targets) {
  const table = `inet ${tableName(plan.rule_name)}`;
  if (targets.length) {
    plan.apply.push(
      step("create a dedicated table so nothing else in your ruleset is touched", `nft add table ${table}`),
      step(
        "drop outbound traffic by default",
        `nft 'add chain ${table} output { type filter hook output priority 0 ; policy drop ; }'`
      ),
      step("allow loopback (local proxies, dashboard)", `nft add rule ${table} output oifname "lo" accept`)
    );
    for (const t of targets) {
      for (const addr of t.addresses) {
        const family = net.isIPv6(addr) ? "ip6" : "ip";
        plan.apply.push(
          step(
            `allow the exit ${t.label} (${addr}:${t.port})`,
            `nft add rule ${table} output ${family} daddr ${addr} tcp dport ${t.port} accept`
          )
        );
      }
    }
    if (plan.allow_lan) {
      plan.apply.push(
        step(
          "allow RFC1918 LAN (keeps an SSH session from your own network alive)",
          `nft add rule ${table} output ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept`
        )
      );
    }
    if (plan.allow_dns) {
      plan.apply.push(
        step(
          "allow plain DNS (this is a DNS leak - your resolver sees every lookup)",
          `nft add rule ${table} output udp dport 53 accept`
        )
      );
    }
  }
  plan.revert.push(step("remove the whole table in one shot", `nft delete table ${table}`));
  plan.notes.push("run as root (sudo); nftables is assumed - the iptables equivalent is in docs/kill-switch.md");
  plan.notes.push("existing connections are dropped too, including SSH - use --allow-lan on a remote machine");
}

function buildDarwin(plan, targets) {
  const anchor = anchorName(plan.rule_name);
  const file = `/etc/pf.anchors/${anchor}`;
  const lines = ["block drop out all", "pass out on lo0 all"];
  for (const t of targets) {
    for (const addr of t.addresses) {
      lines.push(`pass out proto tcp from any to ${addr} port ${t.port}`);
    }
  }
  if (plan.allow_lan) {
    lines.push("pass out to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }");
  }
  if (plan.allow_dns) {
    lines.push("pass out proto udp to any port 53");
  }
  if (targets.length) {
    plan.files.push({ path: file, content: lines.join("\n") + "\n", mode: 0o644 });
    plan.apply.push(
      step(`write the anchor file ${file}`, `cat ${file}   # written by trucvpn kill-switch --apply`),
      step("load the anchor", `pfctl -a ${anchor} -f ${file}`),
      step("make sure pf is enabled", "pfctl -E")
    );
  }
  plan.revert.push(
    step("flush the anchor", `pfctl -a ${anchor} -F rules`),
    step("remove the anchor file", `rm -f ${file}`)
  );
  plan.notes.push("run as root (sudo)");
  plan.notes.push(
    `the anchor must be referenced from /etc/pf.conf once: anchor "${anchor}" - see docs/kill-switch.md`
  );
}

function tableName(ruleName) {
  return String(ruleName).toLowerCase().replace(/[^a-z0-9]+/g, "_");
}

function anchorName(ruleName) {
  return String(ruleName).toLowerCase().replace(/[^a-z0-9]+/g, "-");
}

function formatPlan(plan, { mode = "apply" } = {}) {
  const steps = mode === "revert" ? plan.revert : plan.apply;
  const out = [];
  out.push(`kill switch firewall plan (${plan.platform})  rules=${plan.rule_name}  mode=${mode}`);
  for (const t of plan.targets) {
    out.push(`  exit ${t.label}  ${t.host}:${t.port} -> ${t.addresses.join(", ") || "UNRESOLVED"}`);
  }
  out.push("");
  if (!steps.length) {
    out.push("  (nothing to run)");
  }
  for (const s of steps) {
    out.push(`  # ${s.description}`);
    out.push(`  ${s.command}`);
  }
  for (const f of plan.files) {
    out.push("");
    out.push(`  # file ${f.path}`);
    for (const line of f.content.trimEnd().split("\n")) {
      out.push(`  | ${line}`);
    }
  }
  for (const w of plan.warnings) {
    out.push(`  ! ${w}`);
  }
  for (const n of plan.notes) {
    out.push(`  - ${n}`);
  }
  return out.join("\n");
}

/**
 * Execute a plan. Nothing runs unless `confirm` is true, and an incomplete
 * plan (unresolved exit) is refused outright - applying it would block the
 * exit as well and leave the machine with no way out.
 */
async function executePlan(plan, { mode = "apply", confirm = false, runner, writeFile } = {}) {
  const steps = mode === "revert" ? plan.revert : plan.apply;
  if (!confirm) {
    return { ok: false, executed: [], error: "refusing to run without explicit confirmation" };
  }
  if (mode === "apply" && !plan.complete) {
    return { ok: false, executed: [], error: `plan is incomplete: ${plan.warnings.join("; ") || "unknown reason"}` };
  }
  const run = runner || defaultRunner;
  const write = writeFile || defaultWriteFile;
  const executed = [];
  if (mode === "apply") {
    for (const f of plan.files) {
      await write(f.path, f.content, f.mode);
      executed.push({ description: `write ${f.path}`, command: `(file) ${f.path}`, ok: true });
    }
  }
  for (const s of steps) {
    try {
      const result = await run(s.command);
      executed.push({ ...s, ok: true, output: result && result.stdout ? String(result.stdout).trim() : "" });
    } catch (err) {
      executed.push({ ...s, ok: false, error: err.message });
      return {
        ok: false,
        executed,
        error: `step failed: ${s.command}`,
        hint: mode === "apply" ? "run: trucvpn kill-switch --revert" : "remove the remaining rules by hand"
      };
    }
  }
  return { ok: true, executed };
}

function defaultRunner(command) {
  const { exec } = require("node:child_process");
  return new Promise((resolve, reject) => {
    exec(command, { timeout: 20000 }, (err, stdout, stderr) => {
      if (err) {
        reject(new Error(String(stderr || err.message).trim()));
        return;
      }
      resolve({ stdout, stderr });
    });
  });
}

async function defaultWriteFile(path, content, mode) {
  const fs = require("node:fs").promises;
  await fs.writeFile(path, content, { mode: mode || 0o644 });
}

/**
 * Which endpoints must stay reachable while everything else is blocked:
 * the share discovery service (otherwise the exit catalog can never refresh)
 * plus the exit(s) traffic actually leaves through.
 */
function selectTargets({ config = {}, exits = [], activeExit = null, exitId = null, allExits = false } = {}) {
  const targets = [];
  const share = shareTarget(config);
  if (share) {
    targets.push(share);
  }
  const asTarget = (exit) =>
    exit && exit.host && exit.port
      ? { id: exit.id, label: exit.name || exit.id, host: exit.host, port: exit.port }
      : null;

  if (exitId) {
    const found = exits.find((e) => e.id === exitId);
    if (!found) {
      throw new Error(`unknown exit: ${exitId}`);
    }
    const t = asTarget(found);
    if (t) {
      targets.push(t);
    }
    return targets;
  }
  if (activeExit && !allExits) {
    const t = asTarget(activeExit);
    if (t) {
      targets.push(t);
      return targets;
    }
  }
  for (const exit of exits) {
    const t = asTarget(exit);
    if (t) {
      targets.push(t);
    }
  }
  return targets;
}

function shareTarget(config) {
  try {
    const url = new URL(config.shareDiscoveryUrl);
    return {
      id: "share-discovery",
      label: "MRGMinner share discovery",
      host: url.hostname,
      port: Number(url.port || (url.protocol === "https:" ? 443 : 80))
    };
  } catch {
    return null;
  }
}

module.exports = {
  DEFAULT_RULE_NAME,
  buildFirewallPlan,
  selectTargets,
  executePlan,
  formatPlan,
  resolveHost
};
