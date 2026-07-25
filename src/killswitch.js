"use strict";

/**
 * Kill switch policy for the local proxies.
 *
 * Two layers exist, and they cover different traffic:
 *
 *  1. This module - the proxy-level guard. It decides whether the local
 *     SOCKS5 / HTTP proxies are allowed to dial a target through the exit
 *     they currently hold. When the exit is "direct" (no residential hop),
 *     an armed kill switch refuses the connection instead of dialing out
 *     from the user's own address. This covers every app that goes through
 *     TrucVPN.
 *
 *  2. src/firewall.js - the OS-level rules. Only the OS firewall can stop
 *     traffic that never touches the proxy at all. See docs/kill-switch.md.
 *
 * Default is off: with `enabled: false` every check passes and the data path
 * behaves exactly as it did before this module existed.
 */

const REASONS = {
  no_exit: "no exit is selected - refusing to dial from this machine directly",
  direct_exit: "exit is direct (no residential hop) - refusing to dial from this machine directly",
  direct_fallback:
    "share exit is unreachable and TrucVPN fell back to a direct dial - refusing to leave without the exit"
};

/** An exit that would send traffic straight out of the local machine. */
function isDirectExit(exit) {
  if (!exit) {
    return true;
  }
  return String(exit.protocol || "direct").toLowerCase() === "direct";
}

function classify(exit) {
  if (!exit) {
    return "no_exit";
  }
  if (!isDirectExit(exit)) {
    return null;
  }
  if (exit.source === "direct-fallback" || exit.parent_exit) {
    return "direct_fallback";
  }
  return "direct_exit";
}

/**
 * @param {object} options
 * @param {boolean} options.enabled     arm the switch (config.killSwitch)
 * @param {boolean} options.allowDirect user explicitly accepts direct dials (--allow-direct)
 */
function createKillSwitch({ enabled = false, allowDirect = false } = {}) {
  const armed = Boolean(enabled);
  const permitDirect = Boolean(allowDirect);
  let blocked = 0;
  let lastReason = null;
  let lastBlockedAt = null;

  /** Decide without recording - used by connect() before anything is started. */
  function check(exit) {
    if (!armed || permitDirect) {
      return { allowed: true, reason: null, message: null };
    }
    const reason = classify(exit);
    if (!reason) {
      return { allowed: true, reason: null, message: null };
    }
    return { allowed: false, reason, message: REASONS[reason] };
  }

  /** Decide and count the denial - used on the data path. */
  function guard(exit) {
    const verdict = check(exit);
    if (!verdict.allowed) {
      blocked += 1;
      lastReason = verdict.reason;
      lastBlockedAt = new Date().toISOString();
    }
    return verdict;
  }

  return {
    enabled: armed,
    allowDirect: permitDirect,
    check,
    guard,
    /** True when the switch is armed AND actually able to refuse something. */
    get enforcing() {
      return armed && !permitDirect;
    },
    snapshot() {
      return {
        enabled: armed,
        allow_direct: permitDirect,
        enforcing: armed && !permitDirect,
        blocked_connections: blocked,
        last_block_reason: lastReason,
        last_block_at: lastBlockedAt
      };
    }
  };
}

/** Neutral guard used when a caller passes nothing (keeps old behaviour). */
const PASSTHROUGH = createKillSwitch({ enabled: false });

module.exports = { createKillSwitch, isDirectExit, PASSTHROUGH, REASONS };
