"use strict";

/**
 * Ordered exit preference with automatic failover.
 *
 * A session used to resolve one exit at connect time and pin it for its whole
 * lifetime: `getExit()` handed the proxies the same object forever. If the
 * share node behind it went away five minutes later, every dial through it
 * failed - SOCKS answered 0x05, the HTTP proxy answered 502 - while `status`
 * still reported a healthy connection. The only cure was disconnect/reconnect
 * by hand.
 *
 * A chain is the ordered list of exits the session may use, most preferred
 * first. Dialing walks it: the active hop is tried, and a hop that cannot take
 * the connection is put on a cooldown and the next one takes over mid-session.
 * When a more preferred hop's cooldown expires it is tried again first, so the
 * session drifts back up the list on its own - no timers, no background health
 * loop to leak.
 */

const DEFAULTS = {
  /** Cooldown after a hop's first failure. Doubles per consecutive failure. */
  cooldownMs: 15_000,
  /** Ceiling for the backoff above. */
  maxCooldownMs: 300_000,
  /** Consecutive failed dials before a hop is taken out of rotation. */
  failuresToTrip: 1,
  /**
   * Per-hop dial timeout. `null` keeps the upstream dialer's own default. A
   * share node that accepts TCP but never answers the handshake stalls the
   * whole chain for that long before the next hop is tried, so a session with
   * many hops may want this shorter than the 15s default.
   */
  dialTimeoutMs: null,
  /** Append catalog exits the preference list did not name. */
  autoFill: true,
  /**
   * Append the local `direct` exit as the last hop. Direct means "no
   * residential exit at all", so it is only ever a last resort - but dropping
   * the connection entirely is worse, and falling back to direct is what the
   * session already did implicitly. A preference list that names direct
   * explicitly keeps it wherever the user put it.
   */
  allowDirect: true,
  now: Date.now
};

function resolveOptions(options = {}) {
  const merged = { ...DEFAULTS, ...options };
  if (typeof merged.now !== "function") {
    merged.now = DEFAULTS.now;
  }
  for (const key of ["cooldownMs", "maxCooldownMs"]) {
    const value = Number(merged[key]);
    merged[key] = Number.isFinite(value) && value >= 0 ? value : DEFAULTS[key];
  }
  const trip = Number(merged.failuresToTrip);
  merged.failuresToTrip = Number.isFinite(trip) && trip >= 1 ? Math.floor(trip) : DEFAULTS.failuresToTrip;
  if (merged.maxCooldownMs < merged.cooldownMs) {
    merged.maxCooldownMs = merged.cooldownMs;
  }
  return merged;
}

/** `"vn, mock-sg-1"`, `["vn", "mock-sg-1"]` and `"vn"` all mean the same list. */
function parsePreference(value) {
  if (value === null || value === undefined || value === false) {
    return [];
  }
  const parts = Array.isArray(value) ? value : String(value).split(/[,\s]+/);
  const seen = new Set();
  const tokens = [];
  for (const part of parts) {
    const token = String(part == null ? "" : part).trim();
    if (!token) {
      continue;
    }
    const key = token.toLowerCase();
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    tokens.push(token);
  }
  return tokens;
}

function isDirect(exit) {
  return String((exit && exit.protocol) || "").toLowerCase() === "direct";
}

/** Same ordering the catalog has always used: latency, with load as a nudge. */
function byQuality(a, b) {
  const sa = Number(a.latency_ms ?? 9999) + Number(a.load || 0) * 100;
  const sb = Number(b.latency_ms ?? 9999) + Number(b.load || 0) * 100;
  return sa - sb || String(a.id).localeCompare(String(b.id));
}

/**
 * Exits a single preference token refers to, best first.
 * A token is an exit id, a region code, a substring of the exit name, or one
 * of the wildcards `auto` (every remaining residential exit) and `direct`.
 */
function matchToken(exits, token) {
  const key = String(token || "").trim().toLowerCase();
  if (!key) {
    return [];
  }
  if (key === "auto" || key === "*") {
    return exits.filter((e) => !isDirect(e)).sort(byQuality);
  }
  if (key === "direct" || key === "local") {
    const direct = exits.filter(isDirect);
    if (direct.length) {
      return direct;
    }
  }
  const byId = exits.filter((e) => String(e.id || "").toLowerCase() === key);
  if (byId.length) {
    return byId;
  }
  const byRegion = exits.filter((e) => String(e.region || "").toLowerCase() === key);
  if (byRegion.length) {
    return byRegion.sort(byQuality);
  }
  return exits
    .filter(
      (e) =>
        String(e.id || "").toLowerCase().includes(key) ||
        String(e.name || "").toLowerCase().includes(key)
    )
    .sort(byQuality);
}

/**
 * Turn a preference list into hops.
 *
 * Returns `{ hops, unresolved }`. A token nothing matched is reported rather
 * than dropped: a typo in `~/.trucvpn/config.json` silently shrinking the
 * chain is exactly the failure this feature exists to prevent.
 */
function resolveChain(exits, preference, options = {}) {
  const opts = resolveOptions(options);
  const catalog = (Array.isArray(exits) ? exits : []).filter((e) => e && e.id);
  const tokens = parsePreference(preference);
  const hops = [];
  const taken = new Set();
  const unresolved = [];

  const push = (exit, source, token) => {
    const id = String(exit.id);
    if (taken.has(id)) {
      return;
    }
    taken.add(id);
    hops.push({
      position: hops.length,
      id,
      exit,
      source,
      token: token || null,
      region: exit.region || null,
      protocol: exit.protocol || "direct",
      last_resort: isDirect(exit)
    });
  };

  for (const token of tokens) {
    const matched = matchToken(catalog, token);
    if (!matched.length) {
      unresolved.push(token);
      continue;
    }
    for (const exit of matched) {
      push(exit, "preference", token);
    }
  }

  if (opts.autoFill) {
    for (const exit of catalog.filter((e) => !isDirect(e)).sort(byQuality)) {
      push(exit, "auto", null);
    }
  }

  // Direct is appended last and only as a safety net. Auto-fill never adds it
  // on its own, so "no upstream at all" cannot end up ahead of a share exit
  // just because it reports 1ms.
  if (opts.allowDirect) {
    for (const exit of catalog.filter(isDirect)) {
      push(exit, "fallback", null);
    }
  }

  hops.forEach((hop, index) => {
    hop.position = index;
  });

  return { hops, unresolved };
}

/**
 * The live chain: hop order plus per-hop health.
 *
 * `dial()` is a drop-in for `connectViaExit(exit, host, port)` from the
 * proxies' point of view - it just may answer from a different exit than the
 * previous call did.
 */
class HopChain {
  constructor(hops = [], options = {}) {
    this.options = resolveOptions(options);
    this.hops = hops.map((hop, index) => ({ ...hop, position: index }));
    this.state = new Map();
    for (const hop of this.hops) {
      this.state.set(hop.id, {
        failures: 0,
        cooldown_until: 0,
        dials: 0,
        last_error: null,
        last_ok_at: null,
        last_failed_at: null
      });
    }
    this.activeId = this.hops.length ? this.hops[0].id : null;
    this.switches = [];
  }

  static from(exits, preference, options = {}) {
    const { hops, unresolved } = resolveChain(exits, preference, options);
    const chain = new HopChain(hops, options);
    chain.unresolved = unresolved;
    return chain;
  }

  get length() {
    return this.hops.length;
  }

  now() {
    return this.options.now();
  }

  hop(id) {
    return this.hops.find((h) => h.id === id) || null;
  }

  active() {
    return this.hop(this.activeId);
  }

  /** What `getExit()` hands the proxies right now. */
  activeExit() {
    const hop = this.active();
    return hop ? hop.exit : null;
  }

  isCoolingDown(id, now = this.now()) {
    const state = this.state.get(id);
    return Boolean(state && state.cooldown_until > now);
  }

  /**
   * Most preferred hop that is not cooling down, and make it active.
   * Returns null when every hop is cooling down.
   */
  select(now = this.now()) {
    const usable = this.hops.filter((hop) => !this.isCoolingDown(hop.id, now));
    const next = usable[0] || null;
    if (next && next.id !== this.activeId) {
      this.switchTo(next, "select", now);
    } else if (next) {
      this.activeId = next.id;
    }
    return next;
  }

  switchTo(hop, reason, now = this.now()) {
    const from = this.activeId;
    this.activeId = hop.id;
    if (from === hop.id) {
      return;
    }
    const event = { at: now, from, to: hop.id, reason };
    this.switches.push(event);
    if (this.switches.length > 50) {
      this.switches.shift();
    }
    if (typeof this.options.onSwitch === "function") {
      this.options.onSwitch(event);
    }
  }

  recordSuccess(id, now = this.now()) {
    const state = this.state.get(id);
    if (!state) {
      return;
    }
    state.failures = 0;
    state.cooldown_until = 0;
    state.last_error = null;
    state.last_ok_at = now;
    state.dials += 1;
  }

  /**
   * A hop that could not take a connection. Trips it out of rotation once it
   * has failed `failuresToTrip` times in a row, with the cooldown doubling per
   * consecutive failure so a share node that is simply gone stops being
   * retried on every single request.
   */
  recordFailure(id, error, now = this.now()) {
    const state = this.state.get(id);
    if (!state) {
      return;
    }
    state.failures += 1;
    state.last_error = error ? String(error.message || error) : "dial failed";
    state.last_failed_at = now;
    if (state.failures >= this.options.failuresToTrip) {
      const factor = 2 ** Math.min(10, state.failures - this.options.failuresToTrip);
      state.cooldown_until = now + Math.min(this.options.maxCooldownMs, this.options.cooldownMs * factor);
    }
  }

  /** Mark a hop bad from something other than a dial (e.g. the connect probe). */
  markDown(id, reason, now = this.now()) {
    this.recordFailure(id, reason, now);
    if (this.activeId === id) {
      this.select(now);
    }
  }

  markUp(id, now = this.now()) {
    this.recordSuccess(id, now);
  }

  /**
   * Dial through the chain.
   *
   * `connect(exit, host, port)` defaults to the real upstream dialer; tests
   * pass their own. Every hop gets at most one attempt per call, so a dead
   * chain fails fast instead of hanging on N timeouts twice.
   */
  async dial(host, port, options = {}) {
    const connect = options.connect || require("./proxy/upstream").connectViaExit;
    const now = () => (Number.isFinite(options.now) ? options.now : this.now());
    if (!this.hops.length) {
      throw new Error("no exits available");
    }
    const connectOptions = { ...(options.connectOptions || {}) };
    const dialTimeout = Number(this.options.dialTimeoutMs);
    // An unset timeout must not read as 0 here - `Number(null)` is 0, and a 0ms
    // timeout arms a timer that fires on the next tick and rejects every dial,
    // healthy hop or not.
    if (connectOptions.timeoutMs === undefined && Number.isFinite(dialTimeout) && dialTimeout > 0) {
      connectOptions.timeoutMs = dialTimeout;
    }

    const tried = new Set();
    let lastError = null;

    for (let attempt = 0; attempt < this.hops.length; attempt++) {
      let hop = this.select(now());
      if (hop && tried.has(hop.id)) {
        hop = this.hops.find((h) => !tried.has(h.id) && !this.isCoolingDown(h.id, now())) || null;
        if (hop) {
          this.switchTo(hop, "failover", now());
        }
      }
      if (!hop) {
        break;
      }
      tried.add(hop.id);
      try {
        const socket = await connect(hop.exit, host, port, connectOptions);
        this.recordSuccess(hop.id, now());
        this.activeId = hop.id;
        return socket;
      } catch (err) {
        lastError = err;
        this.recordFailure(hop.id, err, now());
      }
    }

    // Everything either failed in this call or is still cooling down from an
    // earlier one. Give the least-recently-failed hop one more chance rather
    // than refusing traffic outright.
    const fallback = this.hops
      .filter((hop) => !tried.has(hop.id))
      .sort((a, b) => (this.state.get(a.id).cooldown_until || 0) - (this.state.get(b.id).cooldown_until || 0))[0];
    if (fallback) {
      try {
        const socket = await connect(fallback.exit, host, port, connectOptions);
        this.recordSuccess(fallback.id, now());
        this.switchTo(fallback, "last-resort", now());
        return socket;
      } catch (err) {
        lastError = err;
        this.recordFailure(fallback.id, err, now());
      }
    }

    const ids = this.hops.map((h) => h.id).join(", ");
    const detail = lastError ? `: ${lastError.message || lastError}` : "";
    throw new Error(`all exits in chain failed (${ids})${detail}`);
  }

  hopState(hop, now = this.now()) {
    const state = this.state.get(hop.id) || {};
    if (hop.id === this.activeId && !this.isCoolingDown(hop.id, now)) {
      return "active";
    }
    if (this.isCoolingDown(hop.id, now)) {
      return "cooldown";
    }
    if (state.failures > 0) {
      return "degraded";
    }
    return "standby";
  }

  /** Everything `trucvpn status` and the dashboard need to show the chain. */
  snapshot(now = this.now()) {
    const hops = this.hops.map((hop) => {
      const state = this.state.get(hop.id) || {};
      return {
        position: hop.position,
        id: hop.id,
        name: hop.exit && hop.exit.name,
        region: hop.region,
        protocol: hop.protocol,
        source: hop.source,
        token: hop.token,
        last_resort: Boolean(hop.last_resort),
        state: this.hopState(hop, now),
        failures: state.failures || 0,
        dials: state.dials || 0,
        cooldown_ms_left: Math.max(0, (state.cooldown_until || 0) - now),
        last_error: state.last_error || null
      };
    });
    const active = hops.find((h) => h.id === this.activeId) || null;
    return {
      active_hop: active,
      hops,
      length: hops.length,
      unresolved: this.unresolved || [],
      switches: this.switches.slice(-10)
    };
  }
}

module.exports = {
  DEFAULTS,
  parsePreference,
  matchToken,
  resolveChain,
  HopChain
};
