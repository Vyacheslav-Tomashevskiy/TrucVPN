"use strict";

const os = require("node:os");
const fs = require("node:fs");
const path = require("node:path");

// Isolate the state dir before src/config is loaded (it reads homedir once).
const stateHome = fs.mkdtempSync(path.join(os.tmpdir(), "trucvpn-ks-"));
process.env.HOME = stateHome;
process.env.USERPROFILE = stateHome;

const { describe, it, beforeEach, after } = require("node:test");
const assert = require("node:assert/strict");
const net = require("node:net");

const { saveConfig } = require("../src/config");
const session = require("../src/session");

const SOCKS_PORT = 18990;
const HTTP_PORT = 18991;

function baseConfig(extra) {
  return saveConfig({
    localSocksPort: SOCKS_PORT,
    localHttpPort: HTTP_PORT,
    // nothing listens here, so every share exit falls back to a direct dial
    shareDiscoveryUrl: "http://127.0.0.1:19999",
    ...extra
  });
}

function portOpen(port) {
  return new Promise((resolve) => {
    const s = net.connect({ host: "127.0.0.1", port }, () => {
      s.destroy();
      resolve(true);
    });
    s.on("error", () => resolve(false));
    s.setTimeout(500, () => {
      s.destroy();
      resolve(false);
    });
  });
}

describe("session + kill switch", () => {
  beforeEach(async () => {
    await session.disconnect();
  });

  after(async () => {
    await session.disconnect();
    fs.rmSync(stateHome, { recursive: true, force: true });
  });

  it("off (default): the direct fallback still happens, exactly as before", async () => {
    baseConfig({ killSwitch: false });
    const s = await session.connect({ exitId: "mock-vn-hcm", json: true });
    const st = s.status();
    assert.equal(st.connected, true);
    assert.equal(st.exit.source, "direct-fallback");
    assert.equal(st.kill_switch, false);
    assert.equal(st.kill_switch_state.enforcing, false);
    await session.disconnect();
  });

  it("armed: the silent direct fallback is refused before any port is opened", async () => {
    baseConfig({ killSwitch: true });
    await assert.rejects(
      () => session.connect({ exitId: "mock-vn-hcm", json: true }),
      (err) => {
        assert.equal(err.code, "KILL_SWITCH");
        assert.equal(err.reason, "direct_fallback");
        assert.match(err.hint, /--allow-direct/);
        return true;
      }
    );
    assert.equal(await portOpen(SOCKS_PORT), false, "no local proxy may be left listening");
    assert.equal(await portOpen(HTTP_PORT), false);
    assert.equal((await session.status()).connected, false);
  });

  it("armed: asking for the direct exit by name is refused too", async () => {
    baseConfig({ killSwitch: true });
    await assert.rejects(
      () => session.connect({ exitId: "direct-local", json: true }),
      (err) => {
        assert.equal(err.reason, "direct_exit");
        return true;
      }
    );
  });

  it("armed + allowDirect: connects, and status admits the switch is overridden", async () => {
    baseConfig({ killSwitch: true });
    const s = await session.connect({ exitId: "direct-local", allowDirect: true, json: true });
    const st = s.status();
    assert.equal(st.connected, true);
    assert.equal(st.kill_switch, true);
    assert.equal(st.kill_switch_state.enforcing, false);
    assert.equal(st.kill_switch_state.allow_direct, true);
    await session.disconnect();
  });

  it("armed: a failed connect leaves no session file behind", async () => {
    baseConfig({ killSwitch: true });
    await session.disconnect();
    await assert.rejects(() => session.connect({ exitId: "mock-vn-hcm", json: true }));
    const st = await session.status();
    assert.equal(st.connected, false);
    assert.equal(st.session_file, null);
    assert.equal(st.kill_switch, true, "status must report the armed switch while disconnected");
  });
});
