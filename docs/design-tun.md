# Optional kernel TUN path (Wintun / WireGuard) — design + stub

Status: **design + driverless stub**. The shipping data path is unchanged: everything
still goes through the local SOCKS5 / HTTP CONNECT proxies in `src/proxy/`. Nothing in
this document is wired into `connect()`.

Code: [`src/tun.js`](../src/tun.js) · tests: [`tests/tun.test.js`](../tests/tun.test.js) ·
CLI: `trucvpn tun status|plan|config|keygen`.

## 1. Why a second path at all

The proxy path is what makes TrucVPN work today with zero install: any app that speaks
SOCKS5 or honours the system proxy is covered, and a share exit is just a TCP endpoint.
That also fixes its ceiling:

| Limitation of the proxy path | Consequence |
| --- | --- |
| TCP only | QUIC/HTTP3, WireGuard-in-WireGuard, games, VoIP and plain UDP DNS never traverse the exit |
| Opt-in per app | Anything that ignores proxy settings (most native apps, updaters, telemetry) leaves via the physical interface |
| No ICMP | `ping`/traceroute through the exit is impossible, so users cannot sanity-check the tunnel |
| Leak surface | Every non-proxy-aware socket is a leak; the kill switch (`src/killswitch.js`) can only refuse what it sees |

A kernel TUN interface removes all four: the OS routing table sends every packet to us,
regardless of the application.

The cost is equally concrete: a driver on Windows, root or an entitlement everywhere else,
an installer, code signing, and a whole class of failure modes (routing loops, DNS leaks,
MTU black holes) that simply do not exist for a userspace proxy. That is why this lands as
**an option next to the proxy, never a replacement**, and why it ships behind a stub first.

## 2. Non-goals

- Replacing SOCKS5/HTTP as the default. `trucvpn connect` behaviour does not change.
- Bundling a driver, an installer, or a signed service in this repo.
- Per-app routing on the TUN path (see §8 — it needs a different mechanism per OS).
- Implementing the WireGuard protocol in JavaScript. We drive an existing implementation.

## 3. Platform backends

| OS | Interface | Implementation we drive | Privilege |
| --- | --- | --- | --- |
| Windows 10/11 | Wintun adapter | `wireguard.exe /installtunnelservice` (WireGuardNT) or `wintun.dll` directly | Admin once, then a service |
| Linux | `/dev/net/tun` | in-kernel `wireguard` module via `wg-quick`, fallback `wireguard-go` | root or `CAP_NET_ADMIN` |
| macOS | `utun` | `wireguard-go` + `wg-quick`, or NetworkExtension for the App Store build | root, or a signed NE entitlement |
| Android | `VpnService` | `tunnel-android` (GoBackend) | user consent dialog, no root |
| iOS | `NEPacketTunnelProvider` | `wireguard-apple` | entitlement, no root |

`detectTunSupport()` reports which of these could apply on the current host. It is a
read-only probe — `fs.existsSync` plus `os` — and never loads a library:

```
$ trucvpn tun status
tun path: stub (data path stays SOCKS5 127.0.0.1:17880)
  driver     tun  available=true  privileged=true
  reason     /dev/net/tun present
  refuses    exit has no endpoint host - share catalog does not advertise a WireGuard listener yet
  refuses    exit advertises no WireGuard public key (tun_public_key)
  refuses    kernel path is a stub in this build - SOCKS5/HTTP remains the data path
```

On Windows the probe looks for `wintun.dll` next to the binary, in `System32`, or wherever
`TRUCVPN_WINTUN_DLL` points. On macOS `utun` is in the kernel, so the probe reports the
real gate instead: root or a NetworkExtension entitlement. `implemented` is `false` on
every platform in this build — a machine that *could* run the path is not the same as a
build that *has* it, and conflating the two is how a client ends up reporting a tunnel it
does not have.

## 4. Keys and identity

WireGuard identity is a Curve25519 keypair per peer. `src/tun.js` generates it with
`node:crypto` (`x25519`) — no `wg` binary, no native module, so it works in CI and on a
user machine that has no WireGuard installed at all.

Two details that matter and are covered by tests:

- **Clamping.** The private key is clamped (`k[0] &= 248; k[31] &= 127; k[31] |= 64`) and
  the public key is derived *from the clamped bytes*, so `generateKeypair()` produces
  exactly what `wg genkey | wg pubkey` would. An unclamped key would still "work" until
  a peer compared public keys and disagreed.
- **Validation.** `isValidKey()` rejects anything that is not 32 bytes of base64, so a
  truncated or pasted-with-newline key fails at config-render time instead of becoming a
  silently non-handshaking peer.

Key lifecycle:

1. The client generates its keypair locally. The private key never leaves the device and
   is never written by this module — `trucvpn tun keygen` prints it.
2. The client registers its **public** key with the share node, authenticated by the exit
   auth token already specified in [`EXIT_AUTH_HANDSHAKE.md`](../EXIT_AUTH_HANDSHAKE.md).
   The kernel path needs no new authentication scheme; it needs one new field in the
   registration response.
3. The exit answers with its own public key, endpoint, assigned tunnel address and DNS.
4. Optional `PresharedKey` (`wg genpsk`) adds a symmetric layer per peer pair.

Catalog impact — three optional fields on an exit descriptor (`data/exits.sample.json`),
absent today, which is exactly why `tun plan` refuses:

```json
{ "tun_public_key": "<base64>", "tun_host": "203.0.113.7", "tun_port": 51820 }
```

## 5. Routing plan, and the loop that eats every naive implementation

`AllowedIPs = 0.0.0.0/0` is the intuitive "route everything" answer and it is wrong: the
encrypted packets addressed to the exit endpoint match that route too, so they are fed
back into the tunnel that is trying to reach the endpoint. The connection dies the moment
it comes up.

`buildTunnelPlan()` therefore computes AllowedIPs as **the default route minus what must
stay on the physical interface**:

- the exit endpoint (`203.0.113.7/32`) — the loop above;
- the host's own LAN prefixes, derived from netmasks via `os.networkInterfaces()` — losing
  the LAN means losing printers, NAS, and the router's admin page;
- loopback `127.0.0.0/8`, link-local `169.254.0.0/16`, multicast `224.0.0.0/4`, broadcast;
- anything the user pinned in `tunExcludeRoutes`.

Overlapping exclusions are collapsed first (`dedupeCidrs`), then subtracted
(`subtractRoutes`) into a minimal CIDR set. The test suite asserts the invariant that
matters: **tunnelled ∪ direct covers the entire IPv4 space with nothing in between**, so
no packet can fall outside both route sets.

For an exit advertising the §4 fields (`203.0.113.7:51820`), `trucvpn tun config --exit ID`
renders:

```
[Interface]
Address = 10.77.0.2/32
DNS = 10.77.0.1
MTU = 1420
PrivateKey = <client-private-key>

[Peer]
PublicKey = <exit-public-key>
Endpoint = 203.0.113.7:51820
AllowedIPs = 0.0.0.0/5, 8.0.0.0/7, 10.0.0.0/9, ... , ::/0
PersistentKeepalive = 25
```

`wgQuickCommands()` prints the commands an operator would run (`wg-quick up` /
`wireguard.exe /installtunnelservice`). It never executes them; running an elevated
command as a side effect of a status query is not something a VPN client should do.

## 6. MTU

Default 1420 = 1500 − 80, the worst-case WireGuard overhead over IPv6. Too high and large
packets are silently dropped when PMTUD is filtered — the classic "SSH works, HTTPS
hangs". A live implementation should probe with DF-set packets and lower to 1280 on
mobile networks. Configurable through `tunMtu`.

## 7. DNS

With a kernel path the resolver has to move inside the tunnel, or every lookup leaks the
browsing history to the local network's DNS server while the traffic itself is tunnelled.

- Linux/macOS: `wg-quick` `DNS =` (resolvconf / `scutil`).
- Windows: NRPT rules via the WireGuard service; the interface metric alone is not enough
  because Windows queries all adapters in parallel.
- Every platform: block port 53 to anything except the tunnel resolver while the tunnel is
  up — the same rule set `src/firewall.js` already plans for the kill switch.

## 8. Split tunnelling

`splitTunnel` in the config is a **per-app** list (`config/per-app-tunnel.conf`), and a
routing table cannot express "Chrome yes, Steam no" — routes are per destination. On the
TUN path that becomes:

- Windows: WFP callout or `AppContainer` loopback exemptions, i.e. a driver-side filter;
- Linux: `cgroup v2` + `ip rule` policy routing per cgroup;
- macOS: `NEAppProxyProvider` (a different provider type than the packet tunnel);
- Android: `VpnService.addAllowedApplication()` — the only clean one.

Destination-based split tunnelling (`tunExcludeRoutes`) works today in the plan. App-based
split tunnelling stays on the proxy path until one of the above is implemented; that is a
deliberate boundary, not an oversight.

## 9. Interaction with the kill switch

The kill switch (`src/killswitch.js`, `src/firewall.js`) currently guards the proxy path by
refusing direct dials. On a TUN path the same policy is enforced one layer down: firewall
rules that permit outbound traffic only on the tunnel interface plus the endpoint host
route. The plan already carries both pieces (`peer.endpoint`, `peer.keep_direct`), so the
firewall planner can consume it unchanged.

## 10. Failure modes to handle before enabling live mode

| Failure | Symptom | Mitigation |
| --- | --- | --- |
| Routing loop | tunnel drops instantly after handshake | endpoint excluded from AllowedIPs (§5) |
| MTU black hole | small requests fine, large stall | probe + clamp to 1280 (§6) |
| DNS leak | traffic tunnelled, lookups local | tunnel resolver + port 53 rules (§7) |
| Driver missing / unsigned | interface never appears | `detectTunSupport()` refuses before any state change |
| Crash with routes installed | machine offline after exit | restore routes from a saved snapshot on next start; never leave a default route pointing at a dead interface |
| Sleep / network change | stale endpoint, silent black hole | re-resolve endpoint, `PersistentKeepalive = 25` for NAT |

## 11. What the stub does, and what it refuses

`createTunPath()` returns a handle with `plan()`, `up()`, `down()`, `status()`.

- In **stub mode** `up()` allocates nothing and returns `simulated: true`,
  `carries_traffic: false`. Callers cannot mistake it for a live tunnel.
- In **live mode** `up()` throws `TunUnavailableError` (`code: TUN_UNAVAILABLE`) with the
  detection reason attached, on every platform, including one where the driver is present.
  This build has no kernel path, so it says so instead of returning a plausible object.

That refusal is the point of the stub. The `plan()` output, the key handling and the route
math are real and tested; the packet path is honestly absent.

## 12. Staged rollout

1. **This PR** — detection, keys, route/config planning, CLI, tests. No driver, no data path.
2. Share side: advertise `tun_public_key` / `tun_host` / `tun_port` and register client
   public keys against the existing exit auth token.
3. Linux behind `--experimental-tun`: drive `wg-quick` with a generated config, keep the
   proxy path running, compare reachability before switching the default route.
4. Windows: bundle Wintun, install the tunnel service from an elevated helper, put the
   firewall rules from §9 under the same flag.
5. Only then consider making it the default, per platform, and only where the kill switch
   is enforced at the firewall layer.

## 13. Testing without drivers

`tests/tun.test.js` (31 tests) runs on any CI runner because every OS-dependent input is
injectable: `detectTunSupport({ platform, env, exists, uid })` and
`buildTunnelPlan({ interfaces })`. That covers Windows/Linux/macOS/unknown detection,
key clamping and X25519 agreement, CIDR subtraction, endpoint-loop prevention, config
render, and both refusal paths — with no privileges and no `/dev/net/tun`.
