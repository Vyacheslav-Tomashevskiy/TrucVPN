# Kill switch

A kill switch has one job: when the tunnel is not carrying your traffic, your
traffic does not go out at all. TrucVPN is a local SOCKS5/HTTP proxy, not a
system-wide TUN device, so honesty about what can and cannot be enforced
matters more here than in a kernel VPN.

There are two layers. **Both are off by default.**

| Layer | What it covers | What it needs |
| --- | --- | --- |
| Proxy guard (`configure --kill-switch true`) | every app that goes through the TrucVPN proxies | nothing, it is in-process |
| OS firewall rules (`kill-switch --apply`) | everything else on the machine | administrator / root |

## Why the proxy guard exists

`trucvpn connect` falls back to a direct dial when the MRGMinner share node
does not answer:

```
$ trucvpn status --json
"kill_switch": true,
"exit": { "id": "mock-vn-hcm+direct-fallback", "protocol": "direct" }
```

Before this feature the session above was reported as connected with the kill
switch on, while every request left from your own address. `killSwitch` was
stored in the config, echoed by `status` and the dashboard, and read by nothing.

With the guard armed:

* `connect` refuses to start a session whose exit is direct (`no exit`, an
  explicit `direct-*` exit, or the silent fallback). No listener is opened, so
  no app can be pointed at a proxy that would leak.
* If the exit turns direct while the session is up, the proxies refuse per
  request: SOCKS5 answers `0x02` (*connection not allowed by ruleset*) and the
  HTTP proxy answers `403` with the reason. Nothing is dialed.
* `status` counts the refusals: `kill_switch_state.blocked_connections`.

`--allow-direct` overrides it for a single run (`connect`, `demo`), and both the
connect banner and `status` then say the switch is overridden rather than
quietly reporting it as armed.

## What the proxy guard cannot do

It only sees traffic that reaches the proxy. It does **not** stop:

* apps that ignore the system proxy (most QUIC/HTTP3 traffic, many games,
  update services, anything with its own stack);
* UDP in general - SOCKS5 here is CONNECT/TCP only;
* WebRTC in a browser, which can reach peers outside the proxy;
* DNS your OS resolves for itself;
* traffic from other users or containers on the same machine;
* the moment between the OS coming up and TrucVPN starting.

That list is the reason for the second layer.

## OS firewall rules

```
trucvpn kill-switch                 # print the plan, change nothing (default)
trucvpn kill-switch --json          # same plan as JSON
trucvpn kill-switch --apply         # run it (needs admin/root)
trucvpn kill-switch --revert        # remove the rules
```

The plan blocks **all outbound traffic** except:

* loopback, so the local proxies and the dashboard keep working;
* the exit you are connected to (`--exit ID` to name one, `--all-exits` for the
  whole catalog);
* the share discovery service, otherwise the exit catalog could never refresh;
* `--allow-lan` and `--allow-dns` if you ask for them - see the caveats below.

Nothing is executed unless you pass `--apply` or `--revert`. Inspect another
platform's rules from any machine with `--platform win32|linux|darwin`.

### Rules per platform

* **Windows** - `netsh advfirewall`: outbound policy is set to block, and the
  allow rules all share the name `TrucVPN-KillSwitch`, so
  `--revert` removes them in one call even from a shell that knows nothing about
  the session that created them.
* **Linux** - `nftables`: a dedicated `inet trucvpn_killswitch` table with an
  `output` chain at `policy drop`. Your existing ruleset is untouched, and
  `--revert` is a single `nft delete table`. On an iptables-only box the
  equivalent is:

  ```
  iptables -N TRUCVPN_KS
  iptables -A OUTPUT -j TRUCVPN_KS
  iptables -A TRUCVPN_KS -o lo -j ACCEPT
  iptables -A TRUCVPN_KS -d <exit-ip> -p tcp --dport <exit-port> -j ACCEPT
  iptables -A TRUCVPN_KS -j DROP
  # revert: iptables -D OUTPUT -j TRUCVPN_KS && iptables -F TRUCVPN_KS && iptables -X TRUCVPN_KS
  ```

* **macOS** - a private `pf` anchor at `/etc/pf.anchors/trucvpn-killswitch`,
  loaded with `pfctl -a`. Reference it once from `/etc/pf.conf`:

  ```
  anchor "trucvpn-killswitch"
  ```

### Caveats you should read before `--apply`

* **The rules outlive the process.** That is the whole point - if TrucVPN
  crashes, traffic stays blocked. It also means a crash does not clean up after
  itself: run `trucvpn kill-switch --revert` when you are done.
* **Remote machines can lock you out.** The rules drop existing connections too,
  including the SSH session you are typing in. Use `--allow-lan`, or apply from
  a console you cannot lose.
* **DNS is blocked by default.** Proxied traffic does not need local DNS - a
  SOCKS5 CONNECT sends the hostname to the exit, which resolves it. `--allow-dns`
  opens UDP/53 for the rest of the OS and is a genuine DNS leak: your ISP's
  resolver sees every name you look up.
* **An exit that will not resolve blocks the plan, not your machine.** If the
  exit hostname cannot be resolved, the plan is marked incomplete and `--apply`
  refuses: a rule set that blocks everything *including* the exit is worse than
  no rule set.
* **IPv6 is included** where the exit resolves to a v6 address, but a v6-only
  path to some other destination is only covered because the default is drop -
  check your own ruleset if you have custom v6 policy.
* **Not a substitute for a TUN device.** Traffic is still proxy-based; the
  firewall only guarantees that traffic which is *not* proxied cannot leave.

### Dashboard

`GET /api/kill-switch` returns the same plan as JSON, plus the current guard
state. It is **read only**: the control daemon has no authentication, so it must
not be able to run privileged firewall commands. Applying is CLI-only, by design.

## Quick reference

```
trucvpn configure --kill-switch true     # arm the proxy guard (persisted)
trucvpn configure --kill-switch false    # disarm
trucvpn connect --exit mock-vn-hcm       # refused if that exit is unreachable
trucvpn connect --allow-direct           # one-run override, says so in status
trucvpn status                           # armed? how many connections refused?
trucvpn kill-switch --apply --allow-lan  # OS rules, keeping the LAN reachable
trucvpn kill-switch --revert             # undo
```
