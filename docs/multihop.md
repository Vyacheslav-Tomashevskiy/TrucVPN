# Exit chain: ordered preference and failover

## The problem

A session resolved one exit at connect time and pinned it for its whole life.
`getExit()` handed the local SOCKS5 and HTTP proxies the same object on every
request, so when the share node behind it went away - a sharer closing their
laptop is the normal case, not the exceptional one - every later dial through it
failed:

* SOCKS5 answered `0x05` (connection refused) to each request,
* the HTTP proxy answered `502 Bad Gateway`,
* `trucvpn status` still reported a healthy connection through that exit.

The only cure was `trucvpn disconnect && trucvpn connect` by hand, and there was
no way to say "use Singapore, but Vietnam if Singapore is down".

## The chain

A chain is the ordered list of exits a session may use, most preferred first.
Traffic rides the first hop that answers; a hop that cannot take a connection is
put on a cooldown and the next one takes over **per connection, mid-session**.
When a more preferred hop's cooldown expires it is tried first again, so the
session drifts back up the list on its own - there is no background health loop
and no timer to leak.

```
preference:  mock-sg-1, vn, auto
                 |        |     |
   hop 1 --------+        |     +-- everything else in the catalog, best first
   hop 2 -----------------+
   hop N (last) ------------------- direct-local (no upstream - last resort only)
```

## Configuring it

```bash
# persist a preference
trucvpn configure --prefer "mock-sg-1,vn,auto"

# or per connect
trucvpn connect --prefer "mock-sg-1,vn"

# see what a preference resolves to without connecting
trucvpn chain --prefer "mock-sg-1,vn" [--json]
```

A preference entry is any of:

| Entry | Meaning |
| --- | --- |
| `mock-sg-1` | exact exit id |
| `vn` | region code - every exit in it, best first |
| `singapore` | fragment of an exit id or name |
| `auto` | every remaining residential exit, best first |
| `direct` | the local no-upstream exit |

Entries that match nothing are **reported, not silently dropped** - a typo in
`~/.trucvpn/config.json` shortening the chain is the failure this feature exists
to prevent:

```
$ trucvpn chain --prefer "mock-sg-1,signapore"
Exit chain (6 hops)  preference=mock-sg-1, signapore
   1. mock-sg-1           sg      http-connect  preferred  (preference)
   ...
  ! "signapore" matched no exit in the catalog - it will be ignored
```

Related config keys (`trucvpn configure`, `POST /api/config`, or
`~/.trucvpn/config.json`):

| Key | Flag | Default | Purpose |
| --- | --- | --- | --- |
| `exitPreference` | `--prefer` | `[]` | the ordered list |
| `failoverCooldownMs` | `--failover-cooldown` | `15000` | how long a failed hop stays out of rotation; doubles per consecutive failure, capped at 5 min |
| `dialTimeoutMs` | `--dial-timeout` | `null` (upstream default, 15s) | per-hop dial timeout - a share node that accepts TCP but never completes the handshake holds the chain this long before the next hop is tried |
| `allowDirectFallback` | `--direct-fallback` | `true` | keep `direct-local` as the last hop |

`direct` means no residential exit at all, so it is only ever appended as the
tail. Auto-fill never adds it on its own - it reports 1 ms latency and would
otherwise win the chain outright. Naming it explicitly in a preference list
keeps it wherever it was put.

## Status

`trucvpn status` names the hop carrying traffic right now and the state of the
rest:

```
status: connected
  exit   mock-sg-1 (http-connect)
  hop    3/6 mock-sg-1 [active]
  socks  127.0.0.1:17880
  http   127.0.0.1:17881
  chain
     mock-vn-hcm        cooldown  cooldown 12s (upstream connect timeout (socks5))
     mock-vn-hn         cooldown  cooldown 12s (upstream connect timeout (socks5))
   > mock-sg-1          active
     mock-eu-fra        standby
     mock-us-sfo        standby
     direct-local       standby
```

`trucvpn status --json`, `GET /api/status` and the control daemon all carry the
same data as `active_hop` and `chain` (hop states: `active`, `standby`,
`degraded`, `cooldown`), so the native apps and browser extensions can show the
live hop without a new endpoint.

## Notes

* Failover happens per connection. Sockets already open through a hop that dies
  are not migrated - TCP cannot be moved without the peer noticing - they close
  and the next request lands on the new hop.
* A hop is tried at most once per request, so a fully dead chain fails fast
  instead of walking every hop twice.
* Nothing about scoring changed: the catalog still ranks exits by latency and
  load, and that ranking is what `auto` and the auto-filled tail use.
