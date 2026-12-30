# Changelog

This repository is a self-maintained Linux amd64 CLI fork of
[AFK-in-RL/yamabiko](https://github.com/AFK-in-RL/yamabiko), based on upstream
313.90. It uses [semantic versions](https://semver.org)
of its own, starting at 1.0.0, and depends on
[github.com/syksu/tsubasa](https://github.com/syksu/tsubasa) v1.1.0.

## 1.1.0 — 2026-12-30

- Rebased onto upstream AFK-in-RL/yamabiko **313.90** (with tsubasa 313.90
  semantics, released as part of our 1.1.0). Works with 310/312/313 peers;
  features that need both ends new need the updated tsubasa-tun too.
- Ported the local client-side Linux TPROXY mode (`mode = "tproxy"`,
  `[tproxy] listen/lan`) to the new netstack and stream code:
  transparent IPv4 TCP/UDP interception, policy routing and cleanup, DNS
  through the first configured resolver, and optional metrics. No server-side
  change is required.
- TPROXY does not use the new nodes/mesh, names desk, route rules, gateway and
  live-reload/control facilities; those remain available in adapter/proxy
  mode. `metrics` works in TPROXY mode.
- The systemd unit adds `CAP_NET_BIND_SERVICE` for TPROXY reply sockets that
  bind the original destination port (including DNS 53), while retaining the
  upstream `CAP_CHOWN` capability for the control socket.
- Kept the Linux amd64 CLI-only scope and removed Windows/macOS, GUI, mobile,
  packaging and other-OS tool files. Upstream security and performance fixes
  through 313.90 are included.

## 1.0.0 — 2026-12-27

First self-maintained release.

- Linux amd64 CLI-only: removed Windows, macOS, FreeBSD, GUI/panel, mobile and
  packaging code.
- Adapted to github.com/syksu/tsubasa v1.0.0 and its Linux-only API.
- Module path changed to github.com/syksu/yamabiko; repository history and
  versioning restarted from this snapshot.
