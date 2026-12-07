# Changelog

All notable changes to onair. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are the git
tags that `.github/workflows/release.yml` turns into releases, and the version
the binary reports is stamped from the tag at build time.

## [Unreleased]

## [0.2.1] — 2026-12-07

### Added

- **App summary.** The APP section (`onair status --app` and the Apps view's detail) opens with
  `SUMMARY`: a few plain sentences, built by fixed rules from the rows below, on what can see or
  read the app's traffic — whether an agent steers its HTTPS and a local CA re-signs it, ports
  outside an agent's web scope, UDP sockets an agent's log cannot speak for, agents without an
  adapter — with the TLS check's caveat and what onair does not check. In the Apps view the
  Selected strip shows the selected sentence whole.
- `logged_protocols` on each traffic agent in `--json`: the transport protocols its flow log
  covers.

### Changed

- A flow logged without a host name reads `(no host name)` instead of `(address only)`.

### Fixed

- **UDP sockets in traffic-agent verdicts.** Only TCP sockets now count toward an agent's web
  scope. A UDP socket to 443 was read as web traffic (an app with a chat port outside the scope
  showed `unknown` instead of `not steered (outside web scope)`), and a UDP socket on another port
  made a steered app `partly steered`. A UDP port the agent's log does not cover now adds the note
  `UDP port <p>: the agent logs no UDP flows`.

## [0.2.0] — 2026-12-02

### Added

- **Apps view (`5`).** Lists the running applications, one row per `.app` bundle, with a marker,
  the name, the bundle id and a short verdict; `/` filters by name or bundle id and `enter` opens the
  app's detail, which is the APP section of `onair status --app`, built once in `internal/rows`. The
  list never shows flows, hosts or ports, only a `●` when a traffic agent's flow log has flows for the
  app, and the verdict is computed only for the selected app, kept for the ones already looked at.
  `t` in the detail runs the TLS check against the app's five busiest hosts, through the same code as
  `status --tls`; it is still the only network connection onair makes and never runs on its own.
- **`onair status --app <name|bundle id>`.** Adds an APP section (an `app` object with `--json`)
  that says what can see one running application's traffic. The app is matched, ignoring case, by
  bundle id, `.app` name or process name; every process inside the same outermost `.app` bundle,
  helpers and `PlugIns/*.appex` included, is one app. No match is an error, and several matches are
  an error that lists them. The section shows the app's own internet sockets (read with `lsof`; own
  processes only without `sudo`, and an app owned by another user is shown as unknown), how each
  Network Extension configuration relates to the app (listed, not listed, excluded, no per-app list,
  unknown), and, per traffic agent, a verdict (steered, bypassed, partly steered, not steered
  (outside web scope) or unknown) with the rule that decided it, notes such as
  `port 5222 is outside the agent's web scope`, and the app's own flows aggregated per host, port and
  decision. Steering is not decryption: only the TLS check shows a re-signed chain.
- **Traffic agents.** The Network view and `onair status` gain a `Traffic agent` row for each
  traffic agent detected from the Network Extension configurations and the network-path system
  extensions, and `network.agents` in `status --json`. Agents are read through adapters, one package
  per product under `internal/agents`, behind one vendor-neutral interface; an agent without an
  adapter is shown as present with its policy not read. The first adapter reads the Netskope Client's
  policy files and the last 4 MiB of its debug log, as files, never through a command.
- **`onair status --tls-host <host>`.** Repeatable, at most ten, implies `--tls`. Runs the TLS check
  against the hosts you name instead of the four fixed ones; each must be a DNS name or an IP
  address, with no scheme, port or path, and the port is always 443. With `--app`, `--tls` checks the
  app's five hosts with the most flows in an agent's log, when there are any.
- **Adding a traffic-agent adapter** is described in `CONTRIBUTING.md`, and the paths, formats and
  rules for adapters are in `SECURITY.md` and `docs/ARCHITECTURE.md`.

### Changed

- **The live view reads traffic agents through the bounded readers.** The Network view's
  `Traffic agent` rows now read the agents' policy files and flow-log tails through the same
  bounded readers as `onair status`; before, they said `flow log: no tail reader configured`.
- The Management view is split into Device (`3`) and Browser (`4`). A system
  extension with a network role shows only in Network. A browser extension
  shows once per browser, with a profile count. `status` prints NETWORK,
  DEVICE and BROWSER; `--json` is unchanged.
- **The TLS check is no longer limited to four hosts.** It still makes one handshake per host, on
  port 443, and `network.DialChain` is still the only place a connection opens. Nothing is dialled
  without `t`, `--tls` or `--tls-host`.
- **New reads.** `onair status --app` runs `/usr/sbin/lsof -nP -a -p <pids> -i -F pcPtnT` and, when
  not root, `/bin/ps -o pid=,uid= -p <pids>`: binaries that were already on the list, so the list of
  programs onair runs does not change. A traffic agent's flow log reveals every app's destinations,
  so flows appear only in the APP section, only for the selected app, aggregated, with no IP
  address, and never in the snapshot JSON or the default text.

## [0.1.0] — 2026-12-02

The initial feature set.

### Added

- **Installer.** `curl -fsSL https://raw.githubusercontent.com/phspagiari/onair/main/install.sh | sh`
  installs the release build for the Mac's architecture after checking it
  against the release's `checksums.txt`, without `sudo`.

- **Live view.** Which applications hold the camera, the microphone, screen
  capture and system audio, read from Control Center's `sensor-indicators`
  category in the unified log. Which sharing services are on, and which TCP
  ports are listening, with the owning process. For a selected row it shows
  the command or the setting that would turn it off, and copies the command
  with `c`. A source that cannot be read is shown as `unknown`, never as off.
- **Browser attribution.** For Chromium-family browsers (Chrome, Edge, Brave,
  Arc, Chromium) it names the browser instance that holds the sensor, by
  checking which instance has the capture child process, and the likely site,
  from the browser's per-site permission record. The site is labelled as an
  inference.
- **Network view** (`2`). An inventory of what can sit in the traffic path:
  system proxy, VPN services, traffic-path system extensions, managed
  network payloads, extra certificate authorities in the System keychain,
  DNS, routes, tunnels and the application firewall.
- **On-demand TLS check** (`t`, or `onair status --tls`). One TLS handshake to
  each of four fixed public hosts, reporting `LOCAL CA <name>` when the
  presented chain verifies against a certificate authority in the System
  keychain. It is the only network connection the tool makes.
- **Management view** (`3`). MDM enrollment, configuration profiles (name,
  organisation and payload types), managed preference domains and security
  extensions.
- **Browser extensions** (Management view and `onair status`). For
  Chromium-family browsers, the enabled extensions that can read every site or
  were installed by policy, and whether the browser is enrolled in cloud
  management, read from files only. The enrollment token's value never
  leaves the plist decoder.
- **`onair status`.** One snapshot as text, or as JSON with `--json`, with
  `--tls` for the TLS check and `--backfill <duration>` for how far back to
  read the sensor log.
- **`onair --version`**, and release binaries for macOS on Apple silicon and
  Intel with a `checksums.txt`.
- **Network Extension configurations.** Content filter, app tunnel and DNS proxy rows, extension roles and `network.configurations` in `status --json`.
- Read-only by construction: it never kills a process or changes a setting, it
  needs no `sudo`, it runs external commands only by absolute path through one
  runner, and every test fixture is synthetic.

[Unreleased]: https://github.com/phspagiari/onair/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/phspagiari/onair/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/phspagiari/onair/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/phspagiari/onair/releases/tag/v0.1.0
