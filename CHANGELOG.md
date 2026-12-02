# Changelog

All notable changes to onair. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are the git
tags that `.github/workflows/release.yml` turns into releases, and the version
the binary reports is stamped from the tag at build time.

## [Unreleased]

The initial feature set. It becomes 0.1.0 when the first tag is pushed.

### Added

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
- **Network Extension configurations.** The Network view shows each content
  filter, app tunnel and DNS proxy configuration (enabled or not, provider,
  profile, owning app, per-app list) and gives each network extension its
  role. `status --json` lists them, and the VPN configurations, under
  `network.configurations`.
- Read-only by construction: it never kills a process or changes a setting, it
  needs no `sudo`, it runs external commands only by absolute path through one
  runner, and every test fixture is synthetic.

[Unreleased]: https://github.com/phspagiari/onair/commits/main
