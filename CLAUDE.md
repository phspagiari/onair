# CLAUDE.md

onair is a read-only macOS terminal tool, written in Go with Bubble Tea and
Lip Gloss. It shows which applications hold the camera, microphone, screen
capture and system audio, which sharing services are on, which TCP ports are
listening, what can sit in the machine's network path, and how the Mac is
managed. `onair` opens a live view with five screens (`1` Live, `2` Network,
`3` Device, `4` Browser, `5` Apps); `onair status [--json] [--tls]
[--tls-host <host>] [--app <name>] [--backfill <duration>]` prints one snapshot; `onair --version` prints the version.

Read [README.md](README.md) for what it shows and [docs/](docs/) for how it
decides, and [CONTRIBUTING.md](CONTRIBUTING.md) for the house rules this file
condenses. [SECURITY.md](SECURITY.md) is the threat model.

## Layout

All code is under `internal/`, one package per source or concern, plus
`main.go` (argument handling and wiring) beside `go.mod`.

- `internal/sensors` — parses Control Center's unified-log lines, keeps them
  as an ordered log, and reduces it to who holds what since when.
- `internal/listeners` — listening TCP ports, from `lsof -F` output.
- `internal/services` — which sharing services are on.
- `internal/procs` — maps a bundle id back to the processes running it.
- `internal/sysext` — system extensions, from `systemextensionsctl list`.
- `internal/management` — MDM enrollment, configuration profiles, managed
  preference domains.
- `internal/network` — the traffic-path inventory (proxy, VPN, DNS, routes,
  tunnels, firewall, extra CAs, managed payloads) and the on-demand TLS check.
- `internal/neconfig` — the Network Extension configuration store (content
  filters, app tunnels, DNS proxies, VPNs), by field allowlist.
- `internal/browserext` — Chromium-family extensions that can read every site,
  and browser policy.
- `internal/agents` — traffic agents (software that steers or inspects traffic):
  detection, the vendor-neutral `Adapter` interface and registry, and the
  per-app verdict; one package per adapter under it.
- `internal/apps` — one application's exposure: its processes, sockets, the
  configurations and agents that relate to it.
- `internal/browser` — attributes a camera or microphone hold to a likely site
  and a browser instance, for Chromium-family browsers.
- `internal/collect` — runs every collector once and assembles a
  `model.Snapshot`.
- `internal/rows` — turns a snapshot into the Network, Device and Browser
  display rows; `status` and the TUI share it, so the wording lives only there.
- `internal/status` — renders a snapshot for `onair status`, as text or JSON.
- `internal/tui` — the live view, a Bubble Tea model over the same collectors.
- `internal/runner` — the seam between collectors and the operating system,
  and `Fake`, which tests use.
- `internal/model` — the shared data types.
- `internal/format` — durations and the "how to turn it off" strings.

Fixtures live in `testdata/` beside the package that parses them.

## Build and test

From the repo root:

```sh
go build ./...
go test -race ./...
gofmt -l .
go vet ./...
```

`gofmt -l .` must print nothing. `make lint` runs the gofmt check and
`go vet`; `make build` stamps the version. CI (`.github/workflows/ci.yml`)
runs the Go checks on `macos-latest` and `ubuntu-latest`, runs markdownlint
through the pinned `DavidAnson/markdownlint-cli2-action`, and downloads
`actionlint` (checked against the release's published checksums) to lint the
workflows; run `npx markdownlint-cli2` and `actionlint` locally if you edit
prose or workflows. The code compiles on Linux and the suite runs
there, though the tool itself only works on macOS.

## Rules that are easy to break

- **Read-only.** No code path kills a process or changes a setting. The
  tool may show a command and copy it with `/usr/bin/pbcopy`; it never runs it.
- **No network connection except the TLS check**, which runs only on `t` in
  the Network view or an app's detail in the Apps view, or with `status --tls`
  / `--tls-host`. `network.DialChain` is the one
  place that opens a connection, and it sends a handshake and no request. Do
  not add another.
- **Unknown, never guessed.** A source that cannot be read renders as
  `unknown` with its error. A failed `log`, `lsof`, `launchctl`,
  `system_profiler` or `ps` never shows as "off", "none" or "no process".
- **External commands by absolute path, only through `runner.Runner`.** Do not
  import `os/exec` outside `internal/runner`, look a program up on `PATH`, or
  use a shell. A new source needs a new absolute path, and the list in
  [SECURITY.md](SECURITY.md) is updated in the same change.
- **No `sudo`.** If a source needs root, the tool says it cannot see it.
- **Parsers are pure functions over text.** Collectors fetch through the
  runner; parsers take a string and return rows or an error. That is what lets
  the suite run on Linux.
- **Fixtures are synthetic.** Hand-write every `testdata/` file with invented
  names: `Example Corp`, `mdm.example.com`, `com.example.*`, documentation IP
  ranges. Certificates are generated inside the test. Never copy real output
  into the repository, even trimmed or "with the names changed".
- **Never run a command that captures real machine state into the repo.** Do
  not redirect `log`, `lsof`, `profiles`, `system_profiler`, `scutil`,
  `systemextensionsctl`, `security` or `onair status` output into a file here,
  and do not paste it into an issue, a commit message or a pull request.
- **Do not launch the interactive view in tests**, and do not run `onair`
  itself from a test. Drive the TUI model and compare rendered frames to the
  golden files in `internal/tui/testdata/`; tests substitute `runner.Fake`
  for the operating system.
- **Do not guess a macOS format.** The log line and several command outputs
  are private to macOS and change between releases. Where a parser cannot
  make sense of its input, it reports `unknown` or says the format changed.
- **Strings from outside pass through `format.Clean` before display.** A name, a
  certificate issuer or an error text can carry terminal escape sequences. `--json`
  stays unfiltered.
- **Shared wording lives in `internal/rows`.** Change a Network, Device or Browser
  label there, once.
- **No new module without an issue.** The dependency set is small on purpose.
- **No `.html` is committed**, and `.gitignore` excludes them. Stage files by
  path.

## Commits and pull requests

Subjects are `<area>: lowercase clause`, with the area one of `sensors`,
`network`, `management`, `browser`, `tui`, `status`, `docs`, `ci`,
`community` or `readme`. The body says what changed and why. Record
user-visible changes under `## [Unreleased]` in `CHANGELOG.md`.

A pull request fills `.github/PULL_REQUEST_TEMPLATE.md`: what changed; how you
verified it, with the command and what it printed; and whether an agent wrote
it.
