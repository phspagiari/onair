<div align="center">

<img src="assets/onair-mark.svg" width="96" height="96" alt="">

<h1>onair</h1>

<h3><em>Who holds the camera, and what else is on — a read-only terminal view for macOS.</em></h3>

<p>
<strong>onair names the application that holds the camera, the microphone, screen capture or
system audio, shows which sharing services and listening ports make the Mac reachable, and lists
what can sit in its network path and how it is managed. It changes none of it.</strong>
</p>

<p>
<a href="https://github.com/phspagiari/onair/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/phspagiari/onair/ci.yml?branch=main&style=flat-square&label=ci"></a>
<a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/phspagiari/onair?style=flat-square"></a>
<a href="#quickstart"><img alt="Platform: macOS" src="https://img.shields.io/badge/platform-macOS-F0524A?style=flat-square"></a>
<!-- Release badge goes live with the first tag; a badge reading "no releases" is worse than no badge:
<a href="https://github.com/phspagiari/onair/releases"><img alt="Release" src="https://img.shields.io/github/v/release/phspagiari/onair?style=flat-square"></a>
-->
</p>

<p>
<a href="#quickstart">Quickstart</a> ·
<a href="#the-views">Views</a> ·
<a href="#how-it-works">How it works</a> ·
<a href="#limits">Limits</a> ·
<a href="SECURITY.md">Security</a>
</p>

</div>

---

<img src="assets/onair-demo.svg" alt="The onair Live view: four sensor holders, the sharing services, the listening ports, and the Selected strip naming the browser site and the process that holds the microphone.">

```console
$ onair status
onair · mbp · 2026-01-15 10:00:00

SENSORS
  ● Camera        Google Chrome    1h 24m  com.google.Chrome  pid 105  via likely meet.example.com · profile Work
  ● System audio  Example        ≥ 12h 0m  com.example.rec    pids 35100, 35102
  ○ Microphone    —
  ○ Screen        —

SHARING
  ● Remote Login         on
  ○ Screen Sharing       off
  ? File Sharing         unknown  (launchctl exit 1)
  ○ Remote Apple Events  off
  ○ AirPlay Receiver     off (inferred)
  ● Bluetooth            on (discoverable)

LISTENERS  (own processes only; run with sudo to see all)
   7000  *          ControlCenter   1240  alex
   8000  127.0.0.1  node           23450  alex
  49152  [::1]      rapportd         612  alex

NETWORK
  ○ System proxy     none
  ○ VPN              Corp VPN  Disconnected  (com.example.vpn)
  ● Network ext      com.example.vpn.nwextension  activated enabled
  ● Managed payload  com.apple.webcontent-filter
  ● Extra CA         ca.office.example.com  Example Corp  expires 2033-06-30
    DNS              192.168.10.1  en1
    Default route    192.168.10.1  en1
    Tunnels          5  (utun0 … utun4)
  ○ Firewall         off
    TLS check        not run (use --tls)

DEVICE
  ● MDM              enrolled, user approved, not DEP  mdm.example.com
    Profiles         12  (11 not removable)
    Managed domains  13
  ● Security ext     com.example.edr.agent  activated enabled
  ○ System ext       none

BROWSER
  ● Cloud managed  Chrome
  ● Extension      Example Clipper  all sites · user · 1 profile
```

Every name above is invented; the screens in this README are adapted from the test suite's
golden files, not taken from a real Mac. `●` is on or held, `○` is off or idle, `?` is a source that
could not be read, and `≥` means the hold started before the window of log that was read.

## What onair is

A camera indicator can stay on with no application visibly using it, and the usual tools cannot
say who holds it: `lsof` and `ps` do not know, and macOS shows the answer only as a dot in Control
Center. The answer is in the unified log. onair reads it, names the holder and the processes
behind it, and puts it beside the other things that decide who can see, hear or reach the Mac:
sharing services, listening ports, proxies, VPNs, extra certificate authorities, configuration
profiles. It is one Go binary with a live full-screen view and a snapshot command.

> [!NOTE]
> onair is an inspector, not a control panel. For a selected row it shows the command or the
> System Settings location that would turn the thing off, and copies it on request. It never runs
> it, never needs `sudo`, and opens no network connection unless you ask for the TLS check.

What it is not: a security product. It does not detect an attacker, it reports what macOS
attributes and what is configured, and software with enough privilege can hide from every source
it reads. A clean screen is not a guarantee ([SECURITY.md](SECURITY.md#threat-model)).

## Quickstart

**Requirements:** macOS. Your user must be in the `admin` group, because reading the unified log
requires it (`id -Gn | tr ' ' '\n' | grep -x admin` prints `admin` if you are).

```sh
curl -fsSL https://raw.githubusercontent.com/phspagiari/onair/main/install.sh | sh
```

The script picks the Apple silicon or Intel build of the latest release, checks it against the
release's `checksums.txt`, and installs `onair` into `/usr/local/bin` when that is writable,
otherwise `~/.local/bin`. It never uses `sudo`. Set `ONAIR_VERSION=v0.1.0` to pin a release and
`ONAIR_INSTALL_DIR` to choose the directory. Read [install.sh](install.sh) before piping it to a
shell if you prefer; it is short.

The binaries are not notarised. curl sets no quarantine flag, so the installed binary runs; a
tarball downloaded from the [releases page](https://github.com/phspagiari/onair/releases) with a
browser is quarantined, and `xattr -d com.apple.quarantine ./onair` clears it.

With Go 1.24 or newer, or from a clone:

```sh
go install github.com/phspagiari/onair@latest
make build        # ./onair, with the version stamped from git describe
```

`onair --version` reports the release tag for a release binary and for
`go install github.com/phspagiari/onair@v0.1.0`; a build from a clone reports what
`make build` stamps, or `dev` for a plain `go build`. Then:

```sh
onair                  # the live view; reads 12h of sensor history in the background
onair status           # one snapshot as text; reads 1h of sensor history
onair status --json    # the same snapshot as JSON
onair status --tls     # with the TLS check (the only network connection onair makes)
onair status --app WhatsApp   # with what can see one app's traffic (see "One app")
```

`--backfill <duration>` sets how far back the sensor log is read, for either command
(`--backfill 30m`, `--backfill 48h`). The live view comes up at once and fills its history
afterwards: twelve hours of log take seconds to read.

`status` also takes `--app <name|bundle id>`, which adds an APP section, and
`--tls-host <host>`, repeatable, which runs the TLS check against the hosts you name instead of
the four fixed ones.

| Key | Live view | Network, Device and Browser views | Apps view |
|---|---|---|---|
| `1` `2` `3` `4` `5` | Switch view | Switch view | Switch view (not while filtering) |
| `tab` / `shift+tab` | Move between panels | — | — |
| `↑` `↓` (or `k` `j`) | Move the selection | Move the selection | Move the selection |
| `h` | Toggle current holders and history in the Sensors panel | — | — |
| `/` | — | — | Filter the list by name or bundle id; `enter` keeps it, `esc` clears it |
| `enter` | — | — | Open the app's detail |
| `esc` | — | — | Back from the detail to the list |
| `c` | Copy the "to drop" command or setting | Copy the hint | Copy the hint (detail) |
| `t` | — | Run the TLS check (Network view only) | Run the TLS check against the app's hosts (detail) |
| `r` | Refresh every panel now | Reload the network, device and browser sources now | Reload the list, or the open detail |
| `q` / `ctrl+c` | Quit | Quit | Quit (not while filtering) |

## The views

The live view has five: Live, Network, Device, Browser and Apps. `1` to `5` switch between them.

### Live (`1`)

Who holds each sensor and since when, which sharing services are on, and which TCP ports are
listening. Sensors update as Control Center reports them; the other panels poll, every 5 to 30
seconds.

```text
╭ Sensors ─────────────────────────────────────────────────────────────────────────────────╮
│   ● Camera        Example Camera Extension                                 1h 24m  08:35 │
│ › ● Microphone    Google Chrome → meet.example.com                            12s  09:59 │
│   ○ Screen        —                                                                      │
╰─────────────────────────────────────────────────────────────────────── loading history… ─╯
╭ Selected ────────────────────────────────────────────────────────────────────────────────╮
│ Microphone · com.google.Chrome                                                           │
│ likely meet.example.com · profile Person 1 · pid 81230 (also: 105) · held since 09:59:48 │
│ to drop: kill 81230                                                                      │
╰──────────────────────────────────────────────────────────────────────────────────────────╯
```

The **Selected** strip at the bottom describes the selected row: its bundle id, its processes,
the browser site when there is one, and since when it has been held. Its last line, **to drop**, is
what would release it: `kill <pid>` for a sensor holder or a listener, a System Settings location
for a sharing service. When several processes share the holder's bundle id (two browser instances,
say) and onair cannot tell which one holds the sensor, it lists them instead of naming one:
macOS attributes a sensor to an application, not a process, and a `kill` hint must not point at a
bystander. `c` copies the line to the clipboard. onair never runs it.

`h` switches the Sensors panel to history: each hold that ended in the window read, with its start,
end and length.

### Network (`2`)

What can sit between the Mac and the network: system proxy, VPN services, system extensions in
the traffic path, network-related payloads in configuration profiles, extra certificate
authorities in the System keychain, DNS, the default route, tunnel interfaces and the application
firewall. It is an inventory of what *can* be in the path. The [TLS check](#the-tls-check) is the
evidence of what is.

```text
IN THE PATH
  ○ System proxy     none
  ● Network ext      com.example.filter.nwextension  activated enabled
  ● Managed payload  com.apple.webcontent-filter
TRUST
  ● Extra CA  ca.office.example.com  Example Corp  expires 2033-06-30
```

<img src="assets/onair-network.svg" alt="The onair Network view after a TLS check: three of four public hosts present a chain issued by a certificate authority from the System keychain.">

onair also reads the Network Extension configuration store and shows each content filter, app
tunnel and DNS proxy configuration: whether it is enabled, the provider, whether a configuration
profile installed it and from which organisation, the owning app, and its per-app list. The system
extension row gains the role its configuration gives it. A system extension with a network role
(the provider of one of those configurations, or one onair keeps in the path by its name) is shown
here only, never in the Device view; its row also names its other category, for example
`activated enabled · app tunnel · endpoint security`. VPN configurations appear in the JSON
only (`network.configurations`), because VPNs already show from `scutil --nc list`.

### Device (`3`)

How the Mac is managed: MDM enrollment and its server, configuration profiles (name, organisation,
payload types), managed preference domains, and the system extensions that are not in the network
path. Endpoint security clients are listed under `ENDPOINT SECURITY`; every other extension
(a camera extension, a driver) under `OTHER EXTENSIONS`, with a short label for its category.

```text
ENROLLMENT
  ● MDM  enrolled, user approved, DEP  mdm.example.com
PROFILES
    Example Corp MDM      Example Corp  2 payloads
    Wi-Fi                 Example Corp  1 payload
ENDPOINT SECURITY
  ● Security ext  com.example.edr.agent  activated enabled
```

### Browser (`4`)

What the Chromium-family browsers (Chrome, Edge, Brave, Arc, Chromium) are doing for whoever
manages them. `CLOUD MANAGEMENT` has a row for each browser enrolled in cloud management, a `?` row
for each browser policy that could not be read, and `none` otherwise. `EXTENSIONS` lists each
enabled extension that can read every site or was installed by policy, once per browser however
many profiles it is in. The Selected strip names the browser and the profiles, and the version. When
the profiles disagree on the source, the row shows the most privileged one (policy, external,
developer, user, in that order) and the strip lists the others. End-to-end encrypted messengers,
such as WhatsApp Web, and web mail are plaintext inside the page, so an extension with access to
every site can read them, and one force-installed by policy can be added by an organisation at any
time. `onair status --json` lists every extension with the sites it can reach.

```text
CLOUD MANAGEMENT
  ● Cloud managed  Chrome
EXTENSIONS
  ● Extension      Example Clipper  all sites · user · 3 profiles
```

In the Network, Device and Browser views the Selected strip shows the row's detail and, where there
is one, a `hint:` line saying where the setting lives. `c` copies the hint.

### Apps (`5`)

Which running application's traffic a traffic agent can see, one app at a time. The top half lists
the running applications, one row per `.app` bundle (helpers and `PlugIns/*.appex` belong to their
app), from the same process list `onair status --app` resolves against, sorted by name. A row is a
marker, the name, the bundle id and a short verdict. The marker is `●` when the flow log of any
detected traffic agent has flows for that app. The list never shows the flows, hosts or ports of
any app: only the marker and the verdict.

```text
╭ Apps ──────────────────────────────────────────────────────────────────────────────────╮
│ › ● Example Chat   com.example.chat   partly steered                                   │
│   ● Example Mail   com.example.mail                                                    │
│     Example Notes  com.example.notes                                                   │
╰────────────────────────────────────────────────────────────────────────────────────────╯
╭ Selected ──────────────────────────────────────────────────────────────────────────────╮
│ Example Chat · com.example.chat                                                        │
│ /Applications/Example Chat.app                                                         │
│ APP                                                                                    │
│   ● App  Example Chat  com.example.chat  pids 100, 101                                 │
│ CONFIGURATIONS                                                                         │
│   ○ App tunnel  Example Proxy  not listed                                              │
│ TRAFFIC AGENTS                                                                         │
│   ● Traffic agent  Example Agent  partly steered                                       │
│     Note           port 5222 is outside the agent's web scope                          │
│ enter: sockets, flows and TLS check of this app                                        │
╰────────────────────────────────────────────────────────────────────────────────────────╯
```

The verdict is computed lazily: only for the selected app (about a second after the selection rests
on it, or at once on `enter`), and kept for the apps already looked at. Apps not yet looked at show
none. It is the verdict every agent agrees on (`steered`, `bypassed`, `partly steered`,
`not steered (outside web scope)` or `unknown`), `no traffic agent`, or each agent's verdict when
they differ. The **Selected** box below the list shows the app's bundle path and, once its verdict
is computed, the APP section without its sockets, flows and TLS check: the app and its pids, the
configurations that relate to it, and each agent's verdict with its notes.

`/` starts a filter: type to narrow the list by name or bundle id, without regard to case. `enter`
keeps the filter and `esc` clears it. While you type, every key is text, so `q` and `1` to `5` do
not quit or switch view.

`enter` opens the app's detail: exactly the APP section that `onair status --app` prints, with the
same rows, built once in `internal/rows` (see [One app](#one-app)). It opens on the summary; the
list cuts a long sentence, and the Selected strip shows the selected one whole. `esc` goes back to the list. `t`
in the detail runs the [TLS check](#the-tls-check) against the app's five busiest hosts from the
agents' logs, through the same code as `status --tls`, instead of the four fixed hosts; an app with
no logged hosts connects nowhere, and the detail says so. The detail refreshes on the posture cadence, every 60 seconds
while it is open and on `r`, and a slow refresh never blocks a key.

## The TLS check

Press `t` in the Network view, or run `onair status --tls`. onair opens one TLS connection to each
of four fixed public hosts (`www.google.com`, `github.com`, `www.apple.com`, `www.wikipedia.org`,
port 443), reads the certificate chain each presents, sends no request, and closes. It then checks
each chain against the certificate authorities in the System keychain. In the Apps view, `t` in an app's detail checks that
app's five busiest hosts instead (see [Apps](#apps-5)).

- `LOCAL CA <name>`: a certificate in the presented chain was issued by `<name>`, a CA in the
  System keychain. A TLS-inspecting proxy, a content filter or a debugging proxy produces this;
  so does a public CA that was installed into the System keychain.
- `public <issuer>`: no System-keychain CA is in the chain.
- `unknown (<error>)`: the host could not be reached, or the keychain could not be read in full.

`LOCAL CA` is evidence of where a chain comes from, not proof of interception, and the check shows
what onair's own process sees. A per-app proxy can route a browser differently from a terminal
program, so `public` does not prove that nothing inspects your browser. This is the only network
connection onair makes, and it happens only on `t`, `--tls` or `--tls-host`.

`onair status --tls-host chat.example.com --tls-host example.org` checks those hosts instead of the
four, still on port 443 (at most ten, each a DNS name or an IP address: no scheme, port or path).
`--tls-host` implies `--tls`.

## One app

`onair status --app WhatsApp` answers one question: what can see this application's traffic? Give it
a name or a bundle id, matched without regard to case against the bundle id, the `.app` name and the
process name. Every process inside the same `.app` bundle, helpers and `PlugIns/*.appex` included,
counts as one app. If nothing matches, or several apps do, onair says so and lists the candidates; it
never picks one. `--json` adds an `app` object instead of the section.

```text
APP
  ? Example Agent steers this app's HTTPS (1 host). Press t (or --tls) to see whether it re-signs them.
  ○ Example Agent bypasses this app (rule bypass Example Chat for chat.example.com).
  ○ TCP port 5222 is outside Example Agent's web scope: not steered by it.
  ? 1 other traffic agent (com.example.vpn.ext) has no adapter: what it sees of this app is unknown.
  ? The TLS check runs from onair, not from the app; an app that pins certificates refuses a re-signed chain, and onair cannot tell which happened.
    Not checked here: screen capture (see Live), Accessibility and other privacy permissions, files the app stores on disk.
  ● App             Example Chat  com.example.chat  pids 501, 502
    Socket          TCP 192.0.2.10:50000 → 198.51.100.20:5222  ESTABLISHED  pid 501
    Socket          UDP *:5353                                 pid 502
  ○ App tunnel      Example Tunnel  not listed
    Content filter  Example Filter  no per-app list
  ○ Traffic agent   Example Agent        bypassed  (rule bypass Example Chat for chat.example.com)
  ! Note            port 5222 is outside the agent's web scope
    Flow            chat.example.com:443  steered ×12  01-15 08:00:00 – 01-15 09:00:00
    Flow            (no host name)        bypassed ×1  01-15 08:00:00
  ? Traffic agent   com.example.vpn.ext  unknown  (no adapter for this agent)
    TLS check       not run (use --tls)
```

- **Summary** is the first lines, before the **App** row: what the rows below add up to, in plain
  sentences (see [Reading the summary](#reading-the-summary)).
- **App** is the name, the bundle id and the process ids that were matched.
- **Socket** is one internet socket of the app, read with `lsof`. Without `sudo` that is the app's own
  processes only. An app owned by another user, such as a root daemon, shows its sockets as unknown
  with that reason, not as none.
- **App tunnel**, **Content filter** and the other configuration rows say how each Network Extension
  configuration relates to the app: `listed`, `not listed`, `excluded`, `no per-app list` or
  `unknown`. `no per-app list` does not mean "all apps".
- **Traffic agent** is one row per detected traffic agent, with its verdict on this app and the rule
  that decided it. The verdict is `steered`, `bypassed`, `partly steered`,
  `not steered (outside web scope)` or `unknown`. It is read in this order: a per-app rule; else the
  app's own flows in the agent's log; else a web-only scope when every connected TCP socket is off
  ports 80 and 443; else `unknown`. Only TCP sockets count: a UDP socket never makes a verdict
  steered or not steered.
- **Note** qualifies the row above it, for example a TCP socket on a port the agent's scope does
  not cover, or a UDP port the agent's log cannot speak for (`the agent logs no UDP flows`).
- **Flow** is the agent's own record of this app's connections, aggregated per host, port and
  decision, with a count and the first and last time. No IP address is shown: a flow whose
  destination was only an address reads `(no host name)`. Flows come from the agent's log, so they
  are only what its recent tail still holds.
- **TLS check** is the [TLS check](#the-tls-check) against the app's five hosts with the most flows,
  when there are any and you pass `--tls`; otherwise the four fixed hosts. `--tls-host` overrides
  both.

Steering is not decryption. A verdict of `steered` says an agent routes the app's traffic through
it, not that it can read it; only a `LOCAL CA` in the TLS check shows a re-signed chain.

### Reading the summary

The summary says what the rows add up to, one sentence a line, built by fixed rules from the rows
themselves and never guessed. `●` is something that can see or read the app's traffic, `○` a part
of it that does not pass through, `?` what onair cannot tell. A chat app whose web traffic an agent
steers and a local CA re-signs, with its chat port on TCP 5222, a few UDP sockets on 443 and two
more agents onair has no adapter for, reads (after `--tls`, or `t` in the Apps view):

```text
APP
  ● Example Agent steers this app's HTTPS (2 hosts) and ca.example.com re-signs it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.
  ○ Content the app encrypts end to end before sending stays unreadable to it.
  ○ TCP port 5222 is outside Example Agent's web scope: not steered by it.
  ? 2 UDP sockets (port 443): Example Agent logged no UDP flows, so whether they pass through it is unknown.
  ? 2 other traffic agents (com.example.filter, com.example.vpn.ext) have no adapter: what they see of this app is unknown.
  ? The TLS check runs from onair, not from the app; an app that pins certificates refuses a re-signed chain, and onair cannot tell which happened.
    Not checked here: screen capture (see Live), Accessibility and other privacy permissions, files the app stores on disk.
```

The first line needs both halves: the agent steers the hosts on port 443 (from its flow log,
whatever its verdict: a rule can bypass some hosts and leave others steered) and the TLS check saw
those hosts' chains signed by a CA in the System keychain. Hosts it steers on other ports get a
line of their own, since the check, made on 443, says nothing about them. Without the check it asks for `t`
or `--tls`; with public chains it says no re-signing was seen. Re-signing lets the agent read what
the app sends inside TLS, but not what the app encrypts end to end before sending. A port outside a
web-only scope is not steered by that agent. UDP 443 is commonly QUIC; an agent whose log covers
only TCP cannot say whether those sockets pass through it, so the line is `?`, not `○`. The caveat
line is always there because the check runs from onair's process, not the app's: an app that pins
certificates refuses a re-signed chain, and onair cannot see whether it did. The
last line names what this section does not look at.

onair detects traffic agents from the Network Extension configurations and the network-path system
extensions it already reads, and a `Traffic agent` row in the NETWORK section lists each one with
its scope and the number of per-app rules it holds. Reading an agent's policy and log takes an
adapter. The first adapter reads the files of the Netskope Client; an agent onair detects but has no
adapter for is listed as `policy not read (no adapter)`, never ignored. Adding one is described in
[CONTRIBUTING.md](CONTRIBUTING.md#adding-a-traffic-agent-adapter).

The agent's flow log records every app's destinations, so onair treats it as sensitive. Flows are
never in `onair status`, or in its JSON, unless you pass `--app`, and then only the selected app's
([SECURITY.md](SECURITY.md#threat-model)).

## How it works

Every source is read by running a system command by absolute path, through one runner, as your
user; or by reading a file.

| What | Read from |
|---|---|
| Sensor holders | `/usr/bin/log show` (backfill) and `log stream` (live), Control Center's `sensor-indicators` category |
| Processes behind a holder | `/bin/ps`, and the `Info.plist` of each running bundle |
| Remote Login, Screen Sharing, File Sharing, Remote Apple Events | `/bin/launchctl print system/<label>`: exit 0 is on, 113 is off |
| Bluetooth | `/usr/sbin/system_profiler SPBluetoothDataType -json` |
| AirPlay Receiver | Inferred: on when Control Center listens on TCP 7000 |
| Listening ports | `/usr/sbin/lsof -iTCP -sTCP:LISTEN` |
| Proxy, VPN services, DNS | `/usr/sbin/scutil --proxy`, `--nc list`, `--dns` |
| Default route, tunnels | `/usr/sbin/netstat -rn`, `/sbin/ifconfig -l` |
| Application firewall | `socketfilterfw --getglobalstate` |
| Extra CAs | `/usr/bin/security find-certificate` on the System keychain |
| System extensions | `/usr/bin/systemextensionsctl list` |
| MDM enrollment, profiles | `/usr/bin/profiles status -type enrollment`, `system_profiler SPConfigurationProfileDataType` |
| Managed preference domains | File names in `/Library/Managed Preferences` |
| One app's sockets, with `--app` | `/usr/sbin/lsof -nP -a -p <pids> -i -F pcPtnT`, and `/bin/ps -o pid=,uid= -p <pids>` when not root, to tell whose processes `lsof` cannot see |
| Traffic agent policy and flows | Files only, through an adapter. The first adapter reads `/Library/Application Support/Netskope/STAgent/data/nssteering.json`, `nsbypass.json` and `nsexception.json`, and the last 4 MiB of each of `/Library/Logs/Netskope/nsdebuglog.log` and `nsdebuglog.1.log` |
| Browser site | A Chromium browser's `Local State` and per-profile `Preferences` |
| Browser extensions, browser policy | A Chromium browser's `Local State` and per-profile `Secure Preferences` (or `Preferences`); an extension's `manifest.json` and `_locales/<locale>/messages.json` when its name is a placeholder; `/Library/Managed Preferences/<domain>.plist` and `/Library/Managed Preferences/<user>/<domain>.plist` for Chrome, Edge and Brave |

**Sensors.** Control Center writes a line to the unified log every time the set of sensor holders
changes, and each line is the complete set:

```text
Sorted active attributions from SystemStatus update: [[cam] Example Video (com.example.video), [mic] Example Video (com.example.video)]
```

onair keeps those lines as an ordered event log and recomputes who holds what, and since when,
from the whole log. A holder present in the first line read has an unknown start, shown as `≥`.

**Browser holders.** macOS reports that "Google Chrome" holds the camera, not which window or site.
For Chromium-family browsers (Chrome, Edge, Brave, Arc, Chromium) onair does two separate things.
It picks the holding *instance* by elimination: a browser captures through a child process, and
an instance without one cannot be capturing. It infers the *site* from the browser's per-site
permission record, labelled `likely` when the record falls inside the hold and only one instance
qualifies, and "last site to use it" otherwise.

**Snapshot.** `onair status` runs every collector once and prints the result; `--json` prints the
same snapshot with the keys `taken_at`, `host`, `sensors`, `services`, `listeners`,
`listeners_complete`, `network` and `management`; with `--app` it adds an `app` object. The design,
source by source:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### The rules that hold it together

- **Read-only.** No code path kills a process or changes a setting. The one program onair starts
  on your behalf is `/usr/bin/pbcopy`, when you press `c`.
- **No network except the TLS check.** One function opens a connection, and only `t`, `--tls` or
  `--tls-host` reaches it. Without them onair opens no socket.
- **Unknown is never guessed.** A source that cannot be read shows as `unknown` with its error.
  A failed command never shows as "off", "none" or "no process".
- **No `sudo`.** Where a source needs root, onair says it cannot see it.
- **Fixtures are synthetic.** Every test fixture is invented data, and certificates are
  generated inside the tests; golden files are generated from the fixtures by the tests. Real output describes a specific machine and is
  never committed.

## Limits

- **The log format is private to macOS** and can change in any release. When it does, onair shows
  `unknown` or `log format changed?`; it does not keep working until the parser is updated.
- **Attribution is what macOS reports.** A virtual-camera extension is reported as the holder, not
  the application that opened the virtual camera. `aud` is labelled "System audio" from
  observation, not from documentation.
- **Listeners without `sudo`** are your own processes only. Root-owned sockets such as `sshd` are
  not listed, and the panel says so.
- **The site is an inference**, for Chromium-family browsers only, and only for the camera and
  microphone. The permission record can lag the hold by tens of minutes, so "last site to use it"
  is a common result.
- **Holder by elimination rests on a premise**: that the browser's capture service is a direct
  child of its main process. That has been confirmed on Google Chrome only.
- **Only the System keychain is read** for extra CAs. A CA in the login keychain is not seen, and a
  public CA installed into the System keychain reads as `LOCAL CA`.
- **Profiles are shown by name, organisation and payload type.** Their contents (filter rules,
  policy values) are not read.
- **Browser extensions are read for Chromium-family browsers only.** Safari and Firefox are not
  read. The Edge and Brave policy keys are unverified, and Arc and Chromium have no policy file
  read. An extension granted one site only, such as one messenger's, is in the JSON `hosts` but is
  not flagged. Cloud management is read from the managed-preferences plist only; an enrollment
  delivered another way is not seen, so a missing `Cloud managed` row does not prove there is none.
- **Only agents with an adapter have a policy read.** Any other traffic agent is shown as present
  with its policy not read. The first adapter's file formats were checked on one Mac in December
  2026, and only the `web` traffic mode is verified; any other value reads as unknown.
- **Steering is not decryption.** A `steered` verdict does not say that the agent can read the
  traffic. Only the TLS check shows a re-signed chain.
- **The TLS check runs from onair's own process**, which can differ from the app's path: a per-app
  rule can send the app and onair through different routes.
- **Flows are only what the log tail still holds**: the last 4 MiB of each of two files. An app that
  has not connected recently has no flows, and its verdict then rests on the rules, the scope and its
  sockets, or is `unknown`. Without `sudo`, `--app` sees the sockets of the app's own processes only.
- **Per-app rule lists are unverified.** The lists were empty on every machine checked, so their
  shape is not confirmed: an element onair cannot read is counted as "format not recognised".
  "No per-app list" means the configuration carries none. It does not mean "all apps", because an
  app proxy can choose flows at runtime.
- **History is noisy.** An application that reopens a sensor rapidly produces many short
  intervals; nothing merges them yet.

## Status

> [!NOTE]
> Early. Version 0.1.0 is not tagged yet. The test suite runs on macOS and Linux in CI, and every
> parser is tested against hand-written fixtures modelled on macOS 26 output, so a real-format
> surprise shows up only on a real machine. Holder-by-elimination has been checked against Google
> Chrome only, and the System Settings locations in the hints have not been checked against every
> macOS release. A fixture for a setup onair has not seen is the most useful contribution
> ([CONTRIBUTING.md](CONTRIBUTING.md#fixtures-are-synthetic)).

## More

[Architecture](docs/ARCHITECTURE.md) ·
[FAQ](docs/FAQ.md) ·
[Contributing](CONTRIBUTING.md) ·
[Security](SECURITY.md) ·
[Changelog](CHANGELOG.md) ·
[MIT](LICENSE) ·
[Third-party notices](THIRD_PARTY_NOTICES.md)
