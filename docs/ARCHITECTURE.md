# Architecture

How onair is put together, and why each piece is shaped the way it is. The
[README](../README.md) is the tour; this is the part you read before changing
something.

## The one-sentence version

Every fact on screen comes from a system command run by absolute path through
one runner, or from a file read through an injected reader; a pure parser turns
that text into a model, and one shared row layer decides the wording, so the
live view and `onair status` cannot disagree and the whole suite runs without a
Mac.

## Packages and data flow

```mermaid
flowchart LR
    subgraph OS["macOS (as your user, no sudo)"]
        log["/usr/bin/log"]
        cmds["ps · lsof · launchctl · system_profiler<br/>scutil · netstat · ifconfig · socketfilterfw<br/>security · profiles · systemextensionsctl"]
        files["Info.plist · Managed Preferences names<br/>browser Local State / Preferences<br/>Secure Preferences · managed browser policy<br/>traffic-agent policy files · log tail"]
    end
    runner["internal/runner<br/>Runner (Exec · Fake)"]
    log --> runner
    cmds --> runner
    sensors["internal/sensors<br/>parse · Log · Reduce"]
    procs["internal/procs<br/>bundle id → PIDs"]
    browser["internal/browser<br/>holder · site"]
    others["internal/listeners · services<br/>sysext · management · network"]
    agents["internal/agents · apps<br/>traffic agents · one app"]
    runner --> sensors & procs & browser & others & agents
    files --> procs & browser & others & agents
    collect["internal/collect<br/>model.Snapshot"]
    sensors & procs & browser & others & agents --> collect
    rows["internal/rows<br/>Network · Device · Browser · APP rows"]
    collect --> rows
    status["internal/status<br/>text · JSON"]
    tui["internal/tui<br/>Live · Network · Device · Browser · Apps"]
    rows --> status & tui
    collect --> status
    sensors & procs & browser & others & agents --> tui
```

| Package | Owns |
|---|---|
| `main.go` | Argument handling, the platform guard, wiring the real runner and readers |
| `internal/runner` | `Runner`, the only place `os/exec` is imported; `Exec` (real) and `Fake` (tests) |
| `internal/sensors` | Control Center's log lines → events → an ordered log → who holds what |
| `internal/procs` | A bundle id → the PIDs running it |
| `internal/browser` | Which Chromium instance holds a sensor, and the likely site |
| `internal/browserext` | Chromium-family extensions and managed browser policy, from `Secure Preferences` and the policy plists |
| `internal/listeners` | Listening TCP ports, from `lsof -F` |
| `internal/services` | Remote Login, Screen Sharing, File Sharing, Remote Apple Events, Bluetooth, AirPlay Receiver |
| `internal/sysext` | System extensions, from `systemextensionsctl list` |
| `internal/management` | MDM enrollment, configuration profiles, managed preference domains |
| `internal/network` | Proxy, VPN, DNS, routes, tunnels, firewall, extra CAs, managed payloads, and the TLS check, including which hosts it may be given |
| `internal/agents` | Traffic-agent detection, the vendor-neutral `Adapter` interface, the registry, and the verdict logic |
| `internal/agents/source` | The file seams an adapter reads through: a bounded `ReadAtMost` and a bounded `ReadTail` |
| `internal/agents/<id>` | One adapter per agent product, files only; the first is `internal/agents/netskope` |
| `internal/apps` | One running application: its processes, its sockets, and what each configuration and agent does with it |
| `internal/collect` | Runs every collector once and assembles a `model.Snapshot` |
| `internal/rows` | The Network, Device, Browser and APP rows, with all of their wording |
| `internal/status` | `onair status` as text or JSON, with the APP section when `--app` is given |
| `internal/tui` | The live view (Live, Network, Device, Browser and Apps): a Bubble Tea model over the same collectors |
| `internal/model` | Shared types; no logic beyond kind labels |
| `internal/format` | Durations and the "to drop" strings |

`collect` and the live view call the same collectors. `status` runs them once;
the live view runs each on its own cadence.

## The runner seam

`runner.Runner` has three methods: `Run` (wait for a command), `RunStdin` (the
same, with bytes on stdin, used only for `/usr/bin/pbcopy`) and `Stream` (start
a command and read its stdout, used only for `log stream`). A non-zero exit is
not an error: it comes back as `Result.ExitCode`, because several sources
encode state in the exit code. An error means the command could not start, or
timed out.

Collectors depend on the interface; tests hand them `runner.Fake`, which
answers by exact command line. That one seam is why the suite runs on Linux:
nothing in a test ever reaches a real `log`, `lsof` or `ps`.

Every path is a constant in the package that uses it, never looked up on
`PATH`, and never passed to a shell. Adding a source means adding a constant
here and a line to the list in [SECURITY.md](../SECURITY.md).

## Sources and how each is parsed

Parsers are pure functions over text. Each returns rows, or an error that the
view renders as `unknown`. None of them guesses.

| Source | Command | Parsing rule |
|---|---|---|
| Sensor holders | `log show --last <n>m --style ndjson --predicate …` and `log stream` with the same predicate | Only `timestamp` and `eventMessage` are read. See [Sensors](#sensors-an-event-log-and-a-reduce) |
| Processes | `ps -axo pid=,comm=` | A pid, one space, the executable path (which may contain spaces) |
| Sharing services | `launchctl print system/<label>` | Exit 0 is on, 113 is off, anything else is unknown. Labels: `com.openssh.sshd`, `com.apple.screensharing`, `com.apple.smbd`, `com.apple.AEServer` |
| Bluetooth | `system_profiler SPBluetoothDataType -json` | Power state, and discoverability as a detail |
| AirPlay Receiver | none | On when Control Center listens on TCP 7000. Off is shown as `off (inferred)` |
| Listeners | `lsof +c 0 -nP -iTCP -sTCP:LISTEN -F pcLPtn` | Field output; IPv4 and IPv6 sockets of one (pid, port, scope) merge into one row |
| System extensions | `systemextensionsctl list` | The table, one extension per row under its category: enabled, active, team id, bundle id and version, name, state |
| Enrollment | `profiles status -type enrollment` | The `MDM enrollment`, `Enrolled via DEP` and `MDM server` lines; without a recognisable `MDM enrollment` line the state is unknown |
| Profiles | `system_profiler SPConfigurationProfileDataType -json` | Name, organisation, identifier, install date, payload types, whether removal is disallowed |
| Managed domains | Directory listing of `/Library/Managed Preferences` | File names only, never contents |
| Proxy | `scutil --proxy` | `Key : value` lines; HTTP, HTTPS, SOCKS, PAC URL and auto-discovery |
| VPN services | `scutil --nc list` | One service per line: state, type, name. A line that does not fit is counted and shown as unknown |
| DNS | `scutil --dns` | Resolvers with nameservers, domain and interface, de-duplicated |
| Default route | `netstat -rn -f inet` | The `default` rows: gateway and interface |
| Tunnels | `ifconfig -l` | Interfaces named `utun`, `ipsec`, `ppp`, `tun` or `tap`, shown as a count and first … last |
| Firewall | `socketfilterfw --getglobalstate` | On, off, or on with block-all |
| Extra CAs | `security find-certificate -a -p /Library/Keychains/System.keychain` | PEM blocks; only certificates with `IsCA`; blocks Go cannot parse are counted, and the list is marked incomplete |
| Browser extensions | none (file read) of each Chromium-family browser's `Local State`, then per profile `Secure Preferences`, falling back to `Preferences` | `extensions.settings`, entry by entry: `location`, `active_permissions` hosts, `manifest` name and version, `disable_reasons` and `state`, `path`. A profile that cannot be read is a `?` row, never "no extensions". See [Browser extensions](#browser-extensions-and-policy) |
| Browser extension names | none (file read) of the extension's `manifest.json` and `_locales/<locale>/messages.json` | Only when the name is missing or `__MSG_key__`; a relative `path` stays under the profile's `Extensions` directory and the locale is a plain token; falls back to the extension id |
| Browser policy | none (file read) of `/Library/Managed Preferences/<domain>.plist` and `/Library/Managed Preferences/<user>/<domain>.plist`, for Chrome, Edge and Brave | `ExtensionInstallForcelist`, `ExtensionSettings` (`installation_mode` of `force_installed` or `normal_installed`) and the presence of `CloudManagementEnrollmentToken`, whose value is never copied out of the decoder. A missing file is no policy |
| Network Extension configurations | none: the file `/Library/Preferences/com.apple.networkextension.plist`, read through the `ReadFile` seam in `collect.Posture` | `internal/neconfig` decodes the `NSKeyedArchiver` plist by an allowlist of fields; credentials stored beside them are never copied out of the parser. It feeds the IN THE PATH rows `Content filter`, `App tunnel` and `DNS proxy`, the role on `Network ext` rows, and `network.configurations` in `status --json`. A missing file is an empty list; an unreadable or unrecognised one is unknown |
| Traffic agents | none: detected from the `Providers` of the content filter, app tunnel and VPN configurations above, and from system extensions that are enabled or active in the traffic path | One agent per adapter whose `Matches` accepts a detected bundle id; every other bundle id is an agent of its own, with `policy not read (no adapter)`. They feed the `Traffic agent` rows in NETWORK and `network.agents` in `status --json`. See [Traffic agents and the verdict](#traffic-agents-and-the-verdict) |
| Agent policy files | none (file read) through `source.Inputs.ReadAtMost` (at most 1 MiB each), at absolute paths the adapter declares. The first adapter: `/Library/Application Support/Netskope/STAgent/data/nssteering.json`, `nsbypass.json` and `nsexception.json` | `traffic_mode` (only `"web"` is verified; any other value is `unknown`), the steering configuration name, the per-app rules (`mode` `bypass` or `tunnel`, anything else kept as `unknown`), and the exception list as counts and host patterns only. Each file fails on its own. Verified on one Mac in December 2026 |
| Agent log tail | none (file read) through `source.Inputs.ReadTail`. The first adapter: the last 4 MiB of each of `/Library/Logs/Netskope/nsdebuglog.log` and `nsdebuglog.1.log` | Five line templates (steered, bypassed app, exception host, private address, and the flow-open line that carries a signing id). Anything else is ignored; a tail with lines but no match is `log format not recognised`. Every IP is dropped while parsing. Verified on one Mac in December 2026 |
| App sockets | `lsof -nP -a -p <pids> -i -F pcPtnT`, only with `--app` | Field output; one row per internet socket: protocol, local and remote address, state, pid. Exit 1 with no output is no sockets. Without root, only the user's own processes are visible |
| Process owners | `ps -o pid=,uid= -p <pids>`, only with `--app` and not as root | A pid and a uid per line; a process owned by another user is left out of the `lsof` query and the reason is shown, so it is never read as "no sockets" |

The traffic-path filter keeps every `network_extension`, and any other system
extension whose name or bundle id contains `proxy`, `vpn`, `filter`, `tunnel`
or `dns`: macOS can list a per-app proxy under `endpoint_security`. Managed
payloads are the profile payload types that can change where traffic goes or
what is trusted (`com.apple.webcontent-filter`, the managed VPN, DNS and proxy
types, `com.apple.relay.managed`, and the certificate payloads).

Each command has its own timeout, and one slow or failed source never blocks
or blanks the others:

| Timeout | Commands |
|---|---|
| 5 s | `ps` (every use), `lsof` (both uses), `launchctl print`, `systemextensionsctl list`, `profiles status -type enrollment`, `scutil`, `netstat`, `ifconfig`, `socketfilterfw`, `pbcopy`, and each TLS dial |
| 10 s | `security find-certificate` (the System keychain) |
| 15 s | `system_profiler SPBluetoothDataType` |
| 20 s | `system_profiler SPConfigurationProfileDataType` |
| 60 s | `log show` (the sensor backfill) |

After a command is killed, the runner waits at most one more second for its I/O
to drain. The `log stream` child has no timeout, since it is meant to run for
the life of the program; shutdown waits up to two seconds for it to be reaped.

## Sensors: an event log and a reduce

Control Center writes one line per change in the set of sensor holders, in the
unified log under subsystem `com.apple.controlcenter`, category
`sensor-indicators`:

```text
Sorted active attributions from SystemStatus update: [[cam] Example Video (com.example.video), [mic] Example Video (com.example.video)]
Sorted active attributions from SystemStatus update: []
```

**Parsing.** An entry is `[kind] name (bundle id)`, entries are separated by a
comma and a space, and the bundle id is the last parenthesised group of its entry, because a
display name can contain parentheses and commas. A bundle id appears in the text the
`c` key copies, so a stored one holds only letters, digits, dot, underscore, hyphen and
`?`: every other character becomes `?` and an empty id becomes `?`. Such an entry is
kept, so the holder still shows, and the parsed event is marked `Repaired`: its line
counts as one format failure, added to the same count as a malformed line (`ParseAll`
for a backfill, the stream reader for the live feed, then `FormatFailures`), so the
`log format changed?` warning shows. Display names go through `format.Clean`. A line
that carries the
prefix but does not parse is *malformed*, which is counted separately from a
line that is simply not a sensor line: malformed lines raise the
`log format changed?` warning. The kinds seen are `cam`, `mic`, `scr` and
`aud`; any other kind is kept and shown raw, never dropped.

**The log.** Events are kept in `sensors.Log`, ordered by timestamp,
de-duplicated on (timestamp, message) and capped at 20,000 events. The
backfills and the stream all merge into it, in any order.

**The reduce.** Because every line is the complete active set, state is never
updated incrementally. `sensors.Reduce` folds the whole log, keyed by
(kind, bundle id): a key appearing opens a hold at that event's time, a key
disappearing closes it into a history interval. A key present in the very
first event of the log started before the window, so its start is unknown and
it renders as `≥ 12h 0m`, never as an exact time. History keeps the 200 most
recent closed intervals. An empty log is `unknown`, not idle.

**Startup.** Reading twelve hours of log takes seconds, so the live view never
waits for it. It starts `log stream`, whose first line is already the full
current set, together with a 10-minute backfill for recent start times and
the full backfill for history. The Sensors panel says `loading history…` until
the long one returns. If the stream exits, it restarts after 1, 2, 5, then 30
seconds, and the panel says `stream down, retrying`. `onair status` runs one
backfill, one hour by default.

## From a bundle id to a process

macOS attributes a sensor to an application's bundle id. `procs` lists
processes with `ps`, walks each executable up to the **nearest** enclosing
`.app`, `.appex`, `.systemextension` or `.xpc`, and reads that bundle's
`CFBundleIdentifier`, but only when the executable sits directly in the
bundle's `Contents/MacOS/`. Helpers and crash handlers nested inside an
application do not inherit its id. This matters because the PIDs feed a `kill`
hint: a browser helper must never resolve to the browser.

Resolution runs when the set of holders changes and on refresh, and the
bundle reads are cached per bundle directory.

When several processes share the holder's bundle id, onair cannot tell which
one holds the sensor, so the hint lists them all
(`3 processes share com.example.app: 101, 102, 103 — kill the one you mean`)
instead of naming one. The one exception is a holder found by elimination.

## Browser holders by elimination

Two Chromium instances (two user-data directories) share one bundle id. A
Chromium browser captures the camera in a utility child process running the
video-capture service, and the microphone in one running the audio service.
`browser.CaptureCandidates` lists the instances that have such a direct child.
That helper can linger after capture ends, so its presence does not prove an
instance is capturing; its absence proves an instance is not. When elimination
leaves exactly one instance, it becomes `HolderPID` and the `kill` hint names
it. Zero or several candidates, or any error, and no instance is named.

The premise is that the capture service is a direct child of the browser's main
process. It has been confirmed on Google Chrome only; a build that captures
in-process, next to an instance with a lingering helper, would get the wrong
hint.

## Site attribution and its labels

Chromium records, per profile and per site, when a media permission was last
used: `profile.content_settings.exceptions.media_stream_camera` (or
`media_stream_mic`) in each profile's `Preferences`, with profile names from
`Local State`. `browser.Attribute` reads only those entries, takes the allowed
ones with a `last_used` time, and returns the newest:

| Label | When |
|---|---|
| `likely <site>` | The hold's start is known, the record is no more than two minutes older than it, and exactly one instance has such a record |
| `last site to use it: <site> at <time>` | Every other case with a record |
| nothing | No record, an unreadable file, or a kind other than camera and microphone |

When elimination has picked a holder, the site is read from that instance's
data directory only, so a site is never shown beside a holder it cannot belong
to. The live view re-resolves the instances and re-reads the records every 30
seconds while a browser holds a sensor.

The `Preferences` file holds about a hundred exception categories whose entries
do not share a shape, so it is walked as raw JSON and only the one category is
decoded, entry by entry. A typed decode of the whole document fails on the
first category it does not expect and hides every site.

## Browser extensions and policy

`internal/browserext` answers one question: which extensions in a Chromium-family
browser can read every site, or were put there by policy. It reads files only,
through the injected reader, and opens no path outside the browser data
directory, `/Library/Managed Preferences`, and the directory of an unpacked
extension (the only case where an absolute `path` is followed).

Each entry of `extensions.settings` carries Chromium's `location`, which says
where the extension came from: 1 is `user`, 7 and 9 are `policy`, 4 and 8 are
`developer`, 2, 3 and 6 are `external`, 5 and 10 are `component`, and any other
value is shown as `location N`. `location` is the main policy signal, because a
cloud policy force-install does not appear in the local policy file. The policy
plist only adds the extension ids it lists. The effective host grants are
`active_permissions.explicit_host` and `.scriptable_host`; an extension reaches
every site when a pattern is `<all_urls>` or has the scheme `*`, `http` or
`https` and a host of exactly `*`. `*.example.com` is not every site.

A browser is shown as cloud managed when `CloudManagementEnrollmentToken` is
present in its policy plist. The key is decoded into a type whose unmarshaler
never asks for the value, so the token is never copied out of the plist
decoder into an onair value, and a parse error is fixed text rather than the
decoder's message, which could quote the file. A canary test asserts the token
appears nowhere in the snapshot, the rows or the JSON. Arc and Chromium have no policy
file read, and the Edge and Brave keys are unverified.

The Browser view shows an enabled, non-component extension only when it can
read every site or was installed or listed by policy. It shows one row per
browser and extension id, however many profiles the extension is in, with the
profile count; the Selected strip names the profiles. If the profiles differ in
source, the row shows the most privileged (`policy`, `external`, `developer`,
`user`, then any other) and the detail lists the rest (`also user`). `--json`
carries every extension, disabled ones and single-site grants included, with
its `hosts`.

## The row model

The Network, Device, Browser and APP sections are built once, in `internal/rows`, as
titled sections of rows. A row has a marker (`●` on, `○` off, `?` unknown, or
none), one to three cells, up to three detail lines for the Selected strip,
and an optional hint. `onair status` prints those rows as text; the live view
lays out the same rows in columns; the Apps view's detail is the APP section
that `status --app` prints. Wording changes in one place and every output
follows. A source that could not be read becomes a `?` row with its
error; a list is `none` only when it was read and is empty.

A system extension that has a network role is shown in the Network view and
not in the Device view. One function, `movedToNetwork` in `internal/rows`,
decides it, by exact bundle id: the extension is the provider of a Network
Extension configuration, or the network part keeps it in the traffic path.
Network and Device both call it, so an extension is never in both views and
never in neither. `rows.Management`, the old single view, remains only as a
deprecated wrapper for tests in other packages.

The Live view's own panels (sensors, sharing, listeners) are drawn from the
model directly, with the shared strings in `internal/format`.

## The TLS check

`network.DialChain` is the only function in the project that opens a network
connection. It dials `host:443` with the host as SNI and verification off
(the point is to read what is presented, including a chain that is not
publicly trusted), takes the peer certificates and closes without sending
application data. `CheckTLS` runs it for the four hosts in parallel and marks
a result `LOCAL CA <name>` when a certificate in the chain is byte-equal to a
System-keychain CA, or names it as issuer and its signature verifies against
it. A chain signed with SHA-1 or MD5 is matched on the issuer name, because Go
will not verify those signatures. When the keychain could only be read in part,
a result with no match is `unknown`, since "no match" proves nothing against an
incomplete list.

`collect.RunTLSCheckHosts` is the single entry point (`RunTLSCheck` is it with
the four fixed hosts): the `t` key in the Network view and in the Apps view's
detail, and `status --tls`, all go through it.

The hosts are the four fixed ones unless the caller gives others, and a caller
gives them through `network.TLSHostList` (the hosts from `--tls-host`: between
one and ten, each a DNS name or an IP address, no scheme, port, path, bracket or
space, lowercased and de-duplicated) or `network.AppTLSHosts` (the hosts an agent
logged for the selected app, the first five valid ones, most flows first). The
second skips an invalid host instead of failing, because a host read from a log is
untrusted. The port is always 443. `--tls-host` overrides the app's hosts when
both are given. Neither function opens anything: they only decide what
`DialChain` is asked to dial.

## Traffic agents and the verdict

`internal/apps` answers one question for one running application: what can see
its traffic. `onair status --app <name|bundle id>` builds the answer; the
snapshot is otherwise unchanged apart from the `Traffic agent` rows.

**The app.** `apps.Resolve` groups every process by the outermost `.app`
bundle its executable sits in, so helpers and `PlugIns/*.appex` join the app,
and matches the query, ignoring case, against the bundle id, the `.app` name or
a process basename. No match is an error. Several matches are an error that
lists each candidate; onair never picks one.

**Sockets.** `apps.Sockets` runs one `lsof` for the app's pids and parses the
field output. Without root it first asks `ps` who owns each process and leaves
out those it cannot see, with the reason. An app whose processes all belong to
another user has unknown sockets, not none.

**Configurations.** Each Network Extension configuration is related to the app:
`listed`, `not listed`, `excluded`, `no per-app list` or `unknown`. A
configuration that could not be read, a DNS proxy (its per-app list is not read)
and an app without a bundle id are `unknown`.

**Agents and adapters.** `agents.Detect` collects the providers of content
filter, app tunnel and VPN configurations and the enabled or active
network-path system extensions. Each bundle id an adapter's `Matches` accepts
belongs to that adapter, which reads the agent's policy and log through
`source.Inputs`. An adapter is a package `internal/agents/<id>`; the registry,
`agents.Registry`, has one line per adapter. The first adapter is for the
Netskope Client. An adapter returns a generic `model.AgentState`: a scope
(`web`, `all` or `unknown`), the per-app rules, an exception count, the
policy name, the recent flows and `LoggedProtocols`, the transport protocols
its log format covers (the first adapter's flow templates are TCP only, so
`["tcp"]`). It contains no verdict, so every agent is
judged by the same code.

**The verdict.** `agents.Verdict` takes the agent's state, the app, and the app's
sockets, and decides in this order:

1. A per-app rule for the app's process, name or bundle id: that rule's action.
2. Else the app's own flows in the log: all steered is `steered`, all bypassed
   (an exception host counts as bypassed) is `bypassed`, a mix is `partly steered`.
3. Else, when the scope is `web` and every connected TCP socket of the app is on a
   port other than 80 and 443: `not steered (outside web scope)`.
4. Else `unknown`.

Only TCP sockets count toward steps 2 and 3. With a `web` scope, each connected
TCP socket on another port also adds a note, `port N is outside the agent's web
scope`. A UDP socket never makes a verdict steered or not steered: a UDP socket to
443 is not web-scope traffic an agent with a TCP-only log can speak for. When the
agent's `LoggedProtocols` lacks `udp`, each distinct remote UDP port adds the note
`UDP port N: the agent logs no UDP flows`. An agent without an adapter is
`unknown`, and a source that could not be read says why. Steering is not
decryption: the verdict never claims it, and only the TLS check shows a
re-signed chain.

**Flows.** A flow is the agent's record of one connection: process, host,
port, decision and time. `AgentState.Flows` is tagged `json:"-"`, so it never
reaches `status --json`, and the rows for NETWORK never read it. Only
`rows.App` shows flows, and only the selected app's, found by lowercased
process name (a name another running bundle also uses is left out), or, for a
flow logged without a process, by the signing id of the app or its helpers.
A logged process is never overruled by a signing id, which the log ties to a
flow only through its host. They are aggregated per
host, port and decision with a count and the first and last time (at most 15
rows; the rest are counted). An adapter drops every IP while it parses a log,
so a flow whose host was an address has an empty host and shows as
`(no host name)`.

**The summary.** `rows.AppSummaryRows` opens the APP section with a few
sentences that say what the rows add up to. It reads only the `AppExposure`:
each verdict carries its agent's adapter, scope and logged protocols (not in
the JSON, which has them in `network.agents`). The rules, in order: an agent
with steered flows of named hosts, whatever its verdict (a rule can bypass some
hosts and leave others steered), its port-443 hosts judged against the TLS
results for those hosts (`LOCAL CA` on every checked one: it can read what the app sends
inside TLS, followed once by "content the app encrypts end to end stays
unreadable"; public on every one: no re-signing seen; a mix: counted; no
check: press `t`; none of them tested: said so), and its hosts steered on other
ports on a line of their own; an agent that bypasses the app, by rule or from its log;
any other agent with an adapter, in words; each TCP port outside a web-only
scope; the connected UDP sockets an agent whose log lacks UDP cannot speak for;
the agents without an adapter; the TLS check's caveat (it runs from onair,
and a pinning app refuses a re-signed chain); and what onair does not check.
Unreadable sockets turn the port and UDP lines into one `?` line; no agent is
one line, and an agent detection that failed is `?`, never "none". The
summary never names an app or a vendor: every name comes from the data.

**Adding an adapter** is described in [CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-traffic-agent-adapter).

## Display safety

Many of the strings onair shows were chosen by someone else: an application's name,
a profile's name, a certificate's issuer (copied from whatever chain a server or a
machine in the middle presents). A terminal acts on control characters, so every such
string passes through `format.Clean` before it is displayed: C0 controls, DEL and C1
controls become spaces, and invalid UTF-8 becomes U+FFFD. The filter is applied at a
few choke points rather than at every use:

- `internal/rows` cleans every cell, detail line and hint it returns (`cleanSections`,
  `cleanRows`), so `status` and the live view, which share those rows, are covered by
  one change. It cleans copies, never the snapshot.
- `internal/status` cleans each value as it enters a line, and `Text` cleans the finished
  text line by line once more as a backstop.
- `internal/tui` cleans the Selected strip (`selection`), error text (`firstLine`, notes),
  the host in the header, and the names, sites and listener columns where a row is built.
  Frames cannot be cleaned as a whole, because Lip Gloss legitimately adds escape
  sequences of its own.
- `format.ViaText` cleans a browser site and profile; the sensor parser cleans display
  names.

A bundle id that the parser repaired (it holds a `?`) is not resolved: it gets no
process lookup (`AttachPIDs`), no holder or site attribution (`AttachVia`), the
processes column says `processes not looked up (unusual bundle id)`, and the "to drop"
text says the bundle id contains unusual characters and suggests no process
(`format.DropSensor`). Two different odd ids that repair to the same string are
indistinguishable afterwards and merge into one holder in the reduce.

Text onair prints to stderr (the error after the live view exits, flag errors, a failed
write) goes through the same filter (`errText` in `main.go`).

JSON output is not filtered, so the data stays faithful: the encoder escapes the C0
controls and `status.JSON` escapes DEL and the C1 range, which the encoder writes raw.

## Process cleanup

onair starts two kinds of child process: short commands that it waits for, and
the long-lived `log stream`.

- A short command that exceeds its timeout is killed through its context, and
  the wait for its output after the kill is bounded.
- `log stream` runs in its own process group, so killing it also takes down
  any grandchild that holds the pipe open.
- The stream reader is counted before it starts. On every way out (quit,
  `ctrl+c`, SIGTERM, a closed terminal, a panic) the view cancels its context,
  which kills the stream, and waits up to two seconds for the reader to reap
  it. A closed terminal (SIGHUP) is caught for exactly this reason: without it
  Go would exit at once and leave `log stream` running.

These are the only signals onair sends.

## Decisions, and what was rejected

- **Go with Bubble Tea and Lip Gloss.** A single static binary, and the runner
  seam makes it testable on any OS.
  - *Rejected: Swift with CoreAudio and CoreMediaIO.* It gives a native "device
    in use" state, but the camera API does not say who holds the device, so the
    log is needed anyway.
  - *Rejected: Python with Textual.* Fastest to a good-looking screen, but it
    needs a virtual environment to run.
- **Read the unified log.** It is the only place macOS states who holds a
  sensor. The cost is a private format that can change.
- **No daemon.** The log can be read backwards, so history does not need a
  background agent.
  - *Rejected: a launchd agent with notifications or automatic drop rules.* It
    adds an install step, a state file and unattended process killing.
- **Show the command, never run it.**
  - *Rejected: letting the tool kill holders or disable services.* The tool
    stays read-only, and disabling system services would need `sudo`.
- **Unknown over guessed.** Every source carries its own error to the screen.
- **The TLS check is on demand.**
  - *Rejected: automatic or periodic probing.* The tool otherwise reads local
    state only, and periodic outbound connections would be noise for any
    network monitoring on the machine.
- **The browser instance is chosen by elimination, not by the site record.**
  - *Rejected: choosing the instance from the site's `last_used` time.* It was
    built first and replaced: the record can lag the hold by tens of minutes,
    and it could name a bystander instance.
  - *Rejected: listing browser tabs to confirm the site.* It needs a macOS
    Automation permission prompt.
- **Agents are adapters, and the verdict is not.**
  - *Rejected: one reader per vendor that decides for itself.* Each would
    word its answer differently, and a vendor would be special in the code.
    The adapter only reports what the agent's files say; one function turns
    that into a verdict.
  - *Rejected: reading an agent's log whole.* Logs run to megabytes and describe
    every app on the Mac. The adapter reads a bounded tail, and only the
    selected app's flows leave the parser.
- **Synthetic fixtures only.**
  - *Rejected: committing real command output.* Profile dumps, keychain
    certificates, process lists and browser files describe a specific machine,
    and git history cannot be cleaned afterwards.
- **Out of scope:** location services (the log source is unproven), UDP
  listeners and login items.

## Known limits

- The log format is private to macOS. When it changes, onair shows `unknown`
  or `log format changed?` until the parser is updated.
- It reports what macOS attributes: a virtual-camera extension rather than the
  application behind it, an application rather than one of its processes.
  `aud` is labelled "System audio" from observation, not documentation.
- Without `sudo`, `lsof` lists only your own listeners.
- Reading the log needs a user in the `admin` group.
- History is not merged: an application that reopens a sensor rapidly leaves
  many short intervals.
- The TLS check shows what onair's own process sees; a per-app proxy can treat
  a browser differently.
- Only an agent with an adapter has its policy read. Any other is listed as
  present, with its policy not read.
- Agent flows are only what the log tail still holds: the last 4 MiB of each
  file. An app that has not connected recently may have none, and the verdict
  then falls back to its rules, the scope and its sockets, or `unknown`.
- Agent file formats were verified on one Mac in December 2026. Only the `web`
  traffic mode is verified; the other values read as `unknown`.
- Without `sudo`, `--app` shows the sockets of the app's own processes only.
- Only the System keychain is read for CAs. A CA in the login keychain is not
  seen, and a public CA installed into the System keychain reads as
  `LOCAL CA`.
- Site attribution covers Chromium-family browsers (Chrome, Edge, Brave, Arc,
  Chromium), camera and microphone only, and is an inference.
- Holder by elimination is confirmed on Google Chrome only.
- Profiles are shown by name, organisation and payload type; their contents
  are not read.
- The System Settings locations in hints have not been checked against every
  macOS release.
- Because parsers are tested on invented samples, a real-format surprise shows
  up only in a live run. One already has: the browser permission file's mixed
  value types, which is why it is decoded entry by entry.
