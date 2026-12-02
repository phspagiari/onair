# FAQ

## Why does it need the `admin` group?

Because the answer to "who holds the camera" is in the unified log, and macOS
lets only administrators read it with `/usr/bin/log`. onair runs `log` as your
user and does not try to work around that: no `sudo`, no helper, no
entitlement. If your user is not in the `admin` group, the Sensors panel shows
`unknown` with the error from `log`, and every other panel still works.

Check with:

```sh
id -Gn | tr ' ' '\n' | grep -x admin
```

## Does it send anything anywhere?

No. onair writes nothing to disk and sends nothing anywhere. It opens a network
connection in exactly one case: the TLS check, which runs only when you press
`t` in the Network view or in an app's detail in the Apps view, or pass
`onair status --tls` or `--tls-host`. That check makes one TLS handshake to each
host it checks: by default four fixed public hosts (`www.google.com`,
`github.com`, `www.apple.com`, `www.wikipedia.org`), in the Apps view the app's
five busiest hosts, or the hosts you name. It sends no request, and keeps only the
certificate chain each one presented. Those hosts, and anything on your
network path, can see the handshake, including the server name.

What leaves the machine is up to you. The output describes your Mac's security
posture: which applications can see and hear you, which profiles are installed
and by whom, which certificate authorities it trusts. Redact it before you
paste it anywhere ([SECURITY.md](../SECURITY.md)).

## Why does it say `unknown`?

Because a source could not be read, and onair will not guess. A failed command
never shows up as "off", "none" or "no process". The error is beside the row,
in the panel's bottom edge, or in the Selected strip. The usual causes:

- **Sensors `unknown`:** `log` failed, most often because your user is not in
  the `admin` group. `log format changed?` is different: the log was read, but
  some sensor lines no longer parse, which means macOS changed the format.
- **A sharing service `unknown`:** `launchctl` exited with a code that is
  neither 0 (on) nor 113 (off).
- **MDM or profiles `unknown`:** `profiles` or `system_profiler` failed, or
  printed something the parser does not recognise.
- **Managed domains `unknown`:** `/Library/Managed Preferences` could not be
  listed.
- **A TLS result `unknown`:** the host could not be reached, or the System
  keychain could be read only in part, so "no local CA matched" would prove
  nothing.
- **`≥` before a duration** is not unknown: the hold started before the window
  of log that was read. A longer `--backfill` finds the start.

## Why is the site only "last site to use it"?

Because the site is an inference, and onair says so. macOS reports that a
browser holds the camera, not which tab or site. Chromium-family browsers keep a
per-site record of when each permission was last used, and onair reads it.
That record does not always move when a capture starts: it can lag the hold by
tens of minutes. So onair says `likely <site>` only when the record falls
inside the current hold (no more than two minutes before it started) and
exactly one browser instance has such a record. Every other case is
`last site to use it: <site> at <time>`, which is often an older visit.

It covers Chrome, Edge, Brave, Arc and Chromium, and only the camera and the
microphone. Safari and Firefox are not attributed.

## Why does `LOCAL CA` appear for one site and not another?

`LOCAL CA <name>` means the chain a host presented was issued by `<name>`, a
certificate authority in the System keychain, rather than by a public CA. When
it appears for some hosts and not others, whatever re-signs the connections is
selective: a TLS-inspecting proxy or content filter that exempts some
domains, or a proxy configuration that routes only some traffic through it.

Two things are worth knowing before reading anything into it:

- The check shows what onair's own process sees. A per-app proxy can treat a
  browser differently from a terminal program, so `public` here does not prove
  your browser's traffic is not inspected.
- Any CA in the System keychain counts as local. A public CA that device
  management installed there reads as `LOCAL CA` too.

`LOCAL CA` is evidence of where a chain comes from. It is not proof of
interception.

## Can it tell whether my messages are being read?

Not directly, and nothing on the wire can. End-to-end encrypted messengers
encrypt each message on the device, inside whatever TLS session carries it. A
TLS-inspecting proxy that decrypts the session sees ciphertext and metadata
(which servers, when and how much), not the messages. Many such proxies also
exempt these apps altogether.

The messages are plaintext on the endpoint, so onair shows who could read them
there:

- **Browser extensions** (Browser view, `4`): enabled
  Chromium-family extensions that can read every site, which includes a
  messenger's web app, those that browser policy force-installed, and whether
  the browser is enrolled in cloud management.
- **Network Extension configurations** (Network view): which content filters,
  app tunnels and DNS proxies are configured, whether a configuration profile
  installed them, and their per-app list. `no per-app list` is not "all apps":
  an app proxy can choose flows at runtime, and the configuration does not say
  which.
- **Endpoint security clients** (Device view, `3`): extensions that see process
  launches and file events.
- **Screen capture** (Live view): which application holds it right now.
- **One app** (Apps view, `5`, or `onair status --app <name>`): the app's
  sockets, which configurations relate to it, and for each traffic agent
  onair has an adapter for, whether the agent steers the app's traffic, with
  the hosts and counts from its log. `t` then checks whether those hosts
  present a chain from a local CA. Steering is not decryption, and the TLS
  check runs from onair's own process.

It does not show Accessibility or other privacy permissions, which need Full
Disk Access to read, and it does not read Safari or Firefox extensions.

## Can it turn things off?

No, and that is on purpose. For a selected row the Selected strip shows what
would turn it off: `kill <pid>` for a sensor holder or a listener, a System
Settings location for a sharing service or a setting. `c` copies that line to
the clipboard. onair never runs it, never changes a setting, and never needs
`sudo`.

When several processes share the holder's bundle id (two browser instances,
for example) and onair cannot tell which one holds the sensor, it lists them
all instead of naming one. macOS attributes a sensor to an application, not a
process, and a hint that kills the wrong process is worse than no hint.

## Does it work on Linux?

No. onair is macOS only: off macOS the binary prints `onair: macOS only` and
exits 1 (`--version` still works). The code compiles on Linux and the whole
test suite runs there, because every system command goes through one runner
that tests replace with a fake, and every parser is a pure function over text.
That is a property for contributors, not a Linux port.

## Is my data in the test fixtures?

No. Every fixture under a `testdata/` directory is synthetic, with invented
values: `Example Corp`, `mdm.example.com`, `com.example.*`, documentation IP
ranges, placeholder team ids. Certificates are generated inside the tests and
never checked in. Golden files are generated from the fixtures by the tests,
and the screens in the README are adapted from them. Real command output, profile dumps, certificates and browser files are
never committed, even trimmed or with the names changed, and
[CONTRIBUTING.md](../CONTRIBUTING.md#fixtures-are-synthetic) asks the same of
every contribution.

## Why does a hold say "System audio" for `aud`?

The log names the kinds `cam`, `mic`, `scr` and `aud`. The first three are
clear; `aud` appears alongside applications that capture system audio, and is
labelled from that observation, not from documentation. Any kind onair does not
know is shown with its raw name rather than dropped.

## Why are some listeners missing?

Without `sudo`, `lsof` lists only your own processes' sockets, so root-owned
listeners such as `sshd` do not appear. The Listeners panel says so in its
bottom edge. onair does not ask for `sudo`; if you run it as root yourself,
the list is complete.
