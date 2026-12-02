# Security

## Reporting a vulnerability

Report privately through GitHub's
[private vulnerability reporting](https://github.com/phspagiari/onair/security/advisories/new)
on this repository. Please do not open a public issue for something
exploitable. Expect a first response within a week; this is a solo-maintained
project, not a funded security programme.

## Supported versions

Only the latest release, and `main`. onair is pre-1.0: a fix ships as a new
patch release, not as a backport.

## Threat model

onair is a read-only inspector that runs as your user. Six things about it are
worth understanding before you run it, and none is a vulnerability — they are
what the tool does.

**What it reads.** Everything comes from one of two places: system commands
run by absolute path, and a few local files.

- Commands, each run as your user with no `sudo` and no shell: `/usr/bin/log`
  (the unified log, Control Center's `sensor-indicators` category),
  `/bin/launchctl`, `/usr/sbin/lsof`, `/bin/ps`, `/usr/sbin/system_profiler`,
  `/usr/bin/profiles`, `/usr/bin/systemextensionsctl`, `/usr/sbin/scutil`,
  `/usr/sbin/netstat`, `/sbin/ifconfig`,
  `/usr/libexec/ApplicationFirewall/socketfilterfw` and `/usr/bin/security`
  (to export the certificates in the System keychain). Every one is invoked
  through a single runner, so the set above is the complete list.
- Files: while a sensor is held, the `Contents/Info.plist` of each running
  bundle's main executable, to find the processes behind the holder's bundle
  id; the file names in `/Library/Managed Preferences` (names only, not
  contents, except the browser policy files listed below); and, for
  Chromium-family browsers, the `Local State` file (for profile names) and the
  per-profile `Preferences` file under `~/Library/Application Support`, of
  which only the per-site camera and microphone permission records are used.
- Browser extensions, read as files, never through a command. For each
  Chromium-family browser (Chrome, Edge, Brave, Arc, Chromium):
  `~/Library/Application Support/<browser data dir>/Local State` (the
  profile list; `Guest Profile` and `System Profile` are skipped), then per
  profile `Secure Preferences`, or `Preferences` when the first is missing or
  has no `extensions.settings`. Of each extension entry it uses the install
  location, the granted host patterns, the name and version, the disabled
  state and the path. When the name is missing or is a `__MSG_...__`
  placeholder it also reads the extension's `manifest.json` and
  `_locales/<default locale>/messages.json`. A relative `path` must stay under
  the profile's `Extensions` directory (`..` is rejected) and the locale must be
  a plain token. An absolute `path` is followed only for an unpacked or
  command-line extension (location 4 or 8), where it is the extension's own
  directory; a component extension's files are never read.
- Browser policy, only for Chrome, Edge and Brave (`com.google.Chrome`,
  `com.microsoft.Edge`, `com.brave.Browser`; the Edge and Brave keys are
  unverified): `/Library/Managed Preferences/<domain>.plist` and
  `/Library/Managed Preferences/<user>/<domain>.plist`. It reads
  `ExtensionInstallForcelist` and `ExtensionSettings` (the install mode per
  extension id), and whether `CloudManagementEnrollmentToken` is present.
  **The token is a secret: its value is never copied out of the plist
  decoder.** The key is decoded into a type whose unmarshaler never asks for
  the value, so no onair value holds it and it is never displayed, logged or
  written to `--json`; only the fact that the key exists reaches the output. A policy file that cannot be parsed is reported with a
  fixed message, because a parser's error text can quote the file. A missing
  policy file means no policy, not an error.
  Arc and Chromium have no policy file read.
- One file read as a whole: `/Library/Preferences/com.apple.networkextension.plist`,
  the Network Extension configuration store. It is world-readable, so no
  root is needed, and it is a binary `NSKeyedArchiver` property list. The same
  file also stores VPN and filter credentials: passwords, keychain
  references, identities, usernames, vendor configuration and server
  addresses. The parser decodes an allowlist of fields only (the name and
  identifier, the kind, whether it is enabled, the provider and owning bundle
  ids, the filter's organisation and socket and packet flags, whether a
  tunnel includes all networks, the profile organisation and identifier, the
  per-app and exception lists and the excluded domains). The plist decoder
  loads the whole file into memory, but nothing outside the allowlist is
  copied out of the parser: the credentials do not reach the model, the
  rows, the JSON or an error message. A store corrupted so that an
  allowlisted field points at another string would show that string; only
  root can write the file.

**What it executes, and what it never does.** The one other program it starts
is `/usr/bin/pbcopy`, when you press `c` to copy the command that would turn a
sensor off. The tool never runs that command itself: it never kills a process,
never changes a setting, never writes to a keychain, a profile, a preference
or the firewall, and never needs elevated privileges. It signals only the
commands it started itself: its own `log stream` child when it exits, and any
command that exceeds its timeout. Reading the unified log needs
your user to be in the `admin` group; the tool does not try to work around
that.

**The one network connection it makes.** None, except the on-demand TLS check:
pressing `t` in the Network view, or running `onair status --tls`. It makes one
TLS handshake to each of four fixed public hosts (`www.google.com`,
`github.com`, `www.apple.com` and `www.wikipedia.org`, port 443) with a
five-second timeout, sends no request, and keeps nothing but the certificate
chain each host presented. It then reports `LOCAL CA <name>` when that chain
verifies against a certificate authority in the System keychain. The check is
evidence of where a chain comes from, not proof of interception, and it shows
what onair's own process sees, which can differ from what a browser sees. The
four hosts, and anyone on your network path, can see that handshake, including
the server name. Without `t` or `--tls`, onair opens no socket at all.

**It parses untrusted local data.** Log lines, `lsof` and `ps` output, JSON
from `system_profiler`, property lists, X.509 certificates and a browser's
`Preferences` file are all parsed, and any of them can be influenced by
software running as your user: an application chooses its own display name and
bundle id, a profile chooses its own name and organisation, a certificate
chooses its own subject. Parsers are pure functions over text, tolerant of
malformed input, and a source that cannot be read or understood is shown as
`unknown`, never guessed. Strings that come from those sources are treated as
data: they are never executed.

*What is copied.* The text the `c` key copies is built from numeric process
ids, fixed text, and bundle ids. A stored bundle id holds only letters,
digits, dot, underscore, hyphen and `?`: the log parser replaces every other
character (a newline, a space, a semicolon, a control character) with `?`, and
an empty id becomes `?`. The entry is kept, so the holder still shows, and its
line counts as one format failure, which raises the `log format changed?`
warning. A `?` in a bundle id therefore means "the log gave something else
here". Display names are never copied. Settings hints are fixed text.

*What is shown.* Every string the tool displays that comes from the system, a
file or the network (application and bundle names, browser sites and
profiles, listener commands and users, profile, extension, VPN and CA names,
resolver and route text, certificate issuers presented by a server during the
TLS check, the host name, and error text taken from command output, on screen
or on stderr) passes
through one filter, `format.Clean`, first. It replaces every C0 control
character, DEL and every C1 control character (U+0080 to U+009F) with a space,
and invalid UTF-8 with U+FFFD, so a hostile name or a hostile certificate
cannot send an escape sequence to your terminal (cursor moves, a screen clear,
an OSC 52 clipboard write). The filter is for display only: `--json` carries
the values as read, escaped by the JSON encoder (onair escapes DEL and the C1
range on top, which the encoder writes raw), so decoding the JSON gives the
original strings back, except that invalid UTF-8 comes back as U+FFFD.

The filter does not remove bidirectional controls or zero-width format
characters (U+200B to U+200F, U+202A to U+202E, U+2066 to U+2069): a name can
use them to look like another name. The fields that identify a holder, the
bundle id and the kill hint, are ASCII-only (letters, digits, dot, underscore,
hyphen and `?`), so they cannot carry them.

**Its output is sensitive.** `onair`, `onair status` and especially
`onair status --json` describe your machine's security posture: which
applications can see and hear you, which configuration profiles are installed
and by whom, which management server the Mac talks to, which extra
certificate authorities it trusts, what sits in its network path, and which
site last used the camera. Treat that output like a configuration dump. Do not
paste it into an issue, a chat or a pull request without redacting profile,
organisation, server, certificate and site names. The tool itself writes
nothing to disk and sends nothing anywhere; where the output goes is up to
you.

**It does not detect an attacker.** onair reports what macOS attributes to
each sensor and what is configured on the Mac. The log format is private to
macOS and can change in any release, a virtual-camera extension is reported
as the holder rather than the application that opened it, and software with
the privileges to subvert the system can hide from the sources onair reads.
A clean screen is not a guarantee.

## In scope

A way to make onair run a command, or write or delete anything, because of
data it parsed; a parser crash or hang reachable from log, profile,
certificate or browser data; a path that makes it open a network connection
outside the TLS check, or to a host other than the four fixed ones; output that
presents an unreadable source as a known value; a build or release workflow
change that could ship a tampered binary.

## Not in scope

That the tool needs the `admin` group to read the log. That its output
contains sensitive information when you ask it for that output. That a local
process running as you can influence the text of what it parses and so what
onair displays. That the TLS check reports `LOCAL CA` for a certificate
authority your organisation installed on purpose. That the log format changes
and the tool stops attributing sensors.
