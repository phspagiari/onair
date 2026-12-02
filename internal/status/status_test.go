package status

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/collect"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/neconfig/archivetest"
	"github.com/phspagiari/onair/internal/rows"
	"github.com/phspagiari/onair/internal/runner"
)

var update = flag.Bool("update", false, "rewrite testdata/status.golden.txt")

var now = time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)

// fixedSnapshot exercises every marker and note Text can print.
func fixedSnapshot() model.Snapshot {
	return model.Snapshot{
		TakenAt: now,
		Host:    "mbp",
		Sensors: model.SensorState{
			Known: true,
			Active: []model.Hold{
				{Kind: model.KindCamera, BundleID: "com.google.Chrome", Name: "Google Chrome",
					Since: now.Add(-84 * time.Minute), SinceKnown: true, PIDs: []int{105},
					Via: &model.Via{Origin: "https://meet.example.com", Profile: "Work", PID: 105,
						LastUsed: now.Add(-85 * time.Minute), Confidence: model.ConfLikely}},
				{Kind: model.KindAudio, BundleID: "com.example.rec", Name: "Example",
					Since: now.Add(-12 * time.Hour), SinceKnown: false, PIDs: []int{35100, 35102}},
				{Kind: model.Kind("xyz"), BundleID: "com.example.new", Name: "Newcomer",
					Since: now.Add(-30 * time.Second), SinceKnown: true, PIDs: []int{}},
			},
			History:        []model.Interval{},
			AsOf:           now,
			FormatFailures: 3,
		},
		Services: []model.Service{
			{ID: "remote_login", Label: "Remote Login", State: model.On, Hint: "h"},
			{ID: "screen_sharing", Label: "Screen Sharing", State: model.Off, Hint: "h"},
			{ID: "file_sharing", Label: "File Sharing", State: model.Unknown, Hint: "h", Err: "launchctl exit 1"},
			{ID: "remote_apple_events", Label: "Remote Apple Events", State: model.Off, Hint: "h"},
			{ID: "airplay_receiver", Label: "AirPlay Receiver", State: model.Off, Inferred: true, Hint: "h"},
			{ID: "bluetooth", Label: "Bluetooth", State: model.On, Detail: "discoverable", Hint: "h"},
		},
		Listeners: []model.Listener{
			{Port: 7000, Bind: "*", Scope: "all", Command: "ControlCenter", PID: 1240, User: "alex"},
			{Port: 8000, Bind: "127.0.0.1", Scope: "loopback", Command: "node", PID: 23450, User: "alex"},
			{Port: 49152, Bind: "[::1]", Scope: "loopback", Command: "rapportd", PID: 612, User: "alex"},
		},
		Network:    richNetwork(),
		Management: richManagement(),
	}
}

func ext(category, bundle, version, name, state string, on bool) model.SystemExtension {
	return model.SystemExtension{Category: category, TeamID: "AAAAAAAAAA", BundleID: bundle, Version: version,
		Name: name, State: state, Enabled: on, Active: on}
}

// richNetwork has every row kind, including sources that could not be read and TLS
// results. All data is invented.
func richNetwork() model.Network {
	checked := now
	return model.Network{
		Proxy: model.Proxy{Known: true, Enabled: true, Details: []string{"HTTPS proxy.example.com:8080", "PAC http://example.com/proxy.pac"}},
		VPNs: []model.VPN{
			{Name: "Corp VPN", Type: "com.example.vpn", State: "Disconnected"},
			{Name: "Office IPSec", Type: "IPSec", State: "Connected"},
		},
		VPNsErr: "1 unrecognised service line(s)",
		Extensions: []model.SystemExtension{
			ext("network_extension", "com.example.vpn.nwextension", "3.2.1/3210", "example-vpn", "activated enabled", true),
			ext("network_extension", "com.example.old.nwextension", "1.0/1", "oldprovider", "terminated waiting to uninstall on reboot", false),
		},
		ManagedPayloads: []string{"com.apple.security.root", "com.apple.webcontent-filter"},
		CAs: []model.CACert{
			{Subject: "ca.office.example.com", Organization: "Example Corp", NotAfter: time.Date(2033, 6, 30, 10, 0, 0, 0, time.UTC), SelfSigned: true},
			{Subject: "Bare CA", NotAfter: time.Date(2030, 1, 5, 2, 0, 0, 0, time.UTC)},
		},
		CAsErr: "1 certificate(s) in the System keychain could not be parsed",
		DNS: []model.Resolver{
			{Nameservers: []string{"192.168.10.1"}, Interface: "en1"},
			{Nameservers: []string{"10.0.0.2", "10.0.0.3"}, Domain: "corp.example.com", Interface: "utun3"},
		},
		RoutesErr:      "netstat exit 1",
		Tunnels:        []string{"utun0", "utun1", "utun2", "utun3", "utun4"},
		Firewall:       model.On,
		FirewallDetail: "block all",
		TLS: []model.TLSResult{
			{Host: "www.google.com", LocalCA: "ca.office.example.com", IssuerOrg: "Example Corp", IssuerCN: "ca.office.example.com"},
			{Host: "www.apple.com", IssuerOrg: "Apple Inc.", IssuerCN: "Apple Public Server RSA CA"},
			{Host: "www.wikipedia.org", Err: "dial tcp: i/o timeout"},
		},
		TLSCheckedAt: &checked,
		Configurations: []model.NEConfig{
			{Identifier: "11111111-2222-3333-4444-555555555555", Name: "Example Filter", Kind: model.NEKindContentFilter, Enabled: yes(),
				Application: "com.example.agent", Providers: []string{"com.example.filter.data"}, Organization: "Example Corp",
				ProfileOrg: "Example Corp", PerApp: []string{"com.example.browser", "com.example.mail"}, PerAppListed: true, PerAppComplete: true},
			{Identifier: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", Name: "Example Tunnel", Kind: model.NEKindAppTunnel, Enabled: no(),
				Providers: []string{"com.example.old.nwextension"}, PerAppComplete: true, ExcludedDomains: []string{"example.com"}},
			{Identifier: "01234567-89AB-CDEF-0123-456789ABCDEF", Name: "Example DNS", Kind: model.NEKindDNSProxy,
				Err: "DNSProxy: format not recognised"},
			{Identifier: "99999999-9999-9999-9999-999999999999", Name: "Corp VPN", Kind: model.NEKindVPN, Enabled: no(),
				Providers: []string{"com.example.vpn.nwextension"}, PerAppComplete: true},
		},
	}
}

func yes() *bool { v := true; return &v }
func no() *bool  { v := false; return &v }

func richManagement() model.Management {
	return model.Management{
		Enrollment:        model.Enrollment{Err: "profiles exit 1"},
		ProfilesErr:       "system_profiler exit 1",
		ManagedDomainsErr: "open /Library/Managed Preferences: permission denied",
		Extensions: []model.SystemExtension{
			ext("endpoint_security", "com.example.edr.agent", "4.22/120.55", "Example Shield", "activated enabled", true),
			ext("endpoint_security", "com.example.edr.agent", "4.21/118.20", "Example Shield", "terminated waiting to uninstall on reboot", false),
			ext("cmio", "com.example.cam.ext", "1.0/1", "Example Camera Extension", "activated enabled", true),
			// An endpoint security client that is also the provider of "Example Filter":
			// NETWORK shows it, DEVICE must not.
			ext("endpoint_security", "com.example.filter.data", "2.0/20", "Example Filter Data", "activated enabled", true),
		},
		Browsers: []model.BrowserManagement{{Browser: "com.google.Chrome", CloudManaged: true}},
		BrowserExtensions: []model.BrowserExtension{
			{Browser: "com.google.Chrome", Profile: "Person 1", ProfileDir: "Default", ID: "aaaabbbbccccddddeeeeffffgggghhhh", Name: "Example Clipper",
				Version: "1.2.3", Source: "user", Enabled: true, AllSites: true},
			// The same extension in two more profiles: one BROWSER row, "3 profiles".
			{Browser: "com.google.Chrome", Profile: "Person 2", ProfileDir: "Profile 1", ID: "aaaabbbbccccddddeeeeffffgggghhhh", Name: "Example Clipper",
				Version: "1.2.3", Source: "user", Enabled: true, AllSites: true},
			{Browser: "com.google.Chrome", Profile: "Work", ProfileDir: "Profile 3", ID: "aaaabbbbccccddddeeeeffffgggghhhh", Name: "Example Clipper",
				Version: "1.2.3", Source: "user", Enabled: true, AllSites: true},
			{Browser: "com.google.Chrome", Profile: "Person 1", ProfileDir: "Default", ID: "iiiijjjjkkkkllllmmmmnnnnoooopppp", Name: "Example Agent",
				Version: "7.0", Source: "policy", PolicyListed: true, Enabled: true, Hosts: []string{"https://notes.example.com/*"}},
		},
		BrowserProfileErrs: []model.BrowserProfileErr{{Browser: "com.google.Chrome", ProfileDir: "Profile 2", Err: "open Secure Preferences: permission denied"}},
	}
}

// calmSnapshot is the documented example: a managed Mac, the TLS check not run.
func calmSnapshot() model.Snapshot {
	s := fixedSnapshot()
	var profiles []model.Profile
	for i := range 12 {
		profiles = append(profiles, model.Profile{Name: "Profile " + string(rune('A'+i)), Identifier: "com.example.p", RemovalDisallowed: i > 0})
	}
	var domains []string
	for i := range 13 {
		domains = append(domains, "com.example.d"+string(rune('a'+i)))
	}
	s.Network = model.Network{
		Proxy:           model.Proxy{Known: true, Details: []string{}},
		VPNs:            []model.VPN{{Name: "Corp VPN", Type: "com.example.vpn", State: "Disconnected"}},
		Extensions:      []model.SystemExtension{ext("network_extension", "com.example.vpn.nwextension", "3.2.1/3210", "example-vpn", "activated enabled", true)},
		ManagedPayloads: []string{"com.apple.webcontent-filter"},
		CAs:             []model.CACert{{Subject: "ca.office.example.com", Organization: "Example Corp", NotAfter: time.Date(2033, 6, 30, 10, 0, 0, 0, time.UTC)}},
		DNS:             []model.Resolver{{Nameservers: []string{"192.168.10.1"}, Interface: "en1"}},
		Routes:          []model.Route{{Gateway: "192.168.10.1", Interface: "en1"}},
		Tunnels:         []string{"utun0", "utun1", "utun2", "utun3", "utun4"},
		Firewall:        model.Off,
	}
	s.Management = model.Management{
		Enrollment:     model.Enrollment{Known: true, Enrolled: true, UserApproved: true, Server: "mdm.example.com"},
		Profiles:       profiles,
		ManagedDomains: domains,
		Extensions:     []model.SystemExtension{ext("endpoint_security", "com.example.edr.agent", "4.22/120.55", "Example Shield", "activated enabled", true)},
		Browsers:       []model.BrowserManagement{{Browser: "com.google.Chrome", CloudManaged: true}},
		BrowserExtensions: []model.BrowserExtension{
			{Browser: "com.google.Chrome", Profile: "Person 1", ProfileDir: "Default", ID: "aaaabbbbccccddddeeeeffffgggghhhh", Name: "Example Clipper",
				Version: "1.2.3", Source: "user", Enabled: true, AllSites: true},
		},
	}
	return s
}

func text(t *testing.T, s model.Snapshot) string {
	t.Helper()
	var b bytes.Buffer
	if err := Text(&b, s, now); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestTextGolden(t *testing.T) {
	cases := []struct {
		name string
		snap model.Snapshot
		path string
	}{
		{"every row kind, unknown states and TLS results", fixedSnapshot(), "testdata/status.golden.txt"},
		{"managed Mac, TLS check not run", calmSnapshot(), "testdata/status_notls.golden.txt"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := text(t, c.snap)
			if *update {
				if err := os.WriteFile(c.path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(c.path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("text differs from %s\n--- got ---\n%s\n--- want ---\n%s", c.path, got, want)
			}
		})
	}
}

// The NETWORK, DEVICE and BROWSER sections of the documented example, character for character.
const notlsExample = `NETWORK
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
`

func TestTextMatchesTheDocumentedExample(t *testing.T) {
	got := text(t, calmSnapshot())
	if !strings.HasSuffix(got, "\n"+notlsExample) {
		t.Errorf("output does not end with the documented example\n--- got ---\n%s\n--- want suffix ---\n%s", got, notlsExample)
	}
	if !strings.Contains(got, "LISTENERS") || strings.Index(got, "LISTENERS") > strings.Index(got, "NETWORK") {
		t.Errorf("NETWORK must come after LISTENERS:\n%s", got)
	}
}

// NETWORK, DEVICE and BROWSER follow LISTENERS in that order, and MANAGEMENT is gone.
func TestTextSectionHeadingsInOrder(t *testing.T) {
	for name, s := range map[string]model.Snapshot{"rich": fixedSnapshot(), "calm": calmSnapshot()} {
		t.Run(name, func(t *testing.T) {
			got := text(t, s)
			if strings.Contains(got, "MANAGEMENT") {
				t.Errorf("MANAGEMENT no longer prints:\n%s", got)
			}
			at := -1
			for _, h := range []string{"\nLISTENERS", "\nNETWORK\n", "\nDEVICE\n", "\nBROWSER\n"} {
				i := strings.Index(got, h)
				if i <= at {
					t.Fatalf("heading %q is missing or out of order (at %d, previous at %d):\n%s", strings.TrimSpace(h), i, at, got)
				}
				at = i
			}
		})
	}
}

// An endpoint security extension that provides a Network Extension configuration is one
// row in NETWORK and none in DEVICE; a cmio extension is a camera extension; an
// extension in several profiles is one BROWSER row.
func TestTextPlacesExtensionsByView(t *testing.T) {
	got := text(t, fixedSnapshot())
	section := func(h, next string) string {
		_, rest, _ := strings.Cut(got, "\n"+h+"\n")
		out, _, _ := strings.Cut(rest, "\n"+next)
		return out
	}
	network, device, browser := section("NETWORK", "DEVICE"), section("DEVICE", "BROWSER"), section("BROWSER", "\x00")
	if !strings.Contains(network, "com.example.filter.data") || strings.Contains(device, "com.example.filter.data") {
		t.Errorf("the moved extension belongs in NETWORK only\n--- network ---\n%s\n--- device ---\n%s", network, device)
	}
	if n := strings.Count(network, "Network ext        com.example.filter.data"); n != 1 {
		t.Errorf("the moved extension has %d rows in NETWORK, want 1:\n%s", n, network)
	}
	if !strings.Contains(device, "camera extension  com.example.cam.ext") {
		t.Errorf("the cmio extension is not labelled as a camera extension:\n%s", device)
	}
	if !strings.Contains(device, "Security ext") || !strings.Contains(device, "com.example.edr.agent") {
		t.Errorf("positive control: the extension with no network role belongs in DEVICE:\n%s", device)
	}
	if n := strings.Count(browser, "Example Clipper"); n != 1 || !strings.Contains(browser, "all sites · user · 3 profiles") {
		t.Errorf("want one Example Clipper row with 3 profiles, got %d:\n%s", n, browser)
	}
}

func TestTextTLSResultsBlock(t *testing.T) {
	got := text(t, fixedSnapshot())
	for _, want := range []string{
		"    TLS check          10:00:00, as seen by this process\n",
		"  ● www.google.com     LOCAL CA  ca.office.example.com\n",
		"  ○ www.apple.com      public    Apple Inc.\n",
		"  ? www.wikipedia.org  unknown   (dial tcp: i/o timeout)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q\n%s", want, got)
		}
	}
	if strings.Contains(got, "use --tls") {
		t.Errorf("the --tls hint belongs to the not-run row only:\n%s", got)
	}
}

func TestTextNeverSaysIntercepted(t *testing.T) {
	for _, s := range []model.Snapshot{fixedSnapshot(), calmSnapshot()} {
		if got := text(t, s); strings.Contains(strings.ToLower(got), "intercept") {
			t.Errorf("output uses the word intercept:\n%s", got)
		}
	}
}

func TestTextViaOnHoldLine(t *testing.T) {
	got := text(t, fixedSnapshot())
	want := "com.google.Chrome  pid 105  via likely meet.example.com · profile Work\n"
	if !strings.Contains(got, want) {
		t.Errorf("output lacks %q\n%s", want, got)
	}
	// A hold without Via has no "via" text.
	if strings.Count(got, "  via ") != 1 {
		t.Errorf("want exactly one via:\n%s", got)
	}

	s := fixedSnapshot()
	s.Sensors.Active[0].Via = &model.Via{Origin: "https://meet.example.com", Profile: "Work", LastUsed: now.Add(-85 * time.Minute), Confidence: model.ConfLastUsed}
	want = "pid 105  via last site to use it: meet.example.com at 08:35 · profile Work\n"
	if got := text(t, s); !strings.Contains(got, want) {
		t.Errorf("output lacks %q\n%s", want, got)
	}
}

func TestTextNamesTheHolderAmongSeveralPIDs(t *testing.T) {
	s := fixedSnapshot()
	s.Sensors.Active[0].PIDs = []int{105, 2001}
	if got := text(t, s); !strings.Contains(got, "com.google.Chrome  pids 105, 2001") {
		t.Errorf("without a holder:\n%s", got)
	}
	s.Sensors.Active[0].HolderPID = 2001
	if got := text(t, s); !strings.Contains(got, "com.google.Chrome  pid 2001 (also: 105)") {
		t.Errorf("with a holder:\n%s", got)
	}
}

func TestTextViaFollowsTheSnapshotTimeZone(t *testing.T) {
	zzt := time.FixedZone("ZZT", -7*3600)
	s := fixedSnapshot()
	s.TakenAt = now.In(zzt)
	s.Sensors.Active[0].Via = &model.Via{Origin: "https://meet.example.com", LastUsed: now.Add(-85 * time.Minute), Confidence: model.ConfLastUsed}
	if got := text(t, s); !strings.Contains(got, "via last site to use it: meet.example.com at 01:35\n") {
		t.Errorf("want the time in the snapshot's zone:\n%s", got)
	}
}

func TestTextSections(t *testing.T) {
	idle := func() model.Snapshot {
		s := fixedSnapshot()
		s.Sensors = model.SensorState{Known: true, Active: []model.Hold{}, History: []model.Interval{}}
		return s
	}
	cases := []struct {
		name   string
		mutate func(*model.Snapshot)
		want   []string
		absent []string
	}{
		{
			name:   "idle sensors list every known kind",
			mutate: func(s *model.Snapshot) { *s = idle() },
			want: []string{
				"  ○ Camera        —\n",
				"  ○ Microphone    —\n",
				"  ○ Screen        —\n",
				"  ○ System audio  —\n",
			},
			absent: []string{"log format changed"},
		},
		{
			name: "sensors unknown with error",
			mutate: func(s *model.Snapshot) {
				s.Sensors = model.SensorState{Err: "log show: exit code 1"}
			},
			want:   []string{"SENSORS\n  ? unknown  (log show: exit code 1)\n\nSHARING"},
			absent: []string{"○ Camera"},
		},
		{
			name: "log format drift with no events still warns",
			mutate: func(s *model.Snapshot) {
				s.Sensors = model.SensorState{FormatFailures: 2}
			},
			want: []string{"SENSORS\n  ? unknown\n  ! log format changed? (2 unparsed lines)\n\nSHARING"},
		},
		{
			name:   "sensors unknown without error",
			mutate: func(s *model.Snapshot) { s.Sensors = model.SensorState{} },
			want:   []string{"SENSORS\n  ? unknown\n\nSHARING"},
		},
		{
			name:   "hold with no running process",
			mutate: func(s *model.Snapshot) {},
			want:   []string{"com.example.new    no process found\n"},
		},
		{
			name:   "hold with several pids",
			mutate: func(s *model.Snapshot) {},
			want:   []string{"com.example.rec    pids 35100, 35102\n"},
		},
		{
			name:   "unknown kind shown raw",
			mutate: func(s *model.Snapshot) {},
			want:   []string{"● xyz"},
		},
		{
			name: "format failures line",
			mutate: func(s *model.Snapshot) {
				s.Sensors.FormatFailures = 1
			},
			want: []string{"  ! log format changed? (1 unparsed lines)\n"},
		},
		{
			name: "process list unavailable renders pids unknown, not no process",
			mutate: func(s *model.Snapshot) {
				for i := range s.Sensors.Active {
					s.Sensors.Active[i].PIDs = []int{}
					s.Sensors.Active[i].Via = nil // with the PIDs unknown, collect attaches no site
				}
				s.Sensors.PIDsErr = "ps: exit status 1\nsecond line"
			},
			want: []string{
				"com.example.new    pids unknown\n",
				"com.google.Chrome  pids unknown\n",
				"  ! process list unavailable (ps: exit status 1)\n\nSHARING",
			},
			absent: []string{"no process found", "second line"},
		},
		{
			name:   "no pids error prints no extra line",
			mutate: func(s *model.Snapshot) {},
			absent: []string{"process list unavailable", "pids unknown"},
		},
		{
			name:   "listeners complete drops the note",
			mutate: func(s *model.Snapshot) { s.ListenersComplete = true },
			want:   []string{"\nLISTENERS\n"},
			absent: []string{"own processes only"},
		},
		{
			name:   "listeners error",
			mutate: func(s *model.Snapshot) { s.Listeners = []model.Listener{}; s.ListenersErr = "lsof: exit status 2" },
			want:   []string{"  ? unknown  (lsof: exit status 2)\n"},
		},
		{
			name:   "no listeners",
			mutate: func(s *model.Snapshot) { s.Listeners = []model.Listener{} },
			want:   []string{"  none\n"},
		},
		{
			name:   "not enrolled",
			mutate: func(s *model.Snapshot) { s.Management.Enrollment = model.Enrollment{Known: true} },
			want:   []string{"  ○ MDM               not enrolled\n"},
		},
		{
			name:   "unknown enrollment",
			mutate: func(s *model.Snapshot) {},
			want:   []string{"  ? MDM               unknown  (profiles exit 1)\n"},
		},
		{
			name: "unknown proxy and firewall",
			mutate: func(s *model.Snapshot) {
				s.Network.Proxy = model.Proxy{Err: "scutil exit 1"}
				s.Network.Firewall, s.Network.FirewallErr = model.Unknown, "unrecognised socketfilterfw output"
			},
			want: []string{
				"  ? System proxy       unknown  (scutil exit 1)\n",
				"  ? Firewall           unknown  (unrecognised socketfilterfw output)\n",
			},
		},
		{
			name:   "errors sit next to the data they qualify",
			mutate: func(s *model.Snapshot) {},
			want: []string{
				"  ○ VPN                Corp VPN      Disconnected  (com.example.vpn)\n" +
					"  ● VPN                Office IPSec  Connected  (IPSec)\n" +
					"  ? VPN                unknown       (1 unrecognised service line(s))\n",
				"  ● Extra CA           Bare CA                ",
				"  ? Extra CA           unknown                (1 certificate(s) in the System keychain could not be parsed)\n",
				"  ? Default route      unknown  (netstat exit 1)\n",
			},
			absent: []string{"○ VPN                none", "○ Extra CA           none"},
		},
		{
			name: "empty successful lists say none",
			mutate: func(s *model.Snapshot) {
				s.Network = model.Network{Proxy: model.Proxy{Known: true}, Firewall: model.Off}
				s.Management = model.Management{Enrollment: model.Enrollment{Known: true}}
			},
			want: []string{
				"○ VPN              none\n", "○ Network ext      none\n", "○ Managed payload  none\n", "○ Extra CA         none\n",
				"○ DNS              none\n", "○ Default route    none\n", "○ Tunnels          none\n",
				"○ Profiles         none\n", "○ Managed domains  none\n", "○ Security ext     none\n",
				"○ System ext       none\n", "○ Cloud managed  none\n", "○ Extension      none\n",
			},
		},
		{
			name: "browser rows: a profile error is not none, a policy error shows its browser",
			mutate: func(s *model.Snapshot) {
				s.Management.Browsers = []model.BrowserManagement{{Browser: "com.brave.Browser", Err: "plist: unreadable"}}
				s.Management.BrowserExtensions = nil
				s.Management.BrowserProfileErrs = []model.BrowserProfileErr{{Browser: "com.google.Chrome", ProfileDir: "Profile 2", Err: "unreadable"}}
			},
			want: []string{
				"? Browser policy  unknown  (Brave: plist: unreadable)\n",
				"? Extensions      unknown  (Chrome Profile 2: unreadable)\n",
			},
			absent: []string{"Extension      none"},
		},
		{
			name: "management lists are counts, not rows",
			mutate: func(s *model.Snapshot) {
				s.Management.ProfilesErr, s.Management.ManagedDomainsErr = "", ""
				s.Management.Profiles = []model.Profile{{Name: "a", PayloadTypes: []string{"x"}}, {Name: "b", RemovalDisallowed: true}}
				s.Management.ManagedDomains = []string{"com.example.one", "com.example.two", "com.example.three"}
			},
			want:   []string{"  Profiles          2  (1 not removable)\n", "  Managed domains   3\n"},
			absent: []string{"com.example.one"},
		},
		{
			name:   "service error",
			mutate: func(s *model.Snapshot) {},
			want: []string{
				"? File Sharing",
				"unknown  (launchctl exit 1)\n",
				"off (inferred)\n",
				"on (discoverable)\n",
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := fixedSnapshot()
			c.mutate(&s)
			got := text(t, s)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("output lacks %q\n%s", w, got)
				}
			}
			for _, a := range c.absent {
				if strings.Contains(got, a) {
					t.Errorf("output contains %q\n%s", a, got)
				}
			}
		})
	}
}

func TestTextNoTrailingSpaces(t *testing.T) {
	for i, line := range strings.Split(text(t, fixedSnapshot()), "\n") {
		if strings.TrimRight(line, " ") != line {
			t.Errorf("line %d has trailing spaces: %q", i+1, line)
		}
	}
}

func TestJSONRoundTrip(t *testing.T) {
	in := fixedSnapshot()
	var b bytes.Buffer
	if err := JSON(&b, in); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasSuffix(out, "}\n") || !strings.Contains(out, "\n  \"sensors\": {") {
		t.Errorf("want two-space indent and trailing newline:\n%s", out)
	}
	var back model.Snapshot
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, in) {
		t.Errorf("round trip differs:\n got %+v\nwant %+v", back, in)
	}
}

func TestJSONEmptySlicesPrintAsArrays(t *testing.T) {
	s := model.Snapshot{
		Sensors:   model.SensorState{Active: []model.Hold{}, History: []model.Interval{}},
		Services:  []model.Service{},
		Listeners: []model.Listener{},
	}
	collect.EmptySlices(&s) // what collect.Snapshot does for the network and management fields before status sees them
	var b bytes.Buffer
	if err := JSON(&b, s); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "null") {
		t.Errorf("JSON contains null:\n%s", b.String())
	}
}

// ---- Network Extension configuration secrets (AC4)

// The configuration store holds VPN and filter credentials. They must not reach the
// JSON, the status text or the rows; the name, which is read, must.
func TestNEConfigSecretsNeverReachOutput(t *testing.T) {
	render := func(t *testing.T, store []byte) (string, string, string) {
		t.Helper()
		read := func(string) ([]byte, error) { return store, nil }
		n, m, _ := collect.Posture(context.Background(), &runner.Fake{}, collect.PostureInput{ReadFile: read})
		if n.ConfigurationsErr != "" || len(n.Configurations) != 2 {
			t.Fatalf("configurations %+v err %q", n.Configurations, n.ConfigurationsErr)
		}
		s := model.Snapshot{TakenAt: now, Host: "mbp", Network: n, Management: m}
		collect.EmptySlices(&s)
		js, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var rs strings.Builder
		for _, sec := range append(rows.Network(n, nil, m), append(rows.Device(m, n), rows.Browser(m)...)...) {
			for _, r := range sec.Rows {
				rs.WriteString(strings.Join(r.Cells, "|") + "|" + strings.Join(r.Detail, "|") + "|" + r.Hint + "\n")
			}
		}
		return string(js), text(t, s), rs.String()
	}

	js, txt, rs := render(t, archivetest.Secrets("Example Filter"))
	for where, out := range map[string]string{"json": js, "text": txt, "rows": rs} {
		if strings.Contains(out, archivetest.Canary) {
			t.Errorf("a secret reached the %s output:\n%s", where, out)
		}
	}
	if !strings.Contains(txt, "Content filter") || !strings.Contains(rs, "com.example.filter.data") {
		t.Errorf("the configuration did not render at all:\n%s", txt)
	}

	// Positive control: the canary in Name, which the parser reads, shows everywhere.
	js, txt, rs = render(t, archivetest.Secrets("Example Filter "+archivetest.Canary+"-name"))
	for where, out := range map[string]string{"json": js, "text": txt, "rows": rs} {
		if !strings.Contains(out, archivetest.Canary+"-name") {
			t.Errorf("the name canary is missing from the %s output:\n%s", where, out)
		}
		if n := strings.Count(out, archivetest.Canary); n != strings.Count(out, archivetest.Canary+"-name") {
			t.Errorf("%s: a canary other than the name's appeared", where)
		}
	}
}

// ---- JSON key sets (AC5)

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// --json keeps the shape it had at main c061736: the key lists below are copied from the
// json tags of model.Snapshot, model.Management and model.Network at that commit and
// must not be derived from the current model. A display-only change leaves them alone.
func TestJSONKeySetsAreUnchanged(t *testing.T) {
	// hostileSnapshot has every string set (so every omitempty error field is present),
	// every pointer allocated and every slice non-empty.
	var buf bytes.Buffer
	if err := JSON(&buf, hostileSnapshot()); err != nil {
		t.Fatal(err)
	}
	var top map[string]any
	if err := json.Unmarshal(buf.Bytes(), &top); err != nil {
		t.Fatal(err)
	}
	sub := func(k string) map[string]any {
		m, ok := top[k].(map[string]any)
		if !ok {
			t.Fatalf("%q is not an object: %T", k, top[k])
		}
		return m
	}
	cases := []struct {
		what string
		got  map[string]any
		want []string
	}{
		{"top level", top, []string{"taken_at", "host", "sensors", "services", "listeners", "listeners_complete", "listeners_error", "network", "management"}},
		{"management", sub("management"), []string{"enrollment", "profiles", "profiles_error", "managed_domains", "managed_domains_error", "extensions", "extensions_error", "browser_extensions", "browser_profile_errors", "browsers"}},
		{"network", sub("network"), []string{"proxy", "vpns", "vpns_error", "extensions", "extensions_error", "managed_payloads", "managed_payloads_error", "cas", "cas_error", "dns", "dns_error", "routes", "routes_error", "tunnels", "tunnels_error", "firewall", "firewall_detail", "firewall_error", "tls", "tls_checked_at", "configurations", "configurations_error", "agents"}},
	}
	for _, c := range cases {
		want := slices.Clone(c.want)
		slices.Sort(want)
		if got := sortedKeys(c.got); !slices.Equal(got, want) {
			t.Errorf("%s keys changed\n got: %v\nwant: %v", c.what, got, want)
		}
	}
}
