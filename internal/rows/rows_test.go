package rows

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/model"
)

var zzt = time.FixedZone("ZZT", -7*3600)

func titles(ss []Section) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = s.Title
	}
	return out
}

func section(t *testing.T, ss []Section, title string) Section {
	t.Helper()
	for _, s := range ss {
		if s.Title == title {
			return s
		}
	}
	t.Fatalf("no section %q in %v", title, titles(ss))
	return Section{}
}

// cells is the marker followed by the cells of every row, one string per row.
func cells(s Section) []string {
	out := make([]string, len(s.Rows))
	for i, r := range s.Rows {
		out[i] = r.Marker + "|" + strings.Join(r.Cells, "|")
	}
	return out
}

func eq(t *testing.T, name string, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s =\n%q\nwant\n%q", name, got, want)
	}
}

// fullNetwork carries one of everything. The data is invented.
func fullNetwork() model.Network {
	return model.Network{
		Proxy: model.Proxy{Known: true, Enabled: true, Details: []string{"HTTPS proxy.example.com:8080", "PAC http://example.com/proxy.pac"}},
		VPNs: []model.VPN{
			{Name: "Corp VPN", Type: "com.example.vpn", State: "Disconnected"},
			{Name: "Office IPSec", Type: "IPSec", State: "Connected"},
		},
		Extensions: []model.SystemExtension{
			{Category: "network_extension", TeamID: "AAAAAAAAAA", BundleID: "com.example.vpn.nwextension", Version: "3.2.1/3210",
				Name: "example-vpn", State: "activated enabled", Enabled: true, Active: true},
			{Category: "network_extension", TeamID: "AAAAAAAAAA", BundleID: "com.example.old.nwextension", Version: "1.0/1",
				Name: "oldprovider", State: "terminated waiting to uninstall on reboot"},
		},
		ManagedPayloads: []string{"com.apple.webcontent-filter", "com.apple.security.root"},
		CAs: []model.CACert{
			{Subject: "ca.office.example.com", Organization: "Example Corp", NotAfter: time.Date(2033, 6, 30, 10, 0, 0, 0, time.UTC), SelfSigned: true},
			{Subject: "Bare CA", NotAfter: time.Date(2030, 1, 5, 2, 0, 0, 0, time.UTC)},
		},
		DNS: []model.Resolver{
			{Nameservers: []string{"192.168.10.1"}, Interface: "en1"},
			{Nameservers: []string{"10.0.0.2", "10.0.0.3"}, Domain: "corp.example.com", Interface: "utun3"},
			{Nameservers: []string{"8.8.8.8"}},
		},
		Routes:         []model.Route{{Gateway: "192.168.10.1", Interface: "en1"}},
		Tunnels:        []string{"utun0", "utun1", "utun2", "utun3", "utun4"},
		Firewall:       model.Off,
		FirewallDetail: "",
	}
}

func TestNetworkSectionTitles(t *testing.T) {
	got := titles(Network(fullNetwork(), zzt, model.Management{}))
	want := []string{"IN THE PATH", "TRUST", "ROUTE", "TLS CHECK"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("titles = %v, want %v", got, want)
	}
}

func TestNetworkRows(t *testing.T) {
	ss := Network(fullNetwork(), zzt, model.Management{})
	eq(t, "IN THE PATH", cells(section(t, ss, "IN THE PATH")), []string{
		"●|System proxy|HTTPS proxy.example.com:8080, PAC http://example.com/proxy.pac",
		"○|VPN|Corp VPN|Disconnected  (com.example.vpn)",
		"●|VPN|Office IPSec|Connected  (IPSec)",
		"●|Network ext|com.example.vpn.nwextension|activated enabled",
		"○|Network ext|com.example.old.nwextension|terminated waiting to uninstall on reboot",
		"●|Managed payload|com.apple.webcontent-filter",
		"●|Managed payload|com.apple.security.root",
	})
	eq(t, "TRUST", cells(section(t, ss, "TRUST")), []string{
		"●|Extra CA|ca.office.example.com|Example Corp  expires 2033-06-30",
		"●|Extra CA|Bare CA|expires 2030-01-04",
	})
	eq(t, "ROUTE", cells(section(t, ss, "ROUTE")), []string{
		"|DNS|192.168.10.1|en1",
		"|DNS|10.0.0.2, 10.0.0.3|utun3  domain corp.example.com",
		"|DNS|8.8.8.8",
		"|Default route|192.168.10.1|en1",
		"|Tunnels|5|(utun0 … utun4)",
		"○|Firewall|off",
	})
	eq(t, "TLS CHECK", cells(section(t, ss, "TLS CHECK")), []string{"|TLS check|not run"})
}

func TestNetworkExpiryDateIsInTheGivenZone(t *testing.T) {
	n := model.Network{CAs: []model.CACert{{Subject: "x", NotAfter: time.Date(2033, 6, 30, 1, 0, 0, 0, time.UTC)}}}
	if got := cells(section(t, Network(n, zzt, model.Management{}), "TRUST"))[0]; got != "●|Extra CA|x|expires 2033-06-29" {
		t.Errorf("ZZT: %q", got)
	}
	if got := cells(section(t, Network(n, nil, model.Management{}), "TRUST"))[0]; got != "●|Extra CA|x|expires 2033-06-30" {
		t.Errorf("nil location must mean UTC: %q", got)
	}
}

func TestNetworkEmptySuccessfulListsAreNone(t *testing.T) {
	n := model.Network{Proxy: model.Proxy{Known: true}, Firewall: model.On}
	ss := Network(n, zzt, model.Management{})
	eq(t, "IN THE PATH", cells(section(t, ss, "IN THE PATH")), []string{
		"○|System proxy|none", "○|VPN|none", "○|Network ext|none", "○|Managed payload|none",
	})
	eq(t, "TRUST", cells(section(t, ss, "TRUST")), []string{"○|Extra CA|none"})
	eq(t, "ROUTE", cells(section(t, ss, "ROUTE")), []string{
		"○|DNS|none", "○|Default route|none", "○|Tunnels|none", "●|Firewall|on",
	})
}

func TestNetworkErrorsOnEmptyListsReplaceNone(t *testing.T) {
	n := model.Network{
		Proxy:         model.Proxy{Err: "scutil exit 1"},
		VPNsErr:       "scutil exit 1",
		ExtensionsErr: "unrecognised systemextensionsctl output", ManagedPayloadsErr: "system_profiler exit 1",
		CAsErr: "security exit 44", DNSErr: "unrecognised scutil --dns output", RoutesErr: "netstat exit 1",
		TunnelsErr: "empty ifconfig -l output", FirewallErr: "unrecognised socketfilterfw output",
		Firewall: model.Unknown,
	}
	ss := Network(n, zzt, model.Management{})
	eq(t, "IN THE PATH", cells(section(t, ss, "IN THE PATH")), []string{
		"?|System proxy|unknown|(scutil exit 1)",
		"?|VPN|unknown|(scutil exit 1)",
		"?|Network ext|unknown|(unrecognised systemextensionsctl output)",
		"?|Managed payload|unknown|(system_profiler exit 1)",
	})
	eq(t, "TRUST", cells(section(t, ss, "TRUST")), []string{"?|Extra CA|unknown|(security exit 44)"})
	eq(t, "ROUTE", cells(section(t, ss, "ROUTE")), []string{
		"?|DNS|unknown|(unrecognised scutil --dns output)",
		"?|Default route|unknown|(netstat exit 1)",
		"?|Tunnels|unknown|(empty ifconfig -l output)",
		"?|Firewall|unknown|(unrecognised socketfilterfw output)",
	})
}

// An error can be set while the list holds the items that did parse: the items come first, then the ? row.
func TestNetworkErrorNextToData(t *testing.T) {
	n := model.Network{
		Proxy:   model.Proxy{Known: true},
		VPNs:    []model.VPN{{Name: "Corp VPN", Type: "com.example.vpn", State: "Connected"}},
		VPNsErr: "1 unrecognised service line(s)",
		CAs:     []model.CACert{{Subject: "ca.office.example.com", NotAfter: time.Date(2033, 6, 30, 12, 0, 0, 0, time.UTC)}},
		CAsErr:  "2 certificate(s) could not be parsed",
		DNS:     []model.Resolver{{Nameservers: []string{"192.168.10.1"}, Interface: "en1"}},
		DNSErr:  "late failure",
		Tunnels: []string{"utun0"}, TunnelsErr: "late failure",
		Firewall: model.On,
	}
	ss := Network(n, zzt, model.Management{})
	in := cells(section(t, ss, "IN THE PATH"))
	eq(t, "VPN rows", in[1:3], []string{
		"●|VPN|Corp VPN|Connected  (com.example.vpn)",
		"?|VPN|unknown|(1 unrecognised service line(s))",
	})
	eq(t, "TRUST", cells(section(t, ss, "TRUST")), []string{
		"●|Extra CA|ca.office.example.com|expires 2033-06-30",
		"?|Extra CA|unknown|(2 certificate(s) could not be parsed)",
	})
	route := cells(section(t, ss, "ROUTE"))
	eq(t, "DNS and tunnels", route[:2], []string{"|DNS|192.168.10.1|en1", "?|DNS|unknown|(late failure)"})
	eq(t, "tunnels", route[len(route)-3:len(route)-1], []string{"|Tunnels|1|(utun0)", "?|Tunnels|unknown|(late failure)"})
	for _, r := range route {
		if (strings.Contains(r, "|DNS|") || strings.Contains(r, "|Tunnels|")) && strings.HasSuffix(r, "|none") {
			t.Errorf("row %q says none although the list is not empty", r)
		}
	}
}

func TestNetworkProxyUnknownWithoutError(t *testing.T) {
	got := cells(section(t, Network(model.Network{}, zzt, model.Management{}), "IN THE PATH"))[0]
	if got != "?|System proxy|unknown" {
		t.Errorf("row = %q", got)
	}
}

func TestNetworkErrorTextIsOneLine(t *testing.T) {
	n := model.Network{Proxy: model.Proxy{Err: "first line\nsecond line"}}
	r := section(t, Network(n, zzt, model.Management{}), "IN THE PATH").Rows[0]
	if r.Cells[2] != "(first line)" {
		t.Errorf("cells = %q", r.Cells)
	}
	if !reflect.DeepEqual(r.Detail, []string{"first line", "second line"}) {
		t.Errorf("detail = %q, want the full error text", r.Detail)
	}
}

func TestNetworkTunnelNames(t *testing.T) {
	cases := []struct {
		tunnels []string
		want    string
	}{
		{[]string{"utun0"}, "|Tunnels|1|(utun0)"},
		{[]string{"utun0", "utun1", "utun2", "utun3"}, "|Tunnels|4|(utun0, utun1, utun2, utun3)"},
		{[]string{"utun0", "utun1", "utun2", "utun3", "ipsec0"}, "|Tunnels|5|(utun0 … ipsec0)"},
	}
	for _, c := range cases {
		n := model.Network{Tunnels: c.tunnels}
		route := cells(section(t, Network(n, zzt, model.Management{}), "ROUTE"))
		if got := route[2]; got != c.want {
			t.Errorf("%v: %q, want %q", c.tunnels, got, c.want)
		}
	}
}

func TestNetworkFirewall(t *testing.T) {
	cases := []struct {
		n    model.Network
		want string
	}{
		{model.Network{Firewall: model.On}, "●|Firewall|on"},
		{model.Network{Firewall: model.On, FirewallDetail: "block all"}, "●|Firewall|on (block all)"},
		{model.Network{Firewall: model.Off}, "○|Firewall|off"},
		{model.Network{Firewall: model.Unknown}, "?|Firewall|unknown"},
		{model.Network{}, "?|Firewall|unknown"},
		{model.Network{Firewall: model.Unknown, FirewallErr: "socketfilterfw exit 1"}, "?|Firewall|unknown|(socketfilterfw exit 1)"},
	}
	for _, c := range cases {
		route := cells(section(t, Network(c.n, zzt, model.Management{}), "ROUTE"))
		if got := route[len(route)-1]; got != c.want {
			t.Errorf("%+v: %q, want %q", c.n, got, c.want)
		}
	}
}

func TestNetworkDetails(t *testing.T) {
	ss := Network(fullNetwork(), zzt, model.Management{})
	in := section(t, ss, "IN THE PATH")
	if got, want := in.Rows[0].Detail, []string{"HTTPS proxy.example.com:8080", "PAC http://example.com/proxy.pac"}; !reflect.DeepEqual(got, want) {
		t.Errorf("proxy detail = %q", got)
	}
	if got, want := in.Rows[1].Detail, []string{"type com.example.vpn"}; !reflect.DeepEqual(got, want) {
		t.Errorf("vpn detail = %q", got)
	}
	if got, want := in.Rows[3].Detail, []string{"example-vpn", "team AAAAAAAAAA", "version 3.2.1/3210"}; !reflect.DeepEqual(got, want) {
		t.Errorf("extension detail = %q", got)
	}
	ca := section(t, ss, "TRUST").Rows[0]
	if want := []string{"self-signed", "expires 2033-06-30 03:00 ZZT"}; !reflect.DeepEqual(ca.Detail, want) {
		t.Errorf("ca detail = %q, want %q", ca.Detail, want)
	}
	dns := section(t, ss, "ROUTE").Rows[1]
	if want := []string{"nameservers 10.0.0.2, 10.0.0.3", "domain corp.example.com", "interface utun3"}; !reflect.DeepEqual(dns.Detail, want) {
		t.Errorf("dns detail = %q, want %q", dns.Detail, want)
	}
}

func TestDetailNeverExceedsThreeLines(t *testing.T) {
	n := model.Network{Proxy: model.Proxy{Known: true, Enabled: true, Details: []string{"a", "b", "c", "d", "e"}}}
	if got := section(t, Network(n, zzt, model.Management{}), "IN THE PATH").Rows[0].Detail; len(got) != 3 {
		t.Errorf("detail = %q, want 3 lines", got)
	}
}

func TestNetworkHints(t *testing.T) {
	ss := Network(fullNetwork(), zzt, model.Management{})
	in := section(t, ss, "IN THE PATH")
	for _, i := range []int{0, 1, 3} { // proxy, VPN, network extension
		if in.Rows[i].Hint == "" {
			t.Errorf("row %d (%v) has no hint", i, in.Rows[i].Cells)
		}
	}
	if section(t, ss, "TRUST").Rows[0].Hint == "" {
		t.Error("CA row has no hint")
	}
}

func tlsResults() []model.TLSResult {
	return []model.TLSResult{
		{Host: "www.google.com", LocalCA: "ca.office.example.com", IssuerOrg: "Example Corp", IssuerCN: "ca.office.example.com"},
		{Host: "www.apple.com", IssuerOrg: "Apple Inc.", IssuerCN: "Apple Public EV Server RSA CA 2 - G1"},
		{Host: "github.com", IssuerCN: "Some CN Only"},
		{Host: "www.wikipedia.org", Err: "dial tcp: i/o timeout"},
		{Host: "empty.example.com"},
	}
}

func TestNetworkTLSResults(t *testing.T) {
	n := model.Network{TLS: tlsResults()}
	at := time.Date(2026, 1, 15, 17, 0, 0, 0, time.UTC)
	n.TLSCheckedAt = &at
	eq(t, "TLS CHECK", cells(section(t, Network(n, zzt, model.Management{}), "TLS CHECK")), []string{
		"|TLS check|10:00:00, as seen by this process",
		"●|www.google.com|LOCAL CA|ca.office.example.com",
		"○|www.apple.com|public|Apple Inc.",
		"○|github.com|public|Some CN Only",
		"?|www.wikipedia.org|unknown|(dial tcp: i/o timeout)",
		"?|empty.example.com|unknown",
	})
}

func TestNetworkTLSDetail(t *testing.T) {
	n := model.Network{TLS: tlsResults()}
	at := time.Now()
	n.TLSCheckedAt = &at
	rs := section(t, Network(n, zzt, model.Management{}), "TLS CHECK").Rows
	if got, want := rs[1].Detail, []string{"issuer Example Corp", "issuer CN ca.office.example.com", "matches System-keychain CA ca.office.example.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("local CA detail = %q, want %q", got, want)
	}
	if got, want := rs[4].Detail, []string{"dial tcp: i/o timeout"}; !reflect.DeepEqual(got, want) {
		t.Errorf("error detail = %q, want %q", got, want)
	}
}

func TestNetworkTLSNilLocationIsUTC(t *testing.T) {
	at := time.Date(2026, 1, 15, 17, 0, 0, 0, time.UTC)
	n := model.Network{TLSCheckedAt: &at}
	if got := cells(section(t, Network(n, nil, model.Management{}), "TLS CHECK"))[0]; got != "|TLS check|17:00:00, as seen by this process" {
		t.Errorf("row = %q", got)
	}
}

func TestNoRowSaysIntercepted(t *testing.T) {
	n := fullNetwork()
	n.TLS = tlsResults()
	at := time.Now()
	n.TLSCheckedAt = &at
	all := Network(n, zzt, model.Management{})
	all = append(all, Device(fullManagement(), n)...)
	all = append(all, Browser(fullBrowser())...)
	for _, s := range all {
		for _, r := range s.Rows {
			text := strings.ToLower(strings.Join(append(append(append([]string{}, r.Cells...), r.Detail...), r.Hint), " "))
			if strings.Contains(text, "intercept") {
				t.Errorf("row %v uses the word intercept", r.Cells)
			}
		}
	}
}

func fullManagement() model.Management {
	return model.Management{
		Enrollment: model.Enrollment{Known: true, Enrolled: true, UserApproved: true, Server: "mdm.example.com"},
		Profiles: []model.Profile{
			{Name: "Example Wi-Fi", Organization: "Example Corp", Identifier: "com.example.wifi", InstallDate: "2026-02-03 04:05:06 +0000",
				RemovalDisallowed: true, PayloadTypes: []string{"com.apple.wifi.managed", "com.apple.security.root"}},
			{Name: "Single", Identifier: "com.example.single", PayloadTypes: []string{"com.apple.x"}},
		},
		ManagedDomains: []string{"com.apple.dock", "com.example.app"},
		Extensions: []model.SystemExtension{
			{Category: "endpoint_security", TeamID: "BBBBBBBBBB", BundleID: "com.example.edr.agent", Version: "4.22/120.55",
				Name: "Example Shield", State: "activated enabled", Enabled: true, Active: true},
			{Category: "endpoint_security", TeamID: "BBBBBBBBBB", BundleID: "com.example.edr.agent", Version: "4.21/118.20",
				Name: "Example Shield", State: "terminated waiting to uninstall on reboot"},
		},
	}
}

func TestDeviceSectionTitles(t *testing.T) {
	got := titles(Device(fullManagement(), model.Network{}))
	want := []string{"ENROLLMENT", "PROFILES", "MANAGED DOMAINS", "ENDPOINT SECURITY", "OTHER EXTENSIONS"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("titles = %v, want %v", got, want)
	}
}

func TestDeviceRows(t *testing.T) {
	ss := Device(fullManagement(), model.Network{})
	eq(t, "ENROLLMENT", cells(section(t, ss, "ENROLLMENT")), []string{"●|MDM|enrolled, user approved, not DEP|mdm.example.com"})
	eq(t, "PROFILES", cells(section(t, ss, "PROFILES")), []string{
		"|Example Wi-Fi|Example Corp|2 payloads",
		"|Single|—|1 payload", // no organisation: the count stays in the third column
	})
	eq(t, "MANAGED DOMAINS", cells(section(t, ss, "MANAGED DOMAINS")), []string{"|com.apple.dock", "|com.example.app"})
	eq(t, "ENDPOINT SECURITY", cells(section(t, ss, "ENDPOINT SECURITY")), []string{
		"●|Security ext|com.example.edr.agent|activated enabled",
		"○|Security ext|com.example.edr.agent|terminated waiting to uninstall on reboot",
	})
	eq(t, "OTHER EXTENSIONS", cells(section(t, ss, "OTHER EXTENSIONS")), []string{"○|System ext|none"})
}

func TestDeviceDetails(t *testing.T) {
	ss := Device(fullManagement(), model.Network{})
	p := section(t, ss, "PROFILES").Rows[0]
	want := []string{"com.example.wifi", "installed 2026-02-03 04:05:06 +0000", "com.apple.wifi.managed, com.apple.security.root"}
	if !reflect.DeepEqual(p.Detail, want) {
		t.Errorf("profile detail = %q, want %q", p.Detail, want)
	}
	if single := section(t, ss, "PROFILES").Rows[1].Detail; !reflect.DeepEqual(single, []string{"com.example.single", "com.apple.x"}) {
		t.Errorf("profile without a date: %q", single)
	}
	x := section(t, ss, "ENDPOINT SECURITY").Rows[0]
	if want := []string{"sees process launches and file events", "team BBBBBBBBBB", "version 4.22/120.55"}; !reflect.DeepEqual(x.Detail, want) {
		t.Errorf("extension detail = %q, want %q", x.Detail, want)
	}
}

func TestDeviceEnrollment(t *testing.T) {
	cases := []struct {
		name string
		e    model.Enrollment
		want string
	}{
		{"enrolled, approved, DEP", model.Enrollment{Known: true, Enrolled: true, UserApproved: true, DEP: true, Server: "mdm.example.com"},
			"●|MDM|enrolled, user approved, DEP|mdm.example.com"},
		{"enrolled, not approved", model.Enrollment{Known: true, Enrolled: true},
			"●|MDM|enrolled, not user approved, not DEP"},
		{"not enrolled", model.Enrollment{Known: true}, "○|MDM|not enrolled"},
		{"unknown with error", model.Enrollment{Err: "profiles exit 1"}, "?|MDM|unknown|(profiles exit 1)"},
		{"unknown without error", model.Enrollment{}, "?|MDM|unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := cells(section(t, Device(model.Management{Enrollment: c.e}, model.Network{}), "ENROLLMENT"))
			eq(t, "ENROLLMENT", got, []string{c.want})
		})
	}
}

func TestDeviceEmptyAndErrors(t *testing.T) {
	empty := Device(model.Management{Enrollment: model.Enrollment{Known: true}}, model.Network{})
	eq(t, "PROFILES", cells(section(t, empty, "PROFILES")), []string{"○|Profiles|none"})
	eq(t, "MANAGED DOMAINS", cells(section(t, empty, "MANAGED DOMAINS")), []string{"○|Managed domains|none"})
	eq(t, "ENDPOINT SECURITY", cells(section(t, empty, "ENDPOINT SECURITY")), []string{"○|Security ext|none"})
	eq(t, "OTHER EXTENSIONS", cells(section(t, empty, "OTHER EXTENSIONS")), []string{"○|System ext|none"})

	failed := Device(model.Management{
		ProfilesErr: "system_profiler exit 1", ManagedDomainsErr: "permission denied", ExtensionsErr: "unrecognised systemextensionsctl output",
	}, model.Network{})
	eq(t, "PROFILES", cells(section(t, failed, "PROFILES")), []string{"?|Profiles|unknown|(system_profiler exit 1)"})
	eq(t, "MANAGED DOMAINS", cells(section(t, failed, "MANAGED DOMAINS")), []string{"?|Managed domains|unknown|(permission denied)"})
	eq(t, "ENDPOINT SECURITY", cells(section(t, failed, "ENDPOINT SECURITY")), []string{"?|Security ext|unknown|(unrecognised systemextensionsctl output)"})
	eq(t, "OTHER EXTENSIONS", cells(section(t, failed, "OTHER EXTENSIONS")), []string{"?|System ext|unknown|(unrecognised systemextensionsctl output)"})
}

func TestDeviceErrorNextToData(t *testing.T) {
	m := fullManagement()
	m.ProfilesErr, m.ManagedDomainsErr, m.ExtensionsErr = "late", "late", "late"
	ss := Device(m, model.Network{})
	for _, title := range []string{"PROFILES", "MANAGED DOMAINS", "ENDPOINT SECURITY"} {
		rs := section(t, ss, title).Rows
		last := rs[len(rs)-1]
		if last.Marker != "?" || last.Cells[len(last.Cells)-1] != "(late)" {
			t.Errorf("%s: last row = %+v, want the ? row after the items", title, last)
		}
		if len(rs) < 3 {
			t.Errorf("%s: items dropped: %v", title, rs)
		}
	}
}

func TestSummaries(t *testing.T) {
	m := fullManagement()
	eq(t, "ProfilesSummary", flat(ProfilesSummary(m)), []string{"|Profiles|2|(1 not removable)"})
	eq(t, "DomainsSummary", flat(DomainsSummary(m)), []string{"|Managed domains|2"})
	none := model.Management{}
	eq(t, "ProfilesSummary(empty)", flat(ProfilesSummary(none)), []string{"○|Profiles|none"})
	eq(t, "DomainsSummary(empty)", flat(DomainsSummary(none)), []string{"○|Managed domains|none"})
	bad := model.Management{ProfilesErr: "x", ManagedDomainsErr: "y"}
	eq(t, "ProfilesSummary(err)", flat(ProfilesSummary(bad)), []string{"?|Profiles|unknown|(x)"})
	eq(t, "DomainsSummary(err)", flat(DomainsSummary(bad)), []string{"?|Managed domains|unknown|(y)"})
}

// With an error and a non-empty list the summary counts what was read, then says the list may be incomplete.
func TestSummariesWithDataAndError(t *testing.T) {
	m := fullManagement()
	m.ProfilesErr, m.ManagedDomainsErr = "late", "late"
	eq(t, "ProfilesSummary", flat(ProfilesSummary(m)), []string{"|Profiles|2|(1 not removable)", "?|Profiles|unknown|(late)"})
	eq(t, "DomainsSummary", flat(DomainsSummary(m)), []string{"|Managed domains|2", "?|Managed domains|unknown|(late)"})
}

// A summary is built from the same wording as the section rows.
func TestSummaryErrorRowMatchesSectionErrorRow(t *testing.T) {
	m := model.Management{ProfilesErr: "x", ManagedDomainsErr: "y"}
	ss := Device(m, model.Network{})
	if got, want := ProfilesSummary(m)[0], section(t, ss, "PROFILES").Rows[0]; !reflect.DeepEqual(got, want) {
		t.Errorf("profiles: summary %+v, section %+v", got, want)
	}
	if got, want := DomainsSummary(m)[0], section(t, ss, "MANAGED DOMAINS").Rows[0]; !reflect.DeepEqual(got, want) {
		t.Errorf("domains: summary %+v, section %+v", got, want)
	}
}

func flat(rs []Row) []string { return cells(Section{Rows: rs}) }

func TestMarkersAreFromTheFixedSet(t *testing.T) {
	n := fullNetwork()
	n.TLS = tlsResults()
	at := time.Now()
	n.TLSCheckedAt = &at
	all := append(Network(n, zzt, fullManagement()), Device(fullManagement(), n)...)
	all = append(all, Browser(fullBrowser())...)
	for _, s := range all {
		for _, r := range s.Rows {
			switch r.Marker {
			case "●", "○", "?", "":
			default:
				t.Errorf("row %v has marker %q", r.Cells, r.Marker)
			}
			if len(r.Cells) < 1 || len(r.Cells) > 3 {
				t.Errorf("row %v has %d cells, want 1 to 3", r.Cells, len(r.Cells))
			}
			if len(r.Detail) > 3 {
				t.Errorf("row %v has %d detail lines, want at most 3", r.Cells, len(r.Detail))
			}
		}
	}
}

// A cell that is empty keeps its column: the interface never lands under the gateway.
func TestRouteWithoutAGatewayKeepsTheInterfaceInItsColumn(t *testing.T) {
	n := model.Network{Routes: []model.Route{{Interface: "en0"}}}
	got := cells(section(t, Network(n, zzt, model.Management{}), TitleRoute))
	if !slices.Contains(got, "|Default route|—|en0") {
		t.Errorf("ROUTE = %q", got)
	}
}

func TestVPNMarkerFollowsTheState(t *testing.T) {
	for state, want := range map[string]string{
		"Connected":    MarkerOn,
		"Disconnected": MarkerOff,
		"Connecting":   MarkerUnknown,
		"Invalid":      MarkerUnknown,
		"":             MarkerUnknown,
		"Something":    MarkerUnknown,
	} {
		n := model.Network{VPNs: []model.VPN{{Name: "Corp VPN", State: state}}}
		var got string
		for _, r := range section(t, Network(n, zzt, model.Management{}), TitleInPath).Rows {
			if r.Cells[0] == "VPN" {
				got = r.Marker
			}
		}
		if got != want {
			t.Errorf("VPN state %q: marker %q, want %q", state, got, want)
		}
	}
}

func TestTLSResultWithNoIssuerIsUnknownNotPublic(t *testing.T) {
	at := time.Now()
	n := model.Network{TLSCheckedAt: &at, TLS: []model.TLSResult{{Host: "a.example.com"}, {Host: "b.example.com", IssuerCN: "Only CN"}}}
	rs := section(t, Network(n, zzt, model.Management{}), TitleTLS).Rows
	if got := rs[1]; got.Marker != MarkerUnknown || strings.Contains(strings.Join(got.Cells, " "), "public") {
		t.Errorf("empty issuer row = %+v, want an unknown row", got)
	}
	if got := rs[2]; got.Marker != MarkerOff || got.Cells[1] != "public" {
		t.Errorf("a CN-only issuer is still public: %+v", got)
	}
}

// ---- browser

const (
	idClipper = "aaaabbbbccccddddeeeeffffgggghhhh"
	idAgent   = "iiiijjjjkkkkllllmmmmnnnnoooopppp"
	idNotes   = "abcdefghijklmnopabcdefghijklmnop"
	chromeID  = "com.google.Chrome"
)

func browserExts(t *testing.T, m model.Management) Section {
	t.Helper()
	return section(t, Browser(m), TitleBrowserExtensions)
}

func cloud(t *testing.T, m model.Management) Section {
	t.Helper()
	return section(t, Browser(m), TitleCloudManagement)
}

// fullBrowser has one of each browser row. The data is invented.
func fullBrowser() model.Management {
	return model.Management{
		Browsers: []model.BrowserManagement{{Browser: chromeID, CloudManaged: true}, {Browser: "com.brave.Browser", Err: "plist: unreadable"}},
		BrowserExtensions: []model.BrowserExtension{
			{Browser: chromeID, Profile: "Person 1", ProfileDir: "Default", ID: idClipper, Name: "Example Clipper", Version: "1.2.3", Source: "user", Enabled: true, AllSites: true},
			{Browser: chromeID, Profile: "Work", ProfileDir: "Profile 1", ID: idClipper, Name: "Example Clipper", Version: "1.2.4", Source: "policy", Enabled: true, AllSites: true},
		},
		BrowserProfileErrs: []model.BrowserProfileErr{{Browser: chromeID, ProfileDir: "Profile 2", Err: "unreadable"}},
	}
}

func TestBrowserSectionTitles(t *testing.T) {
	got := titles(Browser(model.Management{}))
	if want := []string{"CLOUD MANAGEMENT", "EXTENSIONS"}; !reflect.DeepEqual(got, want) {
		t.Errorf("titles = %v, want %v", got, want)
	}
}

func TestBrowserEmptyIsOneNoneRowEach(t *testing.T) {
	eq(t, "cloud", cells(cloud(t, model.Management{})), []string{"○|Cloud managed|none"})
	eq(t, "extensions", cells(browserExts(t, model.Management{})), []string{"○|Extension|none"})
}

func TestBrowserCloudManagedRow(t *testing.T) {
	m := model.Management{Browsers: []model.BrowserManagement{
		{Browser: chromeID, CloudManaged: true},
		{Browser: "com.microsoft.edgemac"}, // not managed: no row
	}}
	s := cloud(t, m)
	eq(t, "rows", cells(s), []string{"●|Cloud managed|Chrome"})
	r := s.Rows[0]
	eq(t, "detail", r.Detail, []string{chromeID, "enrollment token present; its value is not read"})
	if r.Hint != "chrome://management (or the browser's equivalent) shows who manages the browser" {
		t.Errorf("hint = %q", r.Hint)
	}
	eq(t, "extensions", cells(browserExts(t, m)), []string{"○|Extension|none"})
}

func TestBrowserExtensionRows(t *testing.T) {
	ext := func(f func(*model.BrowserExtension)) model.BrowserExtension {
		e := model.BrowserExtension{Browser: chromeID, Profile: "Person 1", ProfileDir: "Default", ID: idClipper,
			Name: "Example Clipper", Version: "1.2.3", Source: "user", Enabled: true}
		f(&e)
		return e
	}
	cases := []struct {
		name string
		e    model.BrowserExtension
		want string // the third cell, or "" for no row
	}{
		{"all sites, user", ext(func(e *model.BrowserExtension) { e.AllSites = true }), "all sites · user · 1 profile"},
		{"policy with one host", ext(func(e *model.BrowserExtension) {
			e.Source, e.Hosts = "policy", []string{"https://notes.example.com/*"}
		}), "1 site · policy · 1 profile"},
		{"policy with two hosts", ext(func(e *model.BrowserExtension) {
			e.Source, e.Hosts = "policy", []string{"https://a.example.com/*", "https://b.example.com/*"}
		}), "2 sites · policy · 1 profile"},
		{"policy-listed user extension", ext(func(e *model.BrowserExtension) {
			e.PolicyListed, e.Hosts = true, []string{"https://notes.example.com/*"}
		}), "1 site · user, policy-listed · 1 profile"},
		{"policy-listed policy extension says policy once", ext(func(e *model.BrowserExtension) {
			e.PolicyListed, e.Source, e.AllSites = true, "policy", true
		}), "all sites · policy · 1 profile"},
		{"one host, user, not policy", ext(func(e *model.BrowserExtension) { e.Hosts = []string{"https://notes.example.com/*"} }), ""},
		{"component all sites", ext(func(e *model.BrowserExtension) { e.Source, e.AllSites = "component", true }), ""},
		{"component by policy", ext(func(e *model.BrowserExtension) { e.Source, e.PolicyListed = "component", true }), ""},
		{"disabled all sites", ext(func(e *model.BrowserExtension) { e.Enabled, e.AllSites = false, true }), ""},
		{"disabled policy", ext(func(e *model.BrowserExtension) { e.Enabled, e.Source = false, "policy" }), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := browserExts(t, model.Management{BrowserExtensions: []model.BrowserExtension{c.e}})
			if c.want == "" {
				eq(t, "rows", cells(s), []string{"○|Extension|none"})
				return
			}
			eq(t, "rows", cells(s), []string{"●|Extension|Example Clipper|" + c.want})
		})
	}
}

func TestBrowserExtensionDetailAndHint(t *testing.T) {
	s := browserExts(t, model.Management{BrowserExtensions: []model.BrowserExtension{
		{Browser: "com.microsoft.edgemac", Profile: "Person 1", ID: idAgent, Name: "Example Agent", Version: "7.0", Source: "policy", Enabled: true,
			Hosts: []string{"https://notes.example.com/*"}},
	}})
	r := s.Rows[0]
	eq(t, "detail", r.Detail, []string{"id " + idAgent, "Edge: Person 1", "version 7.0"})
	want := "chrome://extensions (or the browser's equivalent) → Remove; policy-installed extensions are removed by the administrator"
	if r.Hint != want {
		t.Errorf("hint = %q", r.Hint)
	}
}

func TestBrowserExtensionOrderIsKept(t *testing.T) {
	mk := func(name, id string) model.BrowserExtension {
		return model.BrowserExtension{Browser: chromeID, Profile: "Person 1", ID: id, Name: name, Source: "user", Enabled: true, AllSites: true}
	}
	s := browserExts(t, model.Management{BrowserExtensions: []model.BrowserExtension{
		mk("Example Notes", idNotes), mk("Example Clipper", idClipper), mk("Example Agent", idAgent),
	}})
	eq(t, "rows", cells(s), []string{
		"●|Extension|Example Notes|all sites · user · 1 profile",
		"●|Extension|Example Clipper|all sites · user · 1 profile",
		"●|Extension|Example Agent|all sites · user · 1 profile",
	})
}

// One extension in three profiles is one row that counts them (AC3).
func TestBrowserOneRowPerExtensionAcrossProfiles(t *testing.T) {
	var exts []model.BrowserExtension
	for i, p := range []string{"Person 1", "Person 2", "Work"} {
		exts = append(exts, model.BrowserExtension{Browser: chromeID, Profile: p, ProfileDir: "Profile " + strconv.Itoa(i), ID: idClipper,
			Name: "Example Clipper", Version: "1.2.3", Source: "user", Enabled: true, AllSites: true})
	}
	s := browserExts(t, model.Management{BrowserExtensions: exts})
	eq(t, "rows", cells(s), []string{"●|Extension|Example Clipper|all sites · user · 3 profiles"})
	eq(t, "detail", s.Rows[0].Detail, []string{"id " + idClipper, "Chrome: Person 1, Person 2, Work", "version 1.2.3"})
}

// Mixed sources across profiles show the most privileged and list the rest (AC3).
func TestBrowserMixedSourcesPickPolicy(t *testing.T) {
	mk := func(profile, source, version string) model.BrowserExtension {
		return model.BrowserExtension{Browser: chromeID, Profile: profile, ID: idClipper, Name: "Example Clipper",
			Version: version, Source: source, Enabled: true, AllSites: true}
	}
	s := browserExts(t, model.Management{BrowserExtensions: []model.BrowserExtension{
		mk("Person 1", "user", "1.0"), mk("Person 2", "developer", "1.1"), mk("Work", "policy", "1.0"), mk("Lab", "external", "1.0"),
	}})
	eq(t, "rows", cells(s), []string{"●|Extension|Example Clipper|all sites · policy · 4 profiles"})
	eq(t, "detail", s.Rows[0].Detail, []string{"id " + idClipper, "Chrome: Person 1, Person 2, Work, Lab", "versions 1.0, 1.1 · also user, developer, external"})
}

func TestBrowserSourceRank(t *testing.T) {
	for _, c := range []struct {
		sources []string
		want    string
	}{
		{[]string{"user", "external"}, "external"},
		{[]string{"developer", "user"}, "developer"},
		{[]string{"location 9", "user"}, "user"},
		{[]string{"location 9", "location 8"}, "location 9"},
	} {
		var exts []model.BrowserExtension
		for i, src := range c.sources {
			exts = append(exts, model.BrowserExtension{Browser: chromeID, Profile: "P" + strconv.Itoa(i), ID: idClipper, Name: "X",
				Source: src, Enabled: true, AllSites: true})
		}
		got := browserExts(t, model.Management{BrowserExtensions: exts}).Rows[0].Cells[2]
		if want := "all sites · " + c.want + " · 2 profiles"; got != want {
			t.Errorf("%v: %q, want %q", c.sources, got, want)
		}
	}
}

// Only the profiles where the extension is worth a row are counted; reach is the union.
func TestBrowserGroupCountsOnlyShownProfiles(t *testing.T) {
	s := browserExts(t, model.Management{BrowserExtensions: []model.BrowserExtension{
		{Browser: chromeID, Profile: "A", ID: idClipper, Name: "X", Source: "policy", Enabled: true, Hosts: []string{"https://a.example.com/*"}},
		{Browser: chromeID, Profile: "B", ID: idClipper, Name: "X", Source: "policy", Enabled: true, Hosts: []string{"https://a.example.com/*", "https://b.example.com/*"}},
		{Browser: chromeID, Profile: "C", ID: idClipper, Name: "X", Source: "user", Enabled: true, Hosts: []string{"https://c.example.com/*"}}, // not shown
		{Browser: chromeID, Profile: "D", ID: idClipper, Name: "X", Source: "policy", Enabled: false},                                          // disabled
	}})
	eq(t, "rows", cells(s), []string{"●|Extension|X|2 sites · policy · 2 profiles"})
}

func TestBrowserSameIDInTwoBrowsersIsTwoRows(t *testing.T) {
	s := browserExts(t, model.Management{BrowserExtensions: []model.BrowserExtension{
		{Browser: chromeID, Profile: "A", ID: idClipper, Name: "X", Source: "user", Enabled: true, AllSites: true},
		{Browser: "com.brave.Browser", Profile: "A", ID: idClipper, Name: "X", Source: "user", Enabled: true, AllSites: true},
		{Browser: chromeID, Profile: "B", ID: idClipper, Name: "X", Source: "user", Enabled: true, AllSites: true},
	}})
	eq(t, "rows", cells(s), []string{"●|Extension|X|all sites · user · 2 profiles", "●|Extension|X|all sites · user · 1 profile"})
	if got := s.Rows[1].Detail[1]; got != "Brave: A" {
		t.Errorf("second row's profiles = %q", got)
	}
}

func TestBrowserProfileNamesAreCapped(t *testing.T) {
	var exts []model.BrowserExtension
	for _, p := range []string{"A", "B", "C", "D", "E", "F"} {
		exts = append(exts, model.BrowserExtension{Browser: chromeID, Profile: p, ID: idClipper, Name: "X", Source: "user", Enabled: true, AllSites: true})
	}
	r := browserExts(t, model.Management{BrowserExtensions: exts}).Rows[0]
	if got := r.Detail[1]; got != "Chrome: A, B, C, D (+2 more)" {
		t.Errorf("profiles = %q", got)
	}
	if got := r.Cells[2]; got != "all sites · user · 6 profiles" {
		t.Errorf("cell = %q", got)
	}
}

// A profile without a display name is named by its directory; with neither, the
// browser stands alone and nothing dangles.
func TestBrowserProfileWithoutName(t *testing.T) {
	s := browserExts(t, model.Management{BrowserExtensions: []model.BrowserExtension{
		{Browser: chromeID, ProfileDir: "Default", ID: idClipper, Name: "Example Clipper", Source: "user", Enabled: true, AllSites: true},
		{Browser: chromeID, ID: idNotes, Name: "Example Notes", Source: "user", Enabled: true, AllSites: true},
	}})
	eq(t, "rows", cells(s), []string{
		"●|Extension|Example Clipper|all sites · user · 1 profile",
		"●|Extension|Example Notes|all sites · user · 1 profile",
	})
	eq(t, "detail 0", s.Rows[0].Detail, []string{"id " + idClipper, "Chrome: Default"})
	eq(t, "detail 1", s.Rows[1].Detail, []string{"id " + idNotes, "Chrome"})
}

func TestBrowserProfileErrorIsUnknownAndSuppressesNone(t *testing.T) {
	m := model.Management{BrowserProfileErrs: []model.BrowserProfileErr{
		{Browser: chromeID, ProfileDir: "Profile 2", Err: "open Secure Preferences: permission denied"},
		{Browser: "com.brave.Browser", Err: "bad Local State"},
		{Err: "extension source not configured"},
	}}
	eq(t, "rows", cells(browserExts(t, m)), []string{
		"?|Extensions|unknown|(Chrome Profile 2: open Secure Preferences: permission denied)",
		"?|Extensions|unknown|(Brave: bad Local State)",
		"?|Extensions|unknown|(extension source not configured)",
	})
	// Without the source nothing was looked at: cloud management is not "none" either.
	eq(t, "cloud", cells(cloud(t, m)), []string{"?|Cloud managed|unknown|(extension source not configured)"})
}

func TestBrowserProfileErrorNextToExtensions(t *testing.T) {
	s := browserExts(t, model.Management{
		BrowserExtensions: []model.BrowserExtension{
			{Browser: chromeID, Profile: "Person 1", ID: idClipper, Name: "Example Clipper", Source: "user", Enabled: true, AllSites: true},
		},
		BrowserProfileErrs: []model.BrowserProfileErr{{Browser: chromeID, ProfileDir: "Profile 2", Err: "unreadable"}},
	})
	eq(t, "rows", cells(s), []string{
		"●|Extension|Example Clipper|all sites · user · 1 profile",
		"?|Extensions|unknown|(Chrome Profile 2: unreadable)",
	})
}

func TestBrowserPolicyErrorIsUnknown(t *testing.T) {
	m := model.Management{Browsers: []model.BrowserManagement{{Browser: chromeID, Err: "plist: unreadable"}}}
	eq(t, "cloud", cells(cloud(t, m)), []string{"?|Browser policy|unknown|(Chrome: plist: unreadable)"})
	// An unreadable policy leaves policy-listed unknown: never "none".
	eq(t, "extensions", cells(browserExts(t, m)), []string{"?|Extension|unknown|(browser policy unreadable)"})
}

func TestBrowserCloudManagedWithAPolicyErrorShowsBoth(t *testing.T) {
	m := model.Management{Browsers: []model.BrowserManagement{{Browser: chromeID, CloudManaged: true, Err: "second plist unreadable"}}}
	eq(t, "cloud", cells(cloud(t, m)), []string{"●|Cloud managed|Chrome", "?|Browser policy|unknown|(Chrome: second plist unreadable)"})
}

func TestBrowserSectionOrder(t *testing.T) {
	m := model.Management{
		Browsers: []model.BrowserManagement{{Browser: chromeID, CloudManaged: true}, {Browser: "company.thebrowser.Browser", Err: "x"}},
		BrowserExtensions: []model.BrowserExtension{
			{Browser: chromeID, Profile: "Person 1", ID: idClipper, Name: "Example Clipper", Source: "user", Enabled: true, AllSites: true},
		},
		BrowserProfileErrs: []model.BrowserProfileErr{{Browser: chromeID, ProfileDir: "Default", Err: "y"}},
	}
	eq(t, "cloud", cells(cloud(t, m)), []string{"●|Cloud managed|Chrome", "?|Browser policy|unknown|(Arc: x)"})
	eq(t, "extensions", cells(browserExts(t, m)), []string{
		"●|Extension|Example Clipper|all sites · user · 1 profile",
		"?|Extensions|unknown|(Chrome Default: y)",
		"?|Extension|unknown|(browser policy unreadable)",
	})
}

// An unreadable policy leaves policy-listed unknown, so the list may be short even when
// it is not empty: the section says so after the rows it has.
func TestBrowserPolicyErrorNextToExtensions(t *testing.T) {
	m := model.Management{
		Browsers: []model.BrowserManagement{{Browser: chromeID, Err: "plist: unreadable"}},
		BrowserExtensions: []model.BrowserExtension{
			{Browser: chromeID, Profile: "Person 1", ID: idClipper, Name: "Example Clipper", Source: "user", Enabled: true, AllSites: true},
		},
	}
	eq(t, "extensions", cells(browserExts(t, m)), []string{
		"●|Extension|Example Clipper|all sites · user · 1 profile",
		"?|Extension|unknown|(browser policy unreadable)",
	})
}

func TestBrowserNames(t *testing.T) {
	for id, want := range map[string]string{
		"com.google.Chrome": "Chrome", "com.microsoft.edgemac": "Edge", "com.brave.Browser": "Brave",
		"company.thebrowser.Browser": "Arc", "org.chromium.Chromium": "Chromium", "com.example.Browser": "com.example.Browser",
	} {
		s := cloud(t, model.Management{Browsers: []model.BrowserManagement{{Browser: id, CloudManaged: true}}})
		if got := s.Rows[0].Cells[1]; got != want {
			t.Errorf("%s shown as %q, want %q", id, got, want)
		}
	}
}

// Device and Browser are the whole of what the one Management view used to be.
func TestDeviceAndBrowserSections(t *testing.T) {
	m := fullManagement()
	if got, want := titles(Device(m, model.Network{})), []string{TitleEnrollment, TitleProfiles, TitleDomains, TitleEndpointSecurity, TitleOtherExtensions}; !reflect.DeepEqual(got, want) {
		t.Errorf("Device titles = %v, want %v", got, want)
	}
	if got, want := titles(Browser(m)), []string{TitleCloudManagement, TitleBrowserExtensions}; !reflect.DeepEqual(got, want) {
		t.Errorf("Browser titles = %v, want %v", got, want)
	}
}
