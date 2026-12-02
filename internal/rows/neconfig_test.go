package rows

import (
	"reflect"
	"strings"
	"testing"

	"github.com/phspagiari/onair/internal/format"
	"github.com/phspagiari/onair/internal/model"
)

func ptr(b bool) *bool { return &b }

// neCfg is a complete, enabled content filter; tests change what they care about.
func neCfg(kind, name string) model.NEConfig {
	return model.NEConfig{
		Name:           name,
		Kind:           kind,
		Enabled:        ptr(true),
		PerAppListed:   true,
		PerAppComplete: true,
	}
}

func inPath(t *testing.T, n model.Network) Section {
	t.Helper()
	return section(t, Network(n, nil, model.Management{}), TitleInPath)
}

// configRows is the rows of IN THE PATH that came from a configuration (or its source error).
func configRows(t *testing.T, n model.Network) []Row {
	t.Helper()
	var out []Row
	for _, r := range inPath(t, n).Rows {
		switch r.Cells[0] {
		case labelContentFilter, labelAppTunnel, labelDNSProxy, labelNetworkConfig:
			out = append(out, r)
		}
	}
	return out
}

func TestNEConfigLabels(t *testing.T) {
	n := model.Network{Configurations: []model.NEConfig{
		neCfg(model.NEKindContentFilter, "Example Filter"),
		neCfg(model.NEKindAppTunnel, "Example Tunnel"),
		neCfg(model.NEKindDNSProxy, "Example DNS"),
	}}
	eq(t, "config rows", flat(configRows(t, n)), []string{
		"●|Content filter|Example Filter|0 apps",
		"●|App tunnel|Example Tunnel|0 apps",
		"●|DNS proxy|Example DNS|per-app list not read",
	})
	if labelContentFilter != "Content filter" || labelAppTunnel != "App tunnel" || labelDNSProxy != "DNS proxy" {
		t.Errorf("labels = %q %q %q", labelContentFilter, labelAppTunnel, labelDNSProxy)
	}
}

func TestNEConfigVPNKindHasNoRow(t *testing.T) {
	n := model.Network{Configurations: []model.NEConfig{
		neCfg(model.NEKindVPN, "Example VPN"),
		neCfg("something_new", "Example Unknown"),
	}}
	before := flat(inPath(t, model.Network{}).Rows)
	eq(t, "IN THE PATH", flat(inPath(t, n).Rows), before)
}

func TestNEConfigMarkers(t *testing.T) {
	on := neCfg(model.NEKindContentFilter, "On")
	off := neCfg(model.NEKindContentFilter, "Off")
	off.Enabled = ptr(false)
	unread := neCfg(model.NEKindContentFilter, "Unread")
	unread.Enabled = nil
	broken := neCfg(model.NEKindContentFilter, "Broken")
	broken.Err = "Enabled has the wrong type"
	n := model.Network{Configurations: []model.NEConfig{on, off, unread, broken}}
	var got []string
	for _, r := range configRows(t, n) {
		got = append(got, r.Marker)
	}
	eq(t, "markers", got, []string{MarkerOn, MarkerOff, MarkerUnknown, MarkerUnknown})
}

func TestNEConfigScopeText(t *testing.T) {
	cases := []struct {
		name string
		edit func(c *model.NEConfig)
		want string
	}{
		{"two apps", func(c *model.NEConfig) { c.PerApp = []string{"com.example.a", "com.example.b"} }, "2 apps"},
		{"one app", func(c *model.NEConfig) { c.PerApp = []string{"com.example.a"} }, "1 app"},
		{"not listed", func(c *model.NEConfig) { c.PerAppListed, c.PerAppComplete = false, true }, "no per-app list"},
		{"listed, not complete, one", func(c *model.NEConfig) {
			c.PerApp, c.PerAppComplete = []string{"com.example.a"}, false
		}, "1 app (format not recognised)"},
		{"listed, not complete, two", func(c *model.NEConfig) {
			c.PerApp, c.PerAppComplete = []string{"com.example.a", "com.example.b"}, false
		}, "2 apps (format not recognised)"},
		{"excluded apps", func(c *model.NEConfig) {
			c.PerApp = []string{"com.example.a", "com.example.b"}
			c.ExceptionApps = []string{"com.example.x"}
		}, "2 apps, 1 excluded"},
		{"excluded apps and domains", func(c *model.NEConfig) {
			c.PerApp = []string{"com.example.a"}
			c.ExceptionApps = []string{"com.example.x", "com.example.y"}
			c.ExcludedDomains = []string{"example.com"}
		}, "1 app, 3 excluded"},
		{"no list and excluded domains", func(c *model.NEConfig) {
			c.PerAppListed, c.PerAppComplete = false, true
			c.ExcludedDomains = []string{"example.com"}
		}, "no per-app list, 1 excluded"},
		{"not listed, exception list unreadable", func(c *model.NEConfig) {
			c.PerAppListed, c.PerAppComplete = false, false
		}, "no per-app list, exceptions (format not recognised)"},
		{"not complete and excluded", func(c *model.NEConfig) {
			c.PerApp, c.PerAppComplete = []string{"com.example.a"}, false
			c.ExceptionApps = []string{"com.example.x"}
		}, "1 app (format not recognised), 1 excluded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := neCfg(model.NEKindAppTunnel, "Example Tunnel")
			tc.edit(&c)
			rs := configRows(t, model.Network{Configurations: []model.NEConfig{c}})
			if len(rs) != 1 {
				t.Fatalf("%d config rows, want 1", len(rs))
			}
			if got := rs[0].Cells; !reflect.DeepEqual(got, []string{"App tunnel", "Example Tunnel", tc.want}) {
				t.Errorf("cells = %q, want third %q", got, tc.want)
			}
		})
	}
}

func TestNEConfigNeverSaysAllApps(t *testing.T) {
	for _, kind := range []string{model.NEKindContentFilter, model.NEKindAppTunnel, model.NEKindDNSProxy} {
		for _, listed := range []bool{true, false} {
			c := neCfg(kind, "Example Filter")
			c.PerAppListed, c.PerAppComplete = listed, listed
			c.Providers = []string{"com.example.filter.data"}
			c.ProfileOrg = "Example Corp"
			c.Application = "com.example.agent"
			c.ApplicationName = "Example Agent"
			for _, r := range configRows(t, model.Network{Configurations: []model.NEConfig{c}}) {
				text := strings.ToLower(strings.Join(append(append(append([]string{}, r.Cells...), r.Detail...), r.Hint), " "))
				if strings.Contains(text, "all apps") {
					t.Errorf("%s listed=%v: row says all apps: %q", kind, listed, text)
				}
			}
		}
	}
}

func TestNEConfigDetail(t *testing.T) {
	full := neCfg(model.NEKindContentFilter, "Example Filter")
	full.Providers = []string{"com.example.filter.data", "com.example.filter.packet"}
	full.ProfileOrg = "Example Corp"
	full.ProfileID = "com.example.profile"
	full.Application = "com.example.agent"
	full.ApplicationName = "Example Agent"

	idOnly := neCfg(model.NEKindContentFilter, "Id Only")
	idOnly.Providers = []string{"com.example.filter.data"}
	idOnly.ProfileID = "com.example.profile"
	idOnly.Application = "com.example.agent"

	bare := neCfg(model.NEKindAppTunnel, "Bare")
	bare.ApplicationName = "Example Agent"

	nothing := neCfg(model.NEKindDNSProxy, "Nothing")

	n := model.Network{Configurations: []model.NEConfig{full, idOnly, bare, nothing}}
	rs := configRows(t, n)
	want := [][]string{
		{"providers com.example.filter.data, com.example.filter.packet", "profile Example Corp", "app Example Agent (com.example.agent)"},
		{"providers com.example.filter.data", "profile com.example.profile", "app com.example.agent"},
		{"not from a profile", "app Example Agent"},
		{"not from a profile"},
	}
	if len(rs) != len(want) {
		t.Fatalf("%d rows, want %d", len(rs), len(want))
	}
	for i, r := range rs {
		if !reflect.DeepEqual(r.Detail, want[i]) {
			t.Errorf("row %d detail = %q, want %q", i, r.Detail, want[i])
		}
		if r.Hint != hintNetworkExt {
			t.Errorf("row %d hint = %q, want %q", i, r.Hint, hintNetworkExt)
		}
	}
}

func TestNEConfigErrorOnAConfiguration(t *testing.T) {
	c := neCfg(model.NEKindContentFilter, "Example Filter")
	c.Enabled = nil
	c.Err = "NEContentFilter.Enabled is not a bool\nsecond line"
	c.Providers = []string{"com.example.filter.data"}
	rs := configRows(t, model.Network{Configurations: []model.NEConfig{c}})
	if len(rs) != 1 {
		t.Fatalf("%d rows, want 1", len(rs))
	}
	r := rs[0]
	if r.Marker != MarkerUnknown {
		t.Errorf("marker = %q", r.Marker)
	}
	if want := []string{"Content filter", "Example Filter", "(NEContentFilter.Enabled is not a bool)"}; !reflect.DeepEqual(r.Cells, want) {
		t.Errorf("cells = %q, want %q", r.Cells, want)
	}
	if want := []string{"NEContentFilter.Enabled is not a bool", "second line"}; !reflect.DeepEqual(r.Detail, want) {
		t.Errorf("detail = %q, want %q", r.Detail, want)
	}
}

func TestNEConfigNamelessConfigurationKeepsItsColumn(t *testing.T) {
	rs := configRows(t, model.Network{Configurations: []model.NEConfig{neCfg(model.NEKindContentFilter, "")}})
	if len(rs) != 1 || !reflect.DeepEqual(rs[0].Cells, []string{"Content filter", "—", "0 apps"}) {
		t.Errorf("rows = %+v", rs)
	}
}

func TestNEConfigSourceError(t *testing.T) {
	n := model.Network{
		Configurations:    []model.NEConfig{neCfg(model.NEKindContentFilter, "Example Filter")},
		ConfigurationsErr: "read /Library/Preferences/com.apple.networkextension.plist: permission denied",
	}
	rs := configRows(t, n)
	eq(t, "config rows", flat(rs), []string{
		"●|Content filter|Example Filter|0 apps",
		"?|Network config|unknown|(read /Library/Preferences/com.apple.networkextension.plist: permission denied)",
	})
	if want := []string{"read /Library/Preferences/com.apple.networkextension.plist: permission denied"}; !reflect.DeepEqual(rs[1].Detail, want) {
		t.Errorf("detail = %q", rs[1].Detail)
	}

	only := configRows(t, model.Network{ConfigurationsErr: "boom"})
	eq(t, "error only", flat(only), []string{"?|Network config|unknown|(boom)"})
}

func TestNEConfigNoRowsWhenThereIsNothing(t *testing.T) {
	for name, n := range map[string]model.Network{
		"nil list":   {},
		"empty list": {Configurations: []model.NEConfig{}},
		"vpn only":   {Configurations: []model.NEConfig{neCfg(model.NEKindVPN, "Example VPN")}},
	} {
		if rs := configRows(t, n); len(rs) != 0 {
			t.Errorf("%s: rows = %v, want none", name, flat(rs))
		}
		for _, r := range inPath(t, n).Rows {
			if r.Cells[0] == "Network config" {
				t.Errorf("%s: unexpected Network config row", name)
			}
		}
	}
}

func TestNEConfigOrdering(t *testing.T) {
	n := fullNetwork()
	n.Configurations = []model.NEConfig{neCfg(model.NEKindContentFilter, "Example Filter")}
	n.ConfigurationsErr = "boom"
	var labels []string
	for _, r := range inPath(t, n).Rows {
		labels = append(labels, r.Cells[0])
	}
	want := []string{"System proxy", "VPN", "VPN", "Network ext", "Network ext", "Content filter", "Network config", "Managed payload", "Managed payload"}
	eq(t, "labels", labels, want)
}

func TestNEConfigDoesNotChangeTheExistingRows(t *testing.T) {
	base := cells(inPath(t, fullNetwork()))
	n := fullNetwork()
	n.Configurations = []model.NEConfig{neCfg(model.NEKindContentFilter, "Example Filter")}
	var without []string
	for _, c := range cells(inPath(t, n)) {
		if !strings.Contains(c, "|Content filter|") {
			without = append(without, c)
		}
	}
	eq(t, "rows without the configuration rows", without, base)
}

func TestNEConfigTerminalEscapesAreCleaned(t *testing.T) {
	for _, name := range []string{"Example\x1b[2JFilter", "\x1b]0;title\x07Example", "Example\u009b31mFilter\x7f"} {
		c := neCfg(model.NEKindContentFilter, name)
		c.Providers = []string{"com.example\x1b[2J.filter"}
		c.ProfileOrg = "Example\x1b]0;x\x07Corp"
		c.ApplicationName = "Agent\x1b[2J"
		c.Application = "com.example.agent"
		bad := neCfg(model.NEKindAppTunnel, name)
		bad.Err = "bad \x1b[2J value\n" + name
		n := model.Network{Configurations: []model.NEConfig{c, bad}, ConfigurationsErr: "read " + name}
		rs := configRows(t, n)
		if len(rs) != 3 {
			t.Fatalf("%d rows, want 3", len(rs))
		}
		assertDisplaySafe(t, "NEConfig", rs)
		if got, want := rs[0].Cells[1], format.Clean(name); got != want {
			t.Errorf("name cell = %q, want format.Clean(name) = %q", got, want)
		}
		if got, want := rs[0].Detail[0], "providers "+format.Clean(c.Providers[0]); got != want {
			t.Errorf("providers detail = %q, want %q", got, want)
		}
	}
}

func TestNEConfigRowsDoNotMutateTheirInput(t *testing.T) {
	c := neCfg(model.NEKindContentFilter, "Example\x1b[2JFilter")
	c.Providers = []string{"com.example\x1b[2J"}
	n := model.Network{Configurations: []model.NEConfig{c}, ConfigurationsErr: "x\x1b[2J"}
	want := model.Network{Configurations: []model.NEConfig{c}, ConfigurationsErr: "x\x1b[2J"}
	Network(n, nil, model.Management{})
	if !reflect.DeepEqual(n, want) {
		t.Error("building rows changed the model it was given")
	}
}

// ---- R5

func roleNetwork(configs ...model.NEConfig) model.Network {
	return model.Network{
		Extensions: []model.SystemExtension{
			{Category: "network_extension", BundleID: "com.example.filter.data", State: "activated enabled", Active: true},
			{Category: "network_extension", BundleID: "com.example.other", State: "activated enabled", Active: true},
		},
		Configurations: configs,
	}
}

func extRows(t *testing.T, n model.Network) []string {
	t.Helper()
	var out []string
	for _, r := range inPath(t, n).Rows {
		if r.Cells[0] == "Network ext" {
			out = append(out, strings.Join(r.Cells, "|"))
		}
	}
	return out
}

func TestRoleOnAMatchingExtension(t *testing.T) {
	c := neCfg(model.NEKindContentFilter, "Example Filter")
	c.Providers = []string{"com.example.filter.packet", "com.example.filter.data"}
	eq(t, "Network ext", extRows(t, roleNetwork(c)), []string{
		"Network ext|com.example.filter.data|activated enabled · content filter",
		"Network ext|com.example.other|activated enabled",
	})
}

func TestRoleNamesPerKind(t *testing.T) {
	cases := map[string]string{
		model.NEKindContentFilter: "content filter",
		model.NEKindAppTunnel:     "app tunnel",
		model.NEKindDNSProxy:      "DNS proxy",
		model.NEKindVPN:           "VPN",
	}
	for kind, role := range cases {
		c := neCfg(kind, "Example")
		c.Providers = []string{"com.example.filter.data"}
		got := extRows(t, roleNetwork(c))[0]
		if want := "Network ext|com.example.filter.data|activated enabled · " + role; got != want {
			t.Errorf("%s: %q, want %q", kind, got, want)
		}
	}
}

func TestRoleSeveralRolesAreOrderedAndUnique(t *testing.T) {
	tunnel := neCfg(model.NEKindAppTunnel, "Example Tunnel")
	tunnel.Providers = []string{"com.example.filter.data"}
	filter := neCfg(model.NEKindContentFilter, "Example Filter")
	filter.Providers = []string{"com.example.filter.data"}
	filter2 := neCfg(model.NEKindContentFilter, "Example Filter 2")
	filter2.Providers = []string{"com.example.filter.data"}
	vpn := neCfg(model.NEKindVPN, "Example VPN")
	vpn.Providers = []string{"com.example.filter.data"}
	dns := neCfg(model.NEKindDNSProxy, "Example DNS")
	dns.Providers = []string{"com.example.filter.data"}

	// Listed out of order, with a duplicate kind.
	got := extRows(t, roleNetwork(vpn, tunnel, dns, filter, filter2))[0]
	if want := "Network ext|com.example.filter.data|activated enabled · content filter · app tunnel · DNS proxy · VPN"; got != want {
		t.Errorf("roles = %q, want %q", got, want)
	}
	got = extRows(t, roleNetwork(tunnel, filter))[0]
	if want := "Network ext|com.example.filter.data|activated enabled · content filter · app tunnel"; got != want {
		t.Errorf("two roles = %q, want %q", got, want)
	}
}

func TestRoleMatchingIsExact(t *testing.T) {
	c := neCfg(model.NEKindContentFilter, "Example Filter")
	c.Providers = []string{"com.example.filter", "COM.EXAMPLE.FILTER.DATA", "com.example.filter.data.extra", " com.example.filter.data"}
	eq(t, "Network ext", extRows(t, roleNetwork(c)), []string{
		"Network ext|com.example.filter.data|activated enabled",
		"Network ext|com.example.other|activated enabled",
	})
}

func TestRoleNoConfigurationsLeavesExtensionsUnchanged(t *testing.T) {
	eq(t, "Network ext", extRows(t, roleNetwork()), []string{
		"Network ext|com.example.filter.data|activated enabled",
		"Network ext|com.example.other|activated enabled",
	})
}

func TestRoleUnknownKindGivesNoRole(t *testing.T) {
	c := neCfg("something_new", "Example")
	c.Providers = []string{"com.example.filter.data"}
	eq(t, "Network ext", extRows(t, roleNetwork(c)), []string{
		"Network ext|com.example.filter.data|activated enabled",
		"Network ext|com.example.other|activated enabled",
	})
}

func TestRoleDoesNotTouchMarkerOrDetail(t *testing.T) {
	c := neCfg(model.NEKindContentFilter, "Example Filter")
	c.Providers = []string{"com.example.filter.data"}
	plain := inPath(t, roleNetwork()).Rows
	withRole := inPath(t, roleNetwork(c)).Rows
	for i, r := range plain {
		if r.Cells[0] != "Network ext" {
			continue
		}
		w := withRole[i]
		if r.Marker != w.Marker || !reflect.DeepEqual(r.Detail, w.Detail) || r.Hint != w.Hint {
			t.Errorf("row %d: marker/detail/hint changed: %+v vs %+v", i, r, w)
		}
	}
}

func TestRoleEndpointSecurityDetail(t *testing.T) {
	m := model.Management{Extensions: []model.SystemExtension{
		{Category: "endpoint_security", TeamID: "BBBBBBBBBB", BundleID: "com.example.edr.agent", Version: "4.22/120.55", State: "activated enabled", Active: true},
		{Category: "network_extension", TeamID: "AAAAAAAAAA", BundleID: "com.example.vpn.nwextension", Version: "3.2.1/3210", State: "activated enabled", Active: true},
		{Category: "driver_extension", BundleID: "com.example.driver", State: "activated enabled"},
	}}
	// network_extension is moved to the Network view only when the network part lists it;
	// here it stays on the Device side with the driver.
	dev := Device(m, model.Network{})
	es := section(t, dev, TitleEndpointSecurity).Rows
	rs := section(t, dev, TitleOtherExtensions).Rows
	if len(es) != 1 || len(rs) != 2 {
		t.Fatalf("endpoint security rows %d, other rows %d", len(es), len(rs))
	}
	if want := []string{esPhrase, "team BBBBBBBBBB", "version 4.22/120.55"}; !reflect.DeepEqual(es[0].Detail, want) {
		t.Errorf("endpoint_security detail = %q, want %q", es[0].Detail, want)
	}
	if esPhrase != "sees process launches and file events" {
		t.Errorf("esPhrase = %q", esPhrase)
	}
	if want := []string{"team AAAAAAAAAA", "version 3.2.1/3210"}; !reflect.DeepEqual(rs[0].Detail, want) {
		t.Errorf("network_extension detail = %q, want %q", rs[0].Detail, want)
	}
	if want := []string{"team BBBBBBBBBB", "version 4.22/120.55"}; reflect.DeepEqual(rs[0].Detail, want) {
		t.Errorf("an other extension must not carry the endpoint-security phrase: %q", rs[0].Detail)
	}
	if want := []string(nil); !reflect.DeepEqual(rs[1].Detail, want) {
		t.Errorf("driver_extension detail = %q, want %q", rs[1].Detail, want)
	}
	if got := strings.Join(es[0].Cells, "|"); got != "Security ext|com.example.edr.agent|activated enabled" {
		t.Errorf("cells = %q", got)
	}
}

func TestRoleEndpointSecurityWithoutTeamOrVersion(t *testing.T) {
	m := model.Management{Extensions: []model.SystemExtension{{Category: "endpoint_security", BundleID: "com.example.edr.agent"}}}
	got := section(t, Device(m, model.Network{}), TitleEndpointSecurity).Rows[0].Detail
	if want := []string{esPhrase}; !reflect.DeepEqual(got, want) {
		t.Errorf("detail = %q, want %q", got, want)
	}
}

func TestNEConfigDNSProxyScopeIsNotRead(t *testing.T) {
	on := true
	n := model.Network{Proxy: model.Proxy{Known: true}, Firewall: model.Off, Configurations: []model.NEConfig{
		{Name: "Example DNS", Kind: model.NEKindDNSProxy, Enabled: &on},
	}}
	for _, sec := range Network(n, nil, model.Management{}) {
		for _, r := range sec.Rows {
			if r.Cells[0] != labelDNSProxy {
				continue
			}
			if r.Cells[2] != "per-app list not read" {
				t.Errorf("DNS proxy scope = %q, want per-app list not read", r.Cells[2])
			}
			return
		}
	}
	t.Error("no DNS proxy row")
}
