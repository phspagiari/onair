package rows

import (
	"reflect"
	"strings"
	"testing"

	"github.com/phspagiari/onair/internal/model"
)

func sysext(category, bundleID string) model.SystemExtension {
	return model.SystemExtension{Category: category, TeamID: "CCCCCCCCCC", BundleID: bundleID, Version: "2.0/200",
		Name: "example", State: "activated enabled", Enabled: true, Active: true}
}

// rowsWith is every row of ss whose cells or detail mention text, as "TITLE|cells".
func rowsWith(ss []Section, text string) []string {
	var out []string
	for _, s := range ss {
		for _, r := range s.Rows {
			if strings.Contains(strings.Join(append(append([]string{}, r.Cells...), r.Detail...), "|"), text) {
				out = append(out, s.Title+"|"+strings.Join(r.Cells, "|"))
			}
		}
	}
	return out
}

// An endpoint_security client that is the provider of a configuration is a network
// thing: it is in the Network view and not in the Device view (AC3).
func TestMovedProviderIsInNetworkNotDevice(t *testing.T) {
	const id = "com.example.shield.agent" // no path word: only the configuration moves it
	m := model.Management{Extensions: []model.SystemExtension{sysext("endpoint_security", id)}}
	cfg := neCfg(model.NEKindAppTunnel, "Example Tunnel")
	cfg.Providers = []string{id}
	n := model.Network{Configurations: []model.NEConfig{cfg}}

	eq(t, "network", rowsWith(Network(n, zzt, m), id), []string{
		TitleInPath + "|Network ext|" + id + "|activated enabled · app tunnel · endpoint security",
		TitleInPath + "|App tunnel|Example Tunnel|0 apps", // its detail names the provider
	})
	eq(t, "device", rowsWith(Device(m, n), id), nil)
}

// An endpoint_security client the network part already lists (its name puts it in the
// traffic path) has one Network row, which says it is also an endpoint-security client.
func TestMovedListedByTheNetworkPartIsOneNetworkRow(t *testing.T) {
	const id = "com.example.appproxy.agent"
	e := sysext("endpoint_security", id)
	m := model.Management{Extensions: []model.SystemExtension{e}}
	n := model.Network{Extensions: []model.SystemExtension{e}}

	eq(t, "network", rowsWith(Network(n, zzt, m), id), []string{
		TitleInPath + "|Network ext|" + id + "|activated enabled · endpoint security",
	})
	eq(t, "device", rowsWith(Device(m, n), id), nil)
}

// A bundle macOS lists under two categories moves as a whole.
func TestMovedBundleListedUnderTwoCategories(t *testing.T) {
	const id = "com.example.agent"
	m := model.Management{Extensions: []model.SystemExtension{sysext("endpoint_security", id)}}
	n := model.Network{Extensions: []model.SystemExtension{sysext("network_extension", id)}}
	eq(t, "network", rowsWith(Network(n, zzt, m), id), []string{
		TitleInPath + "|Network ext|" + id + "|activated enabled · endpoint security",
	})
	eq(t, "device", rowsWith(Device(m, n), id), nil)
}

// Positive control: an endpoint_security client with no network role stays in Device (AC3).
func TestMovedPositiveControlStaysInDevice(t *testing.T) {
	const id = "com.example.edr.agent"
	m := model.Management{Extensions: []model.SystemExtension{sysext("endpoint_security", id)}}
	cfg := neCfg(model.NEKindContentFilter, "Example Filter")
	cfg.Providers = []string{"com.example.other.filter"}
	n := model.Network{Configurations: []model.NEConfig{cfg}}

	eq(t, "device", rowsWith(Device(m, n), id), []string{TitleEndpointSecurity + "|Security ext|" + id + "|activated enabled"})
	eq(t, "network", rowsWith(Network(n, zzt, m), id), nil)
}

// Every extension of the management part is shown in exactly one of the two views.
func TestMovedNeverBothNeverNeither(t *testing.T) {
	provider := sysext("endpoint_security", "com.example.p1")
	listed := sysext("endpoint_security", "com.example.p2")
	cam := sysext("cmio", "com.example.cam")
	camProvider := sysext("cmio", "com.example.p3")
	plain := sysext("endpoint_security", "com.example.p4")
	m := model.Management{Extensions: []model.SystemExtension{provider, listed, cam, camProvider, plain}}
	cfg := neCfg(model.NEKindDNSProxy, "Example DNS")
	cfg.Providers = []string{provider.BundleID, camProvider.BundleID}
	n := model.Network{
		Extensions:     []model.SystemExtension{listed, sysext("network_extension", "com.example.vpn")},
		Configurations: []model.NEConfig{cfg},
	}
	for _, e := range m.Extensions {
		net, dev := rowsWith(Network(n, zzt, m), e.BundleID+"|"), rowsWith(Device(m, n), e.BundleID+"|")
		// The configuration row names its providers in its detail; count extension rows only.
		var extNet []string
		for _, r := range net {
			if strings.HasPrefix(r, TitleInPath+"|Network ext|") {
				extNet = append(extNet, r)
			}
		}
		if len(extNet)+len(dev) != 1 {
			t.Errorf("%s: network %q, device %q: want exactly one row", e.BundleID, extNet, dev)
		}
	}
}

// Without the management part the Network view is what it was before the split.
func TestMovedNetworkWithoutManagementIsUnchanged(t *testing.T) {
	n := fullNetwork()
	if got, want := Network(n, zzt), Network(n, zzt, model.Management{}); !reflect.DeepEqual(got, want) {
		t.Errorf("Network(n) = %+v\nNetwork(n, empty) = %+v", got, want)
	}
}

// Other categories are under OTHER EXTENSIONS with a short label; an unknown one is raw (AC3).
func TestDeviceOtherExtensionsLabels(t *testing.T) {
	m := model.Management{Extensions: []model.SystemExtension{
		sysext("cmio", "com.example.cam"),
		sysext("driver_extension", "com.example.driver"),
		sysext("example_category", "com.example.new"),
		sysext("", "com.example.blank"),
		sysext("endpoint_security", "com.example.edr"),
	}}
	ss := Device(m, model.Network{})
	eq(t, "OTHER EXTENSIONS", cells(section(t, ss, TitleOtherExtensions)), []string{
		"●|camera extension|com.example.cam|activated enabled",
		"●|driver|com.example.driver|activated enabled",
		"●|example_category|com.example.new|activated enabled",
		"●|system extension|com.example.blank|activated enabled",
	})
	eq(t, "ENDPOINT SECURITY", cells(section(t, ss, TitleEndpointSecurity)), []string{"●|Security ext|com.example.edr|activated enabled"})
	r := section(t, ss, TitleOtherExtensions).Rows[0]
	eq(t, "detail", r.Detail, []string{"example", "team CCCCCCCCCC", "version 2.0/200"})
	if r.Hint != "System Settings → General → Login Items & Extensions" {
		t.Errorf("hint = %q", r.Hint)
	}
}

// A camera extension that provides a configuration is not under OTHER EXTENSIONS.
func TestDeviceOtherExtensionMovedToNetwork(t *testing.T) {
	m := model.Management{Extensions: []model.SystemExtension{sysext("cmio", "com.example.cam")}}
	cfg := neCfg(model.NEKindContentFilter, "Example Filter")
	cfg.Providers = []string{"com.example.cam"}
	n := model.Network{Configurations: []model.NEConfig{cfg}}
	eq(t, "OTHER EXTENSIONS", cells(section(t, Device(m, n), TitleOtherExtensions)), []string{"○|System ext|none"})
	eq(t, "network", rowsWith(Network(n, zzt, m), "com.example.cam|"), []string{
		TitleInPath + "|Network ext|com.example.cam|activated enabled · content filter · camera extension",
		TitleInPath + "|Content filter|Example Filter|0 apps", // its detail names the provider
	})
}

func TestHostileDeviceAndBrowserAreDisplaySafe(t *testing.T) {
	m, n := hostileManagement(), hostileNetwork()
	dev, br, net := allRows(Device(m, n)), allRows(Browser(m)), allRows(Network(n, nil, m))
	if len(dev) < 6 || len(br) < 3 {
		t.Fatalf("only %d device and %d browser rows", len(dev), len(br))
	}
	assertDisplaySafe(t, "Device", dev)
	assertDisplaySafe(t, "Browser", br)
	assertDisplaySafe(t, "Network+m", net)
	// The moved extension reaches Network through the same cleaning.
	m.Extensions[0].BundleID = n.Extensions[0].BundleID
	assertDisplaySafe(t, "Network+moved", allRows(Network(n, nil, m)))
}

func TestDeviceAndBrowserDoNotMutateTheirInput(t *testing.T) {
	m, n := hostileManagement(), hostileNetwork()
	wantM, wantN := hostileManagement(), hostileNetwork()
	Device(m, n)
	Browser(m)
	Network(n, nil, m)
	if !reflect.DeepEqual(m, wantM) || !reflect.DeepEqual(n, wantN) {
		t.Error("building rows changed the snapshot")
	}
}

// What the collector produces for a path-named bundle macOS lists under two
// categories: both listings are in the network part (and the endpoint_security one in
// the management part). It is one extension, so one row.
func TestMovedBundleBothListingsInTheNetworkPartIsOneRow(t *testing.T) {
	const id = "com.example.appproxy.agent"
	ne, es := sysext("network_extension", id), sysext("endpoint_security", id)
	m := model.Management{Extensions: []model.SystemExtension{es}}
	n := model.Network{Extensions: []model.SystemExtension{ne, es}}
	eq(t, "network", rowsWith(Network(n, zzt, m), id), []string{
		TitleInPath + "|Network ext|" + id + "|activated enabled · endpoint security",
	})
	eq(t, "network without m", rowsWith(Network(n, zzt), id), []string{
		TitleInPath + "|Network ext|" + id + "|activated enabled · endpoint security",
	})
	r := section(t, Network(n, zzt, m), TitleInPath).Rows[2]
	eq(t, "detail", r.Detail, []string{esPhrase, "team CCCCCCCCCC", "version 2.0/200"})
	if r.Hint != hintNetworkExt {
		t.Errorf("hint = %q, want the network extensions pane", r.Hint)
	}
	eq(t, "device", rowsWith(Device(m, n), id), nil)
}

// Two versions of a moved bundle (an upgrade waiting for a reboot) are two rows, each
// with its own state: neither is dropped and the old one does not stand for both.
func TestMovedBundleWithTwoVersionsIsTwoRows(t *testing.T) {
	const id = "com.example.shield.agent"
	old := sysext("endpoint_security", id)
	old.Version, old.State, old.Active = "1.0/100", "terminated waiting to uninstall on reboot", false
	cur := sysext("endpoint_security", id)
	m := model.Management{Extensions: []model.SystemExtension{old, cur}}
	cfg := neCfg(model.NEKindAppTunnel, "Example Tunnel")
	cfg.Providers = []string{id}
	n := model.Network{Configurations: []model.NEConfig{cfg}}
	got := cells(Section{Rows: section(t, Network(n, zzt, m), TitleInPath).Rows})
	var ext []string
	for _, c := range got {
		if strings.Contains(c, "|Network ext|") {
			ext = append(ext, c)
		}
	}
	eq(t, "network", ext, []string{
		"○|Network ext|" + id + "|terminated waiting to uninstall on reboot · app tunnel · endpoint security",
		"●|Network ext|" + id + "|activated enabled · app tunnel · endpoint security",
	})
	eq(t, "device", rowsWith(Device(m, n), id), nil)
}

// An endpoint-security client moved to Network keeps what it can see, and its hint
// points where it is turned off.
func TestMovedEndpointSecurityOnlyKeepsItsPhraseAndHint(t *testing.T) {
	const id = "com.example.shield.agent"
	m := model.Management{Extensions: []model.SystemExtension{sysext("endpoint_security", id)}}
	cfg := neCfg(model.NEKindContentFilter, "Example Filter")
	cfg.Providers = []string{id}
	n := model.Network{Configurations: []model.NEConfig{cfg}}
	for _, r := range section(t, Network(n, zzt, m), TitleInPath).Rows {
		if r.Cells[0] != "Network ext" {
			continue
		}
		eq(t, "detail", r.Detail, []string{esPhrase, "team CCCCCCCCCC", "version 2.0/200"})
		if r.Hint != hintSecurity {
			t.Errorf("hint = %q, want the endpoint security pane", r.Hint)
		}
		return
	}
	t.Fatal("no Network ext row")
}
