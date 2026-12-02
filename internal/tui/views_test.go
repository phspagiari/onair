package tui

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/network"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/rows"
	"github.com/phspagiari/onair/internal/runner"
)

// ---- fixtures: every name, host and certificate here is invented

// chainRecorder is a ChainFunc that records the hosts it was asked for.
type chainRecorder struct {
	mu    sync.Mutex
	hosts []string
	certs map[string][]*x509.Certificate
}

func (c *chainRecorder) fn(_ context.Context, host string) ([]*x509.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hosts = append(c.hosts, host)
	if certs, ok := c.certs[host]; ok {
		return certs, nil
	}
	return nil, errors.New("dial tcp: i/o timeout")
}

func (c *chainRecorder) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.hosts)
}

var certSerial int64

func mint(t *testing.T, subject pkix.Name, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certSerial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(certSerial),
		Subject:               subject,
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

// tlsWorld is a local CA that signs three of the four hosts and a public one that
// signs the fourth.
type tlsWorld struct {
	localCA *x509.Certificate
	chain   *chainRecorder
}

func newTLSWorld(t *testing.T) tlsWorld {
	t.Helper()
	local, localKey := mint(t, pkix.Name{CommonName: "ca.office.example.com", Organization: []string{"Example Corp"}}, true, nil, nil)
	public, publicKey := mint(t, pkix.Name{CommonName: "Example Public CA R1", Organization: []string{"Example Public CA"}}, true, nil, nil)
	chain := &chainRecorder{certs: map[string][]*x509.Certificate{}}
	for _, host := range network.TLSHosts {
		ca, key := local, localKey
		if host == "www.apple.com" {
			ca, key = public, publicKey
		}
		leaf, _ := mint(t, pkix.Name{CommonName: host}, false, ca, key)
		chain.certs[host] = []*x509.Certificate{leaf}
	}
	return tlsWorld{localCA: local, chain: chain}
}

func testNetwork() model.Network {
	return model.Network{
		Proxy: model.Proxy{Known: true, Details: []string{}},
		VPNs:  []model.VPN{{Name: "Corp VPN", Type: "com.example.vpn", State: "Disconnected"}},
		Extensions: []model.SystemExtension{
			{Category: "network_extension", TeamID: "AAAAAAAAAA", BundleID: "com.example.proxy.nwextension", Name: "ExampleProxy", Version: "2.1/5", State: "activated enabled", Enabled: true, Active: true},
			{Category: "network_extension", TeamID: "AAAAAAAAAA", BundleID: "com.example.filter.nwextension", Name: "ExampleFilter", Version: "2.1/5", State: "activated enabled", Enabled: true, Active: true},
		},
		ManagedPayloads: []string{"com.apple.webcontent-filter"},
		CAs:             []model.CACert{{Subject: "ca.office.example.com", Organization: "Example Corp", NotAfter: time.Date(2033, 6, 30, 10, 0, 0, 0, time.UTC), SelfSigned: true}},
		DNS:             []model.Resolver{{Nameservers: []string{"192.168.10.1"}, Interface: "en1"}},
		Routes:          []model.Route{{Gateway: "192.168.10.1", Interface: "en1"}},
		Tunnels:         []string{"utun0", "utun1", "utun2", "utun3", "utun4"},
		Firewall:        model.Off,
		TLS:             []model.TLSResult{},
	}
}

var on = true

// testNetworkWithConfigurations is testNetwork with a content filter and an app tunnel
// whose providers are its two network extensions.
func testNetworkWithConfigurations() model.Network {
	n := testNetwork()
	n.Configurations = []model.NEConfig{
		{Identifier: "11111111-2222-3333-4444-555555555555", Name: "Example Filter", Kind: model.NEKindContentFilter, Enabled: &on,
			Application: "com.example.agent", ApplicationName: "Example Agent", Providers: []string{"com.example.filter.nwextension"},
			Organization: "Example Corp", ProfileOrg: "Example Corp", PerAppComplete: true},
		{Identifier: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", Name: "Example Proxy", Kind: model.NEKindAppTunnel, Enabled: &on,
			Providers: []string{"com.example.proxy.nwextension"}, PerApp: []string{"com.example.browser", "com.example.mail"},
			PerAppListed: true, PerAppComplete: true},
	}
	return n
}

func testManagement() model.Management {
	return model.Management{
		Enrollment: model.Enrollment{Known: true, Enrolled: true, UserApproved: true, DEP: true, Server: "mdm.example.com"},
		Profiles: []model.Profile{
			{Name: "Example Corp MDM", Organization: "Example Corp", Identifier: "com.example.mdm.profile", InstallDate: "2026-03-02 10:11:12 +0000", RemovalDisallowed: true,
				PayloadTypes: []string{"com.apple.dock", "com.apple.webcontent-filter"}},
			{Name: "Wi-Fi", Organization: "Example Corp", Identifier: "com.example.wifi.profile", InstallDate: "2026-03-02 10:11:13 +0000", PayloadTypes: []string{"com.apple.wifi.managed"}},
			{Name: "Example MDM Settings", Identifier: "com.example.settings.profile", InstallDate: "2026-03-02 10:11:14 +0000", PayloadTypes: []string{"com.apple.systempolicy.control"}}, // no organisation
		},
		ManagedDomains: []string{"com.apple.dock", "com.example.agent"},
		Extensions: []model.SystemExtension{
			{Category: "endpoint_security", TeamID: "BBBBBBBBBB", BundleID: "com.example.edr.sysext", Version: "5.2.0/9", State: "activated enabled", Enabled: true, Active: true},
			// Also a network extension (testNetwork lists the same bundle id): it shows in the
			// Network view once and not in Device.
			{Category: "endpoint_security", TeamID: "AAAAAAAAAA", BundleID: "com.example.proxy.nwextension", Name: "ExampleProxy", Version: "2.1/5", State: "activated enabled", Enabled: true, Active: true},
			{Category: "cmio", TeamID: "CCCCCCCCCC", BundleID: "com.example.camera.cmio", Name: "Example Virtual Camera", Version: "1.0/1", State: "activated enabled", Enabled: true, Active: true},
		},
		Browsers: []model.BrowserManagement{{Browser: "com.google.Chrome", CloudManaged: true}},
		BrowserExtensions: []model.BrowserExtension{
			{Browser: "com.google.Chrome", Profile: "Person 1", ProfileDir: "Default", ID: "aaaabbbbccccddddeeeeffffgggghhhh", Name: "Example Clipper",
				Version: "1.2.3", Source: "user", Enabled: true, AllSites: true},
			{Browser: "com.google.Chrome", Profile: "Work", ProfileDir: "Profile 1", ID: "aaaabbbbccccddddeeeeffffgggghhhh", Name: "Example Clipper",
				Version: "1.2.3", Source: "user", Enabled: true, AllSites: true},
			{Browser: "com.google.Chrome", Profile: "Lab", ProfileDir: "Profile 2", ID: "aaaabbbbccccddddeeeeffffgggghhhh", Name: "Example Clipper",
				Version: "1.2.3", Source: "user", Enabled: true, AllSites: true},
		},
	}
}

// opened is the model after view `to` was opened and the posture arrived.
func opened(t *testing.T, w, h int, to string, opt func(*Options)) (Model, tlsWorld) {
	t.Helper()
	world := newTLSWorld(t)
	m := New(&runner.Fake{}, procs.NewResolver(), applyOpt(Options{
		Now: func() time.Time { return t0 }, Host: "mbp", Backfill: 12 * time.Hour,
		Chain: world.chain.fn,
	}, opt))
	m, _ = send(m, tea.WindowSizeMsg{Width: w, Height: h})
	m, cmd := press(m, runes(to))
	if cmd == nil {
		t.Fatal("opening a view for the first time must load the posture")
	}
	m, _ = send(m, postureMsg{seq: m.post.seq, net: testNetwork(), mgmt: testManagement(), certs: []*x509.Certificate{world.localCA}})
	return m, world
}

func applyOpt(o Options, f func(*Options)) Options {
	if f != nil {
		f(&o)
	}
	return o
}

// afterTLS presses t and delivers the result.
func afterTLS(t *testing.T, m Model) Model {
	t.Helper()
	m, cmd := press(m, runes("t"))
	if cmd == nil {
		t.Fatal("t returned no command")
	}
	m, _ = send(m, cmd())
	return m
}

// ---- view switching

func TestNumberKeysSwitchViewsAndHeaderBracketsTheActiveOne(t *testing.T) {
	m := newTest(&runner.Fake{})
	for _, c := range []struct {
		key  string
		want string
	}{
		{"2", "[2 Network]"}, {"3", "[3 Device]"}, {"4", "[4 Browser]"}, {"5", "[5 Apps]"}, {"1", "[1 Live]"},
	} {
		m, _ = press(m, runes(c.key))
		first := strings.Split(m.View(), "\n")[0]
		if !strings.Contains(first, c.want) {
			t.Errorf("after %s the header is %q, want %q", c.key, first, c.want)
		}
		if n := strings.Count(first, "["); n != 1 {
			t.Errorf("header %q brackets %d views", first, n)
		}
	}
}

func TestHeaderFitsAtEveryWidth(t *testing.T) {
	for w := minWidth; w <= 120; w++ {
		for _, key := range []string{"1", "2", "3", "4", "5"} {
			m := newTest(&runner.Fake{})
			m, _ = send(m, tea.WindowSizeMsg{Width: w, Height: 30})
			m, _ = press(m, runes(key))
			first := strings.Split(m.View(), "\n")[0]
			if lipgloss.Width(first) != w {
				t.Fatalf("width %d view %s: header is %d wide: %q", w, key, lipgloss.Width(first), first)
			}
			if !strings.Contains(first, "10:00:00") {
				t.Fatalf("width %d: the clock was cut: %q", w, first)
			}
		}
	}
}

func TestLiveKeysKeepTheirMeaning(t *testing.T) {
	m := fixture(100, 30)
	m, _ = press(m, runes("2"))
	m, _ = press(m, runes("1"))
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyTab})
	if m.focus != panelSharing {
		t.Errorf("tab in Live: focus = %d", m.focus)
	}
	m, _ = press(m, runes("h"))
	if !m.history {
		t.Error("h in Live must toggle history")
	}
}

func TestTabAndHDoNothingInThePostureViews(t *testing.T) {
	for _, to := range []string{"2", "3", "4"} {
		m, _ := opened(t, 100, 30, to, nil)
		before := m
		for _, k := range []tea.KeyMsg{{Type: tea.KeyTab}, {Type: tea.KeyShiftTab}, runes("h")} {
			var cmd tea.Cmd
			m, cmd = press(m, k)
			if cmd != nil {
				t.Errorf("view %s: %q returned a command", to, k.String())
			}
		}
		if m.focus != before.focus || m.history != before.history || m.vsel != before.vsel {
			t.Errorf("view %s: tab/h changed the model: focus %d history %v sel %v", to, m.focus, m.history, m.vsel)
		}
	}
}

func TestQuitFromEveryView(t *testing.T) {
	for _, to := range []string{"1", "2", "3", "4", "5"} {
		m := newTest(&runner.Fake{})
		m, _ = press(m, runes(to))
		_, cmd := press(m, runes("q"))
		if cmd == nil || cmd() != tea.Quit() {
			t.Errorf("q in view %s did not quit", to)
		}
		if m.ctx.Err() == nil {
			t.Errorf("q in view %s did not cancel the context", to)
		}
	}
}

func TestFooterHintChangesPerView(t *testing.T) {
	footer := func(m Model) string {
		lines := strings.Split(m.View(), "\n")
		return lines[len(lines)-1]
	}
	m, _ := opened(t, 120, 30, "2", nil)
	if f := footer(m); !strings.Contains(f, "t tls check") {
		t.Errorf("Network footer = %q", f)
	}
	m, _ = press(m, runes("3"))
	if f := footer(m); strings.Contains(f, "tls") || !strings.Contains(f, "r refresh") {
		t.Errorf("Device footer = %q", f)
	}
	m, _ = press(m, runes("4"))
	if f := footer(m); strings.Contains(f, "tls") || !strings.Contains(f, "c copy hint") || !strings.Contains(f, "r refresh") {
		t.Errorf("Browser footer = %q", f)
	}
	m, _ = press(m, runes("1"))
	if f := footer(m); strings.Contains(f, "tls") || !strings.Contains(f, "h history") {
		t.Errorf("Live footer = %q", f)
	}
}

func TestViewsTooSmall(t *testing.T) {
	m, _ := opened(t, 100, 30, "2", nil)
	for _, sz := range []tea.WindowSizeMsg{{Width: 39, Height: 30}, {Width: 100, Height: 15}} {
		m, _ = send(m, sz)
		if got := m.View(); got != tooSmall {
			t.Errorf("%dx%d: %q", sz.Width, sz.Height, got)
		}
	}
	m, _ = send(m, tea.WindowSizeMsg{Width: 40, Height: 16})
	if strings.Contains(m.View(), "too small") {
		t.Error("40x16 is the minimum and must render")
	}
}

// ---- loading

func TestPostureLoadsOnFirstOpenOnly(t *testing.T) {
	m := newTest(&runner.Fake{})
	m, cmd := press(m, runes("2"))
	if cmd == nil || !m.post.inflight {
		t.Fatalf("first open: cmd %v inflight %v", cmd != nil, m.post.inflight)
	}
	first := m.post.seq
	for _, key := range []string{"3", "4"} {
		if _, cmd := press(m, runes(key)); cmd != nil {
			t.Errorf("opening view %s while the load is on its way must not start another", key)
		}
	}
	m, _ = send(m, cmd())
	if !m.post.loaded || m.post.inflight {
		t.Fatalf("after the result: %+v", m.post)
	}
	for _, key := range []string{"1", "3", "4", "2"} {
		var c tea.Cmd
		if m, c = press(m, runes(key)); c != nil {
			t.Errorf("reopening via %s started a load", key)
		}
	}
	if m.post.seq != first {
		t.Errorf("seq = %d, want %d", m.post.seq, first)
	}
}

func TestLoadingPanelAndStripSayLoading(t *testing.T) {
	m := newTest(&runner.Fake{})
	m, _ = press(m, runes("2"))
	v := m.View()
	if n := strings.Count(v, "loading…"); n != 2 {
		t.Errorf("%d \"loading…\", want one in the panel and one in the strip:\n%s", n, v)
	}
	if strings.Contains(v, "none") {
		t.Errorf("loading must never read as none:\n%s", v)
	}
	if strings.Contains(v, "press t") {
		t.Errorf("the TLS invitation shows before the data arrived:\n%s", v)
	}
}

func TestPostureCommandRunsTheCollectors(t *testing.T) {
	f := &runner.Fake{} // every command fails: each source becomes its own ? row
	m := New(f, procs.NewResolver(), Options{Now: func() time.Time { return t0 }})
	m, _ = send(m, tea.WindowSizeMsg{Width: 100, Height: 30})
	m, cmd := press(m, runes("3"))
	msg, ok := cmd().(postureMsg)
	if !ok || msg.seq != m.post.seq {
		t.Fatalf("cmd returned %T %+v", msg, msg.seq)
	}
	m, _ = send(m, msg)
	v := m.View()
	if !strings.Contains(v, "?") || strings.Contains(v, "none") {
		t.Errorf("unreadable sources must show as ? rows:\n%s", v)
	}
	if len(f.Calls) == 0 {
		t.Error("no collector ran")
	}
}

func TestStalePostureIsIgnored(t *testing.T) {
	m, _ := opened(t, 100, 30, "2", nil)
	m, cmd := press(m, runes("r"))
	if cmd == nil {
		t.Fatal("r in a posture view must reload")
	}
	newer := m.post.seq
	stale := testNetwork()
	stale.Firewall = model.On
	m, _ = send(m, postureMsg{seq: newer - 1, net: stale})
	if m.post.net.Firewall != model.Off || !m.post.inflight {
		t.Errorf("a stale result was applied (firewall %v) or cleared the in-flight flag (%v)", m.post.net.Firewall, m.post.inflight)
	}
	fresh := testNetwork()
	fresh.Firewall = model.On
	m, _ = send(m, postureMsg{seq: newer, net: fresh})
	if m.post.net.Firewall != model.On || m.post.inflight {
		t.Errorf("the current result was dropped: %+v", m.post.net.Firewall)
	}
}

func TestPostureReloadsEveryMinuteOnlyWhileAPostureViewIsVisible(t *testing.T) {
	clock := t0
	m, _ := opened(t, 100, 30, "2", func(o *Options) { o.Now = func() time.Time { return clock } })
	loaded := m.post.last
	tick := func(d time.Duration) tea.Cmd {
		clock = clock.Add(d)
		var cmd tea.Cmd
		m, cmd = send(m, tickMsg(clock))
		return cmd
	}
	seq := m.post.seq
	tick(59 * time.Second)
	if m.post.seq != seq {
		t.Fatalf("reloaded after 59s")
	}
	tick(2 * time.Second)
	if m.post.seq != seq+1 || !m.post.inflight || !m.post.last.After(loaded) {
		t.Fatalf("no reload after 61s: seq %d inflight %v", m.post.seq, m.post.inflight)
	}
	tick(2 * time.Minute)
	if m.post.seq != seq+1 {
		t.Error("a reload is still in flight: a tick must not start another")
	}
	m, _ = send(m, postureMsg{seq: m.post.seq, net: testNetwork(), mgmt: testManagement()})
	m, _ = press(m, runes("1"))
	tick(5 * time.Minute)
	if m.post.seq != seq+1 {
		t.Error("the Live view reloaded the posture")
	}
	m, _ = press(m, runes("3"))
	tick(time.Second)
	if m.post.seq != seq+2 {
		t.Error("an old posture must reload on the next tick once a posture view is visible")
	}
	m, _ = send(m, postureMsg{seq: m.post.seq, net: testNetwork(), mgmt: testManagement()})
	m, _ = press(m, runes("4"))
	tick(2 * time.Minute)
	if m.post.seq != seq+3 {
		t.Error("an old posture must reload on the next tick while the Browser view is visible")
	}
}

func TestRefreshInPostureViewsReloadsPostureNotTheSensors(t *testing.T) {
	for _, to := range []string{"2", "3", "4"} {
		m, _ := opened(t, 100, 30, to, nil)
		for i := range m.timers {
			m.timers[i].inflight = false
		}
		seq := m.post.seq
		m, cmd := press(m, runes("r"))
		if cmd == nil || m.post.seq != seq+1 {
			t.Fatalf("view %s r: cmd %v seq %d", to, cmd != nil, m.post.seq)
		}
		for i, tm := range m.timers {
			if tm.inflight {
				t.Errorf("collector %d was restarted by r in view %s", i, to)
			}
		}
	}
}

// ---- selection and the Selected strip

func TestRowKeysMoveOverRowsOnly(t *testing.T) {
	for _, c := range []struct{ to, first, last string }{
		{"3", "MDM", "Camera extension"},
		{"4", "Cloud managed", "Extension"},
	} {
		m, _ := opened(t, 100, 30, c.to, nil)
		var seen []string
		for range 20 {
			seen = append(seen, m.selectedRow().Cells[0])
			m, _ = press(m, runes("j"))
		}
		if seen[0] != c.first {
			t.Errorf("view %s: first selected = %q, want %q", c.to, seen[0], c.first)
		}
		if c.to == "3" && (seen[1] != "Example Corp MDM" || seen[2] != "Wi-Fi") {
			t.Errorf("view %s: selection order = %q", c.to, seen)
		}
		if got := m.selectedRow().Cells[0]; got != c.last {
			t.Errorf("view %s: down past the end ends on %q, want %q", c.to, got, c.last)
		}
		for range 30 {
			m, _ = press(m, tea.KeyMsg{Type: tea.KeyUp})
		}
		if got := m.selectedRow().Cells[0]; got != c.first {
			t.Errorf("view %s: up past the top ends on %q, want %q", c.to, got, c.first)
		}
	}
}

func TestStripShowsDetailAndHintLast(t *testing.T) {
	m, _ := opened(t, 100, 30, "3", nil)
	m, _ = press(m, runes("j")) // Example Corp MDM
	lines := strings.Split(m.View(), "\n")
	strip := lines[len(lines)-8 : len(lines)-1] // border, five content lines, border
	got := strings.Join(strip, "\n")
	for _, want := range []string{
		"Example Corp MDM · Example Corp",
		"com.example.mdm.profile",
		"installed 2026-03-02 10:11:12 +0000",
		"com.apple.dock, com.apple.webcontent-filter",
		"hint: System Settings → General → Device Management",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("strip lacks %q:\n%s", want, got)
		}
	}
	if !strings.Contains(strip[5], "hint:") {
		t.Errorf("the hint is not the last content line:\n%s", got)
	}
}

// EXTENSIONS is the last section of the Browser view: moving down reaches its row, one
// for the extension however many profiles it is in, with detail and hint in the strip.
func TestBrowserViewScrollsToTheExtensionsSection(t *testing.T) {
	m, _ := opened(t, 100, 30, "4", nil)
	if v := m.View(); !strings.Contains(v, "CLOUD MANAGEMENT") || strings.Contains(v, "ENROLLMENT") {
		t.Errorf("the Browser view opens on CLOUD MANAGEMENT, never on device sections:\n%s", v)
	}
	for m.selectedRow().Cells[0] != "Extension" {
		m, _ = press(m, runes("j"))
	}
	v := m.View()
	for _, want := range []string{
		"EXTENSIONS", "Cloud managed", "Chrome",
		"Example Clipper  all sites · user · 3 profiles",
		"id aaaabbbbccccddddeeeeffffgggghhhh",
		"Chrome: Person 1, Work, Lab",
		"version 1.2.3",
		"hint: chrome://extensions (or the browser's equivalent) → Remove",
	} {
		if !strings.Contains(v, want) {
			t.Errorf("view lacks %q:\n%s", want, v)
		}
	}
	if n := strings.Count(v, "Example Clipper  all sites"); n != 1 {
		t.Errorf("the extension has %d rows, want 1:\n%s", n, v)
	}
}

// An extension that is also a network provider shows in Network and not in Device; a
// camera extension shows in Device, labelled.
func TestDeviceAndNetworkSplitTheExtensions(t *testing.T) {
	const moved = "com.example.proxy.nwextension"
	d, _ := opened(t, 200, 60, "3", nil)
	dv := d.View()
	if strings.Contains(dv, moved) {
		t.Errorf("the moved extension is still in Device:\n%s", dv)
	}
	for _, want := range []string{"ENDPOINT SECURITY", "com.example.edr.sysext", "OTHER EXTENSIONS", "Camera extension", "com.example.camera.cmio"} {
		if !strings.Contains(dv, want) {
			t.Errorf("Device lacks %q:\n%s", want, dv)
		}
	}
	if strings.Contains(dv, "Chrome") || strings.Contains(dv, "CLOUD MANAGEMENT") {
		t.Errorf("Device shows browser rows:\n%s", dv)
	}
	n, _ := opened(t, 200, 60, "2", nil)
	if c := strings.Count(n.View(), moved); c != 1 {
		t.Errorf("the moved extension shows %d times in Network, want 1:\n%s", c, n.View())
	}
}

func TestStripKeepsTheHintWhenShort(t *testing.T) {
	m, _ := opened(t, 80, 24, "3", nil)
	m, _ = press(m, runes("j"))
	lines := strings.Split(m.View(), "\n")
	strip := strings.Join(lines[len(lines)-6:len(lines)-1], "\n") // border, three content lines, border
	if !strings.Contains(strip, "hint:") {
		t.Errorf("a short strip dropped the hint:\n%s", strip)
	}
}

func TestStripOfARowWithoutDetail(t *testing.T) {
	m, _ := opened(t, 100, 30, "2", nil)
	for m.selectedRow().Cells[0] != "DNS" {
		m, _ = press(m, runes("j"))
	}
	if v := m.View(); !strings.Contains(v, "nameservers 192.168.10.1") || strings.Contains(v, "hint:") {
		t.Errorf("DNS has detail and no hint:\n%s", v)
	}
}

func TestCopyCopiesTheHintOnly(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{pbcopyPath: {}}}
	m, _ := opened(t, 100, 30, "2", func(o *Options) {})
	m.r = f
	m, _ = press(m, runes("j")) // the VPN row, which has a hint
	for m.selectedRow().Cells[0] != "VPN" {
		m, _ = press(m, runes("j"))
	}
	m, cmd := press(m, runes("c"))
	if cmd == nil {
		t.Fatal("c on a row with a hint returned no command")
	}
	cmd()
	if got := string(f.Stdin[pbcopyPath]); got != "System Settings → VPN" {
		t.Errorf("pbcopy stdin = %q", got)
	}
	for m.selectedRow().Cells[0] != "DNS" {
		m, _ = press(m, runes("j"))
	}
	f.Stdin = nil
	if _, cmd := press(m, runes("c")); cmd != nil {
		t.Error("c on a row without a hint must do nothing")
	}
	if f.Stdin != nil {
		t.Errorf("pbcopy was fed %q", f.Stdin)
	}
}

// ---- the TLS check

// cmdWait is how long settle waits for one command. A timer (the tick, a note's
// removal) or a blocking reader outlives it and is skipped: it has no result to feed back.
const cmdWait = 300 * time.Millisecond

// runCmd runs cmd and returns its messages, flattening batches.
func runCmd(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	select {
	case msg := <-done:
		switch msg := msg.(type) {
		case nil:
			return nil
		case tea.BatchMsg:
			var out []tea.Msg
			for _, c := range msg {
				out = append(out, runCmd(c)...)
			}
			return out
		default:
			return []tea.Msg{msg}
		}
	case <-time.After(cmdWait):
		return nil
	}
}

// settle runs cmd and feeds every result back through Update, then the commands those
// produce, down to depth levels.
func settle(m Model, cmd tea.Cmd, depth int) Model {
	if depth == 0 {
		return m
	}
	for _, msg := range runCmd(cmd) {
		var next tea.Cmd
		m, next = send(m, msg)
		m = settle(m, next, depth-1)
	}
	return m
}

func TestTLSCheckOnlyOnTInTheNetworkView(t *testing.T) {
	clock := t0
	world := newTLSWorld(t)
	calls := world.chain.calls
	m := New(&runner.Fake{}, procs.NewResolver(), Options{
		Now: func() time.Time { return clock }, Host: "mbp", Chain: world.chain.fn,
	})
	defer m.cancel()
	m, _ = send(m, tea.WindowSizeMsg{Width: 100, Height: 30})
	// Every action below runs the commands it returns, and feeds their results back
	// through Update, before the dialler is checked: a command that reached the chain
	// would show up in calls().
	quiet := func(action string) {
		t.Helper()
		if n := calls(); n != 0 || m.post.tlsRunning {
			t.Fatalf("%s: the chain was called %d times, tlsRunning %v", action, n, m.post.tlsRunning)
		}
	}
	m, cmd := press(m, runes("2"))
	m = settle(m, cmd, 3)
	if !m.post.loaded {
		t.Fatal("the posture command did not deliver its result")
	}
	quiet("opening the view")
	m, cmd = press(m, runes("r"))
	if cmd == nil {
		t.Fatal("r returned no command")
	}
	m = settle(m, cmd, 3)
	quiet("r")
	clock = clock.Add(2 * time.Minute)
	m, cmd = send(m, tickMsg(clock))
	if cmd == nil {
		t.Fatal("a minute on, the tick must have scheduled the posture reload")
	}
	m = settle(m, cmd, 3)
	quiet("a tick")
	m, cmd = press(m, runes("j"))
	m = settle(m, cmd, 3)
	quiet("a row key")
	// t where it does not belong.
	for _, to := range []string{"1", "3", "4"} {
		m, cmd = press(m, runes(to))
		m = settle(m, cmd, 3)
		if m, cmd = press(m, runes("t")); cmd != nil {
			t.Errorf("t in view %s returned a command", to)
		}
		m = settle(m, cmd, 3)
		quiet("t in view " + to)
	}
	// t where it belongs: one handshake per host.
	m, _ = press(m, runes("2"))
	m, cmd = press(m, runes("t"))
	if cmd == nil || !m.post.tlsRunning {
		t.Fatal("t in the Network view must start the check")
	}
	if calls() != 0 {
		t.Fatal("the check dialled before its command ran")
	}
	msg := cmd()
	if got := calls(); got != len(network.TLSHosts) {
		t.Fatalf("one t dialled %d times, want %d", got, len(network.TLSHosts))
	}
	if v := m.View(); !strings.Contains(v, "checking…") {
		t.Errorf("no checking… while it runs:\n%s", v)
	}
	if _, again := press(m, runes("t")); again != nil {
		t.Error("t while a check is running must be ignored")
	}
	m, _ = send(m, msg)
	if m.post.tlsRunning || m.post.net.TLSCheckedAt == nil || len(m.post.net.TLS) != len(network.TLSHosts) {
		t.Fatalf("result not applied: %+v", m.post)
	}
	if _, cmd := press(m, runes("t")); cmd == nil {
		t.Error("t after a finished check must run another")
	}
}

func TestTLSBeforeTheNetworkDataArrivedDoesNotDial(t *testing.T) {
	world := newTLSWorld(t)
	m := New(&runner.Fake{}, procs.NewResolver(), Options{Now: func() time.Time { return t0 }, Chain: world.chain.fn})
	m, _ = send(m, tea.WindowSizeMsg{Width: 100, Height: 30})
	m, _ = press(m, runes("2"))
	m, cmd := press(m, runes("t"))
	if cmd == nil {
		t.Fatal("expected a note timer")
	}
	if m.post.tlsRunning || world.chain.calls() != 0 {
		t.Errorf("t dialled before the System-keychain CAs were known: running %v, calls %d", m.post.tlsRunning, world.chain.calls())
	}
	if !strings.Contains(m.note, "loading") {
		t.Errorf("note = %q", m.note)
	}
}

func TestTLSInvitationBeforeAndResultsAfter(t *testing.T) {
	m, _ := opened(t, 100, 30, "2", nil)
	if v := m.View(); !strings.Contains(v, "press t: one handshake each to 4 public hosts") || strings.Contains(v, "not run") {
		t.Errorf("before t:\n%s", v)
	}
	m = afterTLS(t, m)
	v := m.View()
	for _, want := range []string{
		"TLS check", "10:00:00, as seen by this process",
		"www.google.com", "LOCAL CA", "ca.office.example.com",
		"www.apple.com", "public", "Example Public CA",
	} {
		if !strings.Contains(v, want) {
			t.Errorf("after t the view lacks %q:\n%s", want, v)
		}
	}
	if strings.Contains(v, "press t") {
		t.Errorf("the invitation is still there:\n%s", v)
	}
}

func TestTLSResultsStayAcrossReloadsUntilTheNextT(t *testing.T) {
	m, _ := opened(t, 100, 30, "2", nil)
	m = afterTLS(t, m)
	at := m.post.net.TLSCheckedAt
	m, _ = press(m, runes("r"))
	m, _ = send(m, postureMsg{seq: m.post.seq, net: testNetwork(), mgmt: testManagement()})
	if m.post.net.TLSCheckedAt != at || len(m.post.net.TLS) != len(network.TLSHosts) {
		t.Errorf("a reload dropped the TLS results: %+v", m.post.net.TLS)
	}
}

// The t key and `status --tls` share collect.RunTLSCheck: with the keychain read
// incomplete, a chain no local CA matched is unknown, never public.
func TestTLSWithAnIncompleteKeychainIsUnknownNotPublic(t *testing.T) {
	m, world := opened(t, 100, 30, "2", nil)
	n := testNetwork()
	n.CAsErr = "1 certificate could not be parsed"
	m, _ = send(m, postureMsg{seq: m.post.seq, net: n, mgmt: testManagement(), certs: []*x509.Certificate{world.localCA}})
	m = afterTLS(t, m)
	for _, r := range m.post.net.TLS {
		switch r.Host {
		case "www.apple.com":
			if r.Err == "" || r.LocalCA != "" {
				t.Errorf("%s = %+v, want unknown", r.Host, r)
			}
		default:
			if r.LocalCA == "" {
				t.Errorf("%s = %+v: a positive match stays valid", r.Host, r)
			}
		}
	}
	v := m.View()
	if strings.Contains(v, "public") {
		t.Errorf("an unverifiable chain was printed as public:\n%s", v)
	}
}

func TestTLSCommandHonoursTheModelContext(t *testing.T) {
	seen := make(chan error, 1)
	chain := func(ctx context.Context, host string) ([]*x509.Certificate, error) {
		<-ctx.Done()
		select {
		case seen <- ctx.Err():
		default:
		}
		return nil, ctx.Err()
	}
	m, _ := opened(t, 100, 30, "2", func(o *Options) { o.Chain = chain })
	m, cmd := press(m, runes("t"))
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	m.cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the TLS command ignored the cancelled model context")
	}
	if err := <-seen; !errors.Is(err, context.Canceled) {
		t.Errorf("chain saw %v", err)
	}
}

// ---- goldens

func TestViewGoldenNetworkBeforeTLS(t *testing.T) {
	m, _ := opened(t, 100, 30, "2", nil)
	checkGolden(t, "network_before_tls_100x30", m.View(), 100, 30)
}

func TestViewGoldenNetworkAfterTLS(t *testing.T) {
	m, _ := opened(t, 100, 30, "2", nil)
	m = afterTLS(t, m)
	for m.selectedRow().Cells[0] != "www.google.com" {
		m, _ = press(m, runes("j"))
	}
	checkGolden(t, "network_after_tls_100x30", m.View(), 100, 30)
}

func TestViewGoldenNetwork80x24(t *testing.T) {
	m, _ := opened(t, 80, 24, "2", nil)
	m = afterTLS(t, m)
	checkGolden(t, "network_80x24", m.View(), 80, 24)
}

func TestViewGoldenNetworkConfigurations(t *testing.T) {
	m, _ := opened(t, 100, 30, "2", nil)
	m, _ = send(m, postureMsg{seq: m.post.seq, net: testNetworkWithConfigurations(), mgmt: testManagement()})
	checkGolden(t, "network_configurations_100x30", m.View(), 100, 30)
}

func TestViewGoldenDevice(t *testing.T) {
	m, _ := opened(t, 100, 30, "3", nil)
	m, _ = press(m, runes("j"))
	checkGolden(t, "device_100x30", m.View(), 100, 30)
}

func TestViewGoldenBrowser(t *testing.T) {
	m, _ := opened(t, 100, 30, "4", nil)
	for m.selectedRow().Cells[0] != "Extension" {
		m, _ = press(m, runes("j"))
	}
	checkGolden(t, "browser_100x30", m.View(), 100, 30)
}

// ---- width and height at every size

func TestPostureViewsFitEverySize(t *testing.T) {
	long := strings.Repeat("very-long-name-", 12)
	hostile := testNetwork()
	hostile.VPNs = []model.VPN{{Name: long, Type: long, State: "Connecting"}}
	hostile.Proxy = model.Proxy{Known: true, Enabled: true, Details: []string{long, long}}
	hostile.FirewallErr = "boom"
	hostile.Firewall = model.Unknown
	hostileMgmt := testManagement()
	hostileMgmt.Profiles[0].Name = long
	hostileMgmt.ManagedDomains = append(hostileMgmt.ManagedDomains, long)

	for _, sz := range [][2]int{{40, 16}, {41, 17}, {55, 20}, {79, 23}, {80, 24}, {100, 30}, {120, 40}, {200, 60}} {
		w, h := sz[0], sz[1]
		for _, to := range []string{"2", "3", "4"} {
			for _, state := range []string{"loading", "loaded", "tls", "running", "hostile"} {
				m := New(&runner.Fake{}, procs.NewResolver(), Options{Now: func() time.Time { return t0 }, Host: "mbp"})
				m, _ = send(m, tea.WindowSizeMsg{Width: w, Height: h})
				m, _ = press(m, runes(to))
				switch state {
				case "loaded", "tls", "running":
					m, _ = send(m, postureMsg{seq: m.post.seq, net: testNetwork(), mgmt: testManagement()})
				case "hostile":
					m, _ = send(m, postureMsg{seq: m.post.seq, net: hostile, mgmt: hostileMgmt})
				}
				if state == "tls" {
					at := t0
					m.post.net.TLSCheckedAt = &at
					m.post.net.TLS = []model.TLSResult{
						{Host: "www.google.com", LocalCA: "ca.office.example.com", IssuerOrg: "Example Corp"},
						{Host: "github.com", Err: "dial tcp: i/o timeout"},
					}
				}
				m.post.tlsRunning = state == "running"
				for range 40 { // walk the selection through the whole list
					m, _ = press(m, runes("j"))
					lines := strings.Split(m.View(), "\n")
					if len(lines) > h {
						t.Fatalf("%dx%d view %s %s: %d lines", w, h, to, state, len(lines))
					}
					for i, l := range lines {
						if lipgloss.Width(l) > w {
							t.Fatalf("%dx%d view %s %s: line %d is %d wide: %q", w, h, to, state, i+1, lipgloss.Width(l), l)
						}
					}
					if !strings.Contains(strings.Join(lines, "\n"), cursor) && state != "loading" {
						t.Fatalf("%dx%d view %s %s: no cursor, the selection scrolled out of sight", w, h, to, state)
					}
				}
			}
		}
	}
}

func TestPanelIndicatorShowsWhenClipped(t *testing.T) {
	m, _ := opened(t, 80, 24, "2", nil)
	m = afterTLS(t, m)
	if v := m.View(); !strings.Contains(v, " of ") {
		t.Errorf("a clipped list needs its a-b of N indicator:\n%s", v)
	}
	m, _ = opened(t, 200, 60, "2", nil)
	if v := m.View(); strings.Contains(v, " of ") {
		t.Errorf("a list that fits must not show an indicator:\n%s", v)
	}
}

// Every row of the Network view comes from internal/rows; the view adds only the
// invitation and the running note to the TLS section.
func TestViewRendersTheRowsPackage(t *testing.T) {
	m, _ := opened(t, 200, 60, "2", nil)
	v := m.View()
	checkRowsShown(t, v, rows.Network(testNetwork(), t0.Location(), testManagement()))
}

func TestDeviceAndBrowserViewsRenderTheRowsPackage(t *testing.T) {
	m, _ := opened(t, 200, 60, "3", nil)
	checkRowsShown(t, m.View(), rows.Device(testManagement(), testNetwork()))
	m, _ = press(m, runes("4"))
	checkRowsShown(t, m.View(), rows.Browser(testManagement()))
}

// checkRowsShown fails for each section title and row the view lacks, apart from the
// TLS section, whose rows the view replaces before the first check.
func checkRowsShown(t *testing.T, v string, secs []rows.Section) {
	t.Helper()
	for _, s := range secs {
		if !strings.Contains(v, s.Title) {
			t.Errorf("section %q missing", s.Title)
		}
		if s.Title == rows.TitleTLS {
			continue
		}
		for _, r := range s.Rows {
			if !strings.Contains(v, r.Cells[len(r.Cells)-1]) {
				t.Errorf("row %v missing from the view", r.Cells)
			}
		}
	}
}

// ---- keys

func TestKeys3And4OpenDeviceAndBrowser(t *testing.T) {
	m, _ := opened(t, 100, 30, "2", nil)
	for _, c := range []struct {
		key  string
		want viewID
	}{{"3", viewDevice}, {"4", viewBrowser}, {"2", viewNetwork}, {"4", viewBrowser}, {"3", viewDevice}, {"1", viewLive}} {
		m, _ = press(m, runes(c.key))
		if m.view != c.want {
			t.Errorf("after %s the view is %d (%s), want %d (%s)", c.key, m.view, viewNames[m.view], c.want, viewNames[c.want])
		}
	}
	if viewNames[viewDevice] != "Device" || viewNames[viewBrowser] != "Browser" || viewNames[viewApps] != "Apps" || numViews != 5 {
		t.Errorf("views = %v (%d)", viewNames, numViews)
	}
}

// Key 6 is bound to nothing: not in Live, not in any posture view.
func TestKey6ChangesNothing(t *testing.T) {
	for _, to := range []string{"1", "2", "3", "4"} {
		var m Model
		if to == "1" {
			m = fixture(100, 30)
		} else {
			m, _ = opened(t, 100, 30, to, nil)
		}
		m, _ = press(m, runes("j")) // a moved selection must survive too
		before, frame := m, m.View()
		after, cmd := press(m, runes("6"))
		if cmd != nil {
			t.Errorf("from view %s: 6 returned a command", to)
		}
		if after.view != before.view || after.vsel != before.vsel || after.vtop != before.vtop ||
			after.focus != before.focus || after.history != before.history || after.post.seq != before.post.seq {
			t.Errorf("from view %s: 6 changed the model", to)
		}
		if got := after.View(); got != frame {
			t.Errorf("from view %s: 6 changed the frame:\n%s\nwas:\n%s", to, got, frame)
		}
	}
}
