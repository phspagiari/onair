package tui

import (
	"crypto/x509"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/phspagiari/onair/internal/apps"
	"github.com/phspagiari/onair/internal/listeners"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/network"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/rows"
	"github.com/phspagiari/onair/internal/runner"
)

// ---- fixtures: every name, host and address here is invented

const (
	chatDir  = "/Applications/Example Chat.app"
	mailDir  = "/Applications/Example Mail.app"
	notesDir = "/Applications/Example Notes.app"

	// Hosts only Example Mail's flows name: they must never reach a frame unless Mail's
	// detail is open.
	mailHost  = "imap.secret-mail.example.net"
	mailHost2 = "smtp.secret-mail.example.net"
)

var appIDs = map[string]string{
	chatDir:  "com.example.chat",
	mailDir:  "com.example.mail",
	notesDir: "com.example.notes",
}

func appsPS() string {
	return strings.Join([]string{
		"  100 " + chatDir + "/Contents/MacOS/Example Chat",
		"  101 " + chatDir + "/Contents/Frameworks/Example Chat Helper.app/Contents/MacOS/Example Chat Helper",
		"  200 " + mailDir + "/Contents/MacOS/Example Mail",
		"  300 " + notesDir + "/Contents/MacOS/Example Notes",
		"  400 /usr/sbin/exampled",
	}, "\n") + "\n"
}

// appsFake answers ps and lsof for the three apps. Each app's processes are onair's own
// (uid 501).
func appsFake() *runner.Fake {
	lsof := func(pids ...int) string { return runner.Key(listeners.LsofPath, apps.SocketArgs(pids)...) }
	owner := func(pids ...int) string { return runner.Key(procs.PSPath, apps.OwnerArgs(pids)...) }
	return &runner.Fake{Responses: map[string]runner.FakeResponse{
		runner.Key(procs.PSPath, "-axo", "pid=,comm="): {Stdout: []byte(appsPS())},
		owner(100, 101): {Stdout: []byte("100 501\n101 501\n")},
		owner(200):      {Stdout: []byte("200 501\n")},
		owner(300):      {Stdout: []byte("300 501\n")},
		lsof(100, 101): {Stdout: []byte("p100\ncExample Chat\nf20\nPTCP\nn192.0.2.10:50000->198.51.100.20:443\nTST=ESTABLISHED\n" +
			"f21\nPTCP\nn192.0.2.10:50001->198.51.100.21:5222\nTST=ESTABLISHED\n")},
		lsof(200): {Stdout: []byte("p200\ncExample Mail\nf9\nPTCP\nn192.0.2.10:50100->203.0.113.7:993\nTST=ESTABLISHED\n")},
		lsof(300): {ExitCode: 1},
	}}
}

func appsResolver() *procs.Resolver {
	res := procs.NewResolver()
	res.ReadFile = func(path string) ([]byte, error) {
		dir := strings.TrimSuffix(path, "/Contents/Info.plist")
		id, ok := appIDs[dir]
		if !ok {
			return nil, errNotFound
		}
		return []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>` + id + `</string></dict></plist>`), nil
	}
	return res
}

type notFound struct{}

func (notFound) Error() string { return "no such file" }

var errNotFound error = notFound{}

// appsNetwork is the Network view's fixture plus one traffic agent with flows for
// Example Chat and Example Mail.
func appsNetwork() model.Network {
	n := testNetworkWithConfigurations()
	at := func(min int) time.Time { return t0.Add(-time.Duration(min) * time.Minute) }
	n.Agents = []model.AgentState{{
		Agent: "Example Agent", Adapter: "example", BundleIDs: []string{"com.example.agent"},
		TrafficScope: model.ScopeWeb, AppRules: []model.AgentAppRule{}, PolicyName: "Example Policy",
		Flows: []model.AgentFlow{
			{Process: "Example Chat", Host: "chat.example.com", Port: 443, Decision: model.FlowSteered, At: at(30)},
			{Process: "Example Chat", Host: "chat.example.com", Port: 443, Decision: model.FlowSteered, At: at(20)},
			{Process: "Example Chat Helper", Host: "media.example.com", Port: 443, Decision: model.FlowSteered, At: at(10)},
			{Process: "Example Mail", Host: mailHost, Port: 993, Decision: model.FlowBypassed, At: at(5)},
			{Process: "Example Mail", Host: mailHost2, Port: 443, Decision: model.FlowSteered, At: at(4)},
		},
	}}
	return n
}

// clock is a settable clock for the cadence tests.
type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

// openApps is the model after 5 was pressed and the posture and the app list arrived.
func openApps(t *testing.T, w, h int) (Model, *runner.Fake, tlsWorld, *clock) {
	t.Helper()
	world := newTLSWorld(t)
	f := appsFake()
	c := &clock{now: t0}
	m := New(f, appsResolver(), Options{Now: c.Now, Host: "mbp", Backfill: 12 * time.Hour, Chain: world.chain.fn, UID: 501})
	m, _ = send(m, tea.WindowSizeMsg{Width: w, Height: h})
	m, cmd := press(m, runes("5"))
	if cmd == nil || !m.post.inflight || !m.apps.inflight {
		t.Fatalf("5 must load the posture and the app list: cmd %v posture %v list %v", cmd != nil, m.post.inflight, m.apps.inflight)
	}
	m, _ = send(m, postureMsg{seq: m.post.seq, net: appsNetwork(), mgmt: testManagement(), certs: []*x509.Certificate{world.localCA}})
	m, _ = send(m, m.appsListCmdFor(m.apps.seq)())
	return m, f, world, c
}

// exposeSelected runs the tick that computes the selected app's verdict and delivers it.
func exposeSelected(t *testing.T, m Model) Model {
	t.Helper()
	cmd := m.appsTick(m.opt.Now())
	if cmd == nil {
		t.Fatal("the tick computed no verdict for the selected app")
	}
	m, _ = send(m, cmd())
	return m
}

func listNames(m Model) []string {
	var out []string
	for _, a := range m.visibleApps() {
		out = append(out, a.Name)
	}
	return out
}

func lsofCalls(f *runner.Fake) []string {
	var out []string
	for _, c := range f.Calls {
		if strings.HasPrefix(c, listeners.LsofPath) {
			out = append(out, c)
		}
	}
	return out
}

// ---- R1: the list

func TestAppsKeyOpensTheListSortedByName(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	if m.view != viewApps {
		t.Fatalf("view = %d", m.view)
	}
	v := m.View()
	if first := strings.Split(v, "\n")[0]; !strings.Contains(first, "[5 Apps]") {
		t.Errorf("header = %q", first)
	}
	if got, want := listNames(m), []string{"Example Chat", "Example Mail", "Example Notes"}; !reflect.DeepEqual(got, want) {
		t.Errorf("list = %v, want %v", got, want)
	}
	if strings.Contains(v, "exampled") {
		t.Errorf("a process outside any .app is listed:\n%s", v)
	}
	if i, j := strings.Index(v, "Example Chat"), strings.Index(v, "Example Notes"); i < 0 || j < i {
		t.Errorf("rows out of order:\n%s", v)
	}
}

func TestAppsMarkerOnlyForAppsWithFlows(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	marks := map[string]string{}
	for _, it := range m.appItems() {
		marks[it.row.Cells[0]] = it.row.Marker
	}
	want := map[string]string{"Example Chat": rows.MarkerOn, "Example Mail": rows.MarkerOn, "Example Notes": ""}
	if !reflect.DeepEqual(marks, want) {
		t.Errorf("markers = %v, want %v", marks, want)
	}
}

func TestAppsVerdictIsLazyAndCached(t *testing.T) {
	m, f, _, _ := openApps(t, 100, 30)
	if n := len(lsofCalls(f)); n != 0 {
		t.Fatalf("listing the apps ran lsof %d times", n)
	}
	verdict := func(name string) string {
		for _, it := range m.appItems() {
			if it.row.Cells[0] == name {
				return it.row.Cells[2]
			}
		}
		t.Fatalf("no row %s", name)
		return ""
	}
	m = exposeSelected(t, m)
	if calls := lsofCalls(f); len(calls) != 1 || !strings.Contains(calls[0], "100,101") {
		t.Fatalf("lsof calls = %v, want one for Example Chat", calls)
	}
	if v := verdict("Example Chat"); v != model.VerdictPartly {
		t.Errorf("Chat verdict = %q", v)
	}
	if v := verdict("Example Mail"); v != "" {
		t.Errorf("Mail was never selected, verdict = %q", v)
	}
	if cmd := m.appsTick(t0); cmd != nil {
		t.Error("a cached verdict was computed again")
	}
	m, _ = press(m, runes("j"))
	m = exposeSelected(t, m)
	if v := verdict("Example Mail"); v != model.VerdictPartly {
		t.Errorf("Mail verdict = %q", v)
	}
	if v := verdict("Example Chat"); v != model.VerdictPartly {
		t.Errorf("Chat's cached verdict was lost: %q", v)
	}
}

func TestAppsFilter(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m, _ = press(m, runes("/"))
	if !m.apps.filtering {
		t.Fatal("/ did not start the filter")
	}
	for _, k := range []string{"m", "A", "q", "1"} { // q and 1 are text while typing
		var cmd tea.Cmd
		m, cmd = press(m, runes(k))
		if cmd != nil {
			t.Errorf("typing %q returned a command", k)
		}
	}
	if m.view != viewApps || m.ctx.Err() != nil {
		t.Fatal("a key typed into the filter switched the view or quit")
	}
	if got := listNames(m); len(got) != 0 {
		t.Errorf("filter maq1 matches %v", got)
	}
	if !strings.Contains(m.View(), "no app matches") {
		t.Errorf("an empty match must say so:\n%s", m.View())
	}
	for range 2 {
		m, _ = press(m, tea.KeyMsg{Type: tea.KeyBackspace})
	}
	if got := listNames(m); !reflect.DeepEqual(got, []string{"Example Mail"}) {
		t.Errorf("filter %q matches %v", m.apps.filter, got)
	}
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.apps.filtering || m.apps.filter != "mA" || m.apps.open {
		t.Errorf("enter must keep the filter and stop typing: %+v", m.apps)
	}
	if !strings.Contains(strings.Split(m.View(), "\n")[1], "/mA") {
		t.Errorf("the kept filter is not shown:\n%s", m.View())
	}
	m, _ = press(m, runes("/"))
	m, _ = press(m, runes("x"))
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.apps.filtering || m.apps.filter != "" || len(listNames(m)) != 3 {
		t.Errorf("esc must clear the filter: %+v", m.apps)
	}
	// By bundle id, too.
	m, _ = press(m, runes("/"))
	m, _ = press(m, runes("com.example.notes"))
	if got := listNames(m); !reflect.DeepEqual(got, []string{"Example Notes"}) {
		t.Errorf("bundle id filter matches %v", got)
	}
}

// ---- R2: the detail

// detailItems are the detail's items without the TLS section, and that section's rows.
func splitTLS(items []item) (rest []item, tls []rows.Row) {
	in := false
	for _, it := range items {
		if it.isTitle() {
			in = it.title == rows.TitleTLS
		}
		if in && !it.isTitle() {
			tls = append(tls, it.row)
			continue
		}
		rest = append(rest, it)
	}
	return rest, tls
}

func openDetail(t *testing.T, m Model) Model {
	t.Helper()
	m, cmd := press(m, tea.KeyMsg{Type: tea.KeyEnter})
	if !m.apps.open || cmd == nil {
		t.Fatalf("enter: open %v cmd %v", m.apps.open, cmd != nil)
	}
	m, _ = send(m, cmd())
	return m
}

func TestAppsDetailIsRowsApp(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m = openDetail(t, m)
	exp := m.apps.cache[chatDir].exp
	if exp.Name != "Example Chat" || len(exp.Agents) != 1 {
		t.Fatalf("exposure = %+v", exp)
	}
	want, wantTLS := splitTLS(flatten(rows.App(exp, t0.Location())))
	got, gotTLS := splitTLS(m.items())
	if !reflect.DeepEqual(got, want) {
		t.Errorf("detail rows differ from rows.App\n got %+v\nwant %+v", got, want)
	}
	if len(gotTLS) != 1 || !strings.Contains(gotTLS[0].Cells[0], "press t") {
		t.Errorf("before the check the TLS rows invite t: %+v", gotTLS)
	}
	_ = wantTLS
	v := m.View()
	for _, s := range []string{"Apps · Example Chat", "chat.example.com:443", "steered ×2", "partly steered", "port 5222"} {
		if !strings.Contains(v, s) {
			t.Errorf("detail lacks %q:\n%s", s, v)
		}
	}
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.apps.open {
		t.Fatal("esc did not return to the list")
	}
	if v := m.View(); !strings.Contains(v, "Example Notes") || strings.Contains(v, "chat.example.com") {
		t.Errorf("after esc the list shows, without flows:\n%s", v)
	}
}

// ---- R3: TLS

func TestAppsTLSChecksTheAppsHostsOnce(t *testing.T) {
	m, _, world, _ := openApps(t, 100, 30)
	m = openDetail(t, m)
	if world.chain.calls() != 0 {
		t.Fatal("opening the detail connected")
	}
	m, cmd := press(m, runes("t"))
	if cmd == nil {
		t.Fatal("t returned no command")
	}
	if _, again := press(m, runes("t")); again != nil {
		t.Error("a second t while the check runs started another")
	}
	msg := cmd()
	if _, batch := msg.(tea.BatchMsg); batch {
		t.Fatal("t returned several commands")
	}
	want := []string{"chat.example.com", "media.example.com"} // the check dials in parallel
	if got := slices.Sorted(slices.Values(world.chain.hosts)); !reflect.DeepEqual(got, want) {
		t.Errorf("dialled %v, want %v", world.chain.hosts, want)
	}
	m, _ = send(m, msg)
	exp := m.apps.cache[chatDir].exp
	if exp.TLSCheckedAt == nil || len(exp.TLS) != 2 {
		t.Fatalf("TLS results did not land: %+v", exp.TLS)
	}
	_, wantTLS := splitTLS(flatten(rows.App(exp, t0.Location())))
	if _, gotTLS := splitTLS(m.items()); !reflect.DeepEqual(gotTLS, wantTLS) {
		t.Errorf("after the check the TLS rows are rows.App's\n got %+v\nwant %+v", gotTLS, wantTLS)
	}
	if !strings.Contains(m.View(), "chat.example.com") {
		t.Error("results not rendered")
	}
}

func TestAppsTLSWithoutHostsConnectsNowhere(t *testing.T) {
	m, _, world, _ := openApps(t, 100, 30)
	m, _ = press(m, runes("j"))
	m, _ = press(m, runes("j")) // Example Notes: no flows, no hosts
	m = openDetail(t, m)
	m, _ = press(m, runes("t"))
	if world.chain.calls() != 0 || m.apps.tlsCheck {
		t.Errorf("t on an app without hosts connected %d times", world.chain.calls())
	}
	if !strings.Contains(m.note, "no hosts") {
		t.Errorf("note = %q", m.note)
	}
}

func TestAppsTOnlyInTheDetail(t *testing.T) {
	m, _, world, _ := openApps(t, 100, 30)
	if _, cmd := press(m, runes("t")); cmd != nil || world.chain.calls() != 0 {
		t.Error("t in the list started a check")
	}
}

// ---- R4: refresh

func TestAppsStaleExposureIsIgnored(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m, first := press(m, tea.KeyMsg{Type: tea.KeyEnter})
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEsc})
	m, second := press(m, tea.KeyMsg{Type: tea.KeyEnter})
	if first == nil || second == nil {
		t.Fatal("each enter must compute the exposure")
	}
	staleMsg := first().(appExposeMsg)
	m, _ = send(m, staleMsg)
	if _, ok := m.apps.cache[chatDir]; ok {
		t.Fatal("an older exposure was kept")
	}
	m, _ = send(m, second())
	if _, ok := m.apps.cache[chatDir]; !ok {
		t.Fatal("the latest exposure was dropped")
	}
}

func TestAppsStaleListIsIgnored(t *testing.T) {
	m, f, _, _ := openApps(t, 100, 30)
	old := m.appsListCmdFor(m.apps.seq)
	m, _ = press(m, runes("r"))
	f.Responses[runner.Key(procs.PSPath, "-axo", "pid=,comm=")] = runner.FakeResponse{Stdout: []byte("  300 " + notesDir + "/Contents/MacOS/Example Notes\n")}
	stale := old().(appsListMsg)
	m, _ = send(m, stale)
	if got := listNames(m); len(got) != 3 {
		t.Errorf("a stale list replaced the list: %v", got)
	}
}

// The selection follows its app, not its row, when the list changes.
func TestAppsSelectionFollowsItsAppAcrossARefresh(t *testing.T) {
	m, f, _, _ := openApps(t, 100, 30)
	m, _ = press(m, runes("j")) // Example Mail
	f.Responses[runner.Key(procs.PSPath, "-axo", "pid=,comm=")] = runner.FakeResponse{Stdout: []byte(
		"  50 /Applications/Aardvark.app/Contents/MacOS/Aardvark\n" + appsPS())}
	m, _ = send(m, m.appsListCmd()())
	if a, ok := m.selectedApp(); !ok || a.Path != mailDir {
		t.Errorf("selected %+v after a new app sorted in front of it", a)
	}
}

// A new posture recomputes the selected app's verdict with the new agents.
func TestAppsNewPostureRecomputesTheSelectedVerdict(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m = exposeSelected(t, m)
	n := appsNetwork()
	n.Agents = []model.AgentState{}
	m, _ = press(m, runes("r"))
	m, cmd := send(m, postureMsg{seq: m.post.seq, net: n, mgmt: testManagement()})
	if cmd == nil {
		t.Fatal("the new posture did not recompute the selected app")
	}
	m, _ = send(m, cmd())
	for _, it := range m.appItems() {
		if it.row.Cells[0] == "Example Chat" && (it.row.Cells[2] != "no traffic agent" || it.row.Marker != "") {
			t.Errorf("Chat after the agent left: %+v", it.row)
		}
	}
}

// Until the agents are read, no row reads as "no flows".
func TestAppsMarkersUnknownBeforeThePosture(t *testing.T) {
	m := New(appsFake(), appsResolver(), Options{Now: func() time.Time { return t0 }, Host: "mbp", UID: 501})
	m, _ = send(m, tea.WindowSizeMsg{Width: 100, Height: 30})
	m, _ = press(m, runes("5"))
	m, _ = send(m, m.appsListCmdFor(m.apps.seq)())
	for _, it := range m.appItems() {
		if it.row.Marker != rows.MarkerUnknown {
			t.Errorf("%s marker = %q before the posture", it.row.Cells[0], it.row.Marker)
		}
	}
	m, _ = send(m, postureMsg{seq: m.post.seq, net: func() model.Network {
		n := appsNetwork()
		n.Agents[0].FlowsErr = "flow log: permission denied"
		return n
	}()})
	marks := map[string]string{}
	for _, it := range m.appItems() {
		marks[it.row.Cells[0]] = it.row.Marker
	}
	if marks["Example Chat"] != rows.MarkerOn || marks["Example Notes"] != rows.MarkerUnknown {
		t.Errorf("with a flow log unread: %v", marks)
	}
}

// Refreshes never connect: only t does.
func TestAppsRefreshesNeverDial(t *testing.T) {
	m, _, world, c := openApps(t, 100, 30)
	m = exposeSelected(t, m)
	m = openDetail(t, m)
	m, cmd := press(m, runes("r"))
	if cmd == nil {
		t.Fatal("r returned nothing")
	}
	m, cmd = send(m, postureMsg{seq: m.post.seq, net: appsNetwork(), mgmt: testManagement()})
	m, _ = send(m, cmd())
	c.now = c.now.Add(2 * postureEvery)
	m.postureTick(c.now)
	_ = m.appsTick(c.now)
	if world.chain.calls() != 0 {
		t.Errorf("a refresh dialled %d times", world.chain.calls())
	}
}

// A TLS result lands on the app it was run for, even when another app is open by then.
func TestAppsTLSResultLandsOnItsOwnApp(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m = openDetail(t, m)
	m, cmd := press(m, runes("t"))
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEsc})
	m, _ = press(m, runes("j"))
	m = openDetail(t, m) // Example Mail
	m, _ = press(m, runes("t"))
	if !strings.Contains(m.note, "another app") || m.apps.tlsPath != chatDir {
		t.Errorf("t on another app while a check runs: note %q, running for %q", m.note, m.apps.tlsPath)
	}
	m, _ = send(m, cmd())
	if m.apps.cache[chatDir].exp.TLSCheckedAt == nil || m.apps.cache[mailDir].exp.TLSCheckedAt != nil {
		t.Error("the TLS result landed on the wrong app")
	}
}

// Leaving Example Mail's detail for Chat's while Mail's refresh is in flight never shows
// Mail's flows in Chat's frames, nor Chat's in the list.
func TestAppsSwitchingDetailsWhileAnExposureIsPending(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m, _ = press(m, runes("j"))
	m = openDetail(t, m) // Mail: its own flows may show here
	m, _ = press(m, runes("r"))
	m, refresh := send(m, postureMsg{seq: m.post.seq, net: appsNetwork(), mgmt: testManagement()})
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEsc})
	m, _ = press(m, runes("k"))
	m = openDetail(t, m)      // Chat
	m, _ = send(m, refresh()) // Mail's late result
	for range 30 {
		if v := m.View(); strings.Contains(v, "secret-mail") {
			t.Fatalf("Chat's detail shows Mail's flows:\n%s", v)
		}
		m, _ = press(m, runes("j"))
	}
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEsc})
	if v := m.View(); strings.Contains(v, "secret-mail") || strings.Contains(v, "chat.example.com") {
		t.Errorf("the list shows a flow:\n%s", v)
	}
}

func TestAppsDetailRefreshesOnThePostureCadence(t *testing.T) {
	m, _, _, c := openApps(t, 100, 30)
	m = openDetail(t, m)
	c.now = t0.Add(postureEvery + time.Second)
	if cmd := m.postureTick(c.now); cmd == nil || !m.post.inflight {
		t.Fatal("the posture did not reload on its cadence")
	}
	// The refresh is in flight; keys still work.
	before := m.vsel[viewApps]
	m, _ = press(m, runes("j"))
	if m.vsel[viewApps] == before {
		t.Error("a key did nothing while the refresh was in flight")
	}
	m, cmd := send(m, postureMsg{seq: m.post.seq, net: appsNetwork(), mgmt: testManagement()})
	if cmd == nil {
		t.Fatal("the new posture did not refresh the open detail")
	}
	msg, ok := cmd().(appExposeMsg)
	if !ok || msg.path != chatDir {
		t.Fatalf("refresh = %T %+v", msg, msg.path)
	}
	m, _ = send(m, msg)
	if got := m.apps.cache[chatDir].at; !got.Equal(c.now) {
		t.Errorf("entry refreshed at %v, want %v", got, c.now)
	}
}

// The TLS results stay until the next t, as in the Network view.
func TestAppsRefreshKeepsTLSResults(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m = openDetail(t, m)
	m, cmd := press(m, runes("t"))
	m, _ = send(m, cmd())
	m, cmd = press(m, runes("r"))
	if cmd == nil {
		t.Fatal("r returned nothing")
	}
	m, _ = send(m, m.exposeCmd(m.apps.openApp)())
	if m.apps.cache[chatDir].exp.TLSCheckedAt == nil {
		t.Error("a refresh dropped the TLS results")
	}
}

// ---- R5: privacy

// Walk the whole view: list, selection over Example Mail, filter, Chat's detail and its
// TLS check. Example Mail's hosts never reach a frame.
func TestAppsNeverRenderAnotherAppsFlows(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	var frames []string
	snap := func() { frames = append(frames, m.View()) }
	snap()
	m = exposeSelected(t, m)
	snap()
	m, _ = press(m, runes("j")) // Example Mail: the list shows its marker and verdict only
	snap()
	m = exposeSelected(t, m)
	snap()
	m, _ = press(m, runes("k"))
	snap()
	m, _ = press(m, runes("/"))
	m, _ = press(m, runes("chat"))
	snap()
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEnter})
	m = openDetail(t, m)
	snap()
	for range 40 {
		m, _ = press(m, runes("j"))
		snap()
	}
	m, cmd := press(m, runes("t"))
	m, _ = send(m, cmd())
	snap()
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEsc})
	snap()
	for i, f := range frames {
		for _, h := range []string{mailHost, mailHost2, "secret-mail"} {
			if strings.Contains(f, h) {
				t.Fatalf("frame %d shows Example Mail's flow host %q:\n%s", i, h, f)
			}
		}
	}
	if !slices.ContainsFunc(frames, func(f string) bool { return strings.Contains(f, "chat.example.com") }) {
		t.Error("the walk never showed Chat's own flows: the test proves nothing")
	}
}

// ---- goldens

func TestAppsListGolden(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m = exposeSelected(t, m)
	checkGolden(t, "apps_list_100x30", m.View(), 100, 30)
}

func TestAppsDetailGolden(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m = openDetail(t, m)
	checkGolden(t, "apps_detail_100x30", m.View(), 100, 30)
}

func TestAppsFitEverySize(t *testing.T) {
	for _, sz := range [][2]int{{40, 16}, {60, 20}, {80, 24}, {100, 30}, {160, 50}} {
		m, _, _, _ := openApps(t, sz[0], sz[1])
		m = exposeSelected(t, m)
		checkFits(t, "list", m.View(), sz[0], sz[1])
		m = openDetail(t, m)
		checkFits(t, "detail", m.View(), sz[0], sz[1])
	}
}

func checkFits(t *testing.T, what, v string, w, h int) {
	t.Helper()
	lines := strings.Split(v, "\n")
	if len(lines) != h {
		t.Errorf("%s %dx%d: %d lines", what, w, h, len(lines))
	}
	for i, l := range lines {
		if lw := lipgloss.Width(l); lw != w {
			t.Errorf("%s %dx%d: line %d is %d wide: %q", what, w, h, i+1, lw, l)
		}
	}
}

// ---- footer and the network check

func TestAppsFooterPerMode(t *testing.T) {
	footer := func(m Model) string {
		lines := strings.Split(m.View(), "\n")
		return lines[len(lines)-1]
	}
	m, _, _, _ := openApps(t, 120, 30)
	if f := footer(m); !strings.Contains(f, "/ filter") || !strings.Contains(f, "enter details") {
		t.Errorf("list footer = %q", f)
	}
	m, _ = press(m, runes("/"))
	if f := footer(m); !strings.Contains(f, "esc clear") {
		t.Errorf("filter footer = %q", f)
	}
	m, _ = press(m, tea.KeyMsg{Type: tea.KeyEsc})
	m = openDetail(t, m)
	if f := footer(m); !strings.Contains(f, "t tls check") || !strings.Contains(f, "esc back") {
		t.Errorf("detail footer = %q", f)
	}
}

// The app hosts the TLS check uses are the ones network.AppTLSHosts picks.
func TestAppsTLSHostsAreAppTLSHosts(t *testing.T) {
	hosts := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com", "f.example.com"}
	if got := network.AppTLSHosts(hosts, appTLSHosts); len(got) != 5 {
		t.Errorf("got %v", got)
	}
}

// ctrl+c quits even while the filter takes every other key as text.
func TestAppsCtrlCQuitsWhileFiltering(t *testing.T) {
	m, _, _, _ := openApps(t, 100, 30)
	m, _ = press(m, runes("/"))
	_, cmd := press(m, tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil || cmd() != tea.Quit() || m.ctx.Err() == nil {
		t.Error("ctrl+c did not quit while filtering")
	}
}

// An unreadable process list is unknown, never "no running app".
func TestAppsListFailureIsUnknown(t *testing.T) {
	m := New(&runner.Fake{}, procs.NewResolver(), Options{Now: func() time.Time { return t0 }, Host: "mbp"})
	m, _ = send(m, tea.WindowSizeMsg{Width: 100, Height: 30})
	m, _ = press(m, runes("5"))
	m, _ = send(m, m.appsListCmdFor(m.apps.seq)())
	v := m.View()
	if !strings.Contains(v, "process list unknown") || strings.Contains(v, "no running app") {
		t.Errorf("a failed ps must read as unknown:\n%s", v)
	}
}

// An app that quit before its exposure was made is said to be gone, not "none".
func TestAppsGoneAppIsUnknown(t *testing.T) {
	m, f, _, _ := openApps(t, 100, 30)
	f.Responses[runner.Key(procs.PSPath, "-axo", "pid=,comm=")] = runner.FakeResponse{Stdout: []byte("  200 " + mailDir + "/Contents/MacOS/Example Mail\n")}
	m = openDetail(t, m)
	v := m.View()
	if !strings.Contains(v, "no longer running") || !strings.Contains(v, "unknown") {
		t.Errorf("a gone app must say so:\n%s", v)
	}
}
