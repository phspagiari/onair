package apps

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/phspagiari/onair/internal/listeners"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
)

const (
	chatDir   = "/Applications/Example Chat.app"
	chatExe   = chatDir + "/Contents/MacOS/Example Chat"
	chatShare = chatDir + "/Contents/PlugIns/Share.appex/Contents/MacOS/Share"
	chatHelp  = chatDir + "/Contents/Frameworks/Example Chat Helper.app/Contents/MacOS/Example Chat Helper"
	loose     = "/usr/local/bin/exampleapp"
)

func ids(dir string) string {
	switch dir {
	case chatDir:
		return "com.example.chat"
	case chatDir + "/Contents/PlugIns/Share.appex":
		return "com.example.chat.share"
	case "/Applications/Example.app":
		return "com.example.one"
	case "/Users/x/Applications/Example.app":
		return "com.example.two"
	}
	return ""
}

func fleet() []procs.Proc {
	return []procs.Proc{
		{PID: 300, Exe: chatHelp},
		{PID: 100, Exe: chatExe},
		{PID: 200, Exe: chatShare},
		{PID: 400, Exe: loose},
		{PID: 500, Exe: "/Applications/Other.app/Contents/MacOS/Other"},
	}
}

func TestResolveByName(t *testing.T) {
	app, err := Resolve("example chat", fleet(), ids)
	if err != nil {
		t.Fatal(err)
	}
	if app.Name != "Example Chat" || app.BundleID != "com.example.chat" || app.Path != chatDir {
		t.Fatalf("app = %+v", app)
	}
	if !reflect.DeepEqual(app.PIDs, []int{100, 200, 300}) {
		t.Errorf("pids = %v", app.PIDs)
	}
	want := []string{"Example Chat", "Example Chat Helper", "Share"}
	if !reflect.DeepEqual(app.Processes, want) {
		t.Errorf("processes = %v, want %v", app.Processes, want)
	}
	if app.Query != "example chat" {
		t.Errorf("query = %q", app.Query)
	}
}

func TestResolveByBundleIDCaseInsensitive(t *testing.T) {
	app, err := Resolve("  COM.Example.Chat ", fleet(), ids)
	if err != nil {
		t.Fatal(err)
	}
	if app.Path != chatDir {
		t.Errorf("path = %q", app.Path)
	}
}

func TestResolveByProcessBasename(t *testing.T) {
	app, err := Resolve("EXAMPLE CHAT HELPER", fleet(), ids)
	if err != nil {
		t.Fatal(err)
	}
	if app.Path != chatDir || len(app.PIDs) != 3 {
		t.Errorf("app = %+v", app)
	}
}

func TestResolveAppexChildJoinsItsApp(t *testing.T) {
	app, err := Resolve("Share", fleet(), ids)
	if err != nil {
		t.Fatal(err)
	}
	if app.Path != chatDir || app.BundleID != "com.example.chat" {
		t.Errorf("appex child did not join its app: %+v", app)
	}
	// The appex's own bundle id is not a group of its own.
	if _, err := Resolve("com.example.chat.share", fleet(), ids); err == nil {
		t.Error("appex bundle id resolved to a group of its own")
	}
}

func TestResolveZeroMatches(t *testing.T) {
	_, err := Resolve("nothing", fleet(), ids)
	if err == nil || err.Error() != `no running app matches "nothing"` {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveEmptyQuery(t *testing.T) {
	if _, err := Resolve("   ", fleet(), ids); err == nil {
		t.Fatal("empty query accepted")
	}
}

func TestResolveSeveralBundlesListsAll(t *testing.T) {
	ps := []procs.Proc{
		{PID: 1, Exe: "/Users/x/Applications/Example.app/Contents/MacOS/Example"},
		{PID: 2, Exe: "/Applications/Example.app/Contents/MacOS/Example"},
	}
	_, err := Resolve("example", ps, ids)
	if err == nil {
		t.Fatal("picked one of two")
	}
	want := `several running apps match "example": Example (com.example.one), Example (com.example.two)`
	if err.Error() != want {
		t.Errorf("err = %q\nwant  %q", err, want)
	}
	// Without bundle ids the candidates are told apart by path.
	_, err = Resolve("example", ps, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "/Applications/Example.app") || !strings.Contains(err.Error(), "/Users/x/Applications/Example.app") {
		t.Errorf("err = %v", err)
	}
}

func TestResolveProcessOutsideAnyBundle(t *testing.T) {
	app, err := Resolve("exampleapp", fleet(), ids)
	if err != nil {
		t.Fatal(err)
	}
	if app.Name != "exampleapp" || app.BundleID != "" || app.Path != loose || !reflect.DeepEqual(app.PIDs, []int{400}) {
		t.Errorf("app = %+v", app)
	}
}

func TestGroupDirFallbacks(t *testing.T) {
	dir, bundle := groupDir("/Library/SystemExtensions/x/com.example.ext.systemextension/Contents/MacOS/com.example.ext")
	if !bundle || dir != "/Library/SystemExtensions/x/com.example.ext.systemextension" {
		t.Errorf("dir = %q, bundle = %v", dir, bundle)
	}
	app, err := Resolve("com.example.ext", []procs.Proc{{PID: 9, Exe: dir + "/Contents/MacOS/com.example.ext"}}, func(string) string { return "" })
	if err != nil || app.Name != "com.example.ext" {
		t.Errorf("app = %+v, err = %v", app, err)
	}
}

const socketOut = `p100
cExample Chat
f20
tIPv4
PTCP
n192.0.2.10:50000->198.51.100.20:443
TST=ESTABLISHED
TQR=0
TQS=0
f21
tIPv6
PTCP
n[2001:db8::1]:50001->[2001:db8::2]:5222
TST=ESTABLISHED
f22
tIPv4
PUDP
n*:5353
f23
tIPv4
PTCP
nbroken
f24
PTCP
n*:8080
TST=LISTEN
p200
cShare
f9
tIPv4
PUDP
n192.0.2.10:60000->198.51.100.30:443
`

func TestParseSockets(t *testing.T) {
	got := ParseSockets([]byte(socketOut))
	want := []model.AppSocket{
		{Proto: "TCP", Local: "*:8080", State: "LISTEN", PID: 100},
		{Proto: "TCP", Local: "192.0.2.10:50000", Remote: "198.51.100.20:443", State: "ESTABLISHED", PID: 100},
		{Proto: "TCP", Local: "[2001:db8::1]:50001", Remote: "[2001:db8::2]:5222", State: "ESTABLISHED", PID: 100},
		{Proto: "UDP", Local: "*:5353", PID: 100},
		{Proto: "UDP", Local: "192.0.2.10:60000", Remote: "198.51.100.30:443", PID: 200},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseSocketsEmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\n\nx\nn1.2.3.4:5\nPTCP\n"} {
		got := ParseSockets([]byte(in))
		if got == nil || len(got) != 0 {
			t.Errorf("ParseSockets(%q) = %#v", in, got)
		}
	}
}

func TestArgs(t *testing.T) {
	if got := strings.Join(SocketArgs([]int{30, 4, 100}), " "); got != "-nP -a -p 4,30,100 -i -F pcPtnT" {
		t.Errorf("SocketArgs = %q", got)
	}
	if got := strings.Join(OwnerArgs([]int{30, 4}), " "); got != "-o pid=,uid= -p 4,30" {
		t.Errorf("OwnerArgs = %q", got)
	}
}

func TestParseOwners(t *testing.T) {
	got := ParseOwners([]byte("  100   501\n200 0\nbad line here\nx 1\n300\n"))
	want := map[int]int{100: 501, 200: 0}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

func lsofKey(pids ...int) string { return runner.Key(listeners.LsofPath, SocketArgs(pids)...) }
func psKey(pids ...int) string   { return runner.Key(procs.PSPath, OwnerArgs(pids)...) }

func TestSocketsLsofExit1EmptyIsNoSockets(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{lsofKey(100): {ExitCode: 1}}}
	socks, errText := Sockets(context.Background(), f, []int{100}, Inputs{Root: true})
	if errText != "" || socks == nil || len(socks) != 0 {
		t.Errorf("socks = %#v, err = %q", socks, errText)
	}
}

func TestSocketsLsofFailure(t *testing.T) {
	for name, resp := range map[string]runner.FakeResponse{
		"exit 2":       {ExitCode: 2},
		"runner error": {Err: errors.New("boom")},
	} {
		f := &runner.Fake{Responses: map[string]runner.FakeResponse{lsofKey(100): resp}}
		socks, errText := Sockets(context.Background(), f, []int{100}, Inputs{Root: true})
		if errText == "" || !strings.HasPrefix(errText, "lsof: ") || len(socks) != 0 || socks == nil {
			t.Errorf("%s: socks = %#v, err = %q", name, socks, errText)
		}
	}
}

func TestSocketsAllForeign(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{psKey(100, 200): {Stdout: []byte("100 0\n200 0\n")}}}
	socks, errText := Sockets(context.Background(), f, []int{200, 100}, Inputs{UID: 501})
	if errText != "runs as another user; lsof without sudo cannot see its sockets" || len(socks) != 0 {
		t.Errorf("socks = %v, err = %q", socks, errText)
	}
}

func TestSocketsSomeForeign(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{
		psKey(100, 200, 300): {Stdout: []byte("100 501\n200 0\n300 501\n")},
		lsofKey(100, 300):    {Stdout: []byte("p100\nf1\nPUDP\nn*:5353\np300\nf1\nPTCP\nn192.0.2.1:1->198.51.100.1:443\nTST=ESTABLISHED\n")},
	}}
	socks, errText := Sockets(context.Background(), f, []int{100, 200, 300}, Inputs{UID: 501})
	if errText != "1 of 3 processes run as another user; their sockets are not shown" {
		t.Errorf("err = %q", errText)
	}
	if len(socks) != 2 {
		t.Errorf("socks = %+v", socks)
	}
}

func TestSocketsRootSkipsPS(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{lsofKey(100, 200): {ExitCode: 1}}}
	if _, errText := Sockets(context.Background(), f, []int{100, 200}, Inputs{Root: true, UID: 0}); errText != "" {
		t.Errorf("err = %q", errText)
	}
	for _, c := range f.Calls {
		if strings.HasPrefix(c, procs.PSPath) {
			t.Errorf("root ran ps: %s", c)
		}
	}
}

func TestSocketsOwnerCallFailureDoesNotGuess(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{
		psKey(100):   {ExitCode: 1},
		lsofKey(100): {Stdout: []byte("p100\nf1\nPUDP\nn*:5353\n")},
	}}
	socks, errText := Sockets(context.Background(), f, []int{100}, Inputs{UID: 501})
	if errText != "" || len(socks) != 1 {
		t.Errorf("socks = %v, err = %q", socks, errText)
	}
}

func TestCoverageRelations(t *testing.T) {
	const id = "com.example.chat"
	cfg := func(mod func(*model.NEConfig)) model.NEConfig {
		c := model.NEConfig{Identifier: "u", Name: "n", Kind: model.NEKindContentFilter}
		mod(&c)
		return c
	}
	cases := []struct {
		name     string
		c        model.NEConfig
		bundleID string
		want     string
	}{
		{"error", cfg(func(c *model.NEConfig) { c.Err = "x"; c.PerAppListed, c.PerApp = true, []string{id} }), id, model.CoverageUnknown},
		{"dns proxy", cfg(func(c *model.NEConfig) { c.Kind = model.NEKindDNSProxy; c.PerAppListed, c.PerAppComplete = true, true }), id, model.CoverageUnknown},
		{"no bundle id", cfg(func(c *model.NEConfig) { c.PerAppListed, c.PerAppComplete = true, true }), "", model.CoverageUnknown},
		{"excluded", cfg(func(c *model.NEConfig) { c.ExceptionApps = []string{"COM.EXAMPLE.CHAT"} }), id, model.CoverageExcluded},
		{"excluded beats listed", cfg(func(c *model.NEConfig) {
			c.ExceptionApps = []string{id}
			c.PerAppListed, c.PerApp = true, []string{id}
		}), id, model.CoverageExcluded},
		{"no list, complete", cfg(func(c *model.NEConfig) { c.PerAppComplete = true }), id, model.CoverageNoPerAppList},
		{"no list, incomplete", cfg(func(c *model.NEConfig) {}), id, model.CoverageUnknown},
		{"listed", cfg(func(c *model.NEConfig) { c.PerAppListed, c.PerApp = true, []string{"Com.Example.Chat"} }), id, model.CoverageListed},
		{"listed, incomplete", cfg(func(c *model.NEConfig) { c.PerAppListed, c.PerApp = true, []string{id} }), id, model.CoverageListed},
		{"not listed", cfg(func(c *model.NEConfig) {
			c.PerAppListed, c.PerAppComplete, c.PerApp = true, true, []string{"com.example.other"}
		}), id, model.CoverageNotListed},
		{"not found, incomplete", cfg(func(c *model.NEConfig) { c.PerAppListed, c.PerApp = true, []string{"com.example.other"} }), id, model.CoverageUnknown},
	}
	for _, tc := range cases {
		got := Coverage([]model.NEConfig{tc.c}, "", tc.bundleID)
		if len(got) != 1 || got[0].Relation != tc.want || got[0].Name != "n" || got[0].Kind != tc.c.Kind || got[0].Identifier != "u" {
			t.Errorf("%s: got %+v, want relation %q", tc.name, got, tc.want)
		}
	}
	if got := Coverage(nil, "", id); got == nil || len(got) != 0 {
		t.Errorf("Coverage(nil) = %#v", got)
	}
}

func exposeFake(extra map[string]runner.FakeResponse) *runner.Fake {
	resp := map[string]runner.FakeResponse{
		runner.Key(procs.PSPath, "-axo", "pid=,comm="): {Stdout: []byte(
			"  100 " + chatExe + "\n  200 " + chatShare + "\n  400 " + loose + "\n")},
	}
	for k, v := range extra {
		resp[k] = v
	}
	return &runner.Fake{Responses: resp}
}

func agentState(t *testing.T) model.AgentState {
	t.Helper()
	return model.AgentState{
		Agent: "Example Gateway", Adapter: "example", TrafficScope: model.ScopeWeb,
		AppRules: []model.AgentAppRule{}, BundleIDs: []string{"com.example.gateway"},
		Flows: []model.AgentFlow{
			{Process: "exampleapp", Host: "api.example.com", Port: 443, Decision: model.FlowSteered},
			{Process: "exampleapp", Host: "api.example.com", Port: 443, Decision: model.FlowSteered},
			{Process: "otherapp", Host: "other.example.net", Port: 443, Decision: model.FlowSteered},
		},
	}
}

func TestExposeEndToEnd(t *testing.T) {
	f := exposeFake(map[string]runner.FakeResponse{
		lsofKey(400): {Stdout: []byte("p400\ncexampleapp\nf5\ntIPv4\nPTCP\nn192.0.2.10:50000->198.51.100.20:443\nTST=ESTABLISHED\n")},
	})
	in := Inputs{
		Root:     true,
		BundleID: func(string) string { return "" },
		Network: model.Network{
			Agents: []model.AgentState{agentState(t)},
			Configurations: []model.NEConfig{
				{Identifier: "u1", Name: "Example Filter", Kind: model.NEKindContentFilter, PerAppComplete: true},
			},
		},
	}
	got, err := Expose(context.Background(), f, "exampleapp", in)
	if err != nil {
		t.Fatal(err)
	}
	if got.Query != "exampleapp" || got.Name != "exampleapp" || !reflect.DeepEqual(got.PIDs, []int{400}) {
		t.Errorf("got %+v", got)
	}
	if len(got.Sockets) != 1 || got.SocketsErr != "" {
		t.Errorf("sockets = %+v, err = %q", got.Sockets, got.SocketsErr)
	}
	if len(got.Agents) != 1 || got.Agents[0].Verdict != model.VerdictSteered {
		t.Errorf("agents = %+v", got.Agents)
	}
	if !reflect.DeepEqual(got.Hosts, []string{"api.example.com"}) {
		t.Errorf("hosts = %v", got.Hosts)
	}
	if len(got.Configurations) != 1 || got.Configurations[0].Relation != model.CoverageUnknown {
		t.Errorf("configurations = %+v", got.Configurations)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("JSON has null: %s", b)
	}
	if strings.Contains(string(b), "other.example.net") {
		t.Errorf("JSON holds another app's host: %s", b)
	}
}

func TestExposeBundleAppWithBundleIDAndLsofFailure(t *testing.T) {
	f := exposeFake(map[string]runner.FakeResponse{lsofKey(100, 200): {ExitCode: 2}})
	in := Inputs{
		Root:     true,
		BundleID: ids,
		Network: model.Network{
			Agents: []model.AgentState{agentState(t)},
			Configurations: []model.NEConfig{
				{Identifier: "u1", Name: "Example Filter", Kind: model.NEKindContentFilter, PerAppListed: true, PerAppComplete: true, PerApp: []string{"com.example.chat"}},
			},
		},
	}
	got, err := Expose(context.Background(), f, "com.example.chat", in)
	if err != nil {
		t.Fatal(err)
	}
	if got.BundleID != "com.example.chat" || got.Name != "Example Chat" {
		t.Errorf("got %+v", got)
	}
	if got.SocketsErr == "" || len(got.Sockets) != 0 {
		t.Errorf("sockets = %+v, err = %q", got.Sockets, got.SocketsErr)
	}
	if got.Configurations[0].Relation != model.CoverageListed {
		t.Errorf("configurations = %+v", got.Configurations)
	}
	if got.Agents[0].Verdict != model.VerdictUnknown {
		t.Errorf("verdict = %q (no flows for this app)", got.Agents[0].Verdict)
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "null") {
		t.Errorf("JSON has null: %s", b)
	}
}

func TestExposeErrors(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{
		runner.Key(procs.PSPath, "-axo", "pid=,comm="): {ExitCode: 1},
	}}
	if _, err := Expose(context.Background(), f, "x", Inputs{}); err == nil || !strings.Contains(err.Error(), "ps") {
		t.Errorf("err = %v", err)
	}
	f = exposeFake(nil)
	_, err := Expose(context.Background(), f, "nothing", Inputs{})
	if err == nil || err.Error() != `no running app matches "nothing"` {
		t.Errorf("err = %v", err)
	}
}

func TestExposeNilNetworkSlicesNeverNull(t *testing.T) {
	f := exposeFake(map[string]runner.FakeResponse{lsofKey(400): {ExitCode: 1}})
	got, err := Expose(context.Background(), f, "exampleapp", Inputs{Root: true})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "null") {
		t.Errorf("JSON has null: %s", b)
	}
}

// A helper name another running bundle also uses cannot tell this app's flows apart.
func TestResolveDropsProcessNamesSharedWithAnotherBundle(t *testing.T) {
	ps := []procs.Proc{
		{PID: 10, Exe: "/Applications/Example Chat.app/Contents/MacOS/exampleapp"},
		{PID: 11, Exe: "/Applications/Example Chat.app/Contents/Frameworks/Updater.framework/Resources/ShipIt"},
		{PID: 20, Exe: "/Applications/Other.app/Contents/Frameworks/Updater.framework/Resources/ShipIt"},
	}
	app, err := Resolve("exampleapp", ps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(app.Processes, []string{"exampleapp"}) || !reflect.DeepEqual(app.PIDs, []int{10, 11}) {
		t.Errorf("app = %+v", app)
	}
}

// When a detection source could not be read, no agent is unknown, not "none".
func TestExposeCarriesTheDetectionError(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{
		runner.Key(procs.PSPath, "-axo", "pid=,comm="):           {Stdout: []byte("10 /Applications/Example Chat.app/Contents/MacOS/exampleapp\n")},
		runner.Key(procs.PSPath, OwnerArgs([]int{10})...):        {Stdout: []byte("10 501\n")},
		runner.Key(listeners.LsofPath, SocketArgs([]int{10})...): {ExitCode: 1},
	}}
	e, err := Expose(context.Background(), f, "exampleapp", Inputs{UID: 501, Network: model.Network{ExtensionsErr: "systemextensionsctl exit 1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Agents) != 0 || !strings.Contains(e.AgentsErr, "systemextensionsctl exit 1") {
		t.Errorf("exposure = %+v", e)
	}
}
