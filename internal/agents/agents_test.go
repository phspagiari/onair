package agents

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/agents/source"
	"github.com/phspagiari/onair/internal/model"
)

// exampleAdapter is a synthetic adapter: it matches com.example.agent.* and returns state.
type exampleAdapter struct {
	state model.AgentState
	err   error
	reads *int
}

func (exampleAdapter) ID() string      { return "example" }
func (exampleAdapter) Product() string { return "Example Agent" }
func (exampleAdapter) Matches(id string) bool {
	return strings.HasPrefix(id, "com.example.agent.")
}
func (a exampleAdapter) Read(in source.Inputs) (model.AgentState, error) {
	if a.reads != nil {
		*a.reads++
	}
	return a.state, a.err
}

func boolp(b bool) *bool { return &b }

func network() model.Network {
	return model.Network{
		Configurations: []model.NEConfig{
			{Name: "Example Filter", Kind: model.NEKindContentFilter, Enabled: boolp(true), Providers: []string{"com.example.agent.filter"}},
			{Name: "Example Tunnel", Kind: model.NEKindAppTunnel, Providers: []string{"com.example.agent.proxy", "com.example.other.tunnel"}},
			{Name: "Example DNS", Kind: model.NEKindDNSProxy, Providers: []string{"com.example.dnsonly"}},
		},
		Extensions: []model.SystemExtension{
			{BundleID: "com.example.agent.proxy", Enabled: true, Active: true},
			{BundleID: "com.example.vpn.ext", Enabled: true},
			{BundleID: "com.example.leftover", Enabled: false, Active: false},
		},
	}
}

func TestDetectGroupsByAdapterAndKeepsTheRest(t *testing.T) {
	got := Detect(network(), []Adapter{exampleAdapter{}})
	if len(got) != 3 {
		t.Fatalf("Detect = %+v, want 3 agents", got)
	}
	if got[0].Adapter == nil || !reflect.DeepEqual(got[0].BundleIDs, []string{"com.example.agent.filter", "com.example.agent.proxy"}) {
		t.Errorf("first agent = %+v, want the example adapter with both ids", got[0])
	}
	for i, id := range []string{"com.example.other.tunnel", "com.example.vpn.ext"} {
		d := got[i+1]
		if d.Adapter != nil || !reflect.DeepEqual(d.BundleIDs, []string{id}) {
			t.Errorf("agent %d = %+v, want unmatched %s", i+1, d, id)
		}
	}
}

func TestDetectSkipsDisabledConfigurations(t *testing.T) {
	n := network()
	n.Configurations = append(n.Configurations, model.NEConfig{
		Name: "Example Off", Kind: model.NEKindContentFilter, Enabled: boolp(false), Providers: []string{"com.example.off.filter"},
	})
	ids := map[string]bool{}
	for _, d := range Detect(n, nil) {
		for _, id := range d.BundleIDs {
			ids[id] = true
		}
	}
	if ids["com.example.off.filter"] {
		t.Error("a disabled configuration's provider was detected as an agent")
	}
	// Positive control: an enabled configuration and one whose state is unreadable both count.
	if !ids["com.example.agent.filter"] || !ids["com.example.other.tunnel"] {
		t.Errorf("enabled or unknown-state providers missing: %v", ids)
	}
}

func TestCollectAgentWithNoAdapterIsPresentNotRead(t *testing.T) {
	reads := 0
	got := CollectWith(network(), source.Inputs{}, []Adapter{exampleAdapter{state: model.AgentState{TrafficScope: model.ScopeWeb}, reads: &reads}})
	if reads != 1 {
		t.Errorf("adapter read %d times, want 1", reads)
	}
	if got[0].Agent != "Example Agent" || got[0].Adapter != "example" || got[0].TrafficScope != model.ScopeWeb {
		t.Errorf("adapter agent = %+v", got[0])
	}
	no := got[1]
	if no.Agent != "com.example.other.tunnel" || no.Adapter != "" || no.PolicyErr != NoAdapter || no.TrafficScope != model.ScopeUnknown {
		t.Errorf("no-adapter agent = %+v", no)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("JSON has null: %s", b)
	}
}

func TestCollectAdapterErrorMakesPolicyUnknown(t *testing.T) {
	got := CollectWith(network(), source.Inputs{}, []Adapter{exampleAdapter{state: model.AgentState{TrafficScope: model.ScopeWeb}, err: errors.New("policy not readable")}})
	if got[0].PolicyErr != "policy not readable" || got[0].TrafficScope != model.ScopeUnknown {
		t.Errorf("state = %+v", got[0])
	}
}

func TestCollectFlowsNeverInJSON(t *testing.T) {
	st := model.AgentState{TrafficScope: model.ScopeWeb, Flows: []model.AgentFlow{{Process: "exampleapp", Host: "chat.example.com", Port: 443, Decision: model.FlowSteered}}}
	got := CollectWith(network(), source.Inputs{}, []Adapter{exampleAdapter{state: st}})
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "chat.example.com") || strings.Contains(string(b), "exampleapp") {
		t.Errorf("flows leaked into JSON: %s", b)
	}
	if len(got[0].Flows) != 1 {
		t.Errorf("flows dropped from memory: %+v", got[0])
	}
}

var at = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func tp(min int) *time.Time { t := at.Add(time.Duration(min) * time.Minute); return &t }

func flow(proc, host string, port int, decision string, min int) model.AgentFlow {
	return model.AgentFlow{Process: proc, Host: host, Port: port, Decision: decision, At: at.Add(time.Duration(min) * time.Minute)}
}

func TestVerdict(t *testing.T) {
	app := Target{BundleID: "com.example.chat", Name: "Example Chat", Processes: []string{"ExampleApp"}}
	web := func(rules []model.AgentAppRule, flows ...model.AgentFlow) model.AgentState {
		return model.AgentState{Agent: "Example Agent", Adapter: "example", TrafficScope: model.ScopeWeb, AppRules: rules, Flows: flows}
	}
	sock := func(remote string) model.AppSocket {
		return model.AppSocket{Proto: "TCP", Local: "192.0.2.1:50000", Remote: remote}
	}
	cases := []struct {
		name    string
		st      model.AgentState
		sockets []model.AppSocket
		verdict string
		rule    string
		notes   []string
	}{
		{
			name: "rule bypass wins over flows",
			st: web([]model.AgentAppRule{{App: "Example Chat", Process: "exampleapp", Hosts: []string{"chat.example.com"}, Action: model.RuleBypass}},
				flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 0)),
			verdict: model.VerdictBypassed, rule: "bypass Example Chat for chat.example.com", notes: []string{},
		},
		{
			name:    "rule by bundle id, steer",
			st:      web([]model.AgentAppRule{{Process: "com.example.chat", Action: model.RuleSteer}}),
			verdict: model.VerdictSteered, rule: "steer com.example.chat", notes: []string{},
		},
		{
			name:    "all steered",
			st:      web(nil, flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 0), flow("exampleapp", "media.example.com", 443, model.FlowSteered, 1)),
			verdict: model.VerdictSteered, notes: []string{},
		},
		{
			name:    "all bypassed, exception counts as bypassed",
			st:      web(nil, flow("exampleapp", "chat.example.com", 0, model.FlowBypassed, 0), flow("exampleapp", "cdn.example.com", 443, model.FlowException, 1)),
			verdict: model.VerdictBypassed, notes: []string{},
		},
		{
			name:    "mixed",
			st:      web(nil, flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 0), flow("exampleapp", "chat.example.com", 0, model.FlowBypassed, 1)),
			verdict: model.VerdictPartly, notes: []string{},
		},
		{
			name:    "another app's flows are not evidence",
			st:      web(nil, flow("otherapp", "other.example.net", 443, model.FlowSteered, 0)),
			verdict: model.VerdictUnknown, notes: []string{},
		},
		{
			name:    "web scope with a 5222 socket",
			st:      web(nil),
			sockets: []model.AppSocket{sock("198.51.100.7:5222"), sock("198.51.100.8:5222")},
			verdict: model.VerdictOutsideScope, notes: []string{"port 5222 is outside the agent's web scope"},
		},
		{
			name:    "web scope, a 443 socket too: no evidence",
			st:      web(nil),
			sockets: []model.AppSocket{sock("198.51.100.7:5222"), sock("198.51.100.9:443")},
			verdict: model.VerdictUnknown, notes: []string{"port 5222 is outside the agent's web scope"},
		},
		{
			name:    "steered flows plus a live socket outside the web scope is partly steered",
			st:      web(nil, flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 0)),
			sockets: []model.AppSocket{sock("198.51.100.7:5222")},
			verdict: model.VerdictPartly, notes: []string{"port 5222 is outside the agent's web scope"},
		},
		{
			name:    "steered flows and only web-port sockets stay steered",
			st:      web(nil, flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 0)),
			sockets: []model.AppSocket{sock("198.51.100.7:443")},
			verdict: model.VerdictSteered, notes: []string{},
		},
		{
			name:    "no evidence",
			st:      web(nil),
			verdict: model.VerdictUnknown, notes: []string{},
		},
		{
			name:    "unknown scope with a 5222 socket stays unknown",
			st:      model.AgentState{Agent: "Example Agent", Adapter: "example", TrafficScope: model.ScopeUnknown},
			sockets: []model.AppSocket{sock("198.51.100.7:5222")},
			verdict: model.VerdictUnknown, notes: []string{},
		},
		{
			name:    "unconnected sockets are not evidence",
			st:      web(nil),
			sockets: []model.AppSocket{{Proto: "UDP", Local: "*:5353"}},
			verdict: model.VerdictUnknown, notes: []string{},
		},
		{
			name:    "rule with an unknown action",
			st:      web([]model.AgentAppRule{{App: "Example Chat", Action: model.RuleUnknown}}),
			verdict: model.VerdictUnknown, rule: "unknown Example Chat", notes: []string{},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Verdict(c.st, app, c.sockets, true)
			if v.Verdict != c.verdict || v.Rule != c.rule || !reflect.DeepEqual(v.Notes, c.notes) {
				t.Errorf("Verdict = %q rule %q notes %q, want %q rule %q notes %q", v.Verdict, v.Rule, v.Notes, c.verdict, c.rule, c.notes)
			}
		})
	}
}

func TestVerdictNoAdapterIsUnknownWithTheReason(t *testing.T) {
	v := Verdict(model.AgentState{Agent: "com.example.other.tunnel", PolicyErr: NoAdapter}, Target{Name: "Example Chat"}, nil, true)
	if v.Verdict != model.VerdictUnknown || v.Err != NoAdapter || v.Flows == nil || v.Notes == nil {
		t.Errorf("verdict = %+v", v)
	}
}

// A signing id decides only for a flow logged without a process: a logged process that is
// another app's is never overruled by a signing id tied to the flow through its host.
func TestFlowsMatchBySigningIDOnlyWithoutAProcess(t *testing.T) {
	st := model.AgentState{Flows: []model.AgentFlow{
		{BundleID: "com.example.chat.helper", Host: "a.example.com", Decision: model.FlowSteered},
		{BundleID: "com.example.chatter", Host: "b.example.com", Decision: model.FlowSteered},
		{BundleID: "COM.EXAMPLE.CHAT", Host: "c.example.com", Decision: model.FlowSteered},
		{Process: "otherapp", BundleID: "com.example.chat", Host: "shared.example.com", Decision: model.FlowSteered},
	}}
	got := FlowsFor(st, Target{BundleID: "com.example.chat", Processes: []string{"exampleapp"}})
	if len(got) != 2 || got[0].Host != "a.example.com" || got[1].Host != "c.example.com" {
		t.Errorf("FlowsFor = %+v", got)
	}
}

// A partial socket list adds notes but never the outside-web-scope verdict.
func TestVerdictPartialSocketsGiveNotesOnly(t *testing.T) {
	st := model.AgentState{Agent: "Example Agent", Adapter: "example", TrafficScope: model.ScopeWeb}
	socks := []model.AppSocket{{Proto: "TCP", Local: "192.0.2.1:50000", Remote: "198.51.100.7:5222"}}
	v := Verdict(st, Target{Name: "Example Chat"}, socks, false)
	if v.Verdict != model.VerdictUnknown || len(v.Notes) != 1 {
		t.Errorf("verdict = %+v", v)
	}
}

// A rule whose action is not recognised is named, and the flows still decide.
func TestVerdictUnknownRuleFallsThroughToFlows(t *testing.T) {
	st := model.AgentState{Agent: "Example Agent", Adapter: "example", TrafficScope: model.ScopeWeb,
		AppRules: []model.AgentAppRule{{App: "Example Chat", Action: model.RuleUnknown}},
		Flows:    []model.AgentFlow{flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 0)}}
	v := Verdict(st, Target{Name: "Example Chat", Processes: []string{"exampleapp"}}, nil, true)
	if v.Verdict != model.VerdictSteered || v.Rule != "unknown Example Chat" {
		t.Errorf("verdict = %+v", v)
	}
}

func TestSummariseAggregatesPerHostPortDecision(t *testing.T) {
	got := Summarise([]model.AgentFlow{
		flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 5),
		flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 1),
		{Process: "exampleapp", Host: "chat.example.com", Port: 443, Decision: model.FlowSteered}, // no timestamp
		flow("exampleapp", "chat.example.com", 0, model.FlowBypassed, 3),
		flow("exampleapp", "media.example.com", 443, model.FlowSteered, 2),
	})
	want := []model.AppFlowSummary{
		{Host: "chat.example.com", Port: 443, Decision: model.FlowSteered, Count: 3, First: tp(1), Last: tp(5)},
		{Host: "chat.example.com", Port: 0, Decision: model.FlowBypassed, Count: 1, First: tp(3), Last: tp(3)},
		{Host: "media.example.com", Port: 443, Decision: model.FlowSteered, Count: 1, First: tp(2), Last: tp(2)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Summarise =\n%+v\nwant\n%+v", got, want)
	}
}

func TestHostsOnlyTheTargetsMostFlowsFirst(t *testing.T) {
	st := model.AgentState{Flows: []model.AgentFlow{
		flow("exampleapp", "media.example.com", 443, model.FlowSteered, 0),
		flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 0),
		flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 0),
		flow("exampleapp", "", 443, model.FlowSteered, 0),
		flow("otherapp", "other.example.net", 443, model.FlowSteered, 0),
	}}
	got := Hosts([]model.AgentState{st}, Target{Processes: []string{"exampleapp"}})
	if !reflect.DeepEqual(got, []string{"chat.example.com", "media.example.com"}) {
		t.Errorf("Hosts = %v", got)
	}
}

func TestRemotePort(t *testing.T) {
	for in, want := range map[string]int{"198.51.100.1:443": 443, "[2001:db8::1]:5222": 5222, "": 0, "*:*": 0, "x:99999": 0} {
		got, ok := RemotePort(in)
		if got != want || ok != (want != 0) {
			t.Errorf("RemotePort(%q) = %d, %v", in, got, ok)
		}
	}
}

// The registry is one entry per adapter and every adapter has a distinct id.
func TestRegistryIDsAreDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range Registry {
		if a.ID() == "" || a.Product() == "" || seen[a.ID()] {
			t.Errorf("adapter %q (%q): empty or duplicate id", a.ID(), a.Product())
		}
		seen[a.ID()] = true
	}
}

// UDP sockets never decide a verdict: only TCP sockets count toward the web scope
// reasoning, and an agent whose log covers no UDP says so once per remote UDP port.
func TestVerdictUDPSocketsAreNotedNotCounted(t *testing.T) {
	app := Target{BundleID: "com.example.chat", Name: "Example Chat", Processes: []string{"ExampleApp"}}
	state := func(scope string, logged []string, flows ...model.AgentFlow) model.AgentState {
		return model.AgentState{Agent: "Example Agent", Adapter: "example", TrafficScope: scope, LoggedProtocols: logged, Flows: flows}
	}
	steeredFlow := flow("exampleapp", "chat.example.com", 443, model.FlowSteered, 0)
	tcp := func(remote string) model.AppSocket {
		return model.AppSocket{Proto: "TCP", Local: "192.0.2.1:50000", Remote: remote}
	}
	udp := func(remote string) model.AppSocket {
		return model.AppSocket{Proto: "UDP", Local: "192.0.2.1:50001", Remote: remote}
	}
	tcpOnly := []string{model.ProtoTCP}
	cases := []struct {
		name    string
		st      model.AgentState
		sockets []model.AppSocket
		verdict string
		notes   []string
	}{
		{
			name:    "a UDP 443 socket does not make steered flows partly steered",
			st:      state(model.ScopeWeb, tcpOnly, steeredFlow),
			sockets: []model.AppSocket{udp("198.51.100.20:443")},
			verdict: model.VerdictSteered, notes: []string{"UDP port 443: the agent logs no UDP flows"},
		},
		{
			name:    "a UDP 443 socket is not web evidence: TCP 5222 is outside the scope",
			st:      state(model.ScopeWeb, tcpOnly),
			sockets: []model.AppSocket{tcp("198.51.100.7:5222"), udp("198.51.100.20:443")},
			verdict: model.VerdictOutsideScope,
			notes:   []string{"port 5222 is outside the agent's web scope", "UDP port 443: the agent logs no UDP flows"},
		},
		{
			name:    "a UDP port off the web scope does not make steered flows partly steered",
			st:      state(model.ScopeWeb, tcpOnly, steeredFlow),
			sockets: []model.AppSocket{tcp("198.51.100.7:443"), udp("198.51.100.20:3478")},
			verdict: model.VerdictSteered, notes: []string{"UDP port 3478: the agent logs no UDP flows"},
		},
		{
			name:    "an agent that logs UDP gets no UDP note",
			st:      state(model.ScopeWeb, []string{"tcp", "UDP"}, steeredFlow),
			sockets: []model.AppSocket{udp("198.51.100.20:3478"), udp("198.51.100.20:443")},
			verdict: model.VerdictSteered, notes: []string{},
		},
		{
			name:    "one note per distinct UDP port, ascending; unconnected UDP adds none",
			st:      state(model.ScopeWeb, tcpOnly, steeredFlow),
			sockets: []model.AppSocket{udp("198.51.100.20:443"), udp("198.51.100.21:443"), udp("198.51.100.22:3478"), {Proto: "UDP", Local: "*:5353"}},
			verdict: model.VerdictSteered,
			notes:   []string{"UDP port 443: the agent logs no UDP flows", "UDP port 3478: the agent logs no UDP flows"},
		},
		{
			name:    "the UDP note applies whatever the scope",
			st:      state(model.ScopeAll, nil),
			sockets: []model.AppSocket{udp("198.51.100.20:443")},
			verdict: model.VerdictUnknown, notes: []string{"UDP port 443: the agent logs no UDP flows"},
		},
		{
			name:    "protocol is compared case-insensitively",
			st:      state(model.ScopeWeb, tcpOnly),
			sockets: []model.AppSocket{{Proto: "tcp", Remote: "198.51.100.7:5222"}, {Proto: "udp", Remote: "198.51.100.20:443"}},
			verdict: model.VerdictOutsideScope,
			notes:   []string{"port 5222 is outside the agent's web scope", "UDP port 443: the agent logs no UDP flows"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Verdict(c.st, app, c.sockets, true)
			if v.Verdict != c.verdict || !reflect.DeepEqual(v.Notes, c.notes) {
				t.Errorf("Verdict = %q notes %q, want %q notes %q", v.Verdict, v.Notes, c.verdict, c.notes)
			}
		})
	}
}

func TestVerdictCarriesTheAgentsOwnFacts(t *testing.T) {
	app := Target{Name: "Example Chat"}
	st := model.AgentState{Agent: "Example Agent", Adapter: "example", TrafficScope: model.ScopeWeb, LoggedProtocols: []string{model.ProtoTCP}}
	v := Verdict(st, app, nil, true)
	if v.Adapter != "example" || v.Scope != model.ScopeWeb || !reflect.DeepEqual(v.LoggedProtocols, []string{"tcp"}) {
		t.Errorf("verdict = %+v", v)
	}
	st.LoggedProtocols[0] = "changed"
	if len(v.LoggedProtocols) != 1 || v.LoggedProtocols[0] != "tcp" {
		t.Errorf("LoggedProtocols aliases the state's slice: %v", v.LoggedProtocols)
	}

	v = Verdict(model.AgentState{Agent: "com.example.other.tunnel", TrafficScope: model.ScopeUnknown, PolicyErr: NoAdapter}, app, nil, true)
	if v.Adapter != "" || v.Scope != model.ScopeUnknown || v.Verdict != model.VerdictUnknown {
		t.Errorf("no-adapter verdict = %+v", v)
	}
}

func TestNormaliseGivesLoggedProtocolsANonNilValue(t *testing.T) {
	st := model.AgentState{}
	normalise(&st)
	if st.LoggedProtocols == nil || len(st.LoggedProtocols) != 0 {
		t.Errorf("LoggedProtocols = %#v, want []string{}", st.LoggedProtocols)
	}
	b, err := json.Marshal(st)
	if err != nil || !strings.Contains(string(b), `"logged_protocols":[]`) {
		t.Errorf("json = %s err %v", b, err)
	}
}

// Every adapter says what its flow log covers: an empty LoggedProtocols would read as
// "logs no UDP" and turn a gap in the adapter into a confident note. It is a fact of
// the log format, so it holds even when nothing could be read.
func TestEveryAdapterSetsLoggedProtocols(t *testing.T) {
	for _, a := range Registry {
		st, _ := a.Read(source.Inputs{})
		if len(st.LoggedProtocols) == 0 {
			t.Errorf("adapter %s: no LoggedProtocols", a.ID())
		}
	}
}
