package status

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/model"
)

// agentSnapshot is calmSnapshot with two traffic agents: one read by an adapter (with
// flows for two apps) and one with no adapter.
func agentSnapshot() model.Snapshot {
	s := calmSnapshot()
	s.Network.Agents = []model.AgentState{
		{
			Agent: "Example Agent", Adapter: "example", BundleIDs: []string{"com.example.agent.proxy"},
			PolicyName: "Example Policy", TrafficScope: model.ScopeWeb, ExceptionHosts: 3,
			AppRules: []model.AgentAppRule{{App: "Example Chat", Process: "exampleapp", Hosts: []string{"chat.example.com"}, Action: model.RuleBypass}},
			Flows: []model.AgentFlow{
				{Process: "exampleapp", Host: "chat.example.com", Port: 443, Decision: model.FlowSteered, At: now.Add(-time.Hour)},
				{Process: "otherapp", Host: "secret.example.net", Port: 443, Decision: model.FlowSteered, At: now.Add(-time.Hour)},
			},
		},
		{Agent: "com.example.vpn.ext", BundleIDs: []string{"com.example.vpn.ext"}, TrafficScope: model.ScopeUnknown, AppRules: []model.AgentAppRule{}, PolicyErr: "no adapter for this agent"},
	}
	return s
}

func appExposure() model.AppExposure {
	first, last := now.Add(-2*time.Hour), now.Add(-time.Hour)
	return model.AppExposure{
		Query: "exampleapp", BundleID: "com.example.chat", Name: "Example Chat", PIDs: []int{501, 502},
		Sockets: []model.AppSocket{
			{Proto: "TCP", Local: "192.0.2.10:50000", Remote: "198.51.100.20:5222", State: "ESTABLISHED", PID: 501},
			{Proto: "UDP", Local: "*:5353", PID: 502},
		},
		Configurations: []model.AppCoverage{
			{Name: "Example Tunnel", Kind: model.NEKindAppTunnel, Identifier: "00000000-0000-0000-0000-000000000001", Relation: model.CoverageNotListed},
			{Name: "Example Filter", Kind: model.NEKindContentFilter, Identifier: "00000000-0000-0000-0000-000000000002", Relation: model.CoverageNoPerAppList},
		},
		Agents: []model.AppAgentVerdict{
			{
				Agent: "Example Agent", Verdict: model.VerdictBypassed, Rule: "bypass Example Chat for chat.example.com",
				Adapter: "example", Scope: model.ScopeWeb, LoggedProtocols: []string{model.ProtoTCP},
				Notes: []string{"port 5222 is outside the agent's web scope"},
				Flows: []model.AppFlowSummary{
					{Host: "chat.example.com", Port: 443, Decision: model.FlowSteered, Count: 12, First: &first, Last: &last},
					{Host: "", Port: 0, Decision: model.FlowBypassed, Count: 1, First: &first, Last: &first},
				},
			},
			{Agent: "com.example.vpn.ext", Verdict: model.VerdictUnknown, Scope: model.ScopeUnknown, Flows: []model.AppFlowSummary{}, Notes: []string{}, Err: "no adapter for this agent"},
		},
		Hosts: []string{"chat.example.com"},
		TLS:   []model.TLSResult{},
	}
}

func TestAppTextGolden(t *testing.T) {
	const path = "testdata/status_app.golden.txt"
	var b bytes.Buffer
	if err := TextApp(&b, agentSnapshot(), appExposure(), now); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("text differs from %s\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}

// chatExposure is the README's "Reading the summary" example: a chat app whose HTTPS a
// web-scoped agent steers and a local CA re-signs, with a chat port outside that scope,
// UDP sockets the agent's log cannot speak for and two agents without an adapter.
func chatExposure() model.AppExposure {
	first, last := now.Add(-2*time.Hour), now.Add(-time.Hour)
	checked := now.Add(-time.Minute)
	noAdapter := func(id string) model.AppAgentVerdict {
		return model.AppAgentVerdict{Agent: id, Verdict: model.VerdictUnknown, Scope: model.ScopeUnknown, Flows: []model.AppFlowSummary{}, Notes: []string{}, Err: "no adapter for this agent"}
	}
	return model.AppExposure{
		Query: "Example Chat", BundleID: "com.example.chat", Name: "Example Chat", PIDs: []int{501},
		Sockets: []model.AppSocket{
			{Proto: "TCP", Local: "192.0.2.10:50000", Remote: "198.51.100.20:5222", State: "ESTABLISHED", PID: 501},
			{Proto: "UDP", Local: "192.0.2.10:50001", Remote: "198.51.100.21:443", PID: 501},
			{Proto: "UDP", Local: "192.0.2.10:50002", Remote: "198.51.100.22:443", PID: 501},
		},
		Configurations: []model.AppCoverage{},
		Agents: []model.AppAgentVerdict{
			{
				Agent: "Example Agent", Verdict: model.VerdictPartly,
				Adapter: "example", Scope: model.ScopeWeb, LoggedProtocols: []string{model.ProtoTCP},
				Notes: []string{"port 5222 is outside the agent's web scope", "UDP port 443: the agent logs no UDP flows"},
				Flows: []model.AppFlowSummary{
					{Host: "api.chat.example.com", Port: 443, Decision: model.FlowSteered, Count: 40, First: &first, Last: &last},
					{Host: "media.chat.example.com", Port: 443, Decision: model.FlowSteered, Count: 9, First: &first, Last: &last},
				},
			},
			noAdapter("com.example.filter"),
			noAdapter("com.example.vpn.ext"),
		},
		Hosts: []string{"api.chat.example.com", "media.chat.example.com"},
		TLS: []model.TLSResult{
			{Host: "api.chat.example.com", LocalCA: "ca.example.com", IssuerOrg: "Example Corp", IssuerCN: "ca.example.com"},
			{Host: "media.chat.example.com", LocalCA: "ca.example.com", IssuerOrg: "Example Corp", IssuerCN: "ca.example.com"},
		},
		TLSCheckedAt: &checked,
	}
}

func TestAppSummaryTextGolden(t *testing.T) {
	const path = "testdata/status_app_summary.golden.txt"
	var b bytes.Buffer
	if err := TextApp(&b, agentSnapshot(), chatExposure(), now); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("text differs from %s\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}

// The summary opens the APP section, before the App row, and its sentences do not widen
// the label column of the rows after it.
func TestAppTextSummaryFirst(t *testing.T) {
	var b bytes.Buffer
	if err := TextApp(&b, agentSnapshot(), chatExposure(), now); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	app := out[strings.Index(out, "\nAPP\n")+len("\nAPP\n"):]
	lines := strings.Split(app, "\n")
	if !strings.HasPrefix(lines[0], "  ● Example Agent steers this app's HTTPS (2 hosts) and ca.example.com re-signs it") {
		t.Errorf("first APP line = %q", lines[0])
	}
	if !strings.Contains(app, "\n  ● App             Example Chat  com.example.chat  pid 501\n") {
		t.Errorf("App row not aligned on the labels:\n%s", app)
	}
}

// R5: one NETWORK row per agent; R6: the flows never reach the default text or JSON.
func TestAgentRowsWithoutFlows(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, agentSnapshot(), now); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"● Traffic agent    Example Agent        web only (80, 443) · 1 app rule · policy Example Policy",
		"? Traffic agent    com.example.vpn.ext  policy not read (no adapter)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"chat.example.com", "secret.example.net", "APP"} {
		if strings.Contains(out, leak) {
			t.Errorf("default text holds %q:\n%s", leak, out)
		}
	}
	var j bytes.Buffer
	if err := JSON(&j, agentSnapshot()); err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"secret.example.net", `"flows"`} {
		if strings.Contains(j.String(), leak) {
			t.Errorf("default JSON holds %q", leak)
		}
	}
}

func TestJSONAppAddsTheAppKeyOnly(t *testing.T) {
	var j bytes.Buffer
	if err := JSONApp(&j, agentSnapshot(), appExposure()); err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(j.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"taken_at", "network", "management", "app"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("JSON lacks %q", key)
		}
	}
	var app model.AppExposure
	if err := json.Unmarshal(raw["app"], &app); err != nil {
		t.Fatal(err)
	}
	if app.Name != "Example Chat" || len(app.Agents) != 2 || app.Agents[0].Flows[0].Count != 12 {
		t.Errorf("app = %+v", app)
	}
	if strings.Contains(j.String(), "secret.example.net") {
		t.Error("another app's host in the JSON")
	}
}

// The summary's inputs stay out of the app JSON: only the snapshot's agents carry the
// agent's logged protocols.
func TestJSONAppAgentKeys(t *testing.T) {
	var j bytes.Buffer
	if err := JSONApp(&j, agentSnapshot(), chatExposure()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Network struct {
			Agents []map[string]json.RawMessage `json:"agents"`
		} `json:"network"`
		App struct {
			Agents []map[string]json.RawMessage `json:"agents"`
		} `json:"app"`
	}
	if err := json.Unmarshal(j.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, a := range doc.App.Agents {
		for _, k := range []string{"adapter", "scope", "logged_protocols", "Adapter", "Scope", "LoggedProtocols"} {
			if _, ok := a[k]; ok {
				t.Errorf("app.agents[] has %q", k)
			}
		}
	}
	for _, a := range doc.Network.Agents {
		if _, ok := a["logged_protocols"]; !ok {
			t.Errorf("network.agents[] lacks logged_protocols: %v", a)
		}
	}
}
