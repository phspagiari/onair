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
				Notes: []string{"port 5222 is outside the agent's web scope"},
				Flows: []model.AppFlowSummary{
					{Host: "chat.example.com", Port: 443, Decision: model.FlowSteered, Count: 12, First: &first, Last: &last},
					{Host: "", Port: 0, Decision: model.FlowBypassed, Count: 1, First: &first, Last: &first},
				},
			},
			{Agent: "com.example.vpn.ext", Verdict: model.VerdictUnknown, Flows: []model.AppFlowSummary{}, Notes: []string{}, Err: "no adapter for this agent"},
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
