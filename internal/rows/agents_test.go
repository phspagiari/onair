package rows

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/model"
)

func TestAppAgentsNoneOnlyWhenDetectionWorked(t *testing.T) {
	find := func(e model.AppExposure) Row {
		for _, s := range App(e, nil) {
			if s.Title == TitleAppAgents {
				return s.Rows[0]
			}
		}
		t.Fatal("no agents section")
		return Row{}
	}
	if r := find(model.AppExposure{}); r.Marker != MarkerOff || r.Cells[1] != "none" {
		t.Errorf("no agents, no error = %+v", r)
	}
	r := find(model.AppExposure{AgentsErr: "system extensions: exit 1"})
	if r.Marker != MarkerUnknown || !strings.Contains(strings.Join(r.Cells, " "), "unknown") {
		t.Errorf("no agents, detection error = %+v", r)
	}
}

// Agent rows are built from the policy only: no flow host ever reaches the Network rows.
func TestAgentRowsNeverShowFlows(t *testing.T) {
	n := model.Network{Agents: []model.AgentState{{
		Agent: "Example Agent", Adapter: "example", TrafficScope: model.ScopeWeb, AppRules: []model.AgentAppRule{},
		Flows: []model.AgentFlow{{Process: "exampleapp", Host: "chat.example.com", Port: 443, Decision: model.FlowSteered}},
	}}}
	for _, s := range Network(n, nil, model.Management{}) {
		for _, r := range s.Rows {
			if strings.Contains(strings.Join(append(r.Cells, r.Detail...), " "), "chat.example.com") {
				t.Errorf("flow host in a Network row: %+v", r)
			}
		}
	}
}

func TestAppVerdict(t *testing.T) {
	v := func(agent, verdict string) model.AppAgentVerdict {
		return model.AppAgentVerdict{Agent: agent, Verdict: verdict}
	}
	for _, c := range []struct {
		name string
		e    model.AppExposure
		want string
	}{
		{"no agent", model.AppExposure{}, "no traffic agent"},
		{"detection failed", model.AppExposure{AgentsErr: "system extensions: exit 1"}, model.VerdictUnknown},
		{"one", model.AppExposure{Agents: []model.AppAgentVerdict{v("Example Agent", model.VerdictSteered)}}, model.VerdictSteered},
		{"all agree", model.AppExposure{Agents: []model.AppAgentVerdict{v("A", model.VerdictBypassed), v("B", model.VerdictBypassed)}}, model.VerdictBypassed},
		{"differ", model.AppExposure{Agents: []model.AppAgentVerdict{v("A", model.VerdictSteered), v("B", model.VerdictUnknown)}},
			"A steered · B unknown"},
		{"partial detection", model.AppExposure{AgentsErr: "system extensions: exit 1", Agents: []model.AppAgentVerdict{v("A", model.VerdictSteered)}},
			"steered (detection incomplete)"},
		{"hostile name", model.AppExposure{Agents: []model.AppAgentVerdict{v("A\x1b[31m", model.VerdictSteered), v("B", model.VerdictUnknown)}},
			"A [31m steered · B unknown"},
	} {
		if got := AppVerdict(c.e); got != c.want {
			t.Errorf("%s: AppVerdict = %q, want %q", c.name, got, c.want)
		}
	}
}

// The summary is App's own rows, less the sockets, the flows and the TLS check.
func TestAppSummaryIsAppWithoutSocketsFlowsOrTLS(t *testing.T) {
	at := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	e := model.AppExposure{
		Name: "Example Chat", BundleID: "com.example.chat", PIDs: []int{100},
		Sockets:        []model.AppSocket{{Proto: "TCP", Local: "192.0.2.1:50000", Remote: "198.51.100.20:5222", PID: 100}},
		Configurations: []model.AppCoverage{{Name: "Example Proxy", Kind: model.NEKindAppTunnel, Relation: model.CoverageListed}},
		Agents: []model.AppAgentVerdict{{Agent: "Example Agent", Verdict: model.VerdictPartly, Notes: []string{"port 5222 is outside the agent's web scope"},
			Flows: []model.AppFlowSummary{{Host: "chat.example.com", Port: 443, Decision: model.FlowSteered, Count: 3, First: &at, Last: &at}}}},
	}
	full := App(e, nil)
	sum := AppSummary(e)
	var titles []string
	for _, s := range sum {
		titles = append(titles, s.Title)
	}
	if strings.Join(titles, ",") != TitleApp+","+TitleAppConfigs+","+TitleAppAgents {
		t.Fatalf("titles = %v", titles)
	}
	text := ""
	for _, s := range sum {
		for _, r := range s.Rows {
			text += strings.Join(append(r.Cells, r.Detail...), " ") + "\n"
		}
	}
	for _, banned := range []string{"chat.example.com", "198.51.100.20"} {
		if strings.Contains(text, banned) {
			t.Errorf("summary shows %q:\n%s", banned, text)
		}
	}
	if !strings.Contains(text, "partly steered") || !strings.Contains(text, "port 5222") || !strings.Contains(text, "listed") {
		t.Errorf("summary lacks the verdict, its note or the configuration:\n%s", text)
	}
	// Every summary row is one of App's rows.
	for _, s := range sum {
		for _, r := range s.Rows {
			found := false
			for _, fs := range full {
				for _, fr := range fs.Rows {
					found = found || reflect.DeepEqual(r, fr)
				}
			}
			if !found {
				t.Errorf("summary row %+v is not in App", r)
			}
		}
	}
}
