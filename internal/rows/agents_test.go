package rows

import (
	"strings"
	"testing"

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
