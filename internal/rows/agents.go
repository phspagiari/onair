package rows

import (
	"strconv"
	"strings"
	"time"

	"github.com/phspagiari/onair/internal/format"
	"github.com/phspagiari/onair/internal/model"
)

const labelAgent = "Traffic agent"

// MarkerNote marks a row that qualifies the one above it.
const MarkerNote = "!"

// Section titles of the APP section.
const (
	TitleApp        = "APP"
	TitleAppSockets = "SOCKETS"
	TitleAppConfigs = "CONFIGURATIONS"
	TitleAppAgents  = "TRAFFIC AGENTS"
)

// Caps on the APP rows that can run long; what is left out is counted on one row.
const (
	maxSocketRows = 20
	maxFlowRows   = 15
)

// scopeWords says what part of the traffic an agent can steer at all.
func scopeWords(scope string) string {
	switch scope {
	case model.ScopeWeb:
		return "web only (80, 443)"
	case model.ScopeAll:
		return "all traffic"
	}
	return "scope unknown"
}

func countText(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// agentRows is one row per traffic agent: "Traffic agent  <product>  <scope> · <N app
// rules> · policy <name>", or, for an agent onair has no adapter for, "policy not read
// (no adapter)". No agent, no row. The flows are never shown here.
func agentRows(n model.Network) []Row {
	var rs []Row
	for _, a := range n.Agents {
		ids := labelled("bundle", strings.Join(a.BundleIDs, ", "))
		if a.Adapter == "" {
			rs = append(rs, Row{
				Marker: MarkerUnknown,
				Cells:  []string{labelAgent, a.Agent, "policy not read (no adapter)"},
				Detail: detail(ids, "onair has no adapter for this agent: it is present, its policy is not read"),
				Hint:   hintNetworkExt,
			})
			continue
		}
		policyErr := labelled("policy:", firstLine(a.PolicyErr))
		flowsErr := labelled("flow log:", firstLine(a.FlowsErr))
		if a.PolicyErr != "" && a.TrafficScope == model.ScopeUnknown && len(a.AppRules) == 0 && a.PolicyName == "" {
			rs = append(rs, Row{
				Marker: MarkerUnknown,
				Cells:  cellsOf(labelAgent, a.Agent, "policy unknown", "("+firstLine(a.PolicyErr)+")"),
				Detail: detail(ids, policyErr, flowsErr),
				Hint:   hintNetworkExt,
			})
			continue
		}
		third := joinNonEmpty(" · ", scopeWords(a.TrafficScope), countText(len(a.AppRules), "app rule", "app rules"), labelled("policy", a.PolicyName))
		rs = append(rs, Row{
			Marker: MarkerOn,
			Cells:  []string{labelAgent, a.Agent, third},
			Detail: detail(policyErr, flowsErr, joinNonEmpty(" · ", countText(a.ExceptionHosts, "exception host", "exception hosts"), ids)),
			Hint:   hintNetworkExt,
		})
	}
	return rs
}

func firstLine(s string) string {
	l := lines(s)
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

// App builds the APP section for one application: the summary, the application, its sockets, the
// configurations that name it, each traffic agent's verdict with the application's own
// flows, and the TLS check. Only this builder shows flows, and only the application's.
// Times are shown in loc (nil means UTC).
func App(e model.AppExposure, loc *time.Location) []Section {
	if loc == nil {
		loc = time.UTC
	}
	return cleanSections([]Section{
		{TitleAppSummary, AppSummaryRows(e)},
		{TitleApp, []Row{appRow(e)}},
		{TitleAppSockets, socketRows(e)},
		{TitleAppConfigs, coverageRows(e)},
		{TitleAppAgents, verdictRows(e, loc, true)},
		{TitleTLS, tlsRows(model.Network{TLS: e.TLS, TLSCheckedAt: e.TLSCheckedAt}, loc)},
	})
}

// AppSummary is App without the application's sockets, flows and TLS check: the
// application, the configurations that name it, and each agent's verdict with its notes.
// It is the preview of a selected application, before its detail is asked for.
func AppSummary(e model.AppExposure) []Section {
	return cleanSections([]Section{
		{TitleApp, []Row{appRow(e)}},
		{TitleAppConfigs, coverageRows(e)},
		{TitleAppAgents, verdictRows(e, nil, false)},
	})
}

func appRow(e model.AppExposure) Row {
	pids := make([]string, len(e.PIDs))
	for i, p := range e.PIDs {
		pids[i] = strconv.Itoa(p)
	}
	label := "pid "
	if len(pids) > 1 {
		label = "pids "
	}
	return Row{
		Marker: MarkerOn,
		Cells:  cellsOf("App", orDash(e.Name), joinNonEmpty("  ", e.BundleID, label+strings.Join(pids, ", "))),
		Detail: detail(labelled("query", e.Query), labelled("bundle id", e.BundleID)),
	}
}

func socketRows(e model.AppExposure) []Row {
	const label = "Socket"
	var rs []Row
	for i, s := range e.Sockets {
		if i == maxSocketRows {
			rs = append(rs, Row{Cells: []string{label, "+" + strconv.Itoa(len(e.Sockets)-maxSocketRows) + " more"}})
			break
		}
		addr := s.Local
		if s.Remote != "" {
			addr += " → " + s.Remote
		}
		rs = append(rs, Row{
			Cells:  cellsOf(label, s.Proto+" "+addr, joinNonEmpty("  ", s.State, "pid "+strconv.Itoa(s.PID))),
			Detail: detail(labelled("local", s.Local), labelled("remote", s.Remote), labelled("state", s.State)),
		})
	}
	return withStatus(rs, label, e.SocketsErr)
}

// coverageLabel is the row label of a configuration kind.
func coverageLabel(kind string) string {
	switch kind {
	case model.NEKindContentFilter:
		return labelContentFilter
	case model.NEKindAppTunnel:
		return labelAppTunnel
	case model.NEKindDNSProxy:
		return labelDNSProxy
	case model.NEKindVPN:
		return "VPN config"
	}
	return labelNetworkConfig
}

func coverageRows(e model.AppExposure) []Row {
	var rs []Row
	for _, c := range e.Configurations {
		marker := MarkerUnknown
		switch c.Relation {
		case model.CoverageListed:
			marker = MarkerOn
		case model.CoverageNotListed, model.CoverageExcluded:
			marker = MarkerOff
		case model.CoverageNoPerAppList:
			marker = ""
		}
		rs = append(rs, Row{
			Marker: marker,
			Cells:  []string{coverageLabel(c.Kind), orDash(c.Name), c.Relation},
			Detail: detail(labelled("identifier", c.Identifier)),
			Hint:   hintNetworkExt,
		})
	}
	return withStatus(rs, labelNetworkConfig, e.ConfigurationsErr)
}

func verdictMarker(v string) string {
	switch v {
	case model.VerdictSteered, model.VerdictPartly:
		return MarkerOn
	case model.VerdictBypassed, model.VerdictOutsideScope:
		return MarkerOff
	}
	return MarkerUnknown
}

// verdictRows is, per agent, the verdict row, then its notes, then, with flows, the
// application's flows aggregated per (host, port, decision).
func verdictRows(e model.AppExposure, loc *time.Location, flows bool) []Row {
	var rs []Row
	for _, v := range e.Agents {
		third := v.Verdict
		if v.Rule != "" {
			third += "  (rule " + v.Rule + ")"
		} else if v.Verdict == model.VerdictUnknown && v.Err != "" {
			third += "  (" + firstLine(v.Err) + ")"
		}
		rs = append(rs, Row{
			Marker: verdictMarker(v.Verdict),
			Cells:  []string{labelAgent, v.Agent, third},
			Detail: detail(labelled("rule", v.Rule), firstLine(v.Err), "steering is not decryption: only the TLS check shows a re-signed chain"),
		})
		for _, n := range v.Notes {
			rs = append(rs, Row{Marker: MarkerNote, Cells: []string{"Note", n}})
		}
		if !flows {
			continue
		}
		for i, f := range v.Flows {
			if i == maxFlowRows {
				rs = append(rs, Row{Cells: []string{"Flow", "+" + strconv.Itoa(len(v.Flows)-maxFlowRows) + " more"}})
				break
			}
			rs = append(rs, flowRow(f, loc))
		}
	}
	return withStatus(rs, labelAgent, e.AgentsErr)
}

func flowRow(f model.AppFlowSummary, loc *time.Location) Row {
	dest := f.Host
	if dest == "" {
		dest = "(no host name)"
	}
	if f.Port != 0 {
		dest += ":" + strconv.Itoa(f.Port)
	}
	var when string
	switch {
	case f.First == nil || f.Last == nil:
	case f.First.Equal(*f.Last):
		when = f.First.In(loc).Format("01-02 15:04:05")
	default:
		when = f.First.In(loc).Format("01-02 15:04:05") + " – " + f.Last.In(loc).Format("01-02 15:04:05")
	}
	return Row{
		Cells:  cellsOf("Flow", dest, joinNonEmpty("  ", f.Decision+" ×"+strconv.Itoa(f.Count), when)),
		Detail: detail(labelled("host", f.Host), labelled("decision", f.Decision), when),
	}
}

// AppVerdict is the short verdict of one application across every traffic agent, for a
// one-line summary: "no traffic agent", "unknown" when agents could not be detected, the
// verdict every agent agrees on, or "<agent> <verdict>" for each, joined by " · ";
// " (detection incomplete)" follows when a detection source could not be read.
func AppVerdict(e model.AppExposure) string {
	if len(e.Agents) == 0 {
		if e.AgentsErr != "" {
			return model.VerdictUnknown
		}
		return "no traffic agent"
	}
	same := true
	for _, v := range e.Agents[1:] {
		same = same && v.Verdict == e.Agents[0].Verdict
	}
	var s string
	if same {
		s = e.Agents[0].Verdict
	} else {
		parts := make([]string, len(e.Agents))
		for i, v := range e.Agents {
			parts[i] = v.Agent + " " + v.Verdict
		}
		s = strings.Join(parts, " · ")
	}
	if e.AgentsErr != "" {
		// Another agent may be there that could not be detected.
		s += " (detection incomplete)"
	}
	return format.Clean(s)
}
