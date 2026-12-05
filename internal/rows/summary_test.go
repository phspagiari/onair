package rows

import (
	"strings"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/model"
)

// The fixed lines of the summary.
const (
	wantE2E      = "○|Content the app encrypts end to end before sending stays unreadable to it."
	wantCaveat   = "?|The TLS check runs from onair, not from the app; an app that pins certificates refuses a re-signed chain, and onair cannot tell which happened."
	wantNotCheck = "|Not checked here: screen capture (see Live), Accessibility and other privacy permissions, files the app stores on disk."
	wantPort     = "○|TCP port 5222 is outside Example Agent's web scope: not steered by it."
	wantUDP      = "?|2 UDP sockets (port 443): Example Agent logged no UDP flows, so whether they pass through it is unknown."
	wantOthers   = "?|2 other traffic agents (com.example.filter, com.example.vpn.ext) have no adapter: what they see of this app is unknown."
)

// chatExposure is a chat app steered by a web-scoped agent on its HTTPS hosts, with a
// chat port outside that scope, two UDP sockets the agent's log cannot speak for, two
// agents with no adapter, and a TLS check that saw both steered hosts re-signed.
func chatExposure() model.AppExposure {
	at := time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)
	return model.AppExposure{
		Query: "Example Chat", BundleID: "com.example.chat", Name: "Example Chat", PIDs: []int{100},
		Sockets: []model.AppSocket{
			{Proto: "TCP", Local: "192.0.2.10:50000", Remote: "198.51.100.20:5222", State: "ESTABLISHED", PID: 100},
			{Proto: "UDP", Local: "192.0.2.10:50001", Remote: "198.51.100.21:443", PID: 100},
			{Proto: "UDP", Local: "192.0.2.10:50002", Remote: "198.51.100.22:443", PID: 100},
		},
		Configurations: []model.AppCoverage{},
		Agents: []model.AppAgentVerdict{
			{
				Agent: "Example Agent", Verdict: model.VerdictPartly, Adapter: "example", Scope: model.ScopeWeb,
				LoggedProtocols: []string{model.ProtoTCP},
				Flows: []model.AppFlowSummary{
					{Host: "api.chat.example.com", Port: 443, Decision: model.FlowSteered, Count: 20},
					{Host: "media.chat.example.com", Port: 443, Decision: model.FlowSteered, Count: 5},
					{Host: "", Port: 443, Decision: model.FlowSteered, Count: 1},
				},
				Notes: []string{"port 5222 is outside the agent's web scope", "UDP port 443: the agent logs no UDP flows"},
			},
			{Agent: "com.example.filter", Verdict: model.VerdictUnknown, Scope: model.ScopeUnknown, Flows: []model.AppFlowSummary{}, Notes: []string{}, Err: "no adapter for this agent"},
			{Agent: "com.example.vpn.ext", Verdict: model.VerdictUnknown, Scope: model.ScopeUnknown, Flows: []model.AppFlowSummary{}, Notes: []string{}, Err: "no adapter for this agent"},
		},
		Hosts: []string{"api.chat.example.com", "media.chat.example.com"},
		TLS: []model.TLSResult{
			{Host: "api.chat.example.com", LocalCA: "ca.example.com", IssuerOrg: "Example Corp", IssuerCN: "ca.example.com"},
			{Host: "media.chat.example.com", LocalCA: "ca.example.com", IssuerOrg: "Example Corp", IssuerCN: "ca.example.com"},
		},
		TLSCheckedAt: &at,
	}
}

func publicTLS(host string) model.TLSResult {
	return model.TLSResult{Host: host, IssuerOrg: "Example Public CA", IssuerCN: "Example Public Issuing CA"}
}

func TestAppSummary(t *testing.T) {
	cases := []struct {
		name string
		edit func(e *model.AppExposure)
		want []string
	}{
		{
			name: "a steered and re-signed",
			edit: func(*model.AppExposure) {},
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts) and ca.example.com re-signs it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E, wantPort, wantUDP, wantOthers, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "b TLS check not run",
			edit: func(e *model.AppExposure) { e.TLS, e.TLSCheckedAt = []model.TLSResult{}, nil },
			want: []string{
				"?|Example Agent steers this app's HTTPS (2 hosts). Press t (or --tls) to see whether it re-signs them.",
				wantPort, wantUDP, wantOthers, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "c all public",
			edit: func(e *model.AppExposure) {
				e.TLS = []model.TLSResult{publicTLS("api.chat.example.com"), publicTLS("media.chat.example.com")}
			},
			want: []string{
				"○|Example Agent steers this app's HTTPS (2 hosts); the TLS check saw public chains, so no re-signing was seen from onair's process.",
				wantPort, wantUDP, wantOthers, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "d mixed re-signed and public",
			edit: func(e *model.AppExposure) { e.TLS[1] = publicTLS("media.chat.example.com") },
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts); of the 2 the TLS check saw, 1 is re-signed by ca.example.com and 1 has a public chain: the agent can read what the app sends inside TLS to a re-signed host — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E, wantPort, wantUDP, wantOthers, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "e bypassed by rule",
			edit: func(e *model.AppExposure) {
				e.Agents[0].Verdict, e.Agents[0].Rule = model.VerdictBypassed, "bypass Example Chat"
				e.Agents[0].Flows = []model.AppFlowSummary{}
			},
			want: []string{
				"○|Example Agent bypasses this app (rule bypass Example Chat).",
				wantPort, wantUDP, wantOthers, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "e2 bypassed from the flow log",
			edit: func(e *model.AppExposure) {
				e.Agents[0].Verdict = model.VerdictBypassed
				for i := range e.Agents[0].Flows {
					e.Agents[0].Flows[i].Decision = model.FlowBypassed
				}
			},
			want: []string{
				"○|Example Agent bypasses this app (from its flow log).",
				wantPort, wantUDP, wantOthers, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "f sockets unknown",
			edit: func(e *model.AppExposure) { e.Sockets, e.SocketsErr = []model.AppSocket{}, "lsof: exit status 1" },
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts) and ca.example.com re-signs it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E,
				"?|This app's sockets could not be read (lsof: exit status 1): which of its ports and UDP traffic pass through the agents is unknown.",
				wantOthers, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "g no agents",
			edit: func(e *model.AppExposure) { e.Agents = []model.AppAgentVerdict{} },
			want: []string{"○|No traffic agent detected.", wantNotCheck},
		},
		{
			name: "g2 agents could not be detected",
			edit: func(e *model.AppExposure) {
				e.Agents, e.AgentsErr = []model.AppAgentVerdict{}, "system extensions: exit status 1"
			},
			want: []string{
				"?|Traffic agents could not be detected (system extensions: exit status 1): what can see this app's traffic is unknown.",
				wantNotCheck,
			},
		},
		{
			name: "detection incomplete with agents",
			edit: func(e *model.AppExposure) {
				e.Agents = e.Agents[:1]
				e.AgentsErr = "system extensions: exit status 1"
			},
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts) and ca.example.com re-signs it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E, wantPort, wantUDP,
				"?|Agent detection was incomplete (system extensions: exit status 1): another agent may see this app's traffic.",
				wantCaveat, wantNotCheck,
			},
		},
		{
			name: "only agents without an adapter",
			edit: func(e *model.AppExposure) { e.Agents = e.Agents[1:2] },
			want: []string{
				"?|1 traffic agent (com.example.filter) has no adapter: what it sees of this app is unknown.",
				wantCaveat, wantNotCheck,
			},
		},
		{
			name: "TLS check failed on a steered host",
			edit: func(e *model.AppExposure) {
				e.TLS = []model.TLSResult{{Host: "media.chat.example.com", Err: "dial tcp: i/o timeout"}}
			},
			want: []string{
				"?|Example Agent steers this app's HTTPS (2 hosts); the TLS check could not tell whether it re-signs them.",
				wantPort, wantUDP, wantOthers, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "agent logs UDP, scope all",
			edit: func(e *model.AppExposure) {
				e.Agents[0].Scope, e.Agents[0].LoggedProtocols = model.ScopeAll, []string{model.ProtoTCP, model.ProtoUDP}
				e.Agents = e.Agents[:1]
			},
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts) and ca.example.com re-signs it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "unknown verdict with an adapter",
			edit: func(e *model.AppExposure) {
				e.Agents[0].Verdict, e.Agents[0].Flows = model.VerdictUnknown, []model.AppFlowSummary{}
				e.Agents = e.Agents[:1]
				e.Sockets = e.Sockets[1:2]
			},
			want: []string{
				"?|Example Agent has no rule for this app and logged no flow of it: what it does with this app is unknown.",
				"?|1 UDP socket (port 443): Example Agent logged no UDP flows, so whether that socket passes through it is unknown.",
				wantCaveat, wantNotCheck,
			},
		},
		{
			name: "unconnected UDP sockets are left out, as in the verdict notes",
			edit: func(e *model.AppExposure) {
				e.Sockets = append(e.Sockets, model.AppSocket{Proto: "UDP", Local: "*:5353", PID: 100})
				e.Agents = e.Agents[:1]
			},
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts) and ca.example.com re-signs it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E, wantPort,
				wantUDP,
				wantCaveat, wantNotCheck,
			},
		},
		{
			name: "a bypass rule for some hosts leaves the steered ones in line 1",
			edit: func(e *model.AppExposure) {
				e.Agents[0].Verdict, e.Agents[0].Rule = model.VerdictBypassed, "bypass Example Chat for push.chat.example.com"
				e.Agents = e.Agents[:1]
			},
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts) and ca.example.com re-signs it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E,
				"○|Example Agent bypasses this app (rule bypass Example Chat for push.chat.example.com).",
				wantPort, wantUDP, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "TLS check tested none of the steered hosts",
			edit: func(e *model.AppExposure) {
				e.TLS = []model.TLSResult{publicTLS("other.example.com")}
				e.Agents = e.Agents[:1]
			},
			want: []string{
				"?|Example Agent steers this app's HTTPS (2 hosts); the TLS check did not test any of them.",
				wantPort, wantUDP, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "steered on another port is not HTTPS",
			edit: func(e *model.AppExposure) {
				e.Agents[0].Flows = []model.AppFlowSummary{
					{Host: "api.chat.example.com", Port: 80, Decision: model.FlowSteered, Count: 3},
					{Host: "media.chat.example.com", Port: 0, Decision: model.FlowSteered, Count: 1},
				}
				e.Agents = e.Agents[:1]
			},
			want: []string{
				"●|Example Agent steers this app's traffic to 2 hosts on port 80 and a port not logged; the TLS check, made on port 443, says nothing about that traffic.",
				wantPort, wantUDP, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "partly steered counts the bypassed hosts",
			edit: func(e *model.AppExposure) {
				e.Agents[0].Flows[1].Decision = model.FlowBypassed
				e.TLS = e.TLS[:1]
				e.Agents = e.Agents[:1]
			},
			want: []string{
				"●|Example Agent steers this app's HTTPS (1 host; it bypasses 1 other) and ca.example.com re-signs it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E, wantPort, wantUDP, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "several local CAs",
			edit: func(e *model.AppExposure) {
				e.TLS[1].LocalCA = "ca2.example.com"
				e.Agents = e.Agents[:1]
			},
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts) and ca.example.com and ca2.example.com re-sign it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E, wantPort, wantUDP, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "re-signed and undetermined",
			edit: func(e *model.AppExposure) {
				e.TLS[1] = model.TLSResult{Host: "media.chat.example.com", Err: "dial tcp: i/o timeout"}
				e.Agents = e.Agents[:1]
			},
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts); of the 2 the TLS check saw, 1 is re-signed by ca.example.com and 1 could not be told: the agent can read what the app sends inside TLS to a re-signed host — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E, wantPort, wantUDP, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "two agents with adapters",
			edit: func(e *model.AppExposure) {
				second := model.AppAgentVerdict{
					Agent: "Example Gateway", Verdict: model.VerdictBypassed, Rule: "bypass Example Chat",
					Adapter: "gateway", Scope: model.ScopeAll, LoggedProtocols: []string{model.ProtoTCP, model.ProtoUDP},
				}
				e.Agents = []model.AppAgentVerdict{e.Agents[0], second}
			},
			want: []string{
				"●|Example Agent steers this app's HTTPS (2 hosts) and ca.example.com re-signs it: the agent can read what the app sends inside TLS — hosts, timing, sizes, and any content the app does not encrypt itself.",
				wantE2E,
				"○|Example Gateway bypasses this app (rule bypass Example Chat).",
				wantPort, wantUDP, wantCaveat, wantNotCheck,
			},
		},
		{
			name: "steered by rule without flows",
			edit: func(e *model.AppExposure) {
				e.Agents[0].Verdict, e.Agents[0].Rule = model.VerdictSteered, "steer Example Chat"
				e.Agents[0].Flows = []model.AppFlowSummary{}
				e.Agents = e.Agents[:1]
				e.Sockets = []model.AppSocket{}
			},
			want: []string{
				"●|Example Agent steers this app (rule steer Example Chat); its flow log shows no steered host name for this app.",
				wantCaveat, wantNotCheck,
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := chatExposure()
			c.edit(&e)
			eq(t, c.name, flat(AppSummaryRows(e)), c.want)
		})
	}
}

// h: a name chosen by someone else reaches the terminal cleaned.
func TestAppSummaryCleansNames(t *testing.T) {
	e := chatExposure()
	e.Agents[0].Agent = "Example\x1b[2J\x1b]52;c;AAAA\x07Agent"
	e.Agents[1].Agent = "com.example.\x9b31mfilter"
	e.TLS[0].LocalCA = "ca.\x1b[31mexample.com"
	for _, r := range AppSummaryRows(e) {
		for _, c := range r.Cells {
			if strings.ContainsAny(c, "\x1b\x07\u009b") {
				t.Errorf("uncleaned cell %q", c)
			}
		}
	}
}

// The summary opens the APP section.
func TestAppSummaryIsFirstInApp(t *testing.T) {
	secs := App(chatExposure(), time.UTC)
	if secs[0].Title != TitleAppSummary || secs[1].Title != TitleApp {
		t.Fatalf("sections: %q, %q", secs[0].Title, secs[1].Title)
	}
	eq(t, "SUMMARY", flat(secs[0].Rows), flat(AppSummaryRows(chatExposure())))
}

// Every summary row is one sentence in one cell, with a marker from the fixed set.
func TestAppSummaryRowShape(t *testing.T) {
	for _, r := range AppSummaryRows(chatExposure()) {
		if len(r.Cells) != 1 {
			t.Errorf("row %q has %d cells", r.Cells, len(r.Cells))
		}
		switch r.Marker {
		case MarkerOn, MarkerOff, MarkerUnknown, "":
		default:
			t.Errorf("marker %q", r.Marker)
		}
	}
}

// R3: a flow logged without a host name says so.
func TestFlowWithoutHostName(t *testing.T) {
	r := flowRow(model.AppFlowSummary{Port: 443, Decision: model.FlowSteered, Count: 1}, time.UTC)
	if r.Cells[1] != "(no host name):443" {
		t.Errorf("dest = %q", r.Cells[1])
	}
}
