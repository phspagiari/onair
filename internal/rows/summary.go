package rows

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/phspagiari/onair/internal/agents"
	"github.com/phspagiari/onair/internal/model"
)

// TitleAppSummary is the title of the plain-language summary that opens the APP section.
const TitleAppSummary = "SUMMARY"

// The fixed sentences of the summary.
const (
	sumEndToEnd = "Content the app encrypts end to end before sending stays unreadable to it."
	sumCaveat   = "The TLS check runs from onair, not from the app; an app that pins certificates refuses a re-signed chain, and onair cannot tell which happened."
	sumNotCheck = "Not checked here: screen capture (see Live), Accessibility and other privacy permissions, files the app stores on disk."
	sumReadable = "the agent can read what the app sends inside TLS"
	sumWhat     = " — hosts, timing, sizes, and any content the app does not encrypt itself."
)

// AppSummaryRows is the plain-language summary of one application's exposure: one
// sentence per row, built by rules from the exposure and never guessed. ● marks
// something that can see or read the traffic, ○ something it does not pass through, ?
// what is unknown. In order:
//
//  1. per agent that steers the app (steered or partly steered, with steered flows):
//     whether the TLS check saw its hosts re-signed, then, once, the end-to-end line;
//  2. per agent that bypasses the app: by its rule or from its flow log;
//  3. per agent with an adapter that neither line names: its verdict in words;
//  4. per web-scoped agent, each TCP remote port outside that scope;
//  5. per agent whose log covers no UDP, the app's UDP sockets;
//  6. the agents without an adapter;
//  7. the TLS check's caveat, when any agent line was written;
//  8. what onair does not check, always.
//
// Unreadable sockets turn 4 and 5 into one unknown row; no agent at all is one row.
func AppSummaryRows(e model.AppExposure) []Row {
	if len(e.Agents) == 0 {
		r := Row{Marker: MarkerOff, Cells: []string{"No traffic agent detected."}}
		if e.AgentsErr != "" {
			r = Row{Marker: MarkerUnknown, Cells: []string{"Traffic agents could not be detected (" + firstLine(e.AgentsErr) + "): what can see this app's traffic is unknown."}}
		}
		return cleanRows([]Row{r, {Cells: []string{sumNotCheck}}})
	}

	var rs []Row
	add := func(marker, sentence string) { rs = append(rs, Row{Marker: marker, Cells: []string{sentence}}) }
	var adapted, unadapted []model.AppAgentVerdict
	for _, v := range e.Agents {
		if v.Adapter == "" {
			unadapted = append(unadapted, v)
		} else {
			adapted = append(adapted, v)
		}
	}

	named := map[string]bool{} // agents lines 1 and 2 already speak for
	resigned := false
	for _, v := range adapted {
		hosts := steeredHosts(v)
		if (v.Verdict != model.VerdictSteered && v.Verdict != model.VerdictPartly) || len(hosts) == 0 {
			continue
		}
		named[v.Agent] = true
		marker, sentence, re := steeredLine(v.Agent, hosts, e)
		resigned = resigned || re
		add(marker, sentence)
	}
	if resigned {
		add(MarkerOff, sumEndToEnd)
	}
	for _, v := range adapted {
		if v.Verdict != model.VerdictBypassed {
			continue
		}
		named[v.Agent] = true
		how := "from its flow log"
		if v.Rule != "" {
			how = "rule " + v.Rule
		}
		add(MarkerOff, v.Agent+" bypasses this app ("+how+").")
	}
	for _, v := range adapted {
		if named[v.Agent] {
			continue
		}
		if marker, sentence := otherLine(v); sentence != "" {
			add(marker, sentence)
		}
	}

	if e.SocketsErr != "" {
		if len(adapted) > 0 {
			add(MarkerUnknown, "This app's sockets could not be read ("+firstLine(e.SocketsErr)+"): which of its ports and UDP traffic pass through the agents is unknown.")
		}
	} else {
		for _, v := range adapted {
			if v.Scope != model.ScopeWeb {
				continue
			}
			for _, p := range tcpPortsOutsideWeb(e.Sockets) {
				add(MarkerOff, "TCP port "+strconv.Itoa(p)+" is outside "+v.Agent+"'s web scope: not steered by it.")
			}
		}
		if udp := udpSockets(e.Sockets); len(udp) > 0 {
			for _, v := range adapted {
				if !containsFold(v.LoggedProtocols, model.ProtoUDP) {
					add(MarkerUnknown, udpLine(udp, v.Agent))
				}
			}
		}
	}

	if len(unadapted) > 0 {
		names := make([]string, len(unadapted))
		for i, v := range unadapted {
			names[i] = v.Agent
		}
		other := ""
		if len(adapted) > 0 {
			other = "other "
		}
		if len(unadapted) == 1 {
			add(MarkerUnknown, "1 "+other+"traffic agent ("+names[0]+") has no adapter: what it sees of this app is unknown.")
		} else {
			add(MarkerUnknown, strconv.Itoa(len(unadapted))+" "+other+"traffic agents ("+strings.Join(names, ", ")+") have no adapter: what they see of this app is unknown.")
		}
	}
	if e.AgentsErr != "" {
		add(MarkerUnknown, "Agent detection was incomplete ("+firstLine(e.AgentsErr)+"): another agent may see this app's traffic.")
	}
	add(MarkerUnknown, sumCaveat)
	add("", sumNotCheck)
	return cleanRows(rs)
}

// steeredHosts are the distinct host names of the agent's steered flows for the app.
func steeredHosts(v model.AppAgentVerdict) []string {
	var hosts []string
	for _, f := range v.Flows {
		if f.Decision == model.FlowSteered && f.Host != "" && !containsFold(hosts, f.Host) {
			hosts = append(hosts, f.Host)
		}
	}
	return hosts
}

// steeredLine is line 1 for one agent: what the TLS check saw of its steered hosts.
// resigned is true when it saw at least one of them re-signed by a local CA.
func steeredLine(agent string, hosts []string, e model.AppExposure) (marker, sentence string, resigned bool) {
	lead := agent + " steers this app's HTTPS (" + countText(len(hosts), "host", "hosts") + ")"
	if e.TLSCheckedAt == nil {
		return MarkerUnknown, lead + ". Press t (or --tls) to see whether it re-signs them.", false
	}
	var cas []string
	re, public, undetermined := 0, 0, 0
	for _, r := range e.TLS {
		if !containsFold(hosts, r.Host) {
			continue
		}
		switch {
		case r.Err != "":
			undetermined++
		case r.LocalCA != "":
			re++
			if !slices.Contains(cas, r.LocalCA) {
				cas = append(cas, r.LocalCA)
			}
		case r.IssuerOrg != "" || r.IssuerCN != "":
			public++
		default: // no local match and nothing to call public
			undetermined++
		}
	}
	sort.Strings(cas)
	byCA := joinAnd(cas)
	switch {
	case re > 0 && public == 0 && undetermined == 0:
		verb := " re-signs it: "
		if len(cas) > 1 {
			verb = " re-sign it: "
		}
		return MarkerOn, lead + " and " + byCA + verb + sumReadable + sumWhat, true
	case re > 0:
		parts := []string{strconv.Itoa(re) + " " + isAre(re) + " re-signed by " + byCA}
		if public > 0 {
			parts = append(parts, strconv.Itoa(public)+" "+hasHave(public)+" a public chain")
		}
		if undetermined > 0 {
			parts = append(parts, strconv.Itoa(undetermined)+" could not be told")
		}
		seen := re + public + undetermined
		return MarkerOn, lead + "; of the " + strconv.Itoa(seen) + " the TLS check saw, " + joinAnd(parts) + ": " + sumReadable + " to a re-signed host" + sumWhat, true
	case public > 0 && undetermined == 0:
		return MarkerOff, lead + "; the TLS check saw public chains, so no re-signing was seen from onair's process.", false
	}
	return MarkerUnknown, lead + "; the TLS check could not tell whether it re-signs them.", false
}

// otherLine is line 3: an agent with an adapter that neither steers the app with a
// logged host nor bypasses it.
func otherLine(v model.AppAgentVerdict) (marker, sentence string) {
	switch v.Verdict {
	case model.VerdictSteered, model.VerdictPartly:
		s := v.Agent + " steers this app"
		if v.Verdict == model.VerdictPartly {
			s = v.Agent + " partly steers this app"
		}
		if v.Rule != "" {
			s += " (rule " + v.Rule + ")"
		}
		return MarkerOn, s + "; it logged no host for this app, so the TLS check has nothing to test."
	case model.VerdictOutsideScope:
		return "", "" // the port lines say it
	}
	if v.Err != "" {
		return MarkerUnknown, "What " + v.Agent + " does with this app is unknown (" + firstLine(v.Err) + ")."
	}
	return MarkerUnknown, v.Agent + " has no rule for this app and logged no flow of it: what it does with this app is unknown."
}

// tcpPortsOutsideWeb are the distinct remote ports, other than 80 and 443, of the TCP
// sockets, ascending.
func tcpPortsOutsideWeb(socks []model.AppSocket) []int {
	var out []int
	for _, s := range socks {
		if !strings.EqualFold(s.Proto, model.ProtoTCP) {
			continue
		}
		if p, ok := agents.RemotePort(s.Remote); ok && p != 80 && p != 443 && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func udpSockets(socks []model.AppSocket) []model.AppSocket {
	var out []model.AppSocket
	for _, s := range socks {
		if strings.EqualFold(s.Proto, model.ProtoUDP) {
			out = append(out, s)
		}
	}
	return out
}

// udpLine is line 5 for one agent: "<N> UDP socket(s) (port(s) <list>[; <k> not
// connected])".
func udpLine(udp []model.AppSocket, agent string) string {
	var ports []int
	unconnected := 0
	for _, s := range udp {
		p, ok := agents.RemotePort(s.Remote)
		switch {
		case !ok:
			unconnected++
		case !slices.Contains(ports, p):
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	var where []string
	if len(ports) > 0 {
		list := make([]string, len(ports))
		for i, p := range ports {
			list[i] = strconv.Itoa(p)
		}
		label := "port "
		if len(ports) > 1 {
			label = "ports "
		}
		where = append(where, label+strings.Join(list, ", "))
	}
	switch {
	case unconnected == len(udp):
		where = append(where, "not connected")
	case unconnected > 0:
		where = append(where, strconv.Itoa(unconnected)+" not connected")
	}
	if len(udp) == 1 {
		return "1 UDP socket (" + strings.Join(where, "; ") + "): " + agent + " logged no UDP flows, so whether that socket passes through it is unknown."
	}
	return strconv.Itoa(len(udp)) + " UDP sockets (" + strings.Join(where, "; ") + "): " + agent + " logged no UDP flows, so whether they pass through it is unknown."
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// joinAnd is "a", "a and b", "a, b and c".
func joinAnd(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func hasHave(n int) string {
	if n == 1 {
		return "has"
	}
	return "have"
}
