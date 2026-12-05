// Package agents finds the traffic agents on this Mac and says what each does with one
// application's traffic. A traffic agent is software that steers or inspects traffic:
// a secure web gateway client, a content filter, a VPN. Agents are detected generically,
// from the Network Extension configurations and the network-path system extensions
// onair already reads. Each one is matched to an adapter by bundle id; an adapter reads
// the agent's own policy and flow log, as files. No vendor is special: an agent without
// an adapter is reported as present with its policy not read, never ignored and never
// guessed. The verdict logic is here, not in the adapters, so every agent is judged by
// the same rules.
package agents

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/phspagiari/onair/internal/agents/netskope"
	"github.com/phspagiari/onair/internal/agents/source"
	"github.com/phspagiari/onair/internal/model"
)

// Adapter reads one agent's local state.
type Adapter interface {
	ID() string      // short, lowercase, stable: the package name under internal/agents
	Product() string // the display name
	// Matches reports whether a detected bundle id belongs to this agent.
	Matches(bundleID string) bool
	// Read reads the agent's local policy and recent flow decisions through in only, at
	// absolute paths declared as package constants, bounded in bytes. A non-nil error
	// means none of the policy could be read; a partial failure is in PolicyErr or
	// FlowsErr. Flows hold no address.
	Read(in source.Inputs) (model.AgentState, error)
}

// Registry is every adapter onair has, one entry per adapter.
var Registry = []Adapter{netskope.Adapter{}}

// NoAdapter is the PolicyErr of an agent onair detects but cannot read.
const NoAdapter = "no adapter for this agent"

// agentKinds are the configuration kinds whose providers are traffic agents.
var agentKinds = map[string]bool{
	model.NEKindContentFilter: true,
	model.NEKindAppTunnel:     true,
	model.NEKindVPN:           true,
}

// Detected is one agent found on the Mac, before its adapter reads anything.
type Detected struct {
	BundleIDs []string // sorted, unique
	Adapter   Adapter  // nil = no adapter
}

// Detect lists the traffic agents in n: the providers of every content filter, app
// tunnel and VPN configuration, and every network-path system extension that is enabled
// or active. Bundle ids an adapter matches become one agent per adapter, in registry
// order; every other bundle id is an agent of its own, sorted.
func Detect(n model.Network, reg []Adapter) []Detected {
	ids := map[string]bool{}
	for _, c := range n.Configurations {
		// A configuration that is switched off steers nothing.
		if !agentKinds[c.Kind] || (c.Enabled != nil && !*c.Enabled) {
			continue
		}
		for _, p := range c.Providers {
			if p != "" {
				ids[p] = true
			}
		}
	}
	for _, e := range n.Extensions {
		if e.BundleID != "" && (e.Enabled || e.Active) {
			ids[e.BundleID] = true
		}
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)

	byAdapter := make([][]string, len(reg))
	var unmatched []string
	for _, id := range sorted {
		matched := false
		for i, a := range reg {
			if a.Matches(id) {
				byAdapter[i] = append(byAdapter[i], id)
				matched = true
				break
			}
		}
		if !matched {
			unmatched = append(unmatched, id)
		}
	}
	var out []Detected
	for i, a := range reg {
		if len(byAdapter[i]) > 0 {
			out = append(out, Detected{BundleIDs: byAdapter[i], Adapter: a})
		}
	}
	for _, id := range unmatched {
		out = append(out, Detected{BundleIDs: []string{id}})
	}
	return out
}

// Collect detects the agents in n with Registry and reads each one that has an adapter.
func Collect(n model.Network, in source.Inputs) []model.AgentState {
	return CollectWith(n, in, Registry)
}

// CollectWith is Collect over a given registry. The result is never nil, and every
// state's slices are non-nil.
func CollectWith(n model.Network, in source.Inputs, reg []Adapter) []model.AgentState {
	in = in.WithDefaults()
	out := []model.AgentState{}
	for _, d := range Detect(n, reg) {
		var st model.AgentState
		if d.Adapter == nil {
			st = model.AgentState{Agent: d.BundleIDs[0], PolicyErr: NoAdapter}
		} else {
			var err error
			st, err = d.Adapter.Read(in)
			if err != nil {
				if st.PolicyErr == "" {
					st.PolicyErr = err.Error()
				}
				st.TrafficScope = model.ScopeUnknown
			}
			st.Agent, st.Adapter = d.Adapter.Product(), d.Adapter.ID()
		}
		st.BundleIDs = append([]string{}, d.BundleIDs...)
		normalise(&st)
		out = append(out, st)
	}
	return out
}

// normalise gives every slice a value and the scope one of the three known words.
func normalise(st *model.AgentState) {
	switch st.TrafficScope {
	case model.ScopeWeb, model.ScopeAll:
	default:
		st.TrafficScope = model.ScopeUnknown
	}
	if st.BundleIDs == nil {
		st.BundleIDs = []string{}
	}
	if st.LoggedProtocols == nil {
		st.LoggedProtocols = []string{}
	}
	if st.AppRules == nil {
		st.AppRules = []model.AgentAppRule{}
	}
	for i := range st.AppRules {
		if st.AppRules[i].Hosts == nil {
			st.AppRules[i].Hosts = []string{}
		}
	}
}

// Target is the application a verdict is about.
type Target struct {
	BundleID  string
	Name      string
	Processes []string // executable basenames of its processes
}

// procSet is the lowercased process names and the lowercased app name.
func (t Target) procSet() map[string]bool {
	s := map[string]bool{}
	for _, p := range t.Processes {
		if p != "" {
			s[strings.ToLower(p)] = true
		}
	}
	if t.Name != "" {
		s[strings.ToLower(t.Name)] = true
	}
	return s
}

// signedBy is true when id is the app's bundle id or one of its helpers' (id.<more>).
func (t Target) signedBy(id string) bool {
	if id == "" || t.BundleID == "" {
		return false
	}
	id, own := strings.ToLower(id), strings.ToLower(t.BundleID)
	return id == own || strings.HasPrefix(id, own+".")
}

// FlowsFor is the agent's flows that belong to t: those whose logged process is one of
// t's process names. A signing id decides only for a flow logged without a process: a
// logged process that is not t's is never overruled, since an adapter can tie a signing
// id to a flow only through its host, which several applications share.
func FlowsFor(st model.AgentState, t Target) []model.AgentFlow {
	procs := t.procSet()
	var out []model.AgentFlow
	for _, f := range st.Flows {
		p := strings.ToLower(strings.TrimSpace(f.Process))
		if procs[p] || (p == "" && t.signedBy(f.BundleID)) {
			out = append(out, f)
		}
	}
	return out
}

// matchRule is the first app rule for t's process, name or bundle id.
func matchRule(rules []model.AgentAppRule, t Target) (model.AgentAppRule, bool) {
	procs := t.procSet()
	for _, r := range rules {
		if procs[strings.ToLower(r.Process)] || procs[strings.ToLower(r.App)] ||
			(t.BundleID != "" && (strings.EqualFold(r.Process, t.BundleID) || strings.EqualFold(r.App, t.BundleID))) {
			return r, true
		}
	}
	return model.AgentAppRule{}, false
}

// webPort is a port a web-scoped agent steers.
func webPort(p int) bool { return p == 80 || p == 443 }

// Verdict says what the agent does with t's traffic, in this order:
//
//  1. an app rule for t's process or bundle with a known action: that action (a rule
//     whose action is not recognised is named, and the next steps decide);
//  2. else t's flows in the agent's log: all steered, all bypassed, or partly steered
//     (an exception host counts as bypassed);
//  3. else, with a web scope and a complete socket list holding at least one connected
//     socket of t, every one on a port other than 80 and 443: not steered (outside web
//     scope);
//  4. else unknown.
//
// Only TCP sockets count: with a web scope, each connected TCP socket on another port
// adds a note, and steps 2 and 3 read those ports alone. A UDP socket never makes a
// verdict steered or not steered; when the agent's log does not cover UDP, each distinct
// remote UDP port adds one note ("UDP port <p>: the agent logs no UDP flows"), whatever
// the scope. Steering is never read as decryption: only the TLS check shows that.
// sockets are the ones of t's sockets that could be read; complete is false when some or
// all could not, and then sockets only add notes.
func Verdict(st model.AgentState, t Target, sockets []model.AppSocket, complete bool) model.AppAgentVerdict {
	v := model.AppAgentVerdict{
		Agent: st.Agent, Verdict: model.VerdictUnknown, Flows: []model.AppFlowSummary{}, Notes: []string{},
		Adapter: st.Adapter, Scope: st.TrafficScope, LoggedProtocols: append([]string{}, st.LoggedProtocols...),
	}
	v.Err = joinErrs(st.PolicyErr, st.FlowsErr)
	if st.Adapter == "" {
		return v
	}
	flows := FlowsFor(st, t)
	v.Flows = Summarise(flows)

	var remotePorts []int // remote ports of connected TCP sockets
	var udpPorts []int    // remote ports of connected UDP sockets
	for _, s := range sockets {
		p, ok := RemotePort(s.Remote)
		if !ok {
			continue
		}
		switch {
		case strings.EqualFold(s.Proto, model.ProtoTCP):
			remotePorts = append(remotePorts, p)
		case strings.EqualFold(s.Proto, model.ProtoUDP):
			udpPorts = append(udpPorts, p)
		}
	}
	var off []int // live remote ports outside a web-only scope
	if st.TrafficScope == model.ScopeWeb {
		seen := map[int]bool{}
		for _, p := range remotePorts {
			if !webPort(p) && !seen[p] {
				seen[p] = true
				off = append(off, p)
			}
		}
		sort.Ints(off)
		for _, p := range off {
			v.Notes = append(v.Notes, "port "+strconv.Itoa(p)+" is outside the agent's web scope")
		}
	}
	if !slices.ContainsFunc(st.LoggedProtocols, func(p string) bool { return strings.EqualFold(p, model.ProtoUDP) }) {
		seen := map[int]bool{}
		var ports []int
		for _, p := range udpPorts {
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
		sort.Ints(ports)
		for _, p := range ports {
			v.Notes = append(v.Notes, "UDP port "+strconv.Itoa(p)+": the agent logs no UDP flows")
		}
	}

	if r, ok := matchRule(st.AppRules, t); ok {
		v.Rule = ruleText(r)
		switch r.Action {
		case model.RuleBypass:
			v.Verdict = model.VerdictBypassed
			return v
		case model.RuleSteer:
			v.Verdict = model.VerdictSteered
			return v
		}
	}
	if len(flows) > 0 {
		steered, bypassed := 0, 0
		for _, f := range flows {
			if f.Decision == model.FlowSteered {
				steered++
			} else {
				bypassed++
			}
		}
		switch {
		case bypassed == 0 && len(off) > 0:
			// The flows the agent logged were steered, but the app also talks on a port the
			// agent's web-only scope never sees.
			v.Verdict = model.VerdictPartly
		case bypassed == 0:
			v.Verdict = model.VerdictSteered
		case steered == 0:
			v.Verdict = model.VerdictBypassed
		default:
			v.Verdict = model.VerdictPartly
		}
		return v
	}
	if complete && st.TrafficScope == model.ScopeWeb && len(remotePorts) > 0 {
		for _, p := range remotePorts {
			if webPort(p) {
				return v
			}
		}
		v.Verdict = model.VerdictOutsideScope
	}
	return v
}

// ruleText names a rule: "<action> <app or process>", then "for <hosts>" when it lists any.
func ruleText(r model.AgentAppRule) string {
	who := r.App
	if who == "" {
		who = r.Process
	}
	s := r.Action + " " + who
	if len(r.Hosts) > 0 {
		s += " for " + strings.Join(r.Hosts, ", ")
	}
	return s
}

// Summarise aggregates flows per (host, port, decision): most flows first, then host,
// port and decision. First and Last ignore flows without a timestamp.
func Summarise(flows []model.AgentFlow) []model.AppFlowSummary {
	type key struct {
		host     string
		port     int
		decision string
	}
	idx := map[key]int{}
	out := []model.AppFlowSummary{}
	for _, f := range flows {
		k := key{f.Host, f.Port, f.Decision}
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, model.AppFlowSummary{Host: f.Host, Port: f.Port, Decision: f.Decision})
		}
		s := &out[i]
		s.Count++
		if f.At.IsZero() {
			continue
		}
		at := f.At
		if s.First == nil || at.Before(*s.First) {
			s.First = &at
		}
		if s.Last == nil || at.After(*s.Last) {
			s.Last = &at
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Decision < b.Decision
	})
	return out
}

// Hosts is every named host the agents logged for t, most flows first, then by name.
func Hosts(states []model.AgentState, t Target) []string {
	count := map[string]int{}
	for _, st := range states {
		for _, f := range FlowsFor(st, t) {
			if f.Host != "" {
				count[f.Host]++
			}
		}
	}
	out := make([]string, 0, len(count))
	for h := range count {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if count[out[i]] != count[out[j]] {
			return count[out[i]] > count[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

// RemotePort is the port of a "host:port" remote address; ok is false without one.
func RemotePort(remote string) (int, bool) {
	i := strings.LastIndex(remote, ":")
	if remote == "" || i < 0 {
		return 0, false
	}
	n := 0
	digits := remote[i+1:]
	if digits == "" || len(digits) > 5 {
		return 0, false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	if n <= 0 || n > 65535 {
		return 0, false
	}
	return n, true
}

func joinErrs(errs ...string) string {
	var parts []string
	for _, e := range errs {
		if e != "" {
			parts = append(parts, e)
		}
	}
	return strings.Join(parts, "; ")
}
