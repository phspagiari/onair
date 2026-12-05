package model

import "time"

// Traffic scopes of an agent: what part of the traffic it can steer at all.
const (
	ScopeWeb     = "web" // ports 80 and 443 only
	ScopeAll     = "all"
	ScopeUnknown = "unknown"
)

// Actions of an agent's per-app rule.
const (
	RuleBypass  = "bypass"
	RuleSteer   = "steer"
	RuleUnknown = "unknown"
)

// Decisions an agent logged for one flow.
const (
	FlowSteered   = "steered"
	FlowBypassed  = "bypassed"
	FlowException = "exception"
)

// Verdicts: what an agent does with one application's traffic.
const (
	VerdictSteered       = "steered"
	VerdictBypassed      = "bypassed"
	VerdictPartly        = "partly steered"
	VerdictOutsideScope  = "not steered (outside web scope)"
	VerdictUnknown       = "unknown"
	CoverageListed       = "listed"
	CoverageNotListed    = "not listed"
	CoverageExcluded     = "excluded"
	CoverageNoPerAppList = "no per-app list"
	CoverageUnknown      = "unknown"
)

// Transport protocols, as an AgentState's LoggedProtocols names them.
const (
	ProtoTCP = "tcp"
	ProtoUDP = "udp"
)

// AgentState is what onair knows about one traffic agent: software that steers or
// inspects traffic (a secure web gateway client, a content filter, a VPN). Only an
// agent with an adapter has its policy read; any other is present with PolicyErr set.
type AgentState struct {
	Agent          string         `json:"agent"`             // product name, or the bundle id when there is no adapter
	Adapter        string         `json:"adapter,omitempty"` // the adapter id; empty = no adapter
	BundleIDs      []string       `json:"bundle_ids"`        // the detected bundle ids behind this agent, sorted
	PolicyName     string         `json:"policy_name,omitempty"`
	TrafficScope   string         `json:"traffic_scope"` // ScopeWeb | ScopeAll | ScopeUnknown
	AppRules       []AgentAppRule `json:"app_rules"`
	ExceptionHosts int            `json:"exception_hosts"` // a count only; the list stays with the agent
	// LoggedProtocols are the transport protocols the agent's flow log covers (ProtoTCP,
	// ProtoUDP), as its adapter knows them from the log format. A socket on a protocol
	// not listed cannot be confirmed steered or not from the log.
	LoggedProtocols []string `json:"logged_protocols"`
	// Flows are the agent's recent per-flow decisions. They reveal every application's
	// destinations, so they never reach the snapshot JSON or the default text: only the
	// APP section shows them, aggregated, for the one application asked about.
	Flows     []AgentFlow `json:"-"`
	PolicyErr string      `json:"policy_error,omitempty"`
	FlowsErr  string      `json:"flows_error,omitempty"`
}

// AgentAppRule is one per-app rule of an agent's policy.
type AgentAppRule struct {
	App     string   `json:"app"`
	Process string   `json:"process"`
	Hosts   []string `json:"hosts"`
	Action  string   `json:"action"` // RuleBypass | RuleSteer | RuleUnknown
}

// AgentFlow is one flow decision read from an agent's log. It holds no address: the
// adapter drops every IP while parsing.
type AgentFlow struct {
	Process  string    // as logged (an adapter may lowercase it)
	BundleID string    // the signing id, when the log ties one to this flow unambiguously
	Host     string    // empty when the log named only an address
	Port     int       // destination port; 0 = not logged
	Decision string    // FlowSteered | FlowBypassed | FlowException
	At       time.Time // zero = no readable timestamp
}

// AppExposure is what can see one running application's traffic: its own sockets,
// the Network Extension configurations that name it, and each traffic agent's verdict.
type AppExposure struct {
	Query          string        `json:"query"`
	BundleID       string        `json:"bundle_id,omitempty"`
	Name           string        `json:"name"`
	PIDs           []int         `json:"pids"`
	Sockets        []AppSocket   `json:"sockets"`
	SocketsErr     string        `json:"sockets_error,omitempty"`
	Configurations []AppCoverage `json:"configurations"`
	// ConfigurationsErr is set when the configuration store could not be read: the list
	// is then incomplete, not proof that nothing names the application.
	ConfigurationsErr string            `json:"configurations_error,omitempty"`
	Agents            []AppAgentVerdict `json:"agents"`
	// AgentsErr is set when a source agents are detected from could not be read: an
	// empty Agents is then unknown, not "none".
	AgentsErr    string      `json:"agents_error,omitempty"`
	Hosts        []string    `json:"hosts"` // hosts the agents logged for this app, most flows first
	TLS          []TLSResult `json:"tls"`
	TLSCheckedAt *time.Time  `json:"tls_checked_at,omitempty"`
}

// AppSocket is one of the application's open internet sockets, as lsof shows it.
type AppSocket struct {
	Proto  string `json:"proto"`  // "TCP" | "UDP"
	Local  string `json:"local"`  // "192.0.2.1:50000"
	Remote string `json:"remote"` // empty for an unconnected socket
	State  string `json:"state,omitempty"`
	PID    int    `json:"pid"`
}

// AppCoverage is how one Network Extension configuration relates to the application.
type AppCoverage struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Identifier string `json:"identifier"`
	Relation   string `json:"relation"` // CoverageListed | CoverageNotListed | CoverageExcluded | CoverageNoPerAppList | CoverageUnknown
}

// AppAgentVerdict is one agent's verdict on the application, with its evidence.
type AppAgentVerdict struct {
	Agent   string           `json:"agent"`
	Verdict string           `json:"verdict"`
	Rule    string           `json:"rule,omitempty"` // the matching app rule, if any
	Flows   []AppFlowSummary `json:"flows"`
	Notes   []string         `json:"notes"`
	Err     string           `json:"error,omitempty"`
	// The agent's own facts the summary reasons from. The JSON already carries them in
	// the snapshot's network.agents, so they are not repeated here.
	Adapter         string   `json:"-"` // empty = no adapter: the agent's policy and flows were not read
	Scope           string   `json:"-"` // the agent's TrafficScope
	LoggedProtocols []string `json:"-"` // the agent's LoggedProtocols
}

// AppFlowSummary aggregates the application's flows per (host, port, decision).
type AppFlowSummary struct {
	Host     string     `json:"host"`
	Port     int        `json:"port,omitempty"`
	Decision string     `json:"decision"`
	Count    int        `json:"count"`
	First    *time.Time `json:"first,omitempty"` // nil = no flow had a readable timestamp
	Last     *time.Time `json:"last,omitempty"`
}
