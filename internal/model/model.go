// Package model holds the shared data types. It carries no logic beyond Kind.Label.
package model

import "time"

type Kind string // "cam", "mic", "scr", "aud", or any other token seen

const (
	KindCamera Kind = "cam"
	KindMic    Kind = "mic"
	KindScreen Kind = "scr"
	KindAudio  Kind = "aud"
)

// KnownKinds are the sensor kinds that always get a row in the UI.
var KnownKinds = []Kind{KindCamera, KindMic, KindScreen, KindAudio}

// Label is the human name of a kind; an unknown kind is returned raw.
func (k Kind) Label() string {
	switch k {
	case KindCamera:
		return "Camera"
	case KindMic:
		return "Microphone"
	case KindScreen:
		return "Screen"
	case KindAudio:
		return "System audio"
	}
	return string(k)
}

type Hold struct {
	Kind       Kind      `json:"kind"`
	BundleID   string    `json:"bundle_id"`
	Name       string    `json:"name"`
	Since      time.Time `json:"since"`
	SinceKnown bool      `json:"since_known"`
	PIDs       []int     `json:"pids"`
	Via        *Via      `json:"via,omitempty"`
	// HolderPID is the one process that can be the holder, set only when several
	// processes share the bundle id and elimination leaves exactly one.
	HolderPID int `json:"holder_pid,omitempty"`
}

// Via is the browser site a sensor hold is attributed to.
type Via struct {
	Origin     string    `json:"origin"`  // "https://meet.example.com"
	Profile    string    `json:"profile"` // browser profile display name
	PID        int       `json:"pid,omitempty"`
	LastUsed   time.Time `json:"last_used"`
	Confidence string    `json:"confidence"` // ConfLikely | ConfLastUsed
}

const (
	ConfLikely   = "likely"
	ConfLastUsed = "last_used"
)

type Interval struct {
	Kind       Kind      `json:"kind"`
	BundleID   string    `json:"bundle_id"`
	Name       string    `json:"name"`
	Start      time.Time `json:"start"`
	StartKnown bool      `json:"start_known"`
	End        time.Time `json:"end"`
}

type SensorState struct {
	Known          bool       `json:"known"`
	Active         []Hold     `json:"active"`
	History        []Interval `json:"history"`
	AsOf           time.Time  `json:"as_of"`
	FormatFailures int        `json:"format_failures"`
	Err            string     `json:"error,omitempty"`
	// PIDsErr is set when the process list could not be read: every hold's PIDs are
	// then empty because they are unknown, not because no process was found.
	PIDsErr string `json:"pids_error,omitempty"`
}

type Tri string // "on", "off", "unknown"

const (
	On      Tri = "on"
	Off     Tri = "off"
	Unknown Tri = "unknown"
)

type Service struct {
	ID       string `json:"id"` // remote_login, screen_sharing, file_sharing, remote_apple_events, airplay_receiver, bluetooth
	Label    string `json:"label"`
	State    Tri    `json:"state"`
	Inferred bool   `json:"inferred"`
	Detail   string `json:"detail,omitempty"` // e.g. "discoverable"
	Hint     string `json:"hint"`             // where to turn it off
	Err      string `json:"error,omitempty"`
}

type Listener struct {
	Port    int    `json:"port"`
	Bind    string `json:"bind"`  // "*", "127.0.0.1", "[::1]", or an address
	Scope   string `json:"scope"` // "all", "loopback", "address"
	Command string `json:"command"`
	PID     int    `json:"pid"`
	User    string `json:"user"`
}

type Snapshot struct {
	TakenAt           time.Time   `json:"taken_at"`
	Host              string      `json:"host"`
	Sensors           SensorState `json:"sensors"`
	Services          []Service   `json:"services"`
	Listeners         []Listener  `json:"listeners"`
	ListenersComplete bool        `json:"listeners_complete"` // true only when running as root
	ListenersErr      string      `json:"listeners_error,omitempty"`
	Network           Network     `json:"network"`
	Management        Management  `json:"management"`
}

type SystemExtension struct {
	Category string `json:"category"` // text after "com.apple.system_extension.": "network_extension", "endpoint_security", "cmio", …
	TeamID   string `json:"team_id"`
	BundleID string `json:"bundle_id"`
	Version  string `json:"version"`
	Name     string `json:"name"`
	State    string `json:"state"` // text inside the square brackets
	Enabled  bool   `json:"enabled"`
	Active   bool   `json:"active"`
}

type Enrollment struct {
	Known        bool   `json:"known"`
	Enrolled     bool   `json:"enrolled"`
	UserApproved bool   `json:"user_approved"`
	DEP          bool   `json:"dep"`
	Server       string `json:"server,omitempty"` // host only, no scheme or path
	Err          string `json:"error,omitempty"`
}

type Profile struct {
	Name              string   `json:"name"`
	Organization      string   `json:"organization,omitempty"`
	Identifier        string   `json:"identifier"`
	InstallDate       string   `json:"install_date,omitempty"` // "2026-02-03 04:05:06 +0000" taken from inside the parentheses
	RemovalDisallowed bool     `json:"removal_disallowed"`
	PayloadTypes      []string `json:"payload_types"` // sorted, unique
}

type Management struct {
	Enrollment        Enrollment        `json:"enrollment"`
	Profiles          []Profile         `json:"profiles"`
	ProfilesErr       string            `json:"profiles_error,omitempty"`
	ManagedDomains    []string          `json:"managed_domains"`
	ManagedDomainsErr string            `json:"managed_domains_error,omitempty"`
	Extensions        []SystemExtension `json:"extensions"` // every category except network_extension
	ExtensionsErr     string            `json:"extensions_error,omitempty"`

	BrowserExtensions  []BrowserExtension  `json:"browser_extensions"`
	BrowserProfileErrs []BrowserProfileErr `json:"browser_profile_errors"`
	Browsers           []BrowserManagement `json:"browsers"`
}

type Proxy struct {
	Known   bool     `json:"known"`
	Enabled bool     `json:"enabled"`
	Details []string `json:"details"` // e.g. "HTTPS proxy.example.com:8080", "PAC http://example.com/proxy.pac", "auto-discovery"
	Err     string   `json:"error,omitempty"`
}

type VPN struct {
	Name  string `json:"name"`
	Type  string `json:"type"`  // e.g. "com.example.vpn" or "IPSec"
	State string `json:"state"` // as printed: "Connected", "Disconnected", "Connecting", …
}

type Resolver struct {
	Nameservers []string `json:"nameservers"`
	Domain      string   `json:"domain,omitempty"`
	Interface   string   `json:"interface,omitempty"`
}

type Route struct {
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
}

type CACert struct {
	Subject      string    `json:"subject"` // common name, or the full subject when there is none
	Organization string    `json:"organization,omitempty"`
	NotAfter     time.Time `json:"not_after"`
	SelfSigned   bool      `json:"self_signed"`
}

type TLSResult struct {
	Host      string `json:"host"`
	LocalCA   string `json:"local_ca,omitempty"` // Subject of the matching System-keychain CA; empty = not matched
	IssuerOrg string `json:"issuer_org,omitempty"`
	IssuerCN  string `json:"issuer_cn,omitempty"`
	Err       string `json:"error,omitempty"`
}

type Network struct {
	Proxy              Proxy             `json:"proxy"`
	VPNs               []VPN             `json:"vpns"`
	VPNsErr            string            `json:"vpns_error,omitempty"`
	Extensions         []SystemExtension `json:"extensions"` // category network_extension only
	ExtensionsErr      string            `json:"extensions_error,omitempty"`
	ManagedPayloads    []string          `json:"managed_payloads"`
	ManagedPayloadsErr string            `json:"managed_payloads_error,omitempty"`
	CAs                []CACert          `json:"cas"`
	CAsErr             string            `json:"cas_error,omitempty"`
	DNS                []Resolver        `json:"dns"`
	DNSErr             string            `json:"dns_error,omitempty"`
	Routes             []Route           `json:"routes"`
	RoutesErr          string            `json:"routes_error,omitempty"`
	Tunnels            []string          `json:"tunnels"`
	TunnelsErr         string            `json:"tunnels_error,omitempty"`
	Firewall           Tri               `json:"firewall"`
	FirewallDetail     string            `json:"firewall_detail,omitempty"` // "block all" when State = 2
	FirewallErr        string            `json:"firewall_error,omitempty"`
	TLS                []TLSResult       `json:"tls"`
	TLSCheckedAt       *time.Time        `json:"tls_checked_at,omitempty"`
	Configurations     []NEConfig        `json:"configurations"` // the Network Extension configuration store
	ConfigurationsErr  string            `json:"configurations_error,omitempty"`
	Agents             []AgentState      `json:"agents"` // traffic agents; their flows never reach the JSON
}
