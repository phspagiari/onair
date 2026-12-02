package model

// Kinds of NEConfig: one per payload of an NEConfiguration in the Network Extension
// configuration store.
const (
	NEKindContentFilter = "content_filter"
	NEKindAppTunnel     = "app_tunnel"
	NEKindVPN           = "vpn"
	NEKindDNSProxy      = "dns_proxy"
)

// NEConfig is one payload of one Network Extension configuration: what macOS has been
// told a content filter, app tunnel, DNS proxy or VPN provider may do. It holds only
// the allowlisted fields; the credentials stored beside them never leave the parser.
type NEConfig struct {
	Identifier         string   `json:"identifier"` // UUID string
	Name               string   `json:"name"`
	Kind               string   `json:"kind"`    // NEKindContentFilter | NEKindAppTunnel | NEKindVPN | NEKindDNSProxy
	Enabled            *bool    `json:"enabled"` // nil = not readable
	Application        string   `json:"application,omitempty"`
	ApplicationName    string   `json:"application_name,omitempty"`
	Providers          []string `json:"providers"`              // provider bundle ids (data/packet/tunnel), sorted unique
	Organization       string   `json:"organization,omitempty"` // filter provider Organization
	ProfileOrg         string   `json:"profile_organization,omitempty"`
	ProfileID          string   `json:"profile_identifier,omitempty"`
	FilterSockets      *bool    `json:"filter_sockets,omitempty"`
	FilterPackets      *bool    `json:"filter_packets,omitempty"`
	IncludeAllNetworks *bool    `json:"include_all_networks,omitempty"`
	PerApp             []string `json:"per_app"`        // signing ids; empty when no list
	PerAppListed       bool     `json:"per_app_listed"` // false = no per-app list in the configuration
	PerAppComplete     bool     `json:"per_app_complete"`
	ExceptionApps      []string `json:"exception_apps"`
	ExcludedDomains    []string `json:"excluded_domains"`
	Err                string   `json:"error,omitempty"`
}
