package network

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// MaxTLSHosts is the most hosts one TLS check may be given.
const MaxTLSHosts = 10

// ValidHost reports whether h is a DNS name or an IP address and nothing else: no
// scheme, port, path, brackets or spaces. The check always connects to port 443.
func ValidHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	name := strings.TrimSuffix(h, ".")
	if name == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// TLSHostList validates an explicit host list for the TLS check: between one and
// MaxTLSHosts hosts, each a ValidHost. Hosts are lowercased and duplicates dropped, in
// the order given.
func TLSHostList(hosts []string) ([]string, error) {
	if len(hosts) == 0 {
		return nil, errors.New("no host given")
	}
	if len(hosts) > MaxTLSHosts {
		return nil, fmt.Errorf("at most %d hosts, got %d", MaxTLSHosts, len(hosts))
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if !ValidHost(h) {
			return nil, fmt.Errorf("%q is not a host name or IP address (no scheme, port or path; the check always uses port 443)", h)
		}
		h = strings.ToLower(h)
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

// AppTLSHosts picks the hosts a TLS check for one application connects to: the first
// n valid hosts of hosts (most flows first), lowercased and unique. Hosts read from an
// agent's log are untrusted; an invalid one is skipped, never repaired.
func AppTLSHosts(hosts []string, n int) []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range hosts {
		if len(out) >= n {
			break
		}
		if !ValidHost(h) {
			continue
		}
		h = strings.ToLower(h)
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}
