package netskope

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/phspagiari/onair/internal/model"
)

// ParseSteering reads nssteering.json. Only "web" is a verified traffic mode; any
// other value, or none, is unknown rather than guessed.
func ParseSteering(data []byte) (scope, policyName string, err error) {
	var v struct {
		TrafficMode any `json:"traffic_mode"`
		Name        any `json:"steering_config_name"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return model.ScopeUnknown, "", err
	}
	scope = model.ScopeUnknown
	if m, ok := v.TrafficMode.(string); ok && m == "web" {
		scope = model.ScopeWeb
	}
	if n, ok := v.Name.(string); ok {
		policyName = strings.TrimSpace(n)
	}
	return scope, policyName, nil
}

// ParseBypass reads the per-app rules of nsbypass.json. One malformed entry is skipped,
// not fatal; a missing list is an empty one.
func ParseBypass(data []byte) ([]model.AgentAppRule, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, err
	}
	rules := []model.AgentAppRule{}
	raw, ok := top["certPinnedAppList"]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return rules, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, errors.New("certPinnedAppList is not a list")
	}
	for _, e := range entries {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(e, &obj); err != nil || obj == nil {
			continue
		}
		r := model.AgentAppRule{
			App:     jsonString(obj["appName"]),
			Process: jsonString(obj["processName"]),
			Hosts:   jsonStrings(obj["app_domains"]),
			Action:  model.RuleUnknown,
		}
		switch jsonString(obj["mode"]) {
		case "bypass":
			r.Action = model.RuleBypass
		case "tunnel":
			r.Action = model.RuleSteer
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// ParseException reads nsexception.json: the host patterns, and how many addresses it
// lists (a count only; the addresses are not kept).
func ParseException(data []byte) (names []string, ips int, err error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return []string{}, 0, err
	}
	names = jsonStrings(top["names"])
	var addrs []json.RawMessage
	if json.Unmarshal(top["ips"], &addrs) == nil {
		ips = len(addrs)
	}
	return names, ips, nil
}

// IsException reports whether host matches one of the exception patterns: exactly,
// ignoring case, or by "*.suffix" / ".suffix", which match any subdomain of suffix but
// not suffix itself.
func IsException(names []string, host string) bool {
	host = normHost(host)
	if host == "" {
		return false
	}
	for _, n := range names {
		n = normHost(n)
		switch {
		case n == "":
		case strings.HasPrefix(n, "*."):
			if matchSuffix(host, n[2:]) {
				return true
			}
		case strings.HasPrefix(n, "."):
			if matchSuffix(host, n[1:]) {
				return true
			}
		case n == host:
			return true
		}
	}
	return false
}

func matchSuffix(host, suffix string) bool {
	return suffix != "" && len(host) > len(suffix)+1 && strings.HasSuffix(host, "."+suffix)
}

func normHost(s string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), ".")
}

func jsonString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

// jsonStrings is the string elements of a JSON array; never nil.
func jsonStrings(raw json.RawMessage) []string {
	out := []string{}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return out
	}
	for _, it := range items {
		var s string
		if json.Unmarshal(it, &s) == nil {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// Line templates. Process names may hold spaces and parentheses, so each is a lazy
// match anchored on the literal text that follows it.
var (
	reTimestamp = regexp.MustCompile(`^\s*(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)`)
	reSteered   = regexp.MustCompile(`Tunneling flow from addr: \S+?, process: (.+?) to host: (.*?), addr: (\S+) to nsProxy`)
	reBypassApp = regexp.MustCompile(`BypassAppMgr Bypassing connection from process: (.+?), host: (.*?), srcport \d+`)
	reException = regexp.MustCompile(`bypassing flow to exception host: (.*?), process: (.+?), Dest IP: \S+?, Dest Port: (\d+)`)
	rePrivate   = regexp.MustCompile(`Bypassing flow from process: (.+?) to private ip: \S+?, Port: (\d+), host: (\S*)`)
	reOpenFlow  = regexp.MustCompile(`Open flow (?:TCP|UDP) (\S+?)\[.*?\] remote: \S+ interface \S+?, hostname ([^,\s]*)`)
)

const tsLayout = "2006/01/02 15:04:05" // a fractional second is accepted when parsing

// ParseLog reads debug-log text, newest last. It returns the flow decisions found, the
// number of non-empty lines, and how many of them matched a template (an "Open flow"
// line matches but is no decision). No address survives: a host that is an IP literal
// becomes "", and no port or address from a source field is kept.
func ParseLog(data []byte, loc *time.Location) (flows []model.AgentFlow, lines int, matched int) {
	if loc == nil {
		loc = time.Local
	}
	flows = []model.AgentFlow{}
	hostSigs := map[string]map[string]bool{}
	var hosts []string // host key per flow, for the signing-id pass

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines++
		var f model.AgentFlow
		switch {
		case reSteered.MatchString(line):
			m := reSteered.FindStringSubmatch(line)
			f = model.AgentFlow{Process: m[1], Host: m[2], Port: portOf(m[3]), Decision: model.FlowSteered}
		case reBypassApp.MatchString(line):
			m := reBypassApp.FindStringSubmatch(line)
			f = model.AgentFlow{Process: m[1], Host: m[2], Decision: model.FlowBypassed}
		case reException.MatchString(line):
			m := reException.FindStringSubmatch(line)
			f = model.AgentFlow{Process: m[2], Host: m[1], Port: portOf(m[3]), Decision: model.FlowException}
		case rePrivate.MatchString(line):
			m := rePrivate.FindStringSubmatch(line)
			f = model.AgentFlow{Process: m[1], Host: strings.TrimRight(m[3], "."), Port: portOf(m[2]), Decision: model.FlowBypassed}
		case reOpenFlow.MatchString(line):
			m := reOpenFlow.FindStringSubmatch(line)
			matched++
			if host := cleanHost(m[2]); host != "" && m[1] != "" {
				k := strings.ToLower(host)
				if hostSigs[k] == nil {
					hostSigs[k] = map[string]bool{}
				}
				hostSigs[k][m[1]] = true
			}
			continue
		default:
			continue
		}
		matched++
		f.Process = strings.ToLower(strings.TrimSpace(f.Process))
		f.Host = cleanHost(f.Host)
		if m := reTimestamp.FindStringSubmatch(line); m != nil {
			if t, err := time.ParseInLocation(tsLayout, m[1], loc); err == nil {
				f.At = t
			}
		}
		flows = append(flows, f)
		hosts = append(hosts, strings.ToLower(f.Host))
	}

	for i, h := range hosts {
		if sigs := hostSigs[h]; h != "" && len(sigs) == 1 {
			for id := range sigs {
				flows[i].BundleID = id
			}
		}
	}
	return flows, lines, matched
}

// cleanHost trims a host and returns "" for anything that is an address: an IP literal,
// bracketed or not, with or without a zone or port.
func cleanHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" || h == "(null)" {
		return ""
	}
	if strings.ContainsAny(h, ":[]%") { // a hostname holds none of these
		return ""
	}
	if net.ParseIP(h) != nil {
		return ""
	}
	return h
}

// portOf is the port after the last colon of "addr:port", or the whole text when it is
// only a port number; 0 when neither.
func portOf(addr string) int {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		addr = addr[i+1:]
	}
	n, err := strconv.Atoi(addr)
	if err != nil || n < 0 || n > 65535 {
		return 0
	}
	return n
}
