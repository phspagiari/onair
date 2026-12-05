// Package netskope is the traffic-agent adapter for the Netskope Client. It reads the
// client's local policy and the tail of its debug log, as files, never through a
// command. The formats were verified on one Mac in December 2026; anything this package
// does not recognise is reported, never guessed.
package netskope

import (
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/phspagiari/onair/internal/agents/source"
	"github.com/phspagiari/onair/internal/model"
)

// Files the adapter reads. All are root-owned and world-readable.
const (
	SteeringPath   = "/Library/Application Support/Netskope/STAgent/data/nssteering.json"
	BypassPath     = "/Library/Application Support/Netskope/STAgent/data/nsbypass.json"
	ExceptionPath  = "/Library/Application Support/Netskope/STAgent/data/nsexception.json"
	LogPath        = "/Library/Logs/Netskope/nsdebuglog.log"
	RotatedLogPath = "/Library/Logs/Netskope/nsdebuglog.1.log"

	// TailBytes is the most read from each log file: its last 4 MiB.
	TailBytes = 4 << 20
	// PolicyBytes is the largest policy file read; a larger one is an error.
	PolicyBytes = 1 << 20

	bundlePrefix = "com.netskope."
)

// Adapter is the Netskope Client adapter.
type Adapter struct{}

func (Adapter) ID() string      { return "netskope" }
func (Adapter) Product() string { return "Netskope Client" }

// Matches is true for every bundle id the vendor signs.
func (Adapter) Matches(bundleID string) bool {
	return strings.HasPrefix(strings.ToLower(bundleID), bundlePrefix)
}

// Read reads the policy files and the log tails. Each policy file and each log fails
// on its own: the failure goes to PolicyErr or FlowsErr and the rest is still read.
// The error is non-nil only when none of the three policy files could be read.
func (Adapter) Read(in source.Inputs) (model.AgentState, error) {
	in = in.WithDefaults()
	st := model.AgentState{
		Agent:        Adapter{}.Product(),
		Adapter:      Adapter{}.ID(),
		TrafficScope: model.ScopeUnknown,
		AppRules:     []model.AgentAppRule{},
		// Its flow-log templates are TCP only; a fact of the log format, set on every path.
		LoggedProtocols: []string{model.ProtoTCP},
	}

	var policyErrs, flowsErrs []string
	failed := 0
	policyFail := func(p string, err error) {
		failed++
		policyErrs = append(policyErrs, path.Base(p)+": "+err.Error())
	}

	if data, err := in.ReadAtMost(SteeringPath, PolicyBytes); err != nil {
		policyFail(SteeringPath, err)
	} else if scope, name, err := ParseSteering(data); err != nil {
		policyFail(SteeringPath, err)
	} else {
		st.TrafficScope, st.PolicyName = scope, name
	}

	if data, err := in.ReadAtMost(BypassPath, PolicyBytes); err != nil {
		policyFail(BypassPath, err)
	} else if rules, err := ParseBypass(data); err != nil {
		policyFail(BypassPath, err)
	} else {
		st.AppRules = rules
	}

	var exNames []string
	if data, err := in.ReadAtMost(ExceptionPath, PolicyBytes); err != nil {
		policyFail(ExceptionPath, err)
	} else if names, ips, err := ParseException(data); err != nil {
		policyFail(ExceptionPath, err)
	} else {
		exNames = names
		st.ExceptionHosts = len(names) + ips
	}
	st.PolicyErr = strings.Join(policyErrs, "; ")

	// Older first, so the flows stay in time order. A rotated log that is not there is
	// normal; any other failure is reported.
	var logData []byte
	for _, p := range []string{RotatedLogPath, LogPath} {
		data, err := in.ReadTail(p, TailBytes)
		if err != nil {
			if p == RotatedLogPath && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			flowsErrs = append(flowsErrs, path.Base(p)+": "+err.Error())
			continue
		}
		data = source.Bound(data, TailBytes)
		logData = append(logData, data...)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			logData = append(logData, '\n')
		}
	}
	flows, lines, matched := ParseLog(logData, in.Location())
	if lines > 0 && matched == 0 {
		flowsErrs = append(flowsErrs, "log format not recognised")
	}
	for i := range flows {
		if flows[i].Decision == model.FlowBypassed && IsException(exNames, flows[i].Host) {
			flows[i].Decision = model.FlowException
		}
	}
	st.Flows = flows
	st.FlowsErr = strings.Join(flowsErrs, "; ")

	if failed == 3 {
		return st, errors.New("policy not readable: " + st.PolicyErr)
	}
	return st, nil
}
