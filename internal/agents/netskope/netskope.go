// Package netskope is the traffic-agent adapter for the Netskope Client. It reads the
// client's local policy and the tail of its debug log, as files, never through a
// command. The formats were verified on one Mac in December 2026; anything this package
// does not recognise is reported, never guessed.
package netskope

import (
	"errors"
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

// Read reads the policy files and the log tails.
func (Adapter) Read(in source.Inputs) (model.AgentState, error) {
	return model.AgentState{}, errors.New("not implemented")
}
