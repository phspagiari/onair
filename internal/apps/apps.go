// Package apps answers "what can see this application's traffic?" for one running
// application: its processes, its open internet sockets, the Network Extension
// configurations that name it, and each traffic agent's verdict on it.
package apps

import (
	"context"
	"errors"

	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
)

// App is one running application: every process whose executable is inside the same
// outermost .app bundle (helpers and PlugIns/*.appex included).
type App struct {
	Query     string
	BundleID  string // "" when the bundle has no readable identifier, or there is no bundle
	Name      string // the .app name without the suffix, or the executable's basename
	Path      string // the bundle directory, or the executable for a process outside any bundle
	PIDs      []int  // ascending
	Processes []string
}

// Inputs are what Expose needs besides the runner.
type Inputs struct {
	// BundleID returns the CFBundleIdentifier of a bundle directory ("" when unreadable).
	BundleID func(bundleDir string) string
	Root     bool          // onair runs as root: lsof sees every process
	UID      int           // onair's own user id, to tell which processes lsof cannot see
	Network  model.Network // Configurations, ConfigurationsErr and Agents (with their flows)
}

// Expose resolves query to one running application and assembles its exposure.
func Expose(ctx context.Context, r runner.Runner, query string, in Inputs) (model.AppExposure, error) {
	_ = procs.PSPath
	return model.AppExposure{}, errors.New("not implemented")
}
