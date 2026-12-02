// Package collect runs every collector once and assembles a model.Snapshot.
package collect

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/phspagiari/onair/internal/agents"
	"github.com/phspagiari/onair/internal/agents/source"
	"github.com/phspagiari/onair/internal/apps"
	"github.com/phspagiari/onair/internal/browser"
	"github.com/phspagiari/onair/internal/browserext"
	"github.com/phspagiari/onair/internal/format"
	"github.com/phspagiari/onair/internal/listeners"
	"github.com/phspagiari/onair/internal/management"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/neconfig"
	"github.com/phspagiari/onair/internal/network"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
	"github.com/phspagiari/onair/internal/sensors"
	"github.com/phspagiari/onair/internal/services"
	"github.com/phspagiari/onair/internal/sysext"
)

type Options struct {
	Backfill time.Duration
	Now      func() time.Time // nil means time.Now
	Host     string
	Root     bool // os.Geteuid() == 0

	Home     string                              // the user's home directory, for browser site attribution
	ReadFile browser.ReadFile                    // reads the browser's permission files; nil disables site attribution
	ReadDir  func(string) ([]os.DirEntry, error) // lists /Library/Managed Preferences; nil marks the domains unknown
	TLS      bool                                // run the on-demand TLS check (the only network connection onair makes)
	Chain    network.ChainFunc                   // dials one host for the TLS check; used only when TLS is set

	ReadTail   source.ReadTail   // reads the end of a traffic agent's log; nil marks the flows unknown
	ReadAtMost source.ReadAtMost // reads a traffic agent's policy file, bounded; nil = ReadFile and a size check
	TLSHosts   []string          // validated hosts for the TLS check; empty = the app's hosts, else network.TLSHosts
	UID        int               // onair's own user id, to tell which of an app's processes lsof cannot see
}

// AttachPIDs fills Hold.PIDs for every active hold. When the process list cannot be
// read it leaves every PIDs empty and returns the error: the caller must treat the
// PIDs as unknown, not as "no process".
func AttachPIDs(ctx context.Context, r runner.Runner, res *procs.Resolver, st *model.SensorState) error {
	if len(st.Active) == 0 {
		return nil
	}
	ids := make([]string, 0, len(st.Active))
	for _, h := range st.Active {
		if !format.BundleIDUnusual(h.BundleID) { // a repaired id is not looked up
			ids = append(ids, h.BundleID)
		}
	}
	var byID map[string][]int
	ps, err := procs.List(ctx, r)
	if err == nil {
		byID = res.Resolve(ps, ids)
	}
	for i := range st.Active {
		if format.BundleIDUnusual(st.Active[i].BundleID) {
			st.Active[i].PIDs = []int{}
			continue
		}
		st.Active[i].PIDs = append([]int{}, byID[st.Active[i].BundleID]...)
	}
	return err
}

// AttachVia enriches camera and microphone holds whose bundle id is a browser.Family
// and that have at least one PID. Each hold is looked up with its own PIDs and its own
// start time, and two things are set, the holder first:
//
//   - HolderPID, only when two or more processes share the bundle id: the one instance
//     with a live capture-service child, when elimination leaves exactly one. Any
//     failure, or zero or several candidates, leaves it 0.
//   - Via, the site that last used the permission. It needs the home directory and a
//     ReadFile; any failure leaves Via nil. When HolderPID is set the site is looked up
//     in that instance's data directory only; otherwise in every instance.
func AttachVia(ctx context.Context, r runner.Runner, st *model.SensorState, home string, read browser.ReadFile) {
	for i := range st.Active {
		h := &st.Active[i]
		if h.Kind != model.KindCamera && h.Kind != model.KindMic {
			continue
		}
		fam, ok := browser.FamilyFor(h.BundleID)
		if !ok || len(h.PIDs) == 0 || format.BundleIDUnusual(h.BundleID) {
			continue
		}
		if len(h.PIDs) >= 2 {
			if c, err := browser.CaptureCandidates(ctx, r, h.Kind, h.PIDs); err == nil && len(c) == 1 {
				h.HolderPID = c[0]
			}
		}
		if home != "" && read != nil {
			// When elimination chose an instance, the site can only come from that
			// instance's own data: another instance's record would be shown beside a
			// holder it cannot belong to.
			pids := h.PIDs
			if h.HolderPID != 0 {
				pids = []int{h.HolderPID}
			}
			attachSite(ctx, r, h, fam, pids, home, read)
		}
	}
}

func attachSite(ctx context.Context, r runner.Runner, h *model.Hold, fam browser.Family, pids []int, home string, read browser.ReadFile) {
	instances, err := browser.Instances(ctx, r, fam, pids, home)
	if err != nil || len(instances) == 0 {
		return
	}
	// A start time of zero is not a start time, whatever SinceKnown says.
	sinceKnown := h.SinceKnown && !h.Since.IsZero()
	h.Via = browser.Attribute(h.Kind, instances, h.Since, sinceKnown, read)
}

// PostureInput carries the file-system seams the posture sources read through.
type PostureInput struct {
	ReadDir  func(string) ([]os.DirEntry, error) // lists /Library/Managed Preferences; nil marks the domains unknown
	ReadFile browser.ReadFile                    // reads the posture sources kept in files; nil marks them unknown
	Home     string                              // the user's home directory
	ReadTail source.ReadTail                     // reads the end of a traffic agent's log; nil marks the flows unknown
	// ReadAtMost reads a traffic agent's policy file, bounded; nil = ReadFile and a size check.
	ReadAtMost source.ReadAtMost
}

// Posture runs sysext.List once, then management.Collect and network.Collect, which
// share its result and the profiles, browserext.Collect for the Management view's
// browser extensions and policy, and reads the Network Extension configurations
// through in.ReadFile, then the traffic agents those configurations and extensions
// reveal, through in.ReadFile and in.ReadTail. The certificates are the raw
// System-keychain CAs the TLS check compares chains against.
func Posture(ctx context.Context, r runner.Runner, in PostureInput) (model.Network, model.Management, []*x509.Certificate) {
	readDir := in.ReadDir
	if readDir == nil {
		readDir = func(string) ([]os.DirEntry, error) { return nil, errors.New("no directory reader configured") }
	}
	exts, extsErr := sysext.List(ctx, r)
	mgmt, profiles, profilesErr := management.Collect(ctx, r, readDir, exts, extsErr)
	mgmt.BrowserExtensions, mgmt.BrowserProfileErrs, mgmt.Browsers = browserext.Collect(in.Home, in.ReadFile)
	net, certs := network.Collect(ctx, r, exts, extsErr, profiles, profilesErr)
	net.Configurations, net.ConfigurationsErr = configurations(in.ReadFile)
	net.Agents = agents.Collect(net, source.Inputs{ReadFile: in.ReadFile, ReadAtMost: in.ReadAtMost, ReadTail: in.ReadTail})
	return net, mgmt, certs
}

// configurations reads the Network Extension configuration store. Without a file
// reader the store is unknown, not empty.
func configurations(read browser.ReadFile) ([]model.NEConfig, string) {
	if read == nil {
		return []model.NEConfig{}, "no file reader configured"
	}
	cs, err := neconfig.Collect(read)
	if err != nil {
		return []model.NEConfig{}, err.Error()
	}
	return cs, ""
}

// Snapshot runs every collector once. A failing collector never fails the snapshot:
// it marks its own part unknown and records the error.
func Snapshot(ctx context.Context, r runner.Runner, res *procs.Resolver, opt Options) model.Snapshot {
	snap, _, _ := collectSnapshot(ctx, r, res, opt, "")
	return snap
}

// SnapshotApp is Snapshot plus the exposure of the one running application query
// names. The TLS check, when asked for, runs once, against opt.TLSHosts, else the
// application's five hosts with the most flows, else network.TLSHosts; its result is
// in both the snapshot and the exposure. err is set only when query does not name
// exactly one running application (or the process list cannot be read).
func SnapshotApp(ctx context.Context, r runner.Runner, res *procs.Resolver, opt Options, query string) (model.Snapshot, model.AppExposure, error) {
	return collectSnapshot(ctx, r, res, opt, query)
}

// appTLSHosts is how many of an application's hosts the TLS check connects to.
const appTLSHosts = 5

func collectSnapshot(ctx context.Context, r runner.Runner, res *procs.Resolver, opt Options, query string) (model.Snapshot, model.AppExposure, error) {
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	if res == nil {
		res = procs.NewResolver()
	}
	snap := model.Snapshot{
		TakenAt:           now(),
		Host:              opt.Host,
		ListenersComplete: opt.Root,
	}

	// `log show` takes seconds; run it beside the rest.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		snap.Sensors = sensorState(ctx, r, res, opt)
	}()

	// The posture sources (system extensions, profiles, network) are slow and
	// independent of the sensors: run them beside the rest, then the application's
	// exposure, which needs the agents, and the TLS check last.
	var (
		exposure model.AppExposure
		appErr   error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		var certs []*x509.Certificate
		snap.Network, snap.Management, certs = Posture(ctx, r, PostureInput{ReadDir: opt.ReadDir, ReadFile: opt.ReadFile, Home: opt.Home, ReadTail: opt.ReadTail, ReadAtMost: opt.ReadAtMost})
		hosts := opt.TLSHosts
		if query != "" {
			exposure, appErr = apps.Expose(ctx, r, query, apps.Inputs{
				BundleID: bundleIDOf(res),
				Root:     opt.Root,
				UID:      opt.UID,
				Network:  snap.Network,
			})
			if appErr != nil {
				return
			}
			if len(hosts) == 0 {
				hosts = network.AppTLSHosts(exposure.Hosts, appTLSHosts)
			}
		}
		if opt.TLS {
			RunTLSCheckHosts(ctx, &snap.Network, certs, opt.Chain, now, hosts)
			if query != "" {
				exposure.TLS = append([]model.TLSResult{}, snap.Network.TLS...)
				exposure.TLSCheckedAt = snap.Network.TLSCheckedAt
			}
		}
	}()

	ls, lerr := listeners.Collect(ctx, r)
	if lerr != nil {
		snap.ListenersErr = lerr.Error()
	}
	snap.Listeners = ls
	if snap.Listeners == nil {
		snap.Listeners = []model.Listener{}
	}
	snap.Services = services.All(ctx, r, ls, lerr)

	wg.Wait()
	EmptySlices(&snap)
	if appErr != nil {
		return snap, model.AppExposure{}, appErr
	}
	return snap, exposure, nil
}

// bundleIDOf reads a bundle directory's identifier through res, which caches it. The
// resolver answers for a bundle's main executable, so it is asked about a path inside
// <dir>/Contents/MacOS; nothing is read but <dir>/Contents/Info.plist.
func bundleIDOf(res *procs.Resolver) func(dir string) string {
	return func(dir string) string {
		return res.BundleID(filepath.Join(dir, "Contents", "MacOS", "main"))
	}
}

// EmptySlices turns the nil slices of Snapshot.Network and Snapshot.Management into
// empty ones, so they marshal as [] and never as null. It keeps existing content.
func EmptySlices(s *model.Snapshot) {
	n := &s.Network
	n.Proxy.Details = orEmpty(n.Proxy.Details)
	n.VPNs = orEmpty(n.VPNs)
	n.Extensions = orEmpty(n.Extensions)
	n.ManagedPayloads = orEmpty(n.ManagedPayloads)
	n.CAs = orEmpty(n.CAs)
	n.DNS = orEmpty(n.DNS)
	for i := range n.DNS {
		n.DNS[i].Nameservers = orEmpty(n.DNS[i].Nameservers)
	}
	n.Routes = orEmpty(n.Routes)
	n.Tunnels = orEmpty(n.Tunnels)
	n.TLS = orEmpty(n.TLS)
	n.Agents = orEmpty(n.Agents)
	for i := range n.Agents {
		a := &n.Agents[i]
		a.BundleIDs = orEmpty(a.BundleIDs)
		a.AppRules = orEmpty(a.AppRules)
		for j := range a.AppRules {
			a.AppRules[j].Hosts = orEmpty(a.AppRules[j].Hosts)
		}
	}
	n.Configurations = orEmpty(n.Configurations)
	for i := range n.Configurations {
		c := &n.Configurations[i]
		c.Providers = orEmpty(c.Providers)
		c.PerApp = orEmpty(c.PerApp)
		c.ExceptionApps = orEmpty(c.ExceptionApps)
		c.ExcludedDomains = orEmpty(c.ExcludedDomains)
	}

	m := &s.Management
	m.Profiles = orEmpty(m.Profiles)
	for i := range m.Profiles {
		m.Profiles[i].PayloadTypes = orEmpty(m.Profiles[i].PayloadTypes)
	}
	m.ManagedDomains = orEmpty(m.ManagedDomains)
	m.Extensions = orEmpty(m.Extensions)
	m.BrowserExtensions = orEmpty(m.BrowserExtensions)
	for i := range m.BrowserExtensions {
		m.BrowserExtensions[i].Hosts = orEmpty(m.BrowserExtensions[i].Hosts)
	}
	m.BrowserProfileErrs = orEmpty(m.BrowserProfileErrs)
	m.Browsers = orEmpty(m.Browsers)
	for i := range m.Browsers {
		m.Browsers[i].ForcedIDs = orEmpty(m.Browsers[i].ForcedIDs)
	}
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// RunTLSCheck fills n.TLS and n.TLSCheckedAt. It is the one function behind `status
// --tls` and the live view's t key, so both print the same verdicts. This is the only
// place a network connection can start, and only through chain.
func RunTLSCheck(ctx context.Context, n *model.Network, localCAs []*x509.Certificate, chain network.ChainFunc, now func() time.Time) {
	RunTLSCheckHosts(ctx, n, localCAs, chain, now, nil)
}

// RunTLSCheckHosts is RunTLSCheck against hosts, which the caller has validated
// (network.TLSHostList or network.AppTLSHosts); empty hosts means network.TLSHosts.
func RunTLSCheckHosts(ctx context.Context, n *model.Network, localCAs []*x509.Certificate, chain network.ChainFunc, now func() time.Time, hosts []string) {
	if len(hosts) == 0 {
		hosts = network.TLSHosts
	}
	if chain == nil {
		chain = func(context.Context, string) ([]*x509.Certificate, error) {
			return nil, errors.New("no TLS dialer configured")
		}
	}
	n.TLS = network.CheckTLS(ctx, chain, hosts, localCAs)
	if n.CAsErr != "" {
		// The CA list is incomplete, so "no local CA matched" proves nothing: a match
		// still stands, every other result is unknown.
		first, _, _ := strings.Cut(n.CAsErr, "\n")
		for i, t := range n.TLS {
			if t.Err == "" && t.LocalCA == "" {
				n.TLS[i].Err = "cannot compare with the System keychain CAs (" + first + ")"
			}
		}
	}
	at := now()
	n.TLSCheckedAt = &at
}

func sensorState(ctx context.Context, r runner.Runner, res *procs.Resolver, opt Options) model.SensorState {
	events, malformed, err := sensors.Backfill(ctx, r, opt.Backfill)
	var st model.SensorState
	if err != nil {
		st.Err = err.Error()
	} else {
		st = sensors.Reduce(events)
		st.FormatFailures = malformed
	}
	if st.Active == nil {
		st.Active = []model.Hold{}
	}
	if st.History == nil {
		st.History = []model.Interval{}
	}
	if err := AttachPIDs(ctx, r, res, &st); err != nil {
		st.PIDsErr = err.Error()
	} else {
		AttachVia(ctx, r, &st, opt.Home, opt.ReadFile)
	}
	return st
}
