// Package apps answers "what can see this application's traffic?" for one running
// application: its processes, its open internet sockets, the Network Extension
// configurations that name it, and each traffic agent's verdict on it.
package apps

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/phspagiari/onair/internal/agents"
	"github.com/phspagiari/onair/internal/listeners"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
)

const timeout = 5 * time.Second

// Reasons a socket list is missing or partial.
const (
	errForeignAll = "runs as another user; lsof without sudo cannot see its sockets"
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

var outerSuffixes = []string{".appex", ".xpc", ".systemextension"}

// groupDir is the directory that groups exe with its siblings: the outermost .app, else
// the outermost .appex/.xpc/.systemextension, else the executable itself.
func groupDir(exe string) (dir string, bundle bool) {
	parts := strings.Split(exe, "/")
	// The last element is the executable, never a bundle directory of its own.
	for i := 0; i < len(parts)-1; i++ {
		if strings.HasSuffix(parts[i], ".app") && len(parts[i]) > len(".app") {
			return strings.Join(parts[:i+1], "/"), true
		}
	}
	for i := 0; i < len(parts)-1; i++ {
		for _, s := range outerSuffixes {
			if strings.HasSuffix(parts[i], s) && len(parts[i]) > len(s) {
				return strings.Join(parts[:i+1], "/"), true
			}
		}
	}
	return exe, false
}

func trimBundleSuffix(name string) string {
	for _, s := range append([]string{".app"}, outerSuffixes...) {
		if strings.HasSuffix(name, s) && len(name) > len(s) {
			return strings.TrimSuffix(name, s)
		}
	}
	return name
}

type group struct {
	dir      string
	bundle   bool
	bundleID string
	name     string
	pids     []int
	procs    map[string]bool
}

// groupsOf groups processes by the outermost bundle their executable sits in.
func groupsOf(ps []procs.Proc, bundleID func(dir string) string) map[string]*group {
	if bundleID == nil {
		bundleID = func(string) string { return "" }
	}
	groups := map[string]*group{}
	for _, p := range ps {
		dir, isBundle := groupDir(p.Exe)
		g, ok := groups[dir]
		if !ok {
			g = &group{dir: dir, bundle: isBundle, procs: map[string]bool{}}
			if isBundle {
				g.bundleID = bundleID(dir)
			}
			g.name = trimBundleSuffix(path.Base(dir))
			groups[dir] = g
		}
		g.pids = append(g.pids, p.PID)
		g.procs[path.Base(p.Exe)] = true
	}
	return groups
}

// sortGroups orders groups by name ignoring case, then by directory.
func sortGroups(gs []*group) {
	sort.Slice(gs, func(i, j int) bool {
		a, b := strings.ToLower(gs[i].name), strings.ToLower(gs[j].name)
		if a != b {
			return a < b
		}
		if gs[i].name != gs[j].name {
			return gs[i].name < gs[j].name
		}
		return gs[i].dir < gs[j].dir
	})
}

// app turns g into an App. A process name another running bundle also uses (a shared
// updater or crash handler) cannot tell this app's flows from that bundle's, so it is
// left out of Processes.
func (g *group) app(groups map[string]*group, query string) App {
	pids := sortedPIDs(g.pids)
	elsewhere := map[string]bool{}
	for _, o := range groups {
		if o == g {
			continue
		}
		for n := range o.procs {
			elsewhere[strings.ToLower(n)] = true
		}
	}
	names := make([]string, 0, len(g.procs))
	for n := range g.procs {
		if !elsewhere[strings.ToLower(n)] {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return App{Query: query, BundleID: g.bundleID, Name: g.name, Path: g.dir, PIDs: pids, Processes: names}
}

// Resolve finds the one running application query names. Processes are grouped by the
// outermost bundle their executable sits in; a group matches when query equals its
// bundle id, its name, or the basename of any of its executables, ignoring case.
// No match, or more than one, is an error; the several-match error lists every
// candidate and never picks one.
func Resolve(query string, ps []procs.Proc, bundleID func(dir string) string) (App, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return App{}, fmt.Errorf("no application given")
	}
	groups := groupsOf(ps, bundleID)
	var matched []*group
	for _, g := range groups {
		if g.matches(q) {
			matched = append(matched, g)
		}
	}
	sortGroups(matched)
	switch len(matched) {
	case 0:
		return App{}, fmt.Errorf("no running app matches %q", q)
	case 1:
	default:
		cands := make([]string, len(matched))
		for i, g := range matched {
			id := g.bundleID
			if id == "" {
				id = g.dir
			}
			cands[i] = fmt.Sprintf("%s (%s)", g.name, id)
		}
		return App{}, fmt.Errorf("several running apps match %q: %s", q, strings.Join(cands, ", "))
	}
	return matched[0].app(groups, query), nil
}

// List is every running application in ps that is an .app bundle: one App per outermost
// .app, grouped and named as Resolve does, sorted by name and then by path. A process
// outside any .app (a daemon, a system extension) is not listed. Query is empty. The
// result is never nil.
func List(ps []procs.Proc, bundleID func(dir string) string) []App {
	groups := groupsOf(ps, bundleID)
	var gs []*group
	for _, g := range groups {
		if g.bundle && strings.HasSuffix(g.dir, ".app") {
			gs = append(gs, g)
		}
	}
	sortGroups(gs)
	out := make([]App, 0, len(gs))
	for _, g := range gs {
		out = append(out, g.app(groups, ""))
	}
	return out
}

func (g *group) matches(q string) bool {
	if (g.bundleID != "" && strings.EqualFold(q, g.bundleID)) || strings.EqualFold(q, g.name) {
		return true
	}
	for n := range g.procs {
		if strings.EqualFold(q, n) {
			return true
		}
	}
	return false
}

func joinPIDs(pids []int) string {
	s := make([]string, len(pids))
	for i, p := range pids {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

func sortedPIDs(pids []int) []int {
	out := append([]int{}, pids...)
	sort.Ints(out)
	return out
}

// SocketArgs are the lsof arguments: the given processes' internet sockets, no name
// resolution, field output.
func SocketArgs(pids []int) []string {
	return []string{"-nP", "-a", "-p", joinPIDs(sortedPIDs(pids)), "-i", "-F", "pcPtnT"}
}

// OwnerArgs are the ps arguments that print each process's owner.
func OwnerArgs(pids []int) []string {
	return []string{"-o", "pid=,uid=", "-p", joinPIDs(sortedPIDs(pids))}
}

// ParseOwners parses `ps -o pid=,uid=` output into pid -> uid. Malformed lines are skipped.
func ParseOwners(out []byte) map[int]int {
	owners := map[int]int{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		uid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		owners[pid] = uid
	}
	return owners
}

// ParseSockets turns `lsof -F pcPtnT` output into sockets. Every `n` line makes one
// socket for the current process (`p`) and protocol (`P`, reset at each file `f`); a
// `TST=` line sets the state of the socket just made. Lines that do not fit are skipped.
func ParseSockets(out []byte) []model.AppSocket {
	var (
		pid   int
		pidOK bool
		proto string
		last  = -1
		rows  = []model.AppSocket{}
	)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) < 2 {
			continue
		}
		val := line[1:]
		switch line[0] {
		case 'p':
			n, err := strconv.Atoi(val)
			pid, pidOK = n, err == nil
			proto, last = "", -1
		case 'f':
			proto, last = "", -1
		case 'P':
			if val == "TCP" || val == "UDP" {
				proto = val
			} else {
				proto = ""
			}
		case 'n':
			last = -1
			if !pidOK || proto == "" {
				continue
			}
			local, remote, hasRemote := strings.Cut(val, "->")
			if local == "" || !strings.Contains(local, ":") || (hasRemote && !strings.Contains(remote, ":")) {
				continue
			}
			rows = append(rows, model.AppSocket{Proto: proto, Local: local, Remote: remote, PID: pid})
			last = len(rows) - 1
		case 'T':
			if st, ok := strings.CutPrefix(val, "ST="); ok && last >= 0 {
				rows[last].State = st
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Local != b.Local {
			return a.Local < b.Local
		}
		return a.Remote < b.Remote
	})
	return rows
}

// lsofSockets runs lsof for pids. Exit 1 with no output is "no sockets".
func lsofSockets(ctx context.Context, r runner.Runner, pids []int) ([]model.AppSocket, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := r.Run(ctx, listeners.LsofPath, SocketArgs(pids)...)
	if err != nil {
		return nil, fmt.Errorf("lsof: %w", err)
	}
	if res.ExitCode == 1 && len(strings.TrimSpace(string(res.Stdout))) == 0 {
		return []model.AppSocket{}, nil
	}
	if res.ExitCode != 0 && res.ExitCode != 1 {
		return nil, fmt.Errorf("lsof: exit status %d", res.ExitCode)
	}
	return ParseSockets(res.Stdout), nil
}

// owners asks ps who owns pids. ok is false when ps could not answer.
func owners(ctx context.Context, r runner.Runner, pids []int) (map[int]int, bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := r.Run(ctx, procs.PSPath, OwnerArgs(pids)...)
	if err != nil || res.ExitCode != 0 {
		return nil, false
	}
	return ParseOwners(res.Stdout), true
}

// Sockets collects the open internet sockets of pids. Without root it asks ps who owns
// each process and leaves out those lsof cannot see, saying so in the error text. The
// sockets are never nil; a non-empty error means they are unknown or partial.
func Sockets(ctx context.Context, r runner.Runner, pids []int, in Inputs) ([]model.AppSocket, string) {
	pids = sortedPIDs(pids)
	if len(pids) == 0 {
		return []model.AppSocket{}, ""
	}
	query, note := pids, ""
	if !in.Root {
		if own, ok := owners(ctx, r, pids); ok {
			query = query[:0:0]
			foreign := 0
			for _, p := range pids {
				if uid, known := own[p]; known && uid != in.UID {
					foreign++
					continue
				}
				query = append(query, p)
			}
			switch {
			case foreign == len(pids):
				return []model.AppSocket{}, errForeignAll
			case foreign > 0:
				note = fmt.Sprintf("%d of %d processes run as another user; their sockets are not shown", foreign, len(pids))
			}
		}
	}
	socks, err := lsofSockets(ctx, r, query)
	if err != nil {
		return []model.AppSocket{}, err.Error()
	}
	return socks, note
}

// Coverage relates every Network Extension configuration to the application with the
// given bundle id. A configuration that could not be read, a DNS proxy (its per-app
// list is not read) or an application without a bundle id is unknown, never guessed.
func Coverage(configs []model.NEConfig, configsErr string, bundleID string) []model.AppCoverage {
	_ = configsErr // reported by the caller
	out := make([]model.AppCoverage, 0, len(configs))
	for _, c := range configs {
		out = append(out, model.AppCoverage{Name: c.Name, Kind: c.Kind, Identifier: c.Identifier, Relation: relation(c, bundleID)})
	}
	return out
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func relation(c model.NEConfig, bundleID string) string {
	switch {
	case c.Err != "", c.Kind == model.NEKindDNSProxy, bundleID == "":
		return model.CoverageUnknown
	case containsFold(c.ExceptionApps, bundleID):
		return model.CoverageExcluded
	case !c.PerAppListed:
		if c.PerAppComplete {
			return model.CoverageNoPerAppList
		}
		return model.CoverageUnknown
	case containsFold(c.PerApp, bundleID):
		return model.CoverageListed
	case c.PerAppComplete:
		return model.CoverageNotListed
	}
	return model.CoverageUnknown
}

// Expose resolves query to one running application and assembles its exposure.
func Expose(ctx context.Context, r runner.Runner, query string, in Inputs) (model.AppExposure, error) {
	if in.BundleID == nil {
		in.BundleID = func(string) string { return "" }
	}
	ps, err := procs.List(ctx, r)
	if err != nil {
		return model.AppExposure{}, fmt.Errorf("list processes: %w", err)
	}
	app, err := Resolve(query, ps, in.BundleID)
	if err != nil {
		return model.AppExposure{}, err
	}
	return ExposeApp(ctx, r, app, in), nil
}

// ExposeApp assembles the exposure of app, already resolved (by Resolve or List): its
// sockets, the configurations that name it, each agent's verdict and its hosts.
func ExposeApp(ctx context.Context, r runner.Runner, app App, in Inputs) model.AppExposure {
	socks, socksErr := Sockets(ctx, r, app.PIDs, in)
	target := agents.Target{BundleID: app.BundleID, Name: app.Name, Processes: app.Processes}
	// A partial socket list (some processes hidden from lsof) adds notes, never a verdict.
	verdicts := make([]model.AppAgentVerdict, 0, len(in.Network.Agents))
	for _, st := range in.Network.Agents {
		verdicts = append(verdicts, agents.Verdict(st, target, socks, socksErr == ""))
	}
	var detectErrs []string
	if e := in.Network.ExtensionsErr; e != "" {
		detectErrs = append(detectErrs, "system extensions: "+e)
	}
	if e := in.Network.ConfigurationsErr; e != "" {
		detectErrs = append(detectErrs, "network configurations: "+e)
	}
	hosts := agents.Hosts(in.Network.Agents, target)
	if hosts == nil {
		hosts = []string{}
	}
	return model.AppExposure{
		Query:             app.Query,
		BundleID:          app.BundleID,
		Name:              app.Name,
		PIDs:              app.PIDs,
		Sockets:           socks,
		SocketsErr:        socksErr,
		Configurations:    Coverage(in.Network.Configurations, in.Network.ConfigurationsErr, app.BundleID),
		ConfigurationsErr: in.Network.ConfigurationsErr,
		Agents:            verdicts,
		AgentsErr:         strings.Join(detectErrs, "; "),
		Hosts:             hosts,
		TLS:               []model.TLSResult{},
	}
}
