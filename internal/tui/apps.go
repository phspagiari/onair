package tui

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/phspagiari/onair/internal/agents"
	"github.com/phspagiari/onair/internal/apps"
	"github.com/phspagiari/onair/internal/collect"
	"github.com/phspagiari/onair/internal/format"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/network"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/rows"
)

// The Apps view (5) answers `onair status --app` without leaving the live view: a list
// of the running applications, and, on Enter, one application's APP section. The list
// shows a marker and a verdict per application and never a flow; only the open detail
// shows flows, and only its own application's.

const (
	// appTLSHosts is how many of an application's hosts its TLS check dials, as in
	// `status --app --tls`.
	appTLSHosts = 5

	keysApps       = " ↑↓ row · / filter · enter details · r refresh · q quit"
	keysAppsFilter = " type to filter · enter keep · esc clear"
	keysAppsDetail = " ↑↓ row · t tls check · c copy hint · esc back · r refresh · q quit"
)

// appsState is the state of the Apps view.
type appsState struct {
	loaded   bool // a list arrived; until then the panel says loading…
	inflight bool
	seq      int       // the latest list issued; older results are ignored
	last     time.Time // when the latest list started
	list     []apps.App
	err      string            // first line of why the process list could not be read
	marked   map[string]string // bundle path -> its marker (see markApps)

	filter    string
	filtering bool // keys go to the filter
	sel, top  int  // over the filtered list

	open    bool     // the detail of openApp is shown
	openApp apps.App // the application the detail is about

	cache    map[string]appEntry // bundle path -> its last exposure
	pending  map[string]int      // bundle path -> the exposure in flight; older ones are ignored
	nextSeq  int
	tlsPath  string // the application whose TLS check is running
	tlsCheck bool
}

// appEntry is one application's last exposure, or why it could not be made.
type appEntry struct {
	exp     model.AppExposure
	err     string
	at      time.Time
	postSeq int // the posture it was made with; an older one is recomputed when selected
}

// Messages of the Apps view.
type (
	appsListMsg struct {
		seq  int
		list []apps.App
		err  error
	}
	appExposeMsg struct {
		path    string
		seq     int
		postSeq int
		exp     model.AppExposure
		err     error
	}
	appTLSMsg struct {
		path    string
		results []model.TLSResult
		at      *time.Time
	}
)

// tlsRunning is true while an application's TLS check is on its way.
func (s appsState) tlsRunning(path string) bool { return s.tlsCheck && s.tlsPath == path }

// bundleIDOf reads a bundle directory's identifier through res, as `status --app` does:
// the resolver answers for an executable in <dir>/Contents/MacOS.
func bundleIDOf(res *procs.Resolver) func(dir string) string {
	return func(dir string) string {
		return res.BundleID(filepath.Join(dir, "Contents", "MacOS", "main"))
	}
}

// --- commands

// appsListCmd lists the running applications. The result carries its sequence number,
// so a slow list cannot overwrite a newer one.
func (m *Model) appsListCmd() tea.Cmd {
	m.apps.seq++
	m.apps.inflight = true
	m.apps.last = m.opt.Now()
	return m.appsListCmdFor(m.apps.seq)
}

func (m Model) appsListCmdFor(seq int) tea.Cmd {
	ctx, r, bid := m.ctx, m.r, bundleIDOf(m.res)
	return func() tea.Msg {
		ps, err := procs.List(ctx, r)
		if err != nil {
			return appsListMsg{seq: seq, err: err}
		}
		return appsListMsg{seq: seq, list: apps.List(ps, bid)}
	}
}

func (m *Model) onAppsList(msg appsListMsg) {
	if msg.seq != m.apps.seq {
		return
	}
	m.apps.inflight, m.apps.loaded = false, true
	// The selection follows its application, not its row, when the list changes.
	selPath := ""
	if a, ok := m.selectedApp(); ok {
		selPath = a.Path
	}
	if msg.err != nil {
		// An unreadable process list is unknown, never "no app".
		m.apps.list, m.apps.err = nil, firstLine(msg.err.Error())
	} else {
		m.apps.list, m.apps.err = msg.list, ""
	}
	for i, a := range m.visibleApps() {
		if a.Path == selPath {
			m.apps.sel = i
			break
		}
	}
	m.markApps()
}

// markApps records, per application, the list's marker: ● when some agent logged flows
// for it, ? when that cannot be told (the agents are not read yet, or one agent's flows
// could not be read), none otherwise. Only the fact is kept: the list never shows a flow.
func (m *Model) markApps() {
	m.apps.marked = map[string]string{}
	unread := !m.post.loaded
	for _, st := range m.post.net.Agents {
		unread = unread || st.Adapter == "" || st.FlowsErr != ""
	}
	for _, a := range m.apps.list {
		t := agents.Target{BundleID: a.BundleID, Name: a.Name, Processes: a.Processes}
		for _, st := range m.post.net.Agents {
			if len(agents.FlowsFor(st, t)) > 0 {
				m.apps.marked[a.Path] = rows.MarkerOn
				break
			}
		}
		if m.apps.marked[a.Path] == "" && unread {
			m.apps.marked[a.Path] = rows.MarkerUnknown
		}
	}
}

// exposeCmd assembles app's exposure with the posture's agents and configurations. It
// lists the processes again, so the PIDs are those of now; an application that has quit
// is said to be gone. Nothing runs before the posture has arrived.
func (m *Model) exposeCmd(app apps.App) tea.Cmd {
	if !m.post.loaded {
		return nil
	}
	m.apps.nextSeq++
	seq, path, postSeq := m.apps.nextSeq, app.Path, m.post.seq
	m.apps.pending[path] = seq
	ctx, r, bid := m.ctx, m.r, bundleIDOf(m.res)
	in := apps.Inputs{BundleID: bid, Root: m.opt.Root, UID: m.opt.UID, Network: m.post.net}
	return func() tea.Msg {
		ps, err := procs.List(ctx, r)
		if err != nil {
			return appExposeMsg{path: path, seq: seq, postSeq: postSeq, err: fmt.Errorf("list processes: %w", err)}
		}
		for _, a := range apps.List(ps, bid) {
			if a.Path == path {
				return appExposeMsg{path: path, seq: seq, postSeq: postSeq, exp: apps.ExposeApp(ctx, r, a, in)}
			}
		}
		return appExposeMsg{path: path, seq: seq, postSeq: postSeq, err: fmt.Errorf("%s is no longer running", app.Name)}
	}
}

func (m *Model) onExpose(msg appExposeMsg) {
	if seq, ok := m.apps.pending[msg.path]; !ok || seq != msg.seq {
		return
	}
	delete(m.apps.pending, msg.path)
	e := appEntry{exp: msg.exp, at: m.opt.Now(), postSeq: msg.postSeq}
	if msg.err != nil {
		e.err = msg.err.Error()
	}
	if old, ok := m.apps.cache[msg.path]; ok && old.exp.TLSCheckedAt != nil && e.err == "" {
		// The results stay until the next t, as in the Network view.
		e.exp.TLS, e.exp.TLSCheckedAt = old.exp.TLS, old.exp.TLSCheckedAt
	}
	m.apps.cache[msg.path] = e
}

// appTLSCmd runs the TLS check against the open application's busiest hosts, through
// collect.RunTLSCheckHosts: the same code as `status --app --tls` and the Network
// view's t. It runs only from the t key in the detail.
func (m *Model) appTLSCmd() tea.Cmd {
	path := m.apps.openApp.Path
	e, ok := m.apps.cache[path]
	switch {
	case m.apps.tlsRunning(path):
		return nil
	case m.apps.tlsCheck:
		return m.setNote("a TLS check is still running for another app")
	case !m.post.loaded || !ok:
		return m.setNote("app data is still loading")
	case e.err != "":
		return m.setNote("app data unknown: nothing to check")
	}
	hosts := network.AppTLSHosts(e.exp.Hosts, appTLSHosts)
	if len(hosts) == 0 {
		return m.setNote("no hosts logged for this app: nothing to check")
	}
	m.apps.tlsCheck, m.apps.tlsPath = true, path
	n, certs := m.post.net, m.post.certs
	ctx, chain, now := m.ctx, m.opt.Chain, m.opt.Now
	return func() tea.Msg {
		collect.RunTLSCheckHosts(ctx, &n, certs, chain, now, hosts)
		return appTLSMsg{path: path, results: n.TLS, at: n.TLSCheckedAt}
	}
}

func (m *Model) onAppTLS(msg appTLSMsg) {
	m.apps.tlsCheck, m.apps.tlsPath = false, ""
	if e, ok := m.apps.cache[msg.path]; ok {
		e.exp.TLS, e.exp.TLSCheckedAt = msg.results, msg.at
		m.apps.cache[msg.path] = e
	}
}

// appsTick keeps the Apps view fresh while it is visible: the list on the posture
// cadence, and the selected application's verdict when it has none. One verdict is
// computed at a time, so scrolling through the list starts nothing until it rests.
func (m *Model) appsTick(now time.Time) tea.Cmd {
	if m.view != viewApps {
		return nil
	}
	var cmds []tea.Cmd
	if !m.apps.inflight && now.Sub(m.apps.last) >= postureEvery {
		cmds = append(cmds, m.appsListCmd())
	}
	if !m.apps.open && len(m.apps.pending) == 0 {
		if a, ok := m.selectedApp(); ok {
			if e, cached := m.apps.cache[a.Path]; !cached || e.postSeq != m.post.seq {
				cmds = append(cmds, m.exposeCmd(a))
			}
		}
	}
	return tea.Batch(cmds...)
}

// onAppsPosture follows a new posture: the markers, and the application shown — the
// open detail, or the selected application's verdict. The detail follows the posture
// cadence and r this way; other cached verdicts are recomputed when selected again.
func (m *Model) onAppsPosture() tea.Cmd {
	m.markApps()
	if m.view != viewApps {
		return nil
	}
	return m.exposeShown()
}

// exposeShown recomputes the open application, else the selected one.
func (m *Model) exposeShown() tea.Cmd {
	if m.apps.open {
		return m.exposeCmd(m.apps.openApp)
	}
	if a, ok := m.selectedApp(); ok {
		return m.exposeCmd(a)
	}
	return nil
}

// appsRefresh is r in the Apps view: the posture and the list. The application shown is
// recomputed when the new posture arrives, so it uses the new agents.
func (m *Model) appsRefresh() tea.Cmd {
	return tea.Batch(m.postureCmd(), m.appsListCmd())
}

// --- keys

// appsFilterKey handles a key while the filter is being typed: every printable key is
// text, Enter keeps the filter and Esc clears it.
func (m *Model) appsFilterKey(k tea.KeyMsg) tea.Cmd {
	switch k.Type {
	case tea.KeyEnter:
		m.apps.filtering = false
	case tea.KeyEsc:
		m.apps.filtering, m.apps.filter = false, ""
	case tea.KeyBackspace:
		if r := []rune(m.apps.filter); len(r) > 0 {
			m.apps.filter = string(r[:len(r)-1])
		}
	case tea.KeySpace:
		m.apps.filter += " "
	case tea.KeyRunes:
		m.apps.filter += string(k.Runes)
	default:
		return nil
	}
	m.apps.sel, m.apps.top = 0, 0
	return nil
}

// appsKey handles the keys of the Apps view outside the filter.
func (m *Model) appsKey(k string) tea.Cmd {
	if m.apps.open {
		switch k {
		case "esc":
			m.apps.open = false
			return nil
		case "t":
			return m.appTLSCmd()
		case "r":
			return m.appsRefresh()
		}
		return m.viewKey(k)
	}
	switch k {
	case "up", "k":
		m.apps.sel--
	case "down", "j":
		m.apps.sel++
	case "/":
		m.apps.filtering = true
	case "esc":
		if m.apps.filter != "" {
			m.apps.filter, m.apps.sel, m.apps.top = "", 0, 0
		}
	case "enter":
		a, ok := m.selectedApp()
		if !ok {
			return nil
		}
		m.apps.open, m.apps.openApp = true, a
		m.vsel[viewApps], m.vtop[viewApps] = 0, 0
		return m.exposeCmd(a)
	case "r":
		return m.appsRefresh()
	}
	return nil
}

// --- derived data

// visibleApps is the list narrowed by the filter: name or bundle id, ignoring case.
func (m Model) visibleApps() []apps.App {
	f := strings.ToLower(strings.TrimSpace(m.apps.filter))
	if f == "" {
		return m.apps.list
	}
	var out []apps.App
	for _, a := range m.apps.list {
		if strings.Contains(strings.ToLower(a.Name), f) || strings.Contains(strings.ToLower(a.BundleID), f) {
			out = append(out, a)
		}
	}
	return out
}

func (m Model) selectedApp() (apps.App, bool) {
	vis := m.visibleApps()
	if m.apps.sel < 0 || m.apps.sel >= len(vis) {
		return apps.App{}, false
	}
	return vis[m.apps.sel], true
}

// verdictCell is the list's verdict for a: computed, being computed, or not asked for.
func (m Model) verdictCell(a apps.App) string {
	if _, ok := m.apps.pending[a.Path]; ok {
		if _, cached := m.apps.cache[a.Path]; !cached {
			return "checking…"
		}
	}
	e, ok := m.apps.cache[a.Path]
	switch {
	case !ok:
		return ""
	case e.err != "":
		return model.VerdictUnknown
	}
	return rows.AppVerdict(e.exp)
}

// appItems are the list's rows: marker, name, bundle id and verdict. Nothing else.
func (m Model) appItems() []item {
	vis := m.visibleApps()
	out := make([]item, len(vis))
	for i, a := range vis {
		marker := m.apps.marked[a.Path]
		if !m.post.loaded {
			marker = rows.MarkerUnknown
		}
		id := a.BundleID
		if id == "" {
			id = "—"
		}
		out[i] = item{row: rows.Row{Marker: marker, Cells: []string{format.Clean(a.Name), format.Clean(id), m.verdictCell(a)}}}
	}
	return out
}

// appSections are the open detail: rows.App for the application, with the TLS rows
// saying how to run the check until it has run, as in the Network view. nil while the
// first exposure is on its way.
func (m Model) appSections() []rows.Section {
	a := m.apps.openApp
	e, ok := m.apps.cache[a.Path]
	switch {
	case !ok:
		return nil
	case e.err != "":
		return []rows.Section{{Title: rows.TitleApp, Rows: []rows.Row{{
			Marker: rows.MarkerUnknown,
			Cells:  []string{"App", format.Clean(a.Name), model.VerdictUnknown},
			Detail: []string{firstLine(e.err)},
		}}}}
	}
	secs := rows.App(e.exp, m.opt.Now().Location())
	for i := range secs {
		if secs[i].Title != rows.TitleTLS {
			continue
		}
		switch {
		case m.apps.tlsRunning(a.Path):
			secs[i].Rows = []rows.Row{{Cells: []string{"checking…"}}}
		case e.exp.TLSCheckedAt != nil:
		case len(network.AppTLSHosts(e.exp.Hosts, appTLSHosts)) == 0:
			secs[i].Rows = []rows.Row{{Cells: []string{"no hosts logged for this app: nothing for t to check"}}}
		default:
			n := len(network.AppTLSHosts(e.exp.Hosts, appTLSHosts))
			secs[i].Rows = []rows.Row{{Cells: []string{fmt.Sprintf("press t: one handshake each to this app's %s", countHosts(n))}}}
		}
	}
	return secs
}

func countHosts(n int) string {
	if n == 1 {
		return "busiest host"
	}
	return strconv.Itoa(n) + " busiest hosts"
}

// --- layout and rendering

// appsHeights are the heights, borders included, of the list (the top half) and of the
// Selected box below it.
func (m Model) appsHeights() (listH, stripH int) {
	avail := m.height - 2
	stripH = max(avail/2, border+1)
	return avail - stripH, stripH
}

// fixupApps clamps the list selection and scrolls it into sight.
func (m *Model) fixupApps() {
	n := len(m.visibleApps())
	listH, _ := m.appsHeights()
	vis := max(listH-border, 1)
	m.apps.sel = min(max(m.apps.sel, 0), max(n-1, 0))
	m.apps.top = min(m.apps.top, m.apps.sel)
	m.apps.top = max(m.apps.top, m.apps.sel-vis+1)
	m.apps.top = min(max(m.apps.top, 0), max(n-vis, 0))
}

func (m Model) appsView() string {
	if m.apps.open {
		return m.postureView()
	}
	listH, stripH := m.appsHeights()
	lines := []string{m.header()}
	lines = append(lines, m.appsBox(listH)...)
	lines = append(lines, m.appsStrip(stripH)...)
	lines = append(lines, m.footer())
	return strings.Join(lines, "\n")
}

func (m Model) appsTitle() string {
	t := viewNames[viewApps]
	if m.apps.open {
		return t + " · " + format.Clean(m.apps.openApp.Name)
	}
	if m.apps.filtering || m.apps.filter != "" {
		t += " · /" + format.Clean(m.apps.filter)
		if m.apps.filtering {
			t += "▏"
		}
	}
	return t
}

func (m Model) appsBox(h int) []string {
	vis := max(h-border, 1)
	iw := m.width - boxBorder
	var lines []string
	var notes string
	items := m.appItems()
	switch {
	case !m.apps.loaded:
		lines = []string{row(false, styleDim.Render("loading…"))}
	case m.apps.err != "":
		lines = []string{row(false, styleDim.Render(trunc("? process list unknown ("+m.apps.err+")", iw-cursorW)))}
	case len(items) == 0 && m.apps.filter != "":
		lines = []string{row(false, styleDim.Render("no app matches"))}
	case len(items) == 0:
		lines = []string{row(false, styleDim.Render("no running app"))}
	default:
		lines = sectionLines(items, m.apps.sel, m.apps.top, vis, iw)
		notes = indicator(items, m.apps.top, vis)
	}
	return renderBox(m.appsTitle(), true, m.width, h, lines, notes, false)
}

// appsStrip is the Selected box under the list: the selected application's path, and,
// once its verdict is known, rows.AppSummary — the verdicts, notes and configurations
// without a single flow.
func (m Model) appsStrip(h int) []string {
	iw := m.width - boxBorder
	vis := max(h-border, 1)
	a, ok := m.selectedApp()
	if !ok {
		return renderBox("Selected", false, m.width, h, []string{"none"}, "", false)
	}
	title := format.Clean(a.Name)
	if a.BundleID != "" {
		title += " · " + format.Clean(a.BundleID)
	}
	lines := []string{styleBold.Render(trunc(title, iw)), styleDim.Render(trunc(format.Clean(a.Path), iw))}
	e, cached := m.apps.cache[a.Path]
	switch {
	case !cached && !m.post.loaded:
		lines = append(lines, styleDim.Render("loading…"))
	case !cached:
		lines = append(lines, styleDim.Render("checking…"))
	case e.err != "":
		lines = append(lines, styleDim.Render(trunc("? "+firstLine(e.err), iw)))
	default:
		items := flatten(rows.AppSummary(e.exp))
		lines = append(lines, sectionLines(items, -1, 0, max(vis-len(lines)-1, 1), iw)...)
	}
	if len(lines) >= vis {
		lines = lines[:vis-1]
	}
	for len(lines) < vis-1 {
		lines = append(lines, "")
	}
	lines = append(lines, styleDim.Render(trunc("enter: sockets, flows and TLS check of this app", iw)))
	return renderBox("Selected", false, m.width, h, lines, "", false)
}
