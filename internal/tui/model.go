// Package tui is the live full-screen view: a Bubble Tea model over the same
// collectors `onair status` uses, each on its own cadence.
package tui

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/phspagiari/onair/internal/agents/source"
	"github.com/phspagiari/onair/internal/browser"
	"github.com/phspagiari/onair/internal/format"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/network"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
	"github.com/phspagiari/onair/internal/sensors"
)

// Options are what the live view needs from the outside world.
type Options struct {
	Backfill time.Duration    // how far back `log show` reads; 0 means 12h
	Now      func() time.Time // nil means time.Now
	Host     string
	Root     bool // os.Geteuid() == 0

	Home     string                              // the user's home directory, for browser site attribution
	ReadFile browser.ReadFile                    // reads the browsers' permission files; nil disables site attribution
	ReadDir  func(string) ([]os.DirEntry, error) // lists /Library/Managed Preferences; nil marks the domains unknown
	Chain    network.ChainFunc                   // dials one host for the TLS check, which only the t key starts

	ReadTail   source.ReadTail   // reads the end of a traffic agent's log; nil marks the flows unknown
	ReadAtMost source.ReadAtMost // reads a traffic agent's policy file, bounded; nil = ReadFile and a size check
	UID        int               // os.Getuid(): which of an app's processes lsof can see without root
}

const (
	defaultBackfill = 12 * time.Hour
	recentBackfill  = 10 * time.Minute

	pbcopyPath = "/usr/bin/pbcopy"
	noteFor    = 2 * time.Second

	maxHistoryRows = 8 // rows the Sensors panel asks for in history mode; it scrolls beyond
)

type panelID int

const (
	panelSensors panelID = iota
	panelSharing
	panelListeners
	numPanels
)

// The collectors the 1s tick schedules.
const (
	tListeners = iota
	tLaunchctl
	tBluetooth
	numTimers
)

var timerEvery = [numTimers]time.Duration{tListeners: 5 * time.Second, tLaunchctl: 10 * time.Second, tBluetooth: 30 * time.Second}

type timer struct {
	last     time.Time
	inflight bool // a result is still on its way; do not start another
}

// Model is the Bubble Tea model. Everything that touches the sensor log happens in
// Update, which Bubble Tea calls serially; commands only return messages.
type Model struct {
	r   runner.Runner
	res *procs.Resolver
	opt Options

	ctx      context.Context // cancelled on quit, which kills the stream child
	cancel   context.CancelFunc
	streamCh chan streamItem
	readers  *readerSet // running stream readers; Run waits for them before it returns

	width, height int
	focus         panelID
	sel, top      [numPanels]int // selected row and first visible row, per panel
	history       bool           // the Sensors panel shows history instead of current holders

	view       viewID
	vsel, vtop [numViews]int // posture views: selected line and first visible line, over titles and rows
	post       posture
	apps       appsState // the Apps view (5)

	viaLast     time.Time           // when PIDs and attribution were last resolved together
	viaInflight bool                // a periodic resolution is still on its way
	viaMap      map[holdKey]viaInfo // what AttachVia found for the active holds

	log            sensors.Log
	malformed      map[string]int    // unparsed sensor lines by source
	sensorErrs     map[string]string // failed backfills by tag
	state          model.SensorState
	keys           string           // the active (kind, bundle id) set PIDs were last resolved for
	pidMap         map[string][]int // bundle id -> PIDs; an entry means "resolved"
	pidsErr        string           // first line of the last failed ps; empty after a good one
	loadingHistory bool             // the long backfill has not returned
	streamDown     bool
	streamErr      string // first line of why the stream last went down; empty when unknown
	pidSeq         int    // the latest pidsCmd issued; older results are ignored
	streamFailures int

	listeners       []model.Listener
	listenersErr    string
	listenersLoaded bool
	launchctl       []model.Service
	airplay         *model.Service
	bluetooth       *model.Service
	timers          [numTimers]timer

	note    string // transient footer message: copied / an error
	noteSeq int
}

// New builds a model. Run it with tea.NewProgram, or use Run.
func New(r runner.Runner, res *procs.Resolver, opt Options) Model {
	return newModel(context.Background(), r, res, opt)
}

func newModel(parent context.Context, r runner.Runner, res *procs.Resolver, opt Options) Model {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Backfill <= 0 {
		opt.Backfill = defaultBackfill
	}
	if res == nil {
		res = procs.NewResolver()
	}
	ctx, cancel := context.WithCancel(parent)
	m := Model{
		r: r, res: res, opt: opt,
		ctx: ctx, cancel: cancel,
		streamCh:       make(chan streamItem, 16),
		readers:        &readerSet{},
		malformed:      map[string]int{},
		sensorErrs:     map[string]string{},
		pidMap:         map[string][]int{},
		viaMap:         map[holdKey]viaInfo{},
		apps:           appsState{cache: map[string]appEntry{}, pending: map[string]int{}, marked: map[string]string{}},
		loadingHistory: true,
		state:          model.SensorState{Active: []model.Hold{}, History: []model.Interval{}},
	}
	// Init starts every timed collector once; the tick must not start them again.
	for i := range m.timers {
		m.timers[i] = timer{last: opt.Now(), inflight: true}
	}
	return m
}

// Run opens the full-screen view and blocks until the user quits. Quitting cancels
// the model's context, which kills the `log stream` child.
func Run(ctx context.Context, r runner.Runner, res *procs.Resolver, opt Options) error {
	// SIGHUP (the terminal closed) kills the program through its context. Without this
	// Go exits at once and nothing would reap the `log stream` child.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGHUP)
	defer stop()
	m := newModel(ctx, r, res, opt)
	// On every way out (quit, SIGINT, SIGTERM, SIGHUP, a panic) end the stream readers
	// and wait for them: the caller exits right after, and a child still running then
	// would outlive onair.
	defer m.stopReaders(readerWait)
	// Adaptive colours query the terminal background on first use; do it now, before
	// the program owns the terminal, not during the first render.
	_ = lipgloss.HasDarkBackground()
	_, err := tea.NewProgram(m, tea.WithAltScreen(), tea.WithContext(ctx)).Run()
	return err
}

// readerWait bounds how long Run waits for the stream child to be reaped on the way out.
const readerWait = 2 * time.Second

// stopReaders cancels the model's context, which kills the `log stream` child, and
// waits up to timeout for every reader to finish reaping it. It reports whether none
// is left. Readers cannot start after it.
func (m Model) stopReaders(timeout time.Duration) bool {
	m.cancel()
	return m.readers.wait(timeout)
}

// Init starts everything at once; every result comes back as a message.
func (m Model) Init() tea.Cmd {
	return tea.Batch(
		startStream(m.ctx, m.r, m.streamCh, m.readers),
		waitStream(m.ctx, m.streamCh),
		m.backfillCmd(tagRecent, recentBackfill),
		m.backfillCmd(tagHistory, m.opt.Backfill),
		m.collectorCmd(tListeners),
		m.collectorCmd(tLaunchctl),
		m.collectorCmd(tBluetooth),
		tickCmd(),
	)
}

// --- derived data ---

// serviceRows are the six Sharing rows in the order services.All uses. A service whose
// collector has not answered yet is a placeholder in state unknown.
func (m Model) serviceRows() []model.Service {
	rows := make([]model.Service, 0, len(placeholders))
	if len(m.launchctl) > 0 {
		rows = append(rows, m.launchctl...)
	} else {
		rows = append(rows, placeholders[:4]...)
	}
	for i, got := range []*model.Service{m.airplay, m.bluetooth} {
		if got != nil {
			rows = append(rows, *got)
		} else {
			rows = append(rows, placeholders[4+i])
		}
	}
	return rows
}

var placeholders = []model.Service{
	{ID: "remote_login", Label: "Remote Login", State: model.Unknown},
	{ID: "screen_sharing", Label: "Screen Sharing", State: model.Unknown},
	{ID: "file_sharing", Label: "File Sharing", State: model.Unknown},
	{ID: "remote_apple_events", Label: "Remote Apple Events", State: model.Unknown},
	{ID: "airplay_receiver", Label: "AirPlay Receiver", State: model.Unknown},
	{ID: "bluetooth", Label: "Bluetooth", State: model.Unknown},
}

// sensorRow is one row of the current-holders view. hold indexes state.Active; -1 is
// an idle row (or, when the sensor log is unknown, an unknown one).
type sensorRow struct {
	kind model.Kind
	hold int
}

// sensorRows: one row per active hold, then one idle row per known kind without a holder.
func (m Model) sensorRows() []sensorRow {
	var rows []sensorRow
	if m.state.Known {
		for i, h := range m.state.Active {
			rows = append(rows, sensorRow{h.Kind, i})
		}
	}
	for _, k := range model.KnownKinds {
		held := false
		if m.state.Known {
			for _, h := range m.state.Active {
				held = held || h.Kind == k
			}
		}
		if !held {
			rows = append(rows, sensorRow{k, -1})
		}
	}
	return rows
}

func (m Model) rowCount(p panelID) int {
	switch p {
	case panelSensors:
		if m.history {
			return len(m.state.History)
		}
		return len(m.sensorRows())
	case panelSharing:
		return len(m.serviceRows())
	}
	return len(m.listeners)
}

const (
	chromeRows = 2 + 5 // header and footer lines, plus the Selected strip (3 lines and its border)
	border     = 2     // top and bottom border lines of a panel
	wantRows   = 3     // content rows each panel keeps for as long as it can
)

// layout returns the total heights, borders included, of the Sensors, Sharing and
// Listeners panels. Sensors and Sharing take the rows they need and Listeners takes
// what is left, which is at least 3 content rows. When the terminal is too short for
// that, panels give up content rows (they scroll) in stages, so the total never
// exceeds the height: Sharing to 3, Sensors to 3, Listeners to 1, Sharing to 1,
// Sensors to 1.
func (m Model) layout() (sensorsH, sharingH, listenersH int) {
	avail := m.height - chromeRows
	sensorsH = border + len(m.sensorRows())
	if m.history {
		sensorsH = border + min(max(len(m.state.History), 1), maxHistoryRows)
	}
	sharingH = border + len(m.serviceRows())
	listenersH = border + wantRows
	if sensorsH+sharingH+listenersH <= avail {
		return sensorsH, sharingH, avail - sensorsH - sharingH
	}
	over := sensorsH + sharingH + listenersH - avail
	for _, st := range []struct {
		h     *int
		floor int // content rows
	}{
		{&sharingH, wantRows}, {&sensorsH, wantRows}, {&listenersH, 1}, {&sharingH, 1}, {&sensorsH, 1},
	} {
		d := min(over, max(*st.h-(border+st.floor), 0))
		*st.h, over = *st.h-d, over-d
	}
	return sensorsH, sharingH, listenersH
}

// fixup clamps every selection to its panel and scrolls so the selection is visible.
func (m *Model) fixup() {
	sH, shH, lH := m.layout()
	inner := [numPanels]int{sH - 2, shH - 2, lH - 2}
	for p := range numPanels {
		n, vis := m.rowCount(p), max(inner[p], 1)
		m.sel[p] = min(max(m.sel[p], 0), max(n-1, 0))
		m.top[p] = min(m.top[p], m.sel[p])
		m.top[p] = max(m.top[p], m.sel[p]-vis+1)
		m.top[p] = min(max(m.top[p], 0), max(n-vis, 0))
	}
	switch {
	case m.view == viewApps && !m.apps.open:
		m.fixupApps()
	case m.view != viewLive:
		m.fixupPosture()
	}
}

// --- the Selected strip ---

// selection is what the Selected strip says about the highlighted row of the focused
// panel. drop is empty when there is nothing to drop; then the third line is blank.
type selection struct {
	l1, l2, drop string
}

// selection is the text of the Selected strip. Everything in it passes through
// format.Clean: it quotes names, bundle ids, sites, commands and error text that
// something else chose.
func (m Model) selection() selection {
	s := m.rawSelection()
	return selection{format.Clean(s.l1), format.Clean(s.l2), format.Clean(s.drop)}
}

func (m Model) rawSelection() selection {
	i := m.sel[m.focus]
	switch m.focus {
	case panelSharing:
		rows := m.serviceRows()
		if i >= len(rows) {
			return selection{}
		}
		s := rows[i]
		l2 := firstLine(s.Err)
		switch {
		case l2 != "":
		case s.Inferred:
			l2 = "inferred: no ControlCenter listener on 7000"
		default:
			l2 = s.Detail
		}
		return selection{s.Label + " · " + format.ServiceState(s), l2, format.DropService(s)}
	case panelListeners:
		switch {
		case m.listenersErr != "":
			return selection{"Listeners · unknown", m.listenersErr, ""}
		case !m.listenersLoaded:
			return selection{l1: "Listeners · loading…"}
		case i >= len(m.listeners):
			return selection{l1: "No listeners"}
		}
		l := m.listeners[i]
		return selection{
			fmt.Sprintf("%d %s · %s", l.Port, l.Bind, l.Command),
			fmt.Sprintf("pid %d · %s · scope %s", l.PID, l.User, l.Scope),
			format.DropListener(l),
		}
	}
	return m.sensorSelection(i)
}

func (m Model) sensorSelection(i int) selection {
	if m.history {
		if i >= len(m.state.History) {
			return selection{l1: "No history in this window"}
		}
		iv := m.state.History[i]
		l2 := fmt.Sprintf("held %s → %s (%s)", m.clock(iv.Start), m.clock(iv.End), format.Duration(iv.End.Sub(iv.Start)))
		if !iv.StartKnown {
			l2 = fmt.Sprintf("held ≥ %s, until %s", format.Duration(iv.End.Sub(iv.Start)), m.clock(iv.End))
		}
		return selection{l1: iv.Kind.Label() + " · " + iv.BundleID, l2: l2}
	}
	rows := m.sensorRows()
	if i >= len(rows) {
		return selection{}
	}
	r := rows[i]
	switch {
	case !m.state.Known:
		l2 := firstLine(m.state.Err)
		switch {
		case l2 != "":
		case m.state.FormatFailures > 0: // it was read; the lines did not parse
			l2 = fmt.Sprintf("log format changed? (%d unparsed lines)", m.state.FormatFailures)
		default:
			l2 = "the sensor log has not been read yet"
		}
		return selection{r.kind.Label() + " · unknown", l2, ""}
	case r.hold < 0:
		return selection{r.kind.Label() + " · idle", "nothing holding it", ""}
	}
	h := m.state.Active[r.hold]
	sel := selection{l1: r.kind.Label() + " · " + h.BundleID}
	since := "held since " + m.local(h.Since).Format("15:04:05")
	if !h.SinceKnown {
		since = "held " + format.HoldAge(h, m.opt.Now())
	}
	if _, resolved := m.pidMap[h.BundleID]; !resolved {
		sel.l2 = "resolving pids… · " + since
		return sel
	}
	if format.BundleIDUnusual(h.BundleID) { // no lookup was made for it, whatever ps said
		sel.l2 = format.NotLookedUp + " · " + since
		sel.drop = format.DropUnusualBundleID
		return sel
	}
	if m.pidsErr != "" { // an unreadable process list is unknown, never "no process"
		sel.l2 = "pids unknown (" + m.pidsErr + ") · " + since
		sel.drop = "process list unavailable"
		return sel
	}
	sel.l2 = format.PIDs(h.PIDs, h.HolderPID) + " · " + since
	if via := format.ViaText(h.Via, m.opt.Now().Location(), m.opt.Now()); via != "" {
		sel.l2 = via + " · " + sel.l2
	}
	sel.drop = format.DropSensor(h)
	return sel
}

// local renders t in the zone of the clock the view runs on.
func (m Model) local(t time.Time) time.Time { return t.In(m.opt.Now().Location()) }

// clock is "15:04", or "01-02 15:04" when t is not today.
func (m Model) clock(t time.Time) string {
	now, t := m.opt.Now(), m.local(t)
	if t.YearDay() == now.YearDay() && t.Year() == now.Year() {
		return t.Format("15:04")
	}
	return t.Format("01-02 15:04")
}

// firstLine is the first line of an error text, cleaned: error text comes from
// commands and carries whatever a process or a file called itself.
func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return format.Clean(strings.TrimSpace(line))
}
