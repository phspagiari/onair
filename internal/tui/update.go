package tui

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/phspagiari/onair/internal/collect"
	"github.com/phspagiari/onair/internal/listeners"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/sensors"
	"github.com/phspagiari/onair/internal/services"
)

const (
	tagRecent  = "recent"  // the 10 minute backfill
	tagHistory = "history" // the long backfill

	pbcopyTimeout = 5 * time.Second
)

// Messages. Commands run on other goroutines and only ever return these; Update is the
// one place that touches the model, the sensor log included.
type (
	tickMsg     time.Time
	backfillMsg struct {
		tag       string
		events    []sensors.Event
		malformed int
		err       error
	}
	pidsMsg struct {
		pids map[string][]int // bundle id -> PIDs
		err  error            // ps failed: pids are empty because they are unknown
		seq  int              // the pidsCmd that produced it

		via map[holdKey]viaInfo // the site attribution run after the PIDs resolved
	}
	listenersMsg struct {
		ls  []model.Listener
		err error
	}
	launchctlMsg struct{ svcs []model.Service }
	bluetoothMsg struct{ svc model.Service }
	copyMsg      struct{ err error }
	clearNoteMsg struct{ seq int }
)

func tickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m Model) backfillCmd(tag string, d time.Duration) tea.Cmd {
	ctx, r := m.ctx, m.r
	return func() tea.Msg {
		events, malformed, err := sensors.Backfill(ctx, r, d)
		return backfillMsg{tag: tag, events: events, malformed: malformed, err: err}
	}
}

// collectorCmd runs one of the timed collectors. AirPlay is not one of them: it is
// recomputed from the listeners when they arrive.
func (m Model) collectorCmd(which int) tea.Cmd {
	ctx, r := m.ctx, m.r
	switch which {
	case tListeners:
		return func() tea.Msg {
			ls, err := listeners.Collect(ctx, r)
			return listenersMsg{ls: ls, err: err}
		}
	case tLaunchctl:
		return func() tea.Msg { return launchctlMsg{svcs: services.Launchctl(ctx, r)} }
	}
	return func() tea.Msg { return bluetoothMsg{svc: services.Bluetooth(ctx, r)} }
}

// pidsCmd resolves PIDs for a copy of the active holds: AttachPIDs mutates what it is
// given, and the model's own state must only change in Update.
func (m *Model) pidsCmd() tea.Cmd {
	m.pidSeq++ // any result of an earlier command is now stale, even when there is nothing to resolve
	m.viaInflight = false
	m.viaLast = m.opt.Now() // the attribution below runs with this resolution
	if len(m.state.Active) == 0 {
		return nil
	}
	seq := m.pidSeq
	active := slices.Clone(m.state.Active)
	ctx, r, res, home, read := m.ctx, m.r, m.res, m.opt.Home, m.opt.ReadFile
	return func() tea.Msg {
		st := model.SensorState{Active: active}
		err := collect.AttachPIDs(ctx, r, res, &st)
		out := make(map[string][]int, len(st.Active))
		for _, h := range st.Active {
			out[h.BundleID] = h.PIDs
		}
		var via map[holdKey]viaInfo
		if err == nil { // with the process list unknown there is nothing to attribute
			via = attachVia(ctx, r, &st, home, read)
		}
		return pidsMsg{pids: out, err: err, seq: seq, via: via}
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	cmd := m.handle(msg)
	m.fixup()
	return m, cmd
}

func (m *Model) handle(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.KeyMsg:
		if m.view == viewApps && m.apps.filtering && msg.Type != tea.KeyCtrlC {
			return m.appsFilterKey(msg)
		}
		return m.key(msg.String())
	case tickMsg:
		return m.tick()
	case streamItem:
		return m.onStream(msg)
	case streamRestartMsg:
		return startStream(m.ctx, m.r, m.streamCh, m.readers)
	case backfillMsg:
		if msg.tag == tagHistory {
			m.loadingHistory = false
		}
		if msg.err != nil {
			m.sensorErrs[msg.tag] = msg.err.Error()
		} else {
			delete(m.sensorErrs, msg.tag)
			m.malformed[msg.tag] = msg.malformed
			m.log.Merge(msg.events)
		}
		return m.recompute()
	case pidsMsg:
		if msg.seq != m.pidSeq {
			return nil // an older ps finished after a newer one was issued
		}
		m.pidsErr = ""
		if msg.err != nil {
			m.pidsErr = firstLine(msg.err.Error())
		}
		for id, pids := range msg.pids {
			m.pidMap[id] = pids
		}
		m.viaInflight = false
		m.viaMap = msg.via
		m.applyPIDs()
	case postureMsg:
		if m.onPosture(msg) {
			return m.onAppsPosture()
		}
	case appsListMsg:
		m.onAppsList(msg)
	case appExposeMsg:
		m.onExpose(msg)
	case appTLSMsg:
		m.onAppTLS(msg)
	case tlsMsg:
		m.onTLS(msg)
	case listenersMsg:
		m.onListeners(msg)
	case launchctlMsg:
		m.timers[tLaunchctl].inflight = false
		m.launchctl = msg.svcs
	case bluetoothMsg:
		m.timers[tBluetooth].inflight = false
		m.bluetooth = &msg.svc
	case copyMsg:
		if msg.err != nil {
			return m.setNote("copy failed: " + firstLine(msg.err.Error()))
		}
		return m.setNote("copied")
	case clearNoteMsg:
		if msg.seq == m.noteSeq {
			m.note = ""
		}
	}
	return nil
}

func (m *Model) key(k string) tea.Cmd {
	switch k {
	case "q", "ctrl+c":
		m.cancel()
		return tea.Quit
	case "1":
		return m.setView(viewLive)
	case "2":
		return m.setView(viewNetwork)
	case "3":
		return m.setView(viewDevice)
	case "4":
		return m.setView(viewBrowser)
	case "5":
		return m.setView(viewApps)
	}
	if m.view == viewApps {
		return m.appsKey(k)
	}
	if m.view != viewLive {
		return m.viewKey(k)
	}
	switch k {
	case "tab":
		m.focus = (m.focus + 1) % numPanels
	case "shift+tab":
		m.focus = (m.focus + numPanels - 1) % numPanels
	case "up", "k":
		m.sel[m.focus]--
	case "down", "j":
		m.sel[m.focus]++
	case "h":
		m.history = !m.history
		m.sel[panelSensors], m.top[panelSensors] = 0, 0
	case "c":
		return m.copyDrop()
	case "r":
		return m.refresh()
	}
	return nil
}

// tick redraws (the view reads the clock) and starts the collectors that are due.
func (m *Model) tick() tea.Cmd {
	now := m.opt.Now()
	cmds := []tea.Cmd{tickCmd()}
	for i := range m.timers {
		if t := &m.timers[i]; !t.inflight && now.Sub(t.last) >= timerEvery[i] {
			t.last, t.inflight = now, true
			cmds = append(cmds, m.collectorCmd(i))
		}
	}
	cmds = append(cmds, m.postureTick(now), m.viaTick(now), m.appsTick(now))
	return tea.Batch(cmds...)
}

// refresh re-runs every collector now. The 10 minute backfill stands in for the
// sensor log (the long one would put the loading note back for several seconds); the stream
// itself needs no refresh.
func (m *Model) refresh() tea.Cmd {
	now := m.opt.Now()
	cmds := []tea.Cmd{m.backfillCmd(tagRecent, recentBackfill), m.pidsCmd()}
	for i := range m.timers {
		m.timers[i] = timer{last: now, inflight: true}
		cmds = append(cmds, m.collectorCmd(i))
	}
	return tea.Batch(cmds...)
}

func (m *Model) onStream(it streamItem) tea.Cmd {
	wait := waitStream(m.ctx, m.streamCh)
	switch {
	case it.down:
		m.streamDown = true
		m.streamErr = ""
		if it.err != nil {
			m.streamErr = firstLine(it.err.Error())
		}
		m.streamFailures++
		restart := tea.Tick(backoff(m.streamFailures), func(time.Time) tea.Msg { return streamRestartMsg{} })
		return tea.Batch(wait, restart)
	case it.hasEvent:
		m.streamDown, m.streamErr, m.streamFailures = false, "", 0
		m.log.Merge([]sensors.Event{it.ev})
		m.malformed["stream"] += it.malformed
	default:
		m.malformed["stream"] += it.malformed
	}
	return tea.Batch(wait, m.recompute())
}

func (m *Model) onListeners(msg listenersMsg) {
	m.timers[tListeners].inflight = false
	m.listenersLoaded = true
	if msg.err != nil {
		m.listeners, m.listenersErr = nil, firstLine(msg.err.Error())
	} else {
		m.listeners, m.listenersErr = msg.ls, ""
	}
	air := services.AirPlay(m.listeners, msg.err)
	m.airplay = &air
}

// recompute rebuilds the sensor state from the whole log. It returns the command that
// resolves PIDs when the set of active (kind, bundle id) keys changed.
func (m *Model) recompute() tea.Cmd {
	prev := bundleIDs(m.state.Active)
	st := sensors.Reduce(m.log.Events())
	if st.Active == nil {
		st.Active = []model.Hold{}
	}
	if st.History == nil {
		st.History = []model.Interval{}
	}
	for _, n := range m.malformed {
		st.FormatFailures += n
	}
	for _, tag := range []string{tagRecent, tagHistory} {
		if e := firstLine(m.sensorErrs[tag]); e != "" {
			st.Err = e
			break
		}
	}
	m.state = st

	keys := activeKeys(st.Active)
	changed := keys != m.keys
	if changed {
		m.keys = keys
		now := bundleIDs(st.Active)
		for id := range m.pidMap {
			if !prev[id] || !now[id] {
				delete(m.pidMap, id) // a new holder: the old PIDs may belong to a dead process
			}
		}
		m.pruneVia()
	}
	m.applyPIDs()
	if changed {
		return m.pidsCmd()
	}
	return nil
}

func (m *Model) applyPIDs() {
	for i, h := range m.state.Active {
		if pids, ok := m.pidMap[h.BundleID]; ok {
			m.state.Active[i].PIDs = pids
		}
		info := m.viaMap[holdKey{h.Kind, h.BundleID}] // absent means no attribution
		m.state.Active[i].Via, m.state.Active[i].HolderPID = info.via, info.holder
	}
}

func bundleIDs(holds []model.Hold) map[string]bool {
	out := make(map[string]bool, len(holds))
	for _, h := range holds {
		out[h.BundleID] = true
	}
	return out
}

func activeKeys(holds []model.Hold) string {
	keys := make([]string, len(holds))
	for i, h := range holds {
		keys[i] = string(h.Kind) + "\x00" + h.BundleID
	}
	sort.Strings(keys)
	return strings.Join(keys, "\n")
}

// copyDrop sends the Selected strip's `to drop:` text to pbcopy.
func (m *Model) copyDrop() tea.Cmd {
	text := m.selection().drop
	if text == "" {
		return m.setNote("nothing to copy")
	}
	return m.copyText(text)
}

// copyText sends text to pbcopy.
func (m *Model) copyText(text string) tea.Cmd {
	ctx, r := m.ctx, m.r
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, pbcopyTimeout)
		defer cancel()
		res, err := r.RunStdin(ctx, []byte(text), pbcopyPath)
		if err == nil && res.ExitCode != 0 {
			err = fmt.Errorf("pbcopy exit %d", res.ExitCode)
		}
		return copyMsg{err: err}
	}
}

// setNote shows a footer message for noteFor. A later note outlives an earlier one's timer.
func (m *Model) setNote(s string) tea.Cmd {
	m.noteSeq++
	m.note = s
	seq := m.noteSeq
	return tea.Tick(noteFor, func(time.Time) tea.Msg { return clearNoteMsg{seq: seq} })
}
