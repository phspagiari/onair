package tui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/phspagiari/onair/internal/format"
	"github.com/phspagiari/onair/internal/model"
)

const (
	minWidth  = 40
	minHeight = 16

	cursor   = "›"
	maxBindW = 15
	maxCmdW  = 24
	portW    = 5 // widest TCP port, 65535
	clockW   = 5 // "15:04"
	tooSmall = "terminal too small"
	keysHint = " tab panel · ↑↓ row · h %s · c copy · r refresh · q quit"
	// The posture views copy the row's hint, the text of its last Selected line.
	keysNetwork = " ↑↓ row · t tls check · c copy hint · r refresh · q quit"
	keysPosture = " ↑↓ row · c copy hint · r refresh · q quit"
	noteSep     = " · "
	boxBorder   = 4 // two border columns and one column of padding each side
)

// View renders every panel as a line of exactly the terminal width at most, and never
// more lines than the terminal height. Nothing wraps: every cell is truncated first.
func (m Model) View() string {
	if m.width == 0 || m.height == 0 {
		return "" // no WindowSizeMsg yet
	}
	if m.width < minWidth || m.height < minHeight {
		return trunc(tooSmall, m.width)
	}
	switch m.view {
	case viewLive:
	case viewApps:
		return m.appsView()
	default:
		return m.postureView()
	}
	sH, shH, lH := m.layout()
	lines := []string{m.header()}
	lines = append(lines, m.sensorsBox(sH)...)
	lines = append(lines, m.sharingBox(shH)...)
	lines = append(lines, m.listenersBox(lH)...)
	lines = append(lines, m.selectedBox()...)
	lines = append(lines, m.footer())
	return strings.Join(lines, "\n")
}

// header is the host, the three view names with the active one in brackets, and the
// clock. When they do not fit together the host goes first, then the view names are
// shortened to numbers.
func (m Model) header() string {
	right := m.local(m.opt.Now()).Format("15:04:05") + " "
	full, compact := m.tabs(false), m.tabs(true)
	cands := []string{
		styleBold.Render(" onair · "+format.Clean(m.opt.Host)) + "    " + full,
		styleBold.Render(" onair") + "    " + full,
		" " + full,
		styleBold.Render(" onair") + "  " + compact,
		" " + compact,
	}
	line := cands[len(cands)-1] // the last one is what is left when nothing fits; padTo cuts it
	for _, c := range cands {
		if lipgloss.Width(c)+1+lipgloss.Width(right) <= m.width {
			line = c
			break
		}
	}
	gap := max(m.width-lipgloss.Width(line)-lipgloss.Width(right), 1)
	return padTo(line+strings.Repeat(" ", gap)+right, m.width)
}

// tabs are "1 Live  [2 Network]  3 Device  4 Browser"; compact names only the active view.
func (m Model) tabs(compact bool) string {
	parts := make([]string, numViews)
	for v := range numViews {
		label := fmt.Sprintf("%d %s", v+1, viewNames[v])
		switch {
		case v == m.view:
			label = styleBold.Render("[" + label + "]")
		case compact:
			label = fmt.Sprint(v + 1)
		}
		parts[v] = label
	}
	sep := "  "
	if compact {
		sep = " "
	}
	return strings.Join(parts, sep)
}

func (m Model) footer() string {
	var keys string
	switch m.view {
	case viewNetwork:
		keys = keysNetwork
	case viewDevice, viewBrowser:
		keys = keysPosture
	case viewApps:
		switch {
		case m.apps.filtering:
			keys = keysAppsFilter
		case m.apps.open:
			keys = keysAppsDetail
		default:
			keys = keysApps
		}
	default:
		hint := "history"
		if m.history {
			hint = "current"
		}
		keys = fmt.Sprintf(keysHint, hint)
	}
	if m.note == "" {
		return padTo(styleDim.Render(trunc(keys, m.width)), m.width)
	}
	note := trunc(format.Clean(m.note), m.width-2) + " "
	keys = trunc(keys, m.width-lipgloss.Width(note)-1)
	gap := max(m.width-lipgloss.Width(keys)-lipgloss.Width(note), 1)
	return padTo(styleDim.Render(keys)+strings.Repeat(" ", gap)+styleWarn.Render(note), m.width)
}

// --- panels ---

func (m Model) sensorsBox(h int) []string {
	title := "Sensors"
	lines := m.sensorLines(m.width - boxBorder)
	if m.history {
		title += " · history"
	}
	var notes []string
	warn := false
	if m.state.Err != "" {
		notes, warn = append(notes, m.state.Err), true
	}
	if m.state.FormatFailures > 0 {
		notes, warn = append(notes, "log format changed?"), true
	}
	if m.streamDown {
		down := "stream down, retrying"
		if m.streamErr != "" {
			down = "stream down: " + m.streamErr + ", retrying"
		}
		notes, warn = append(notes, down), true
	}
	if m.loadingHistory {
		notes = append(notes, "loading history…")
	}
	return m.box(title, panelSensors, h, lines, notes, warn)
}

func (m Model) sharingBox(h int) []string {
	var notes []string
	for _, s := range m.serviceRows() {
		if e := firstLine(s.Err); e != "" {
			notes = append(notes, s.Label+": "+e)
			break
		}
	}
	return m.box("Sharing", panelSharing, h, m.sharingLines(m.width-boxBorder), notes, len(notes) > 0)
}

func (m Model) listenersBox(h int) []string {
	var notes []string
	switch {
	case m.listenersErr != "":
		notes = append(notes, m.listenersErr)
	case !m.opt.Root:
		notes = append(notes, "own processes only · sudo to see all")
	}
	return m.box("Listeners", panelListeners, h, m.listenerLines(m.width-boxBorder), notes, m.listenersErr != "")
}

func (m Model) selectedBox() []string {
	iw := m.width - boxBorder
	sel := m.selection()
	third := ""
	if sel.drop != "" {
		third = styleDim.Render("to drop: ") + sel.drop
	}
	lines := []string{styleBold.Render(trunc(sel.l1, iw)), trunc(sel.l2, iw), trunc(third, iw)}
	return renderBox("Selected", false, m.width, 5, lines, "", false)
}

// box windows lines to the panel's visible rows and draws the border, with the
// scroll position and notes in the bottom edge.
func (m Model) box(title string, p panelID, h int, lines []string, notes []string, warn bool) []string {
	vis := max(h-2, 1)
	top := m.top[p]
	end := min(top+vis, len(lines))
	if len(lines) > vis {
		notes = append([]string{fmt.Sprintf("%d-%d of %d", top+1, end, len(lines))}, notes...)
	}
	return renderBox(title, m.focus == p, m.width, h, lines[min(top, end):end], strings.Join(notes, noteSep), warn)
}

// renderBox draws a rounded border w wide and exactly h lines tall around lines
// (already styled, any width: they are truncated and padded to the inside).
func renderBox(title string, focused bool, w, h int, lines []string, note string, warn bool) []string {
	bs := styleDim
	if focused {
		bs = styleAccent
	}
	title = trunc(title, w-6)
	out := make([]string, 0, h)
	out = append(out, bs.Render("╭ ")+styleBold.Render(title)+bs.Render(" "+strings.Repeat("─", max(w-lipgloss.Width(title)-4, 0))+"╮"))
	for i := range h - 2 {
		body := ""
		if i < len(lines) {
			body = lines[i]
		}
		out = append(out, bs.Render("│")+" "+padTo(body, w-boxBorder)+" "+bs.Render("│"))
	}
	if note == "" {
		return append(out, bs.Render("╰"+strings.Repeat("─", w-2)+"╯"))
	}
	note = trunc(format.Clean(note), w-6) // notes quote error text
	ns := styleDim
	if warn {
		ns = styleWarn
	}
	fill := strings.Repeat("─", max(w-lipgloss.Width(note)-5, 1))
	return append(out, bs.Render("╰"+fill+" ")+ns.Render(note)+bs.Render(" ─╯"))
}

// --- rows ---

// row prefixes the cursor slot (the selection marker, only in the focused panel).
func row(selected bool, body string) string {
	if selected {
		return styleAccent.Bold(true).Render(cursor) + " " + body
	}
	return "  " + body
}

func (m Model) sensorLines(iw int) []string {
	if m.history {
		return m.historyLines(iw)
	}
	now := m.opt.Now()
	rows := m.sensorRows()
	lw, aw := 0, 0
	for _, r := range rows {
		lw = max(lw, lipgloss.Width(r.kind.Label()))
		if r.hold >= 0 {
			aw = max(aw, lipgloss.Width(format.HoldAge(m.state.Active[r.hold], now)))
		}
	}
	nw := max(iw-2-2-lw-2-2-aw-2-clockW, 6)
	out := make([]string, len(rows))
	for i, r := range rows {
		label := pr(r.kind.Label(), lw)
		var body string
		switch {
		case !m.state.Known:
			body = styleDim.Render("?") + " " + label + "  " + styleDim.Render("unknown")
		case r.hold < 0:
			body = styleDim.Render("○") + " " + label + "  " + styleDim.Render("—")
		default:
			h := m.state.Active[r.hold]
			at := ""
			if h.SinceKnown {
				at = m.local(h.Since).Format("15:04")
			}
			body = styleActive.Render("●") + " " + label + "  " + pr(holdName(h, nw), nw) + "  " + pl(format.HoldAge(h, now), aw) + "  " + at
		}
		out[i] = row(m.focus == panelSensors && i == m.sel[panelSensors], body)
	}
	return out
}

func (m Model) historyLines(iw int) []string {
	hist := m.state.History
	if len(hist) == 0 {
		msg := "no sensor held in this window"
		if !m.state.Known {
			msg = "unknown"
		}
		return []string{row(false, styleDim.Render(msg))}
	}
	type cells struct{ label, name, start, end, dur string }
	rows := make([]cells, len(hist))
	var lw, sw, ew, dw int
	for i, iv := range hist {
		c := cells{label: iv.Kind.Label(), name: format.Clean(iv.Name), start: "—", end: m.clock(iv.End), dur: format.Duration(iv.End.Sub(iv.Start))}
		if iv.StartKnown {
			c.start = m.clock(iv.Start)
		} else {
			c.dur = "≥ " + c.dur
		}
		rows[i] = c
		lw, sw = max(lw, lipgloss.Width(c.label)), max(sw, lipgloss.Width(c.start))
		ew, dw = max(ew, lipgloss.Width(c.end)), max(dw, lipgloss.Width(c.dur))
	}
	nw := max(iw-2-lw-2-2-sw-2-ew-2-dw, 6)
	out := make([]string, len(rows))
	for i, c := range rows {
		body := pr(c.label, lw) + "  " + pr(c.name, nw) + "  " + pl(c.start, sw) + "  " + pl(c.end, ew) + "  " + pl(c.dur, dw)
		out[i] = row(m.focus == panelSensors && i == m.sel[panelSensors], body)
	}
	return out
}

func (m Model) sharingLines(iw int) []string {
	rows := m.serviceRows()
	lw := 0
	for _, s := range rows {
		lw = max(lw, lipgloss.Width(format.Clean(s.Label)))
	}
	out := make([]string, len(rows))
	for i, s := range rows {
		dot, st := styleDim.Render("?"), styleDim
		switch s.State {
		case model.On:
			dot, st = styleWarn.Render("●"), styleWarn
		case model.Off:
			dot = styleDim.Render("○")
		}
		body := dot + " " + pr(format.Clean(s.Label), lw) + "  " + st.Render(format.Clean(format.ServiceState(s)))
		out[i] = row(m.focus == panelSharing && i == m.sel[panelSharing], body)
	}
	return out
}

func (m Model) listenerLines(iw int) []string {
	switch {
	case m.listenersErr != "":
		return []string{row(false, styleDim.Render("? unknown"))}
	case !m.listenersLoaded:
		return []string{row(false, styleDim.Render("loading…"))}
	case len(m.listeners) == 0:
		return []string{row(false, styleDim.Render("none"))}
	}
	var bw, cw, pw int
	for _, l := range m.listeners {
		bw = min(max(bw, lipgloss.Width(format.Clean(l.Bind))), maxBindW)
		cw = min(max(cw, lipgloss.Width(format.Clean(l.Command))), maxCmdW)
		pw = max(pw, len(strconv.Itoa(l.PID)))
	}
	out := make([]string, len(m.listeners))
	for i, l := range m.listeners {
		plain := trunc(pl(strconv.Itoa(l.Port), portW)+"  "+pr(format.Clean(l.Bind), bw)+"  "+pr(format.Clean(l.Command), cw)+"  "+pl(strconv.Itoa(l.PID), pw)+"  "+format.Clean(l.User), iw-2)
		st := lipgloss.NewStyle()
		switch l.Scope {
		case "all":
			st = styleWarn
		case "loopback":
			st = styleDim
		}
		out[i] = row(m.focus == panelListeners && i == m.sel[panelListeners], st.Render(plain))
	}
	return out
}

// --- cell helpers: all width-aware, so wide characters keep columns aligned ---

// trunc cuts s to at most w columns, ending in … when it had to cut. It leaves ANSI
// sequences intact (Lip Gloss does the cutting). Cutting through a wide character
// can leave the result one column short of w; padTo makes up for it.
func trunc(s string, w int) string {
	switch {
	case w <= 0:
		return ""
	case lipgloss.Width(s) <= w:
		return s
	case w == 1:
		return "…" // MaxWidth(0) would mean "no limit"
	}
	return lipgloss.NewStyle().MaxWidth(w-1).Render(s) + "…"
}

// pr truncates then pads s on the right to exactly w columns.
func pr(s string, w int) string { return padTo(s, w) }

// pl truncates then pads s on the left to exactly w columns.
func pl(s string, w int) string {
	s = trunc(s, w)
	return strings.Repeat(" ", max(w-lipgloss.Width(s), 0)) + s
}

func padTo(s string, w int) string {
	s = trunc(s, w)
	return s + strings.Repeat(" ", max(w-lipgloss.Width(s), 0))
}
