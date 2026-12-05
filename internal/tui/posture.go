package tui

import (
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/phspagiari/onair/internal/collect"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/network"
	"github.com/phspagiari/onair/internal/rows"
)

// The Network, Device and Browser views (2 to 4) show the posture of the Mac: what sits
// in the traffic path, how the device is managed and what its browsers run. All three
// read one collect.Posture result.

type viewID int

const (
	viewLive viewID = iota
	viewNetwork
	viewDevice
	viewBrowser
	viewApps
	numViews
)

var viewNames = [numViews]string{"Live", "Network", "Device", "Browser", "Apps"}

const (
	postureEvery  = 60 * time.Second // reload while a posture view is visible
	stripContent  = 5                // content lines of the Selected strip in the posture views ...
	stripShort    = 3                // ... and when the terminal is short
	stripTallFrom = 26               // terminal height from which the tall strip is used
	hintPrefix    = "hint: "
)

// posture is the state of the posture views (2 to 4).
type posture struct {
	loaded   bool // a result arrived; until then the panels say loading…
	inflight bool
	seq      int       // the latest load issued; older results are ignored
	last     time.Time // when the latest load started

	net   model.Network
	mgmt  model.Management
	certs []*x509.Certificate // the System-keychain CAs the TLS check compares chains against

	tlsRunning bool
}

// Messages of the posture loader and the TLS check.
type (
	postureMsg struct {
		seq   int
		net   model.Network
		mgmt  model.Management
		certs []*x509.Certificate
	}
	tlsMsg struct {
		results []model.TLSResult
		at      *time.Time
	}
)

// postureCmd loads the posture. The result carries the sequence number it was issued
// with, so a slow load cannot overwrite a newer one.
func (m *Model) postureCmd() tea.Cmd {
	m.post.seq++
	m.post.inflight = true
	m.post.last = m.opt.Now()
	seq := m.post.seq
	ctx, r := m.ctx, m.r
	in := collect.PostureInput{ReadDir: m.opt.ReadDir, ReadFile: m.opt.ReadFile, Home: m.opt.Home, ReadTail: m.opt.ReadTail, ReadAtMost: m.opt.ReadAtMost}
	return func() tea.Msg {
		n, mg, certs := collect.Posture(ctx, r, in)
		return postureMsg{seq: seq, net: n, mgmt: mg, certs: certs}
	}
}

// onPosture takes a posture result; it reports whether the result was the latest.
func (m *Model) onPosture(msg postureMsg) bool {
	if msg.seq != m.post.seq {
		return false
	}
	m.post.inflight = false
	if old := m.post.net; old.TLSCheckedAt != nil { // results stay until the next t
		msg.net.TLS, msg.net.TLSCheckedAt = old.TLS, old.TLSCheckedAt
	}
	m.post.net, m.post.mgmt, m.post.certs = msg.net, msg.mgmt, msg.certs
	m.post.loaded = true
	return true
}

// tlsCmd starts the TLS check: the only place onair opens a network connection, and
// only from the t key in the Network view. It runs on a copy of the network data
// through collect.RunTLSCheck, the same code `status --tls` uses, so both print the
// same verdicts.
func (m *Model) tlsCmd() tea.Cmd {
	switch {
	case m.post.tlsRunning:
		return nil
	case !m.post.loaded:
		// Without the System-keychain CAs "no local CA matched" proves nothing.
		return m.setNote("network data is still loading")
	}
	m.post.tlsRunning = true
	n, certs := m.post.net, m.post.certs
	ctx, chain, now := m.ctx, m.opt.Chain, m.opt.Now
	return func() tea.Msg {
		collect.RunTLSCheck(ctx, &n, certs, chain, now)
		return tlsMsg{results: n.TLS, at: n.TLSCheckedAt}
	}
}

func (m *Model) onTLS(msg tlsMsg) {
	m.post.tlsRunning = false
	m.post.net.TLS, m.post.net.TLSCheckedAt = msg.results, msg.at
}

// setView switches the view. The first time a posture view opens, the posture loads;
// the first time the Apps view opens, so does the list of running applications.
func (m *Model) setView(v viewID) tea.Cmd {
	m.view = v
	var cmds []tea.Cmd
	if v != viewLive && !m.post.loaded && !m.post.inflight {
		cmds = append(cmds, m.postureCmd())
	}
	if v == viewApps && !m.apps.loaded && !m.apps.inflight {
		cmds = append(cmds, m.appsListCmd())
	}
	if v == viewApps && m.apps.open {
		// The detail did not follow the posture while another view was shown.
		cmds = append(cmds, m.exposeCmd(m.apps.openApp))
	}
	return tea.Batch(cmds...)
}

// postureTick reloads the posture once a minute while a posture view is visible.
func (m *Model) postureTick(now time.Time) tea.Cmd {
	if m.view == viewLive || m.post.inflight || now.Sub(m.post.last) < postureEvery {
		return nil
	}
	return m.postureCmd()
}

// viewKey handles the keys of the posture views: tab, shift+tab and h do nothing there.
func (m *Model) viewKey(k string) tea.Cmd {
	switch k {
	case "up", "k":
		m.vsel[m.view] = moveSel(m.items(), m.vsel[m.view], -1)
	case "down", "j":
		m.vsel[m.view] = moveSel(m.items(), m.vsel[m.view], 1)
	case "r":
		return m.postureCmd()
	case "c":
		if hint := m.selectedRow().Hint; hint != "" {
			return m.copyText(hint)
		}
	case "t":
		if m.view == viewNetwork {
			return m.tlsCmd()
		}
	}
	return nil
}

// --- derived data ---

// sections are the sections of the current view; nil until the posture arrives. In the
// Apps view they are the open application's detail.
func (m Model) sections() []rows.Section {
	if m.view == viewApps {
		return m.appSections()
	}
	if !m.post.loaded {
		return nil
	}
	switch m.view {
	case viewDevice:
		return rows.Device(m.post.mgmt, m.post.net)
	case viewBrowser:
		return rows.Browser(m.post.mgmt)
	}
	secs := rows.Network(m.post.net, m.opt.Now().Location(), m.post.mgmt)
	for i := range secs {
		if secs[i].Title == rows.TitleTLS {
			secs[i].Rows = m.tlsRows(secs[i].Rows)
		}
	}
	return secs
}

// tlsRows are the rows of the TLS CHECK section: an invitation before the first check,
// a note while it runs, the results afterwards.
func (m Model) tlsRows(results []rows.Row) []rows.Row {
	switch {
	case m.post.tlsRunning:
		return []rows.Row{{Cells: []string{"checking…"}}}
	case m.post.net.TLSCheckedAt == nil:
		return []rows.Row{{Cells: []string{fmt.Sprintf("press t: one handshake each to %d public hosts", len(network.TLSHosts))}}}
	}
	return results
}

func (m Model) items() []item { return flatten(m.sections()) }

// selectedRow is the highlighted row of the current view; the zero Row when there is none.
func (m Model) selectedRow() rows.Row {
	items := m.items()
	if i := m.vsel[m.view]; i >= 0 && i < len(items) && !items[i].isTitle() {
		return items[i].row
	}
	return rows.Row{}
}

// stripLines is the number of content lines of the Selected strip in the posture views.
func (m Model) stripLines() int {
	if m.height >= stripTallFrom {
		return stripContent
	}
	return stripShort
}

// panelHeight is the height, border included, of the panel of a posture view.
func (m Model) panelHeight() int {
	return max(m.height-2-(m.stripLines()+border), border+1)
}

// fixupPosture clamps the selection of the current view and scrolls it into sight.
func (m *Model) fixupPosture() {
	items := m.items()
	v := m.view
	m.vsel[v] = selectableFrom(items, m.vsel[v])
	m.vtop[v] = scrollTop(items, m.vsel[v], m.vtop[v], max(m.panelHeight()-border, 1))
}

// --- rendering ---

func (m Model) postureView() string {
	lines := []string{m.header()}
	lines = append(lines, m.postureBox()...)
	lines = append(lines, m.postureStrip()...)
	lines = append(lines, m.footer())
	return strings.Join(lines, "\n")
}

func (m Model) postureBox() []string {
	h := m.panelHeight()
	vis := max(h-border, 1)
	var lines []string
	var notes string
	if !m.viewLoaded() {
		lines = []string{row(false, styleDim.Render("loading…"))}
	} else {
		items := m.items()
		top := m.vtop[m.view]
		lines = sectionLines(items, m.vsel[m.view], top, vis, m.width-boxBorder)
		notes = indicator(items, top, vis)
	}
	title := viewNames[m.view]
	if m.view == viewApps {
		title = m.appsTitle()
	}
	return renderBox(title, true, m.width, h, lines, notes, false)
}

// viewLoaded is true once the current posture view has its data: the posture, or, in
// the Apps view, the open application's first exposure.
func (m Model) viewLoaded() bool {
	if m.view == viewApps {
		_, ok := m.apps.cache[m.apps.openApp.Path]
		return ok
	}
	return m.post.loaded
}

// postureStrip is the Selected strip: the row's label, its detail lines, and its hint
// as the last line.
func (m Model) postureStrip() []string {
	iw, n := m.width-boxBorder, m.stripLines()
	title, body := "loading…", []string(nil)
	if m.viewLoaded() {
		r := m.selectedRow()
		if len(r.Cells) == 1 && len(r.Detail) == 0 && r.Hint == "" && lipgloss.Width(r.Cells[0]) > iw {
			// A sentence (the app summary) is read whole here: the list cuts it.
			wrapped := wrapWords(r.Cells[0], iw)
			if len(wrapped) > n { // the strip is too short: say the sentence goes on
				wrapped = wrapped[:n]
				wrapped[n-1] = trunc(wrapped[n-1]+" …", iw)
			}
			title, body = wrapped[0], wrapped[1:]
		} else {
			title, body = m.rowStrip(r, n-1)
		}
	}
	lines := []string{styleBold.Render(trunc(title, iw))}
	for _, l := range body {
		lines = append(lines, trunc(l, iw))
	}
	return renderBox("Selected", false, m.width, n+border, lines, "", false)
}

// wrapWords breaks s at spaces into lines at most w columns wide; a word wider than w
// is a line of its own (and is cut when shown). It always returns at least one line.
func wrapWords(s string, w int) []string {
	var out []string
	cur := ""
	for _, word := range strings.Fields(s) {
		switch {
		case cur == "":
			cur = word
		case lipgloss.Width(cur)+1+lipgloss.Width(word) <= w:
			cur += " " + word
		default:
			out = append(out, cur)
			cur = word
		}
	}
	return append(out, cur)
}

// rowStrip is the title and at most room lines below it. The hint, when there is one,
// is always the last of them; the detail lines give way for it.
func (m Model) rowStrip(r rows.Row, room int) (string, []string) {
	if len(r.Cells) == 0 {
		return "none", nil
	}
	title := r.Cells[0]
	if len(r.Cells) > 1 {
		title += " · " + r.Cells[1]
	}
	detail := r.Detail
	if r.Hint != "" {
		detail = detail[:min(len(detail), room-1)]
		return title, append(append([]string{}, detail...), styleDim.Render(hintPrefix)+r.Hint)
	}
	return title, detail[:min(len(detail), room)]
}
