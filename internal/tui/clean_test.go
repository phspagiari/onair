package tui

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
)

// evil carries a screen clear, an OSC 52 clipboard write, a C1 CSI, DEL, CR, LF and a
// byte that is not UTF-8.
const evil = "\x1b[2J\x1b]52;c;AAAA\x07\u009b31m\x7f\r\nevil\xff"

// assertTerminalSafe fails on any control character, a newline between lines aside, or
// invalid UTF-8. The tests run with no colour profile, so a legitimate style sequence
// never appears: any escape in a frame came from the data.
func assertTerminalSafe(t *testing.T, what, frame string) {
	t.Helper()
	if !utf8.ValidString(frame) {
		t.Errorf("%s: invalid UTF-8 in the frame", what)
	}
	for i, line := range strings.Split(frame, "\n") {
		for _, r := range line {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
				t.Errorf("%s: control character %U on line %d: %q", what, r, i+1, line)
				return
			}
		}
	}
}

func hostileLive(w, h int) Model {
	m := fixture(w, h)
	m.opt.Host = evil
	a := m.state.Active
	a[0].Name, a[0].BundleID = evil, evil
	a[1].Name, a[1].BundleID = evil, evil
	a[1].Via = &model.Via{Origin: "https://" + evil, Profile: evil, Confidence: model.ConfLikely}
	a[2].Via = &model.Via{Origin: "https://" + evil, Profile: evil, Confidence: model.ConfLastUsed, LastUsed: t0.Add(-time.Hour)}
	m.state.History[0].Name, m.state.History[0].BundleID = evil, evil
	m.state.Err = evil
	m.state.FormatFailures = 1
	m.pidsErr = evil
	for i := range m.listeners {
		m.listeners[i].Command, m.listeners[i].User, m.listeners[i].Bind = evil, evil, evil
	}
	m.listenersErr = evil
	m.streamDown, m.streamErr = true, evil
	m.note = evil
	m.launchctl[0].Err = evil
	m.launchctl[0].Detail = evil
	m.bluetooth.Err = evil
	return m
}

func TestLiveViewIsTerminalSafe(t *testing.T) {
	for _, size := range [][2]int{{100, 30}, {70, 24}, {40, 16}} {
		for _, history := range []bool{false, true} {
			for _, focus := range []panelID{panelSensors, panelSharing, panelListeners} {
				for _, listenersErr := range []bool{true, false} {
					m := hostileLive(size[0], size[1])
					m.history, m.focus = history, focus
					if !listenersErr {
						m.listenersErr = ""
					}
					for i := range 8 {
						m.sel[focus] = i
						m.fixup()
						name := fmt.Sprintf("live %dx%d history=%v focus=%v row=%d", size[0], size[1], history, focus, i)
						assertTerminalSafe(t, name, m.View())
						sel := m.selection()
						assertTerminalSafe(t, name+" l1", sel.l1)
						assertTerminalSafe(t, name+" l2", sel.l2)
						assertTerminalSafe(t, name+" drop", sel.drop)
					}
				}
			}
		}
	}
}

// Each source on its own, with the row that shows it selected, so a failure names the field.
func TestLiveViewCleansEachSource(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Model)
		focus  panelID
		sel    int
	}{
		{"host name", func(m *Model) { m.opt.Host = evil }, panelSensors, 0},
		{"app name", func(m *Model) { m.state.Active[1].Name = evil }, panelSensors, 1},
		{"bundle id", func(m *Model) { m.state.Active[1].BundleID = evil }, panelSensors, 1},
		{"site origin", func(m *Model) {
			m.state.Active[1].Via = &model.Via{Origin: "https://" + evil, Confidence: model.ConfLikely}
		}, panelSensors, 1},
		{"browser profile", func(m *Model) {
			m.state.Active[1].Via = &model.Via{Origin: "https://meet.example.com", Profile: evil, Confidence: model.ConfLikely}
		}, panelSensors, 1},
		{"listener command", func(m *Model) { m.listeners[0].Command = evil }, panelListeners, 0},
		{"listener user", func(m *Model) { m.listeners[0].User = evil }, panelListeners, 0},
		{"listener bind", func(m *Model) { m.listeners[0].Bind = evil }, panelListeners, 0},
		{"sensor log error", func(m *Model) { m.state.Err = evil }, panelSensors, 0},
		{"process list error", func(m *Model) { m.pidsErr = evil }, panelSensors, 1},
		{"service error", func(m *Model) { m.launchctl[0].Err = evil }, panelSharing, 0},
		{"stream error", func(m *Model) { m.streamDown, m.streamErr = true, evil }, panelSensors, 0},
		{"note", func(m *Model) { m.note = evil }, panelSensors, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := fixture(100, 30)
			c.mutate(&m)
			m.focus, m.sel[c.focus] = c.focus, c.sel
			m.fixup()
			assertTerminalSafe(t, c.name, m.View())
		})
	}
}

// A listener's command and a bystander's error text come from lsof and ps, both of
// which carry whatever a process called itself.
func TestErrorsFromCommandsAreCleanedOnTheWay(t *testing.T) {
	m := newTest(&runner.Fake{})
	m, _ = send(m, listenersMsg{err: errors.New("lsof: " + evil)})
	m, _ = send(m, pidsMsg{seq: m.pidSeq, err: errors.New("ps: " + evil)})
	m, _ = send(m, streamItem{down: true, err: errors.New(evil)})
	assertTerminalSafe(t, "errors", m.View())
}

func opened2(t *testing.T, view string, net model.Network, mgmt model.Management) Model {
	t.Helper()
	m := New(&runner.Fake{}, procs.NewResolver(), Options{Now: func() time.Time { return t0 }, Host: "mbp"})
	m, _ = send(m, tea.WindowSizeMsg{Width: 100, Height: 30})
	m, _ = press(m, runes(view))
	m, _ = send(m, postureMsg{seq: m.post.seq, net: net, mgmt: mgmt})
	return m
}

// The issuer of a certificate chain is chosen by whoever answers the handshake.
func TestNetworkViewShowsAForeignIssuerSafely(t *testing.T) {
	n := testNetwork()
	at := t0
	n.TLSCheckedAt = &at
	n.TLS = []model.TLSResult{
		{Host: "www.apple.com", IssuerCN: "\x1b]52;c;AAAA\x07evil", IssuerOrg: "\u009b31mOrg"},
		{Host: "github.com", Err: evil},
	}
	m := opened2(t, "2", n, testManagement())
	for range 40 {
		m, _ = press(m, runes("j"))
		assertTerminalSafe(t, "network", m.View())
	}
}

func TestDeviceAndBrowserViewsShowForeignNamesSafely(t *testing.T) {
	mg := testManagement()
	mg.Profiles[0].Name = evil
	mg.Profiles[0].Organization = evil
	mg.Profiles[0].Identifier = evil
	mg.ManagedDomains = append(mg.ManagedDomains, evil)
	for i := range mg.Extensions {
		mg.Extensions[i].Name = evil
	}
	mg.ProfilesErr = evil
	for i := range mg.BrowserExtensions {
		mg.BrowserExtensions[i].Name = evil
		mg.BrowserExtensions[i].Profile = evil
	}
	mg.BrowserExtensions[0].ID = evil
	mg.BrowserProfileErrs = []model.BrowserProfileErr{{Browser: "com.google.Chrome", ProfileDir: evil, Err: evil}}
	n := testNetwork()
	n.VPNs[0].Name = evil
	n.CAs[0].Subject = evil
	n.Extensions[0].Name = evil
	n.DNS[0].Domain = evil
	n.Routes[0].Interface = evil
	for _, view := range []string{"2", "3", "4"} {
		m := opened2(t, view, n, mg)
		for range 40 {
			m, _ = press(m, runes("j"))
			assertTerminalSafe(t, "view "+view, m.View())
		}
	}
}
