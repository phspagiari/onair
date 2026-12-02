package rows

import (
	"reflect"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/phspagiari/onair/internal/model"
)

// evil carries a screen clear, an OSC 52 clipboard write, a C1 CSI, DEL, CR, LF and a
// byte that is not UTF-8.
const evil = "\x1b[2J\x1b]52;c;AAAA\x07\u009b31m\x7f\r\nevil\xff"

// fillStrings sets every plain string below v to evil, gives every slice one element
// and allocates every pointer. Named string types (model.Tri, model.Kind) are left
// alone: they are enums the program renders itself.
func fillStrings(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.Type() == reflect.TypeOf("") {
			v.SetString(evil)
		}
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		fillStrings(s.Index(0))
		v.Set(s)
	case reflect.Ptr:
		p := reflect.New(v.Type().Elem())
		fillStrings(p.Elem())
		v.Set(p)
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			v.Set(reflect.ValueOf(time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)))
			return
		}
		for i := range v.NumField() {
			fillStrings(v.Field(i))
		}
	}
}

func hostileNetwork() model.Network {
	var n model.Network
	fillStrings(reflect.ValueOf(&n).Elem())
	n.Firewall = model.On
	return n
}

func hostileManagement() model.Management {
	var m model.Management
	fillStrings(reflect.ValueOf(&m).Elem())
	return m
}

// assertDisplaySafe fails when any text a row can show carries a control character
// (including a newline: a cell is one line) or invalid UTF-8.
func assertDisplaySafe(t *testing.T, where string, rs []Row) {
	t.Helper()
	check := func(what, s string) {
		if !utf8.ValidString(s) {
			t.Errorf("%s %s: invalid UTF-8 in %q", where, what, s)
		}
		for _, r := range s {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
				t.Errorf("%s %s: control character %U in %q", where, what, r, s)
				return
			}
		}
	}
	for _, r := range rs {
		for _, c := range r.Cells {
			check("cell", c)
		}
		for _, d := range r.Detail {
			check("detail", d)
		}
		check("hint", r.Hint)
		check("marker", r.Marker)
	}
}

func allRows(ss []Section) []Row {
	var out []Row
	for _, s := range ss {
		out = append(out, s.Rows...)
	}
	return out
}

func TestHostileNetworkIsDisplaySafe(t *testing.T) {
	n := hostileNetwork()
	ss := Network(n, nil, model.Management{})
	rs := allRows(ss)
	if len(rs) < 15 {
		t.Fatalf("only %d rows: the hostile data did not reach the rows", len(rs))
	}
	assertDisplaySafe(t, "Network", rs)
}

func TestHostileManagementIsDisplaySafe(t *testing.T) {
	m := hostileManagement()
	dev, br := allRows(Device(m, model.Network{})), allRows(Browser(m))
	if len(dev) < 6 || len(br) < 3 {
		t.Fatalf("only %d device and %d browser rows", len(dev), len(br))
	}
	assertDisplaySafe(t, "Device", dev)
	assertDisplaySafe(t, "Browser", br)
	assertDisplaySafe(t, "ProfilesSummary", ProfilesSummary(m))
	assertDisplaySafe(t, "DomainsSummary", DomainsSummary(m))
}

// A certificate chain is chosen by whoever answers the handshake.
func TestTLSIssuerFromTheWireIsDisplaySafe(t *testing.T) {
	n := model.Network{TLS: []model.TLSResult{
		{Host: "www.apple.com", IssuerOrg: evil, IssuerCN: "\x1b]52;c;AAAA\x07evil"},
		{Host: "github.com", IssuerCN: "\x1b]52;c;AAAA\x07evil"},
		{Host: "www.google.com", LocalCA: "\u009b31m", IssuerOrg: evil},
		{Host: "www.wikipedia.org", Err: "tls: " + evil},
	}}
	at := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	n.TLSCheckedAt = &at
	rs := section(t, Network(n, nil, model.Management{}), "TLS CHECK").Rows
	assertDisplaySafe(t, "TLS", rs)
	var found bool
	for _, r := range rs {
		for _, c := range r.Cells {
			found = found || c == " ]52;c;AAAA evil"
		}
	}
	if !found {
		t.Errorf("the issuer common name should show with its controls replaced by spaces: %q", cells(section(t, Network(n, nil, model.Management{}), "TLS CHECK")))
	}
}

// Display cleaning must not change the data it was given: --json carries the values as read.
func TestRowsDoNotMutateTheirInput(t *testing.T) {
	n := hostileNetwork()
	m := hostileManagement()
	wantN, wantM := hostileNetwork(), hostileManagement()
	Network(n, nil, m)
	Device(m, n)
	Browser(m)
	ProfilesSummary(m)
	DomainsSummary(m)
	if !reflect.DeepEqual(n, wantN) || !reflect.DeepEqual(m, wantM) {
		t.Error("building rows changed the model it was given")
	}
}

// An extension's name and its profile's name are chosen by whoever wrote the extension
// and the person who named the profile; neither may reach a terminal as a control sequence.
func TestBrowserExtensionNameAndProfileAreDisplaySafe(t *testing.T) {
	const hostile = "\x1b]8;;http://x\x07Evil"
	m := model.Management{BrowserExtensions: []model.BrowserExtension{{
		Browser: "com.google.Chrome", Profile: hostile, ProfileDir: "Default", ID: "aaaabbbbccccddddeeeeffffgggghhhh",
		Name: hostile, Version: "1.0", Source: "user", Enabled: true, AllSites: true,
	}}}
	want := m
	want.BrowserExtensions = append([]model.BrowserExtension(nil), m.BrowserExtensions...)

	var rs []Row
	for _, s := range Browser(m) {
		if s.Title == TitleBrowserExtensions {
			rs = s.Rows
		}
	}
	if len(rs) != 1 || len(rs[0].Cells) != 3 {
		t.Fatalf("rows = %+v", rs)
	}
	assertDisplaySafe(t, "Browser", rs)
	if got := rs[0].Cells[1]; got != " ]8;;http://x Evil" {
		t.Errorf("name shown as %q", got)
	}
	if !reflect.DeepEqual(m, want) || m.BrowserExtensions[0].Name != hostile {
		t.Error("building rows changed the extension it was given")
	}
}
