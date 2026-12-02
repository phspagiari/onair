package status

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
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

// hostileSnapshot is a snapshot in which every string that came from outside the
// program is evil: names, bundle ids, sites, commands, users, errors, issuers.
func hostileSnapshot() model.Snapshot {
	var s model.Snapshot
	fillStrings(reflect.ValueOf(&s).Elem())
	s.TakenAt = time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	s.Sensors.Active[0].Kind = model.KindMic
	s.Sensors.Active[0].PIDs = []int{105}
	s.Sensors.Active[0].Via.Confidence = model.ConfLikely
	s.Sensors.History[0].Kind = model.KindCamera
	s.Services[0].State = model.Unknown
	s.Network.Firewall = model.On
	s.Network.TLSCheckedAt = &s.TakenAt
	return s
}

func assertTerminalSafe(t *testing.T, what, out string) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Errorf("%s: invalid UTF-8 in the output", what)
	}
	for i, line := range strings.Split(out, "\n") {
		for _, r := range line {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
				t.Errorf("%s: control character %U on line %d: %q", what, r, i+1, line)
				return
			}
		}
	}
}

func TestTextIsTerminalSafe(t *testing.T) {
	out := text(t, hostileSnapshot())
	assertTerminalSafe(t, "status text", out)
	// The evil values did reach the output, as text.
	for _, want := range []string{"]52;c;AAAA", "31m", "evil"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q: the hostile data never reached it:\n%s", want, out)
		}
	}
}

// Each source on its own, so a failure names the field that leaks.
func TestTextCleansEachSource(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*model.Snapshot)
	}{
		{"host name", func(s *model.Snapshot) { s.Host = evil }},
		{"app name", func(s *model.Snapshot) { s.Sensors.Active[0].Name = evil }},
		{"bundle id", func(s *model.Snapshot) { s.Sensors.Active[0].BundleID = evil }},
		{"site origin", func(s *model.Snapshot) { s.Sensors.Active[0].Via.Origin = "https://" + evil }},
		{"browser profile", func(s *model.Snapshot) { s.Sensors.Active[0].Via.Profile = evil }},
		{"sensor error", func(s *model.Snapshot) { s.Sensors.Known, s.Sensors.Err = false, evil }},
		{"process list error", func(s *model.Snapshot) { s.Sensors.PIDsErr = evil }},
		{"service error", func(s *model.Snapshot) { s.Services[2].Err = evil }},
		{"listener command", func(s *model.Snapshot) { s.Listeners[0].Command = evil }},
		{"listener user", func(s *model.Snapshot) { s.Listeners[0].User = evil }},
		{"listener bind", func(s *model.Snapshot) { s.Listeners[0].Bind = evil }},
		{"listeners error", func(s *model.Snapshot) { s.Listeners, s.ListenersErr = nil, evil }},
		{"TLS issuer", func(s *model.Snapshot) {
			s.Network.TLS = []model.TLSResult{{Host: "www.apple.com", IssuerCN: "\x1b]52;c;AAAA\x07evil"}}
		}},
		{"security extension bundle id", func(s *model.Snapshot) { s.Management.Extensions[0].BundleID = evil }},
		{"other extension category", func(s *model.Snapshot) { s.Management.Extensions[2].Category = evil }},
		{"moved extension bundle id", func(s *model.Snapshot) {
			s.Management.Extensions[3].BundleID = evil
			s.Network.Configurations[0].Providers = []string{evil}
		}},
		{"extensions error", func(s *model.Snapshot) { s.Management.ExtensionsErr = evil }},
		{"browser extension name", func(s *model.Snapshot) { s.Management.BrowserExtensions[0].Name = evil }},
		{"browser policy error", func(s *model.Snapshot) { s.Management.Browsers[0].Err = evil }},
		{"browser profile error", func(s *model.Snapshot) { s.Management.BrowserProfileErrs[0].Err = evil }},
		{"profile name", func(s *model.Snapshot) { s.Management.Profiles = []model.Profile{{Name: evil, Identifier: evil}} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := fixedSnapshot()
			c.mutate(&s)
			assertTerminalSafe(t, c.name, text(t, s))
		})
	}
}

func TestEvilNameDoesNotBreakTheLayout(t *testing.T) {
	s := fixedSnapshot()
	s.Sensors.Active[0].Name = "Zoom\nforged line"
	out := text(t, s)
	if strings.Contains(out, "\nforged line") {
		t.Errorf("a newline in a name started a line of its own:\n%s", out)
	}
}

// --json keeps the values as read; the encoder escapes them, and no raw control
// character, C1 included, reaches the terminal.
func TestJSONKeepsTheValuesAndEscapesThem(t *testing.T) {
	s := hostileSnapshot()
	var b bytes.Buffer
	if err := JSON(&b, s); err != nil {
		t.Fatal(err)
	}
	for _, r := range b.String() {
		if (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f) {
			t.Fatalf("raw control character %U in the JSON output", r)
		}
	}
	var back model.Snapshot
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	want := strings.ToValidUTF8(evil, "�") // the encoder's own rule for invalid UTF-8
	if back.Network.TLS[0].IssuerCN != want || back.Sensors.Active[0].Name != want {
		t.Errorf("the JSON values were changed: %q", back.Network.TLS[0].IssuerCN)
	}
}
