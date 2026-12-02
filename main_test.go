package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/network"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
	"github.com/phspagiari/onair/internal/sensors"
	"github.com/phspagiari/onair/internal/tui"
)

func testEnv(r runner.Runner) env {
	return env{
		runner: r,
		now:    func() time.Time { return time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC) },
		host:   "mbp-test",
		root:   false,
		tui:    func(context.Context, runner.Runner, *procs.Resolver, tui.Options) error { return nil },
	}
}

// recordTUI replaces the launcher with one that records its options instead of
// starting a real program.
func recordTUI(e *env, err error) *[]tui.Options {
	var calls []tui.Options
	e.tui = func(_ context.Context, _ runner.Runner, res *procs.Resolver, opt tui.Options) error {
		if res == nil {
			panic("the TUI must get a resolver; a nil one is not safe to use")
		}
		calls = append(calls, opt)
		return err
	}
	return &calls
}

func TestRun(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		goos       string
		wantCode   int
		wantOut    string // substring of stdout
		wantErr    string // substring of stderr
		wantNoOut  bool
		wantNoErrs bool
	}{
		{name: "not macOS", args: nil, goos: "linux", wantCode: 1, wantErr: "onair: macOS only", wantNoOut: true},
		{name: "not macOS beats help", args: []string{"-h"}, goos: "linux", wantCode: 1, wantErr: "onair: macOS only", wantNoOut: true},
		{name: "not macOS beats status", args: []string{"status"}, goos: "linux", wantCode: 1, wantErr: "onair: macOS only", wantNoOut: true},
		{name: "help short", args: []string{"-h"}, goos: "darwin", wantCode: 0, wantOut: "Usage", wantNoErrs: true},
		{name: "help long", args: []string{"--help"}, goos: "darwin", wantCode: 0, wantOut: "Usage", wantNoErrs: true},
		{name: "unknown subcommand", args: []string{"bogus"}, goos: "darwin", wantCode: 2, wantErr: "Usage", wantNoOut: true},
		{name: "no args opens the view", args: nil, goos: "darwin", wantCode: 0, wantNoOut: true, wantNoErrs: true},
		{name: "view bad flag", args: []string{"--nope"}, goos: "darwin", wantCode: 2, wantErr: "Usage", wantNoOut: true},
		{name: "view bad duration", args: []string{"--backfill", "soon"}, goos: "darwin", wantCode: 2, wantErr: "Usage", wantNoOut: true},
		{name: "view zero backfill", args: []string{"--backfill", "0s"}, goos: "darwin", wantCode: 2, wantErr: "backfill must be positive", wantNoOut: true},
		{name: "view negative backfill", args: []string{"--backfill=-5m"}, goos: "darwin", wantCode: 2, wantErr: "backfill must be positive", wantNoOut: true},
		{name: "view stray argument", args: []string{"--backfill", "2h", "extra"}, goos: "darwin", wantCode: 2, wantErr: "unexpected argument", wantNoOut: true},
		{name: "status bad flag", args: []string{"status", "--nope"}, goos: "darwin", wantCode: 2, wantErr: "Usage", wantNoOut: true},
		{name: "status bad duration", args: []string{"status", "--backfill", "soon"}, goos: "darwin", wantCode: 2, wantErr: "Usage", wantNoOut: true},
		{name: "status zero backfill", args: []string{"status", "--backfill", "0s"}, goos: "darwin", wantCode: 2, wantErr: "Usage", wantNoOut: true},
		{name: "status negative backfill", args: []string{"status", "--backfill", "-5m"}, goos: "darwin", wantCode: 2, wantErr: "Usage", wantNoOut: true},
		{name: "status stray argument", args: []string{"status", "extra"}, goos: "darwin", wantCode: 2, wantErr: "Usage", wantNoOut: true},
		{name: "status help", args: []string{"status", "-h"}, goos: "darwin", wantCode: 0, wantOut: "--backfill", wantNoErrs: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			code := run(c.args, c.goos, testEnv(&runner.Fake{}), &out, &errb)
			if code != c.wantCode {
				t.Errorf("code = %d, want %d", code, c.wantCode)
			}
			if !strings.Contains(out.String(), c.wantOut) {
				t.Errorf("stdout = %q, want substring %q", out.String(), c.wantOut)
			}
			if !strings.Contains(errb.String(), c.wantErr) {
				t.Errorf("stderr = %q, want substring %q", errb.String(), c.wantErr)
			}
			if c.wantNoOut && out.Len() != 0 {
				t.Errorf("stdout should be empty, got %q", out.String())
			}
			if c.wantNoErrs && errb.Len() != 0 {
				t.Errorf("stderr should be empty, got %q", errb.String())
			}
		})
	}
}

func TestUsageDocumentsStatusFlags(t *testing.T) {
	for _, want := range []string{"status", "--json", "--tls", "--backfill", "--version", "onair [--backfill <duration>]", "default 12h for the live view", "1h for status"} {
		if !strings.Contains(usage, want) {
			t.Errorf("usage lacks %q", want)
		}
	}
}

const hintLine = "Run 'onair -h' to show this help."

// The pointer to -h belongs to bad usage only: the help text itself must not end
// with "run -h to show this help".
func TestHelpHasNoHintLine(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"--help"}, {"status", "-h"}, {"--backfill", "1h", "-h"}} {
		var out, errb bytes.Buffer
		if code := run(args, "darwin", testEnv(&runner.Fake{}), &out, &errb); code != 0 {
			t.Errorf("%v: code = %d, want 0", args, code)
		}
		if out.String() != usage {
			t.Errorf("%v: stdout is not the usage text:\n%s", args, out.String())
		}
		if strings.Contains(out.String(), hintLine) || errb.Len() != 0 {
			t.Errorf("%v: help printed the hint line or wrote to stderr: %q", args, errb.String())
		}
	}
}

func TestBadUsagePointsToHelp(t *testing.T) {
	for _, args := range [][]string{{"bogus"}, {"status", "--bogus"}, {"status", "extra"}, {"--backfill", "0s"}, {"status", "--backfill", "-1h"}} {
		var out, errb bytes.Buffer
		if code := run(args, "darwin", testEnv(&runner.Fake{}), &out, &errb); code != 2 {
			t.Errorf("%v: code = %d, want 2", args, code)
		}
		if !strings.HasSuffix(errb.String(), hintLine+"\n") {
			t.Errorf("%v: stderr does not end with the hint line:\n%s", args, errb.String())
		}
		if !strings.Contains(errb.String(), usage) {
			t.Errorf("%v: stderr lacks the usage text", args)
		}
		if out.Len() != 0 {
			t.Errorf("%v: stdout = %q, want empty", args, out.String())
		}
	}
}

const evilText = "\x1b[2J\x1b]52;c;AAAA\x07\u009b31m\x7f\r\nevil\xff"

// assertNoControl fails on any control character other than a newline, or invalid UTF-8.
func assertNoControl(t *testing.T, what, s string) {
	t.Helper()
	if !utf8.ValidString(s) {
		t.Errorf("%s: invalid UTF-8 in %q", what, s)
	}
	for _, r := range s {
		if (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f) {
			t.Errorf("%s: control character %U in %q", what, r, s)
			return
		}
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// What onair prints to stderr can quote text it did not write: an error from the live
// view, a write error, the flag or argument the user typed.
func TestErrorsPrintedToStderrAreTerminalSafe(t *testing.T) {
	t.Run("live view error", func(t *testing.T) {
		e := testEnv(&runner.Fake{})
		recordTUI(&e, errors.New("tui: "+evilText))
		var out, errb bytes.Buffer
		if code := run(nil, "darwin", e, &out, &errb); code != 1 {
			t.Errorf("code = %d, want 1", code)
		}
		assertNoControl(t, "stderr", errb.String())
		if !strings.Contains(errb.String(), "evil") {
			t.Errorf("the error text is missing: %q", errb.String())
		}
	})
	t.Run("status write error", func(t *testing.T) {
		var errb bytes.Buffer
		code := run([]string{"status"}, "darwin", testEnv(&runner.Fake{}), failingWriter{errors.New("write: " + evilText)}, &errb)
		if code != 1 {
			t.Errorf("code = %d, want 1", code)
		}
		assertNoControl(t, "stderr", errb.String())
	})
	t.Run("unknown flag", func(t *testing.T) {
		var out, errb bytes.Buffer
		run([]string{"--" + evilText}, "darwin", testEnv(&runner.Fake{}), &out, &errb)
		assertNoControl(t, "stderr", errb.String())
	})
	t.Run("unexpected argument", func(t *testing.T) {
		var out, errb bytes.Buffer
		run([]string{"status", evilText}, "darwin", testEnv(&runner.Fake{}), &out, &errb)
		assertNoControl(t, "stderr", errb.String())
	})
	t.Run("unknown subcommand", func(t *testing.T) {
		var out, errb bytes.Buffer
		run([]string{evilText}, "darwin", testEnv(&runner.Fake{}), &out, &errb)
		assertNoControl(t, "stderr", errb.String())
		assertNoControl(t, "stdout", out.String())
	})
}

func TestPickVersion(t *testing.T) {
	cases := []struct{ name, stamped, module, want string }{
		{"stamped by the linker wins", "v1.2.3", "v0.9.0", "v1.2.3"},
		{"go install of a tag", "dev", "v0.1.0", "v0.1.0"},
		{"a build from a checkout", "dev", "(devel)", "dev"},
		{"no build info", "dev", "", "dev"},
		{"stamped, no build info", "v1.2.3", "", "v1.2.3"},
	}
	for _, c := range cases {
		if got := pickVersion(c.stamped, c.module); got != c.want {
			t.Errorf("%s: pickVersion(%q, %q) = %q, want %q", c.name, c.stamped, c.module, got, c.want)
		}
	}
}

func TestVersion(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	version = "v1.2.3"
	for _, goos := range []string{"darwin", "linux", "windows"} {
		for _, arg := range []string{"--version", "version"} {
			t.Run(goos+" "+arg, func(t *testing.T) {
				e := testEnv(&runner.Fake{})
				calls := recordTUI(&e, nil)
				var out, errb bytes.Buffer
				if code := run([]string{arg}, goos, e, &out, &errb); code != 0 {
					t.Errorf("code = %d, want 0 (stderr %q)", code, errb.String())
				}
				if got, want := out.String(), "onair v1.2.3\n"; got != want {
					t.Errorf("stdout = %q, want %q", got, want)
				}
				if errb.Len() != 0 {
					t.Errorf("stderr should be empty, got %q", errb.String())
				}
				if len(*calls) != 0 {
					t.Errorf("the version must not open the live view; TUI launched %d times", len(*calls))
				}
			})
		}
	}
}

func TestVersionDefaultsToDev(t *testing.T) {
	// A plain `go build`, without -ldflags, reports "dev".
	if version != "dev" {
		t.Skipf("version is stamped (%q) by -ldflags; the default is not under test", version)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"--version"}, "darwin", testEnv(&runner.Fake{}), &out, &errb); code != 0 || out.String() != "onair dev\n" {
		t.Errorf("code = %d, stdout = %q", code, out.String())
	}
}

func TestViewLaunchesTUI(t *testing.T) {
	cases := []struct {
		args []string
		want time.Duration
	}{
		{nil, 12 * time.Hour},
		{[]string{"--backfill", "2h"}, 2 * time.Hour},
		{[]string{"--backfill=90m"}, 90 * time.Minute},
		{[]string{"-backfill", "30m"}, 30 * time.Minute},
	}
	for _, c := range cases {
		e := testEnv(&runner.Fake{})
		e.root = true
		calls := recordTUI(&e, nil)
		var out, errb bytes.Buffer
		if code := run(c.args, "darwin", e, &out, &errb); code != 0 {
			t.Fatalf("%v: code = %d, stderr %q", c.args, code, errb.String())
		}
		if len(*calls) != 1 {
			t.Fatalf("%v: TUI launched %d times", c.args, len(*calls))
		}
		got := (*calls)[0]
		if got.Backfill != c.want || got.Host != "mbp-test" || !got.Root || got.Now == nil {
			t.Errorf("%v: options = %+v, want backfill %v, host mbp-test, root", c.args, got, c.want)
		}
	}
}

// The live view needs the home directory and the file readers for site attribution and
// the managed domains, and the dialer for its t key. Nothing dials by itself.
func TestViewGetsTheReadersAndTheDialer(t *testing.T) {
	e := testEnv(&runner.Fake{})
	e.home = "/Users/example"
	e.readFile = func(string) ([]byte, error) { return nil, nil }
	e.readDir = nil
	dialed := 0
	e.chain = func(context.Context, string) ([]*x509.Certificate, error) { dialed++; return nil, nil }
	calls := recordTUI(&e, nil)
	var out, errb bytes.Buffer
	if code := run(nil, "darwin", e, &out, &errb); code != 0 {
		t.Fatalf("code = %d, stderr %q", code, errb.String())
	}
	got := (*calls)[0]
	if got.Home != "/Users/example" || got.ReadFile == nil || got.Chain == nil {
		t.Errorf("options = %+v", got)
	}
	if dialed != 0 {
		t.Errorf("launching the view dialled %d times", dialed)
	}
}

// The live view reads traffic agents through the same bounded readers as status, and
// knows onair's user id, which the Apps view needs to tell whose sockets lsof can see.
func TestViewGetsTheBoundedReadersAndUID(t *testing.T) {
	e := testEnv(&runner.Fake{})
	e.readTail = func(string, int64) ([]byte, error) { return nil, nil }
	e.readAtMost = func(string, int64) ([]byte, error) { return nil, nil }
	e.uid = 501
	calls := recordTUI(&e, nil)
	var out, errb bytes.Buffer
	if code := run(nil, "darwin", e, &out, &errb); code != 0 {
		t.Fatalf("code = %d, stderr %q", code, errb.String())
	}
	got := (*calls)[0]
	if got.ReadTail == nil || got.ReadAtMost == nil || got.UID != 501 {
		t.Errorf("options: ReadTail %v ReadAtMost %v UID %d", got.ReadTail != nil, got.ReadAtMost != nil, got.UID)
	}
}

func TestViewNotLaunchedOnBadUsage(t *testing.T) {
	for _, args := range [][]string{{"--backfill", "soon"}, {"--backfill", "0s"}, {"bogus"}, {"-h"}, {"status"}} {
		e := testEnv(&runner.Fake{})
		calls := recordTUI(&e, nil)
		var out, errb bytes.Buffer
		run(args, "darwin", e, &out, &errb)
		if len(*calls) != 0 {
			t.Errorf("%v: TUI launched", args)
		}
	}
}

func TestViewNotLaunchedOffMac(t *testing.T) {
	e := testEnv(&runner.Fake{})
	calls := recordTUI(&e, nil)
	var out, errb bytes.Buffer
	if code := run(nil, "linux", e, &out, &errb); code != 1 || len(*calls) != 0 {
		t.Errorf("code = %d, launches = %d", code, len(*calls))
	}
}

func TestViewFailureExitsOne(t *testing.T) {
	e := testEnv(&runner.Fake{})
	recordTUI(&e, errors.New("no tty"))
	var out, errb bytes.Buffer
	if code := run(nil, "darwin", e, &out, &errb); code != 1 {
		t.Errorf("code = %d, want 1", code)
	}
	if !strings.Contains(errb.String(), "onair: no tty") {
		t.Errorf("stderr = %q", errb.String())
	}
}

func TestViewInterruptExits130Quietly(t *testing.T) {
	for _, err := range []error{tea.ErrInterrupted, fmt.Errorf("run: %w", tea.ErrInterrupted)} {
		e := testEnv(&runner.Fake{})
		recordTUI(&e, err)
		var out, errb bytes.Buffer
		if code := run(nil, "darwin", e, &out, &errb); code != 130 {
			t.Errorf("%v: code = %d, want 130", err, code)
		}
		if out.Len() != 0 || errb.Len() != 0 {
			t.Errorf("%v: an interrupt prints nothing; stdout %q stderr %q", err, out.String(), errb.String())
		}
	}
}

func TestViewHangupExits129Quietly(t *testing.T) {
	// SIGHUP cancels the program's context, which Bubble Tea reports as ErrProgramKilled.
	for _, err := range []error{tea.ErrProgramKilled, fmt.Errorf("%w: %w", tea.ErrProgramKilled, context.Canceled)} {
		e := testEnv(&runner.Fake{})
		recordTUI(&e, err)
		var out, errb bytes.Buffer
		if code := run(nil, "darwin", e, &out, &errb); code != 129 {
			t.Errorf("%v: code = %d, want 129", err, code)
		}
		if out.Len() != 0 || errb.Len() != 0 {
			t.Errorf("%v: a hangup prints nothing; stdout %q stderr %q", err, out.String(), errb.String())
		}
	}
}

func TestViewHelpFlag(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--help"}, "darwin", testEnv(&runner.Fake{}), &out, &errb); code != 0 || !strings.Contains(out.String(), "Usage") {
		t.Errorf("code = %d, stdout %q", code, out.String())
	}
}

func TestStatusJSON(t *testing.T) {
	var out, errb bytes.Buffer
	// An empty Fake fails every command; the snapshot must still print, all unknown.
	code := run([]string{"status", "--json"}, "darwin", testEnv(&runner.Fake{}), &out, &errb)
	if code != 0 {
		t.Fatalf("code = %d, stderr %q", code, errb.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out.String())
	}
	for _, key := range []string{"sensors", "services", "listeners"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("JSON lacks %q: %s", key, out.String())
		}
	}
	var snap model.Snapshot
	if err := json.Unmarshal(out.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Host != "mbp-test" || len(snap.Services) != 6 || snap.Sensors.Known || snap.ListenersErr == "" {
		t.Errorf("snapshot = %+v", snap)
	}
	if snap.ListenersComplete {
		t.Error("ListenersComplete = true for a non-root env")
	}
}

func TestStatusText(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"status"}, "darwin", testEnv(&runner.Fake{}), &out, &errb)
	if code != 0 {
		t.Fatalf("code = %d, stderr %q", code, errb.String())
	}
	for _, want := range []string{"onair · mbp-test · 2026-01-15 10:00:00", "SENSORS", "SHARING", "LISTENERS"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, out.String())
		}
	}
}

// chainSpy is a Chain that records its hosts. With forbid set, any call fails the test.
type chainSpy struct {
	mu    sync.Mutex
	hosts []string
}

func (c *chainSpy) fn(t *testing.T, forbid bool) network.ChainFunc {
	return func(_ context.Context, host string) ([]*x509.Certificate, error) {
		c.mu.Lock()
		c.hosts = append(c.hosts, host)
		c.mu.Unlock()
		if forbid {
			t.Errorf("Chain called for %q: nothing may connect without --tls", host)
		}
		return nil, errors.New("dial tcp: no route to host")
	}
}

func TestStatusWithoutTLSMakesNoConnection(t *testing.T) {
	for _, args := range [][]string{{"status"}, {"status", "--json"}, {"status", "--backfill", "2h"}, nil, {"--backfill", "2h"}} {
		var spy chainSpy
		e := testEnv(&runner.Fake{})
		e.chain = spy.fn(t, true)
		recordTUI(&e, nil)
		var out, errb bytes.Buffer
		if code := run(args, "darwin", e, &out, &errb); code != 0 {
			t.Fatalf("%v: code = %d, stderr %q", args, code, errb.String())
		}
		if len(spy.hosts) != 0 {
			t.Errorf("%v: chain called for %v", args, spy.hosts)
		}
	}
}

func TestStatusWithoutTLSSaysHowToRunIt(t *testing.T) {
	var out, errb bytes.Buffer
	e := testEnv(&runner.Fake{})
	e.chain = (&chainSpy{}).fn(t, true)
	if code := run([]string{"status"}, "darwin", e, &out, &errb); code != 0 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(out.String(), "not run (use --tls)") {
		t.Errorf("stdout lacks the not-run hint:\n%s", out.String())
	}
}

func TestStatusTLSChecksEveryHostOnce(t *testing.T) {
	for _, args := range [][]string{{"status", "--tls"}, {"status", "--tls", "--json"}, {"status", "--json", "--tls"}} {
		var spy chainSpy
		e := testEnv(&runner.Fake{})
		e.chain = spy.fn(t, false)
		var out, errb bytes.Buffer
		if code := run(args, "darwin", e, &out, &errb); code != 0 {
			t.Fatalf("%v: code = %d, stderr %q", args, code, errb.String())
		}
		got := slices.Clone(spy.hosts)
		want := slices.Clone(network.TLSHosts)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%v: chain called for %v, want each of %v once", args, got, want)
		}
	}
}

func TestStatusTLSText(t *testing.T) {
	var out, errb bytes.Buffer
	e := testEnv(&runner.Fake{})
	e.chain = (&chainSpy{}).fn(t, false)
	if code := run([]string{"status", "--tls"}, "darwin", e, &out, &errb); code != 0 {
		t.Fatalf("code = %d, stderr %q", code, errb.String())
	}
	for _, want := range []string{"TLS check", "as seen by this process", "www.google.com", "unknown  (dial tcp: no route to host)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "use --tls") {
		t.Errorf("the hint must go once the check has run:\n%s", out.String())
	}
}

func TestStatusTLSJSON(t *testing.T) {
	var out, errb bytes.Buffer
	e := testEnv(&runner.Fake{})
	e.chain = (&chainSpy{}).fn(t, false)
	if code := run([]string{"status", "--tls", "--json"}, "darwin", e, &out, &errb); code != 0 {
		t.Fatalf("code = %d, stderr %q", code, errb.String())
	}
	var snap model.Snapshot
	if err := json.Unmarshal(out.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Network.TLSCheckedAt == nil || len(snap.Network.TLS) != len(network.TLSHosts) {
		t.Errorf("network.tls = %+v at %v", snap.Network.TLS, snap.Network.TLSCheckedAt)
	}
}

// Without --tls the JSON still has the empty TLS list and no time.
func TestStatusJSONWithoutTLSHasNoCheck(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"status", "--json"}, "darwin", testEnv(&runner.Fake{}), &out, &errb); code != 0 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(out.String(), `"tls": []`) || strings.Contains(out.String(), "tls_checked_at") {
		t.Errorf("JSON:\n%s", out.String())
	}
	if strings.Contains(out.String(), "null") {
		t.Errorf("JSON contains null:\n%s", out.String())
	}
}

func TestStatusRootListenersComplete(t *testing.T) {
	e := testEnv(&runner.Fake{})
	e.root = true
	var out, errb bytes.Buffer
	if code := run([]string{"status", "--json"}, "darwin", e, &out, &errb); code != 0 {
		t.Fatalf("code = %d, stderr %q", code, errb.String())
	}
	var snap model.Snapshot
	if err := json.Unmarshal(out.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if !snap.ListenersComplete {
		t.Error("ListenersComplete = false for a root env")
	}
}

func TestStatusBackfillFlag(t *testing.T) {
	cases := []struct {
		args []string
		d    time.Duration
	}{
		{[]string{"status", "--json"}, time.Hour},
		{[]string{"status", "--json", "--backfill", "2h"}, 2 * time.Hour},
		{[]string{"status", "--backfill", "90m", "--json"}, 90 * time.Minute},
	}
	for _, c := range cases {
		f := &runner.Fake{}
		var out, errb bytes.Buffer
		if code := run(c.args, "darwin", testEnv(f), &out, &errb); code != 0 {
			t.Fatalf("%v: code = %d, stderr %q", c.args, code, errb.String())
		}
		want := runner.Key(sensors.LogPath, sensors.ShowArgs(c.d)...)
		if !slices.Contains(f.Calls, want) {
			t.Errorf("%v: log show not called with %v; calls %v", c.args, c.d, f.Calls)
		}
	}
}
