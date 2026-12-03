package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/listeners"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
	"github.com/phspagiari/onair/internal/sensors"
	"github.com/phspagiari/onair/internal/services"
)

const backfill = time.Hour

var (
	logKey  = runner.Key(sensors.LogPath, sensors.ShowArgs(backfill)...)
	lsofKey = runner.Key(listeners.LsofPath, listeners.Args()...)
	psKey   = runner.Key(procs.PSPath, "-axo", "pid=,comm=")
	btKey   = runner.Key(services.ProfilerPath, "SPBluetoothDataType", "-json")

	launchctlTargets = []string{
		"system/com.openssh.sshd",
		"system/com.apple.screensharing",
		"system/com.apple.smbd",
		"system/com.apple.AEServer",
	}
)

const (
	chromeExe   = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	chromeHelp  = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/chrome_crashpad_handler"
	chromePlist = "/Applications/Google Chrome.app/Contents/Info.plist"
	infoPlist   = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.google.Chrome</string></dict></plist>`
)

func logLine(t *testing.T, ts, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"timestamp": ts, "eventMessage": msg})
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// happyLog is an empty update at 13:00 followed by Chrome taking the camera at 13:30.
func happyLog(t *testing.T) []byte {
	return []byte(
		logLine(t, "2026-01-15 13:00:00.000000-0700", sensors.Prefix+"[]") +
			logLine(t, "2026-01-15 13:30:00.000000-0700", sensors.Prefix+"[[cam] Google Chrome (com.google.Chrome)]"))
}

func happyResponses(t *testing.T) map[string]runner.FakeResponse {
	m := map[string]runner.FakeResponse{
		logKey:  {Stdout: happyLog(t)},
		lsofKey: {Stdout: []byte("p1240\ncControlCenter\nLalex\nPTCP\nn*:7000\n")},
		psKey: {Stdout: []byte(
			"    1 /sbin/launchd\n" +
				"  105 " + chromeExe + "\n" +
				"  106 " + chromeHelp + "\n")},
		btKey: {Stdout: []byte(`{"SPBluetoothDataType":[{"controller_properties":{"controller_state":"attrib_off"}}]}`)},
	}
	for _, target := range launchctlTargets {
		m[runner.Key(services.LaunchctlPath, "print", target)] = runner.FakeResponse{}
	}
	return m
}

func newResolver() *procs.Resolver {
	res := procs.NewResolver()
	res.ReadFile = func(path string) ([]byte, error) {
		if path == chromePlist {
			return []byte(infoPlist), nil
		}
		return nil, os.ErrNotExist
	}
	return res
}

func opts() Options {
	return Options{
		Backfill: backfill,
		Now:      func() time.Time { return time.Date(2026, 1, 15, 14, 0, 0, 0, time.UTC) },
		Host:     "mbp-test",
		Root:     false,
	}
}

func snapshot(t *testing.T, m map[string]runner.FakeResponse, o Options) (model.Snapshot, *runner.Fake) {
	t.Helper()
	f := &runner.Fake{Responses: m}
	return Snapshot(context.Background(), f, newResolver(), o), f
}

func service(t *testing.T, s model.Snapshot, id string) model.Service {
	t.Helper()
	for _, svc := range s.Services {
		if svc.ID == id {
			return svc
		}
	}
	t.Fatalf("service %q not in snapshot", id)
	return model.Service{}
}

// Pin the budgets independently of the collector constants so removing or lengthening
// a deadline is observable without executing a command or waiting for it to expire.
func TestSnapshotCollectorDeadlines(t *testing.T) {
	o := opts()
	o.ReadDir = readDirFrom(managedPrefs)
	_, f := snapshot(t, withPosture(happyResponses(t), nil), o)
	want := map[string]time.Duration{
		logKey: 60 * time.Second, lsofKey: 5 * time.Second, psKey: 5 * time.Second,
		btKey: 15 * time.Second, profilesKey: 20 * time.Second, keychainKey: 10 * time.Second,
	}
	for _, key := range postureKeys {
		if _, exists := want[key]; !exists {
			want[key] = 5 * time.Second
		}
	}
	for _, target := range launchctlTargets {
		want[runner.Key(services.LaunchctlPath, "print", target)] = 5 * time.Second
	}
	assertCommandDeadlines(t, f.CommandCalls(), want)
}

func assertCommandDeadlines(t *testing.T, calls []runner.FakeCall, want map[string]time.Duration) {
	t.Helper()
	for _, call := range calls {
		budget, ok := want[call.Key]
		if !ok {
			t.Errorf("unexpected call: %s", call.Key)
			continue
		}
		delete(want, call.Key)
		if remaining := call.Deadline.Sub(call.Started); call.Deadline.IsZero() ||
			remaining > budget || remaining <= budget-time.Second {
			t.Errorf("%s: remaining deadline = %v, want approximately %v", call.Key, remaining, budget)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing calls: %v", want)
	}
}

func TestSnapshotHappyPath(t *testing.T) {
	o := opts()
	o.Root = true
	s, _ := snapshot(t, happyResponses(t), o)

	if !s.TakenAt.Equal(o.Now()) || s.Host != "mbp-test" {
		t.Errorf("TakenAt/Host = %v / %q", s.TakenAt, s.Host)
	}
	if !s.Sensors.Known || s.Sensors.Err != "" || s.Sensors.FormatFailures != 0 {
		t.Errorf("sensors = %+v", s.Sensors)
	}
	if len(s.Sensors.Active) != 1 {
		t.Fatalf("active = %+v", s.Sensors.Active)
	}
	h := s.Sensors.Active[0]
	if h.Kind != model.KindCamera || h.BundleID != "com.google.Chrome" || !h.SinceKnown {
		t.Errorf("hold = %+v", h)
	}
	if !reflect.DeepEqual(h.PIDs, []int{105}) {
		t.Errorf("PIDs = %v, want [105] (the crashpad helper must not match)", h.PIDs)
	}
	if len(s.Services) != 6 {
		t.Fatalf("services = %d, want 6", len(s.Services))
	}
	if got := service(t, s, "remote_login").State; got != model.On {
		t.Errorf("remote_login = %v, want on", got)
	}
	if got := service(t, s, "airplay_receiver").State; got != model.On {
		t.Errorf("airplay_receiver = %v, want on", got)
	}
	if got := service(t, s, "bluetooth").State; got != model.Off {
		t.Errorf("bluetooth = %v, want off", got)
	}
	if len(s.Listeners) != 1 || s.Listeners[0].Port != 7000 || s.ListenersErr != "" {
		t.Errorf("listeners = %+v err %q", s.Listeners, s.ListenersErr)
	}
	if !s.ListenersComplete {
		t.Error("ListenersComplete = false with Root=true")
	}
}

func TestSnapshotListenersCompleteFollowsRoot(t *testing.T) {
	s, _ := snapshot(t, happyResponses(t), opts())
	if s.ListenersComplete {
		t.Error("ListenersComplete = true with Root=false")
	}
}

func TestSnapshotNilNowUsesClock(t *testing.T) {
	o := opts()
	o.Now = nil
	before := time.Now()
	s, _ := snapshot(t, happyResponses(t), o)
	if s.TakenAt.Before(before) {
		t.Errorf("TakenAt = %v, want >= %v", s.TakenAt, before)
	}
}

func TestSnapshotLogShowFails(t *testing.T) {
	cases := map[string]runner.FakeResponse{
		"start error": {Err: errors.New("boom")},
		"exit code":   {ExitCode: 1},
	}
	for name, resp := range cases {
		t.Run(name, func(t *testing.T) {
			m := happyResponses(t)
			m[logKey] = resp
			s, _ := snapshot(t, m, opts())

			if s.Sensors.Known || !strings.Contains(s.Sensors.Err, "log show") {
				t.Errorf("sensors = %+v, want unknown with a log show error", s.Sensors)
			}
			if s.Sensors.Active == nil || len(s.Sensors.Active) != 0 || s.Sensors.History == nil {
				t.Errorf("Active/History must be empty non-nil: %#v / %#v", s.Sensors.Active, s.Sensors.History)
			}
			if got := service(t, s, "remote_login").State; got != model.On {
				t.Errorf("services still expected: remote_login = %v", got)
			}
			if len(s.Listeners) != 1 || s.ListenersErr != "" {
				t.Errorf("listeners = %+v err %q", s.Listeners, s.ListenersErr)
			}
		})
	}
}

func TestSnapshotLsofFails(t *testing.T) {
	m := happyResponses(t)
	m[lsofKey] = runner.FakeResponse{ExitCode: 2, Stdout: []byte("x")}
	s, _ := snapshot(t, m, opts())

	if !strings.Contains(s.ListenersErr, "lsof") {
		t.Errorf("ListenersErr = %q", s.ListenersErr)
	}
	if s.Listeners == nil || len(s.Listeners) != 0 {
		t.Errorf("Listeners = %#v, want empty non-nil", s.Listeners)
	}
	air := service(t, s, "airplay_receiver")
	if air.State != model.Unknown || air.Err == "" {
		t.Errorf("airplay_receiver = %+v, want unknown with error", air)
	}
	if !s.Sensors.Known || len(s.Sensors.Active) != 1 {
		t.Errorf("sensors should be unaffected: %+v", s.Sensors)
	}
}

func TestSnapshotFormatFailures(t *testing.T) {
	m := happyResponses(t)
	m[logKey] = runner.FakeResponse{Stdout: append(happyLog(t),
		[]byte(logLine(t, "2026-01-15 13:40:00.000000-0700", sensors.Prefix+"garbage"))...)}
	s, _ := snapshot(t, m, opts())
	if s.Sensors.FormatFailures != 1 || !s.Sensors.Known {
		t.Errorf("sensors = %+v, want known with FormatFailures=1", s.Sensors)
	}
}

func TestSnapshotNoEventsNormalisesNilSlices(t *testing.T) {
	m := happyResponses(t)
	m[logKey] = runner.FakeResponse{}
	m[lsofKey] = runner.FakeResponse{ExitCode: 1}
	s, _ := snapshot(t, m, opts())

	if s.Sensors.Known {
		t.Errorf("no events means no reading: %+v", s.Sensors)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"active":[]`, `"history":[]`, `"listeners":[]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON lacks %s: %s", want, b)
		}
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("JSON contains null: %s", b)
	}
}

func TestSnapshotPSFailsLeavesPIDsEmpty(t *testing.T) {
	m := happyResponses(t)
	m[psKey] = runner.FakeResponse{ExitCode: 1}
	s, _ := snapshot(t, m, opts())

	if len(s.Sensors.Active) != 1 {
		t.Fatalf("active = %+v", s.Sensors.Active)
	}
	if p := s.Sensors.Active[0].PIDs; p == nil || len(p) != 0 {
		t.Errorf("PIDs = %#v, want empty non-nil", p)
	}
	if !strings.Contains(s.Sensors.PIDsErr, "ps") {
		t.Errorf("PIDsErr = %q, want the ps error: an empty PID list must not read as \"no process\"", s.Sensors.PIDsErr)
	}
	b, _ := json.Marshal(s)
	for _, want := range []string{`"pids":[]`, `"pids_error":"ps: exit status 1"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON lacks %s: %s", want, b)
		}
	}
}

func TestSnapshotPSOKHasNoPIDsErr(t *testing.T) {
	s, _ := snapshot(t, happyResponses(t), opts())
	if s.Sensors.PIDsErr != "" {
		t.Errorf("PIDsErr = %q on a good ps", s.Sensors.PIDsErr)
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), "pids_error") {
		t.Errorf("pids_error must be omitted when empty: %s", b)
	}
}

func TestAttachPIDsReportsPSFailure(t *testing.T) {
	st := model.SensorState{Known: true, Active: []model.Hold{{Kind: model.KindCamera, BundleID: "com.google.Chrome"}}}
	m := happyResponses(t)
	m[psKey] = runner.FakeResponse{ExitCode: 1}
	err := AttachPIDs(context.Background(), &runner.Fake{Responses: m}, newResolver(), &st)
	if err == nil || !strings.Contains(err.Error(), "ps") {
		t.Fatalf("err = %v, want the ps error", err)
	}
	if p := st.Active[0].PIDs; p == nil || len(p) != 0 {
		t.Errorf("PIDs = %#v, want empty non-nil", p)
	}
}

func TestAttachPIDs(t *testing.T) {
	st := model.SensorState{Known: true, Active: []model.Hold{
		{Kind: model.KindCamera, BundleID: "com.google.Chrome"},
		{Kind: model.KindMic, BundleID: "com.google.Chrome"},
		{Kind: model.KindAudio, BundleID: "com.not.running"},
	}}
	f := &runner.Fake{Responses: happyResponses(t)}
	if err := AttachPIDs(context.Background(), f, newResolver(), &st); err != nil {
		t.Fatal(err)
	}

	for i, want := range [][]int{{105}, {105}, {}} {
		if !reflect.DeepEqual(st.Active[i].PIDs, want) {
			t.Errorf("Active[%d].PIDs = %#v, want %v", i, st.Active[i].PIDs, want)
		}
	}
}

func TestAttachPIDsNoHoldsSkipsPS(t *testing.T) {
	st := model.SensorState{Known: true}
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{}}
	if err := AttachPIDs(context.Background(), f, newResolver(), &st); err != nil {
		t.Errorf("err = %v with no holds", err)
	}
	if len(f.Calls) != 0 {
		t.Errorf("ps called with no holds: %v", f.Calls)
	}
}

func TestSnapshotCallsEveryCollectorOnce(t *testing.T) {
	_, f := snapshot(t, happyResponses(t), opts())
	// log, lsof, ps, launchctl x4, system_profiler (Bluetooth), then the posture commands
	want := 3 + len(launchctlTargets) + 1 + len(postureKeys)
	if len(f.Calls) != want {
		t.Errorf("calls = %d, want %d: %s", len(f.Calls), want, fmt.Sprint(f.Calls))
	}
}
