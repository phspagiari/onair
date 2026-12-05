package netskope

import (
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/agents/source"
	"github.com/phspagiari/onair/internal/model"
)

var utc = time.UTC

// fixtureIPs are every address the synthetic logs below use; none may reach a flow.
var fixtureIPs = []string{
	"192.0.2.10", "192.0.2.11", "198.51.100.7", "198.51.100.8", "203.0.113.5", "203.0.113.9",
	"2001:db8::1", "2001:db8::2",
}

const (
	lnSteered = `2026/12/01 10:00:01.123456 I [tid] Tunneling flow from addr: 192.0.2.10:50001, process: exampleapp to host: chat.example.com, addr: 198.51.100.7:443 to nsProxy`
	lnBypass  = `2026/12/01 10:00:02.5 I [tid] BypassAppMgr Bypassing connection from process: example helper (renderer), host: media.example.com, srcport 50002`
	lnExcept  = `2026/12/01 10:00:03.000001 I [tid] BypassAppMgr bypassing flow to exception host: other.example.net, process: otherapp, Dest IP: 203.0.113.5, Dest Port: 8443, extra stuff`
	lnPrivate = `2026/12/01 10:00:04.000000 I [tid] BypassAppMgr Bypassing flow from process: exampleapp to private ip: 192.0.2.11, Port: 5222, host: chat.example.com. Reason: private`
	lnOpen    = `2026/12/01 10:00:00.000000 I [tid] Open flow TCP com.example.app[{pid: 1}] remote: 198.51.100.7:443 interface en0, hostname chat.example.com, more`
	lnUnknown = `2026/12/01 10:00:05.000000 I [tid] Something else entirely happened to 192.0.2.10`
)

func ts(h, m, s, us int) time.Time {
	return time.Date(2026, 12, 1, h, m, s, us*1000, utc)
}

func TestParseLogTemplates(t *testing.T) {
	cases := []struct {
		name string
		line string
		want model.AgentFlow
	}{
		{"steered", lnSteered, model.AgentFlow{Process: "exampleapp", Host: "chat.example.com", Port: 443, Decision: model.FlowSteered, At: ts(10, 0, 1, 123456)}},
		{"bypassed app (srcport is not a port)", lnBypass, model.AgentFlow{Process: "example helper (renderer)", Host: "media.example.com", Port: 0, Decision: model.FlowBypassed, At: ts(10, 0, 2, 500000)}},
		{"exception", lnExcept, model.AgentFlow{Process: "otherapp", Host: "other.example.net", Port: 8443, Decision: model.FlowException, At: ts(10, 0, 3, 1)}},
		{"private (trailing period stripped)", lnPrivate, model.AgentFlow{Process: "exampleapp", Host: "chat.example.com", Port: 5222, Decision: model.FlowBypassed, At: ts(10, 0, 4, 0)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			flows, lines, matched := ParseLog([]byte(c.line+"\n"), utc)
			if lines != 1 || matched != 1 || len(flows) != 1 {
				t.Fatalf("lines=%d matched=%d flows=%d", lines, matched, len(flows))
			}
			if !reflect.DeepEqual(flows[0], c.want) {
				t.Fatalf("got  %+v\nwant %+v", flows[0], c.want)
			}
		})
	}
}

func TestParseLogOpenFlowIsMatchedNotADecision(t *testing.T) {
	flows, lines, matched := ParseLog([]byte(lnOpen+"\n"), utc)
	if len(flows) != 0 || lines != 1 || matched != 1 {
		t.Fatalf("flows=%d lines=%d matched=%d", len(flows), lines, matched)
	}
	udp := strings.Replace(lnOpen, "Open flow TCP", "Open flow UDP", 1)
	if _, _, m := ParseLog([]byte(udp), utc); m != 1 {
		t.Fatalf("UDP open flow not matched")
	}
}

func TestParseLogUnknownLineIgnored(t *testing.T) {
	flows, lines, matched := ParseLog([]byte(lnUnknown+"\n\n  \n"), utc)
	if len(flows) != 0 || matched != 0 || lines != 1 {
		t.Fatalf("flows=%d lines=%d matched=%d", len(flows), lines, matched)
	}
}

func TestParseLogMixedCountsAndTimezone(t *testing.T) {
	loc := time.FixedZone("BRT", -3*3600)
	data := strings.Join([]string{lnUnknown, lnSteered, "", lnOpen}, "\n")
	flows, lines, matched := ParseLog([]byte(data), loc)
	if lines != 3 || matched != 2 || len(flows) != 1 {
		t.Fatalf("lines=%d matched=%d flows=%d", lines, matched, len(flows))
	}
	want := time.Date(2026, 12, 1, 13, 0, 1, 123456000, time.UTC)
	if !flows[0].At.Equal(want) {
		t.Fatalf("At = %v, want %v", flows[0].At, want)
	}
}

func TestParseLogNoTimestampKeepsZero(t *testing.T) {
	line := strings.TrimPrefix(lnSteered, "2026/12/01 10:00:01.123456 ")
	flows, _, _ := ParseLog([]byte(line), utc)
	if len(flows) != 1 || !flows[0].At.IsZero() {
		t.Fatalf("flows = %+v", flows)
	}
}

func TestParseLogIPv6Ports(t *testing.T) {
	line := `2026/12/01 10:00:01.000000 I Tunneling flow from addr: [2001:db8::1]:50001, process: exampleapp to host: chat.example.com, addr: [2001:db8::2]:443 to nsProxy`
	flows, _, _ := ParseLog([]byte(line), utc)
	if len(flows) != 1 || flows[0].Port != 443 {
		t.Fatalf("flows = %+v", flows)
	}
	bare := `2026/12/01 10:00:01.000000 I BypassAppMgr bypassing flow to exception host: chat.example.com, process: exampleapp, Dest IP: 2001:db8::2, Dest Port: 993, x`
	flows, _, _ = ParseLog([]byte(bare), utc)
	if len(flows) != 1 || flows[0].Port != 993 {
		t.Fatalf("flows = %+v", flows)
	}
}

func TestParseLogNoIPInValues(t *testing.T) {
	lines := []string{
		lnSteered, lnBypass, lnExcept, lnPrivate, lnOpen, lnUnknown,
		// host is an IP literal (v4, bracketed v6, bare v6)
		`2026/12/01 10:00:06.000000 I Tunneling flow from addr: 192.0.2.10:50003, process: exampleapp to host: 198.51.100.8, addr: 198.51.100.8:443 to nsProxy`,
		`2026/12/01 10:00:07.000000 I Tunneling flow from addr: [2001:db8::1]:50004, process: exampleapp to host: [2001:db8::2], addr: [2001:db8::2]:443 to nsProxy`,
		`2026/12/01 10:00:08.000000 I BypassAppMgr Bypassing connection from process: otherapp, host: 2001:db8::1, srcport 50005`,
		`2026/12/01 10:00:09.000000 I BypassAppMgr Bypassing flow from process: otherapp to private ip: 203.0.113.9, Port: 22, host: 203.0.113.9. Reason`,
	}
	flows, _, _ := ParseLog([]byte(strings.Join(lines, "\n")), utc)
	if len(flows) != 8 {
		t.Fatalf("flows = %d, want 8", len(flows))
	}
	dump := fmt.Sprintf("%+v", flows)
	for _, ip := range fixtureIPs {
		if strings.Contains(dump, ip) {
			t.Errorf("flows contain address %s: %s", ip, dump)
		}
	}
	for _, f := range flows[4:] {
		if f.Host != "" {
			t.Errorf("IP-literal host kept as %q", f.Host)
		}
	}
}

func TestParseLogSigningIDOnlyWhenUnambiguous(t *testing.T) {
	open := func(sig, host string) string {
		return `2026/12/01 10:00:00.000000 I Open flow TCP ` + sig + `[{pid: 1}] remote: 198.51.100.7:443 interface en0, hostname ` + host + `, x`
	}
	dec := func(host string) string {
		return `2026/12/01 10:00:01.000000 I BypassAppMgr Bypassing connection from process: exampleapp, host: ` + host + `, srcport 1`
	}
	data := strings.Join([]string{
		open("com.example.app", "chat.example.com"),
		open("com.example.app", "chat.example.com"), // same id twice: still unambiguous
		open("com.example.app", "media.example.com"),
		open("com.example.app.helper", "media.example.com"), // two ids: ambiguous
		dec("chat.example.com"),
		dec("media.example.com"),
		dec("other.example.net"), // never opened
	}, "\n")
	flows, _, matched := ParseLog([]byte(data), utc)
	if matched != 7 || len(flows) != 3 {
		t.Fatalf("matched=%d flows=%d", matched, len(flows))
	}
	got := []string{flows[0].BundleID, flows[1].BundleID, flows[2].BundleID}
	want := []string{"com.example.app", "", ""}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("BundleIDs = %q, want %q", got, want)
	}
}

func TestParseSteering(t *testing.T) {
	cases := []struct {
		name, in, scope, policy string
		wantErr                 bool
	}{
		{"web", `{"traffic_mode":"web","steering_config_name":"Example Policy"}`, model.ScopeWeb, "Example Policy", false},
		{"all is unverified", `{"traffic_mode":"all","steering_config_name":"Example Policy"}`, model.ScopeUnknown, "Example Policy", false},
		{"other", `{"traffic_mode":"cloud","steering_config_name":"X"}`, model.ScopeUnknown, "X", false},
		{"missing", `{"steering_config_name":"Example Policy"}`, model.ScopeUnknown, "Example Policy", false},
		{"non-string mode", `{"traffic_mode":1}`, model.ScopeUnknown, "", false},
		{"malformed", `{"traffic_mode":`, model.ScopeUnknown, "", true},
		{"not an object", `[]`, model.ScopeUnknown, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			scope, policy, err := ParseSteering([]byte(c.in))
			if (err != nil) != c.wantErr || scope != c.scope || policy != c.policy {
				t.Fatalf("got (%q, %q, %v)", scope, policy, err)
			}
		})
	}
}

func TestParseBypass(t *testing.T) {
	in := `{"certPinnedAppList":[
	  {"appName":"Example App","processName":"exampleapp","app_domains":["chat.example.com","*.example.net"],"mode":"bypass","action":1},
	  {"appName":"Other","processName":"otherapp","app_domains":["other.example.net"],"mode":"tunnel","action":2},
	  {"appName":"Odd","processName":"oddapp","mode":"inspect"},
	  "not an object",
	  42,
	  null,
	  {"appName":"Bad Types","processName":"badapp","app_domains":"nope","mode":7}
	]}`
	rules, err := ParseBypass([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []model.AgentAppRule{
		{App: "Example App", Process: "exampleapp", Hosts: []string{"chat.example.com", "*.example.net"}, Action: model.RuleBypass},
		{App: "Other", Process: "otherapp", Hosts: []string{"other.example.net"}, Action: model.RuleSteer},
		{App: "Odd", Process: "oddapp", Hosts: []string{}, Action: model.RuleUnknown},
		{App: "Bad Types", Process: "badapp", Hosts: []string{}, Action: model.RuleUnknown},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("got  %+v\nwant %+v", rules, want)
	}
}

func TestParseBypassMissingAndMalformed(t *testing.T) {
	rules, err := ParseBypass([]byte(`{}`))
	if err != nil || rules == nil || len(rules) != 0 {
		t.Fatalf("missing list: %v, %v", rules, err)
	}
	if _, err := ParseBypass([]byte(`{`)); err == nil {
		t.Fatal("malformed JSON must fail")
	}
}

func TestParseException(t *testing.T) {
	names, ips, err := ParseException([]byte(`{"names":["chat.example.com","*.example.net",7],"ips":["192.0.2.1","198.51.100.0/24"]}`))
	if err != nil || ips != 2 || !reflect.DeepEqual(names, []string{"chat.example.com", "*.example.net"}) {
		t.Fatalf("got (%v, %d, %v)", names, ips, err)
	}
	names, ips, err = ParseException([]byte(`{}`))
	if err != nil || ips != 0 || names == nil || len(names) != 0 {
		t.Fatalf("empty: (%v, %d, %v)", names, ips, err)
	}
	if _, _, err := ParseException([]byte(`nope`)); err == nil {
		t.Fatal("malformed JSON must fail")
	}
}

func TestIsException(t *testing.T) {
	names := []string{"Chat.Example.com", "*.example.net", ".media.example.org", ""}
	cases := []struct {
		host string
		want bool
	}{
		{"chat.example.com", true},
		{"CHAT.example.COM", true},
		{"x.chat.example.com", false},
		{"a.example.net", true},
		{"a.b.example.net", true},
		{"example.net", false},
		{"notexample.net", false},
		{"a.media.example.org", true},
		{"media.example.org", false},
		{"", false},
	}
	for _, c := range cases {
		if got := IsException(names, c.host); got != c.want {
			t.Errorf("IsException(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

// ---- Read ----

const (
	steeringJSON  = `{"traffic_mode":"web","steering_config_name":"Example Policy"}`
	bypassJSON    = `{"certPinnedAppList":[{"appName":"Example App","processName":"exampleapp","app_domains":["chat.example.com"],"mode":"bypass","action":1}]}`
	exceptionJSON = `{"names":["media.example.com","*.example.net"],"ips":["192.0.2.1"]}`
)

type fakeInputs struct {
	files    map[string]string
	tails    map[string][]byte
	tailErr  map[string]error
	tailAsks map[string]int64
	readAsks map[string]int64
}

func (f *fakeInputs) inputs() source.Inputs {
	f.tailAsks = map[string]int64{}
	f.readAsks = map[string]int64{}
	return source.Inputs{
		ReadFile: func(p string) ([]byte, error) {
			panic("the adapter must read through ReadAtMost, not the unbounded ReadFile: " + p)
		},
		ReadAtMost: func(p string, n int64) ([]byte, error) {
			f.readAsks[p] = n
			s, ok := f.files[p]
			if !ok {
				return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
			}
			if int64(len(s)) > n {
				return nil, source.ErrTooLarge
			}
			return []byte(s), nil
		},
		ReadTail: func(p string, n int64) ([]byte, error) {
			f.tailAsks[p] = n
			if err := f.tailErr[p]; err != nil {
				return nil, err
			}
			d, ok := f.tails[p]
			if !ok {
				return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
			}
			return d, nil
		},
		Loc: utc,
	}
}

func goodPolicy() map[string]string {
	return map[string]string{SteeringPath: steeringJSON, BypassPath: bypassJSON, ExceptionPath: exceptionJSON}
}

func TestReadHappyPath(t *testing.T) {
	f := &fakeInputs{
		files: goodPolicy(),
		tails: map[string][]byte{
			RotatedLogPath: []byte(lnSteered + "\n"),
			LogPath:        []byte(lnBypass + "\n"),
		},
	}
	st, err := Adapter{}.Read(f.inputs())
	if err != nil {
		t.Fatal(err)
	}
	if st.TrafficScope != model.ScopeWeb || st.PolicyName != "Example Policy" || st.ExceptionHosts != 3 ||
		len(st.AppRules) != 1 || st.PolicyErr != "" || st.FlowsErr != "" {
		t.Fatalf("state = %+v", st)
	}
	if len(st.Flows) != 2 || st.Flows[0].Decision != model.FlowSteered || st.Flows[1].Decision != model.FlowException {
		// media.example.com is in the exception list: the bypassed flow is reclassified.
		t.Fatalf("flows = %+v", st.Flows)
	}
	if !reflect.DeepEqual(st.LoggedProtocols, []string{model.ProtoTCP}) {
		t.Fatalf("LoggedProtocols = %v, want [tcp]", st.LoggedProtocols)
	}
}

func TestReadExceptionReclassification(t *testing.T) {
	bypassTo := func(host string) string {
		return `2026/12/01 10:00:00.000000 I BypassAppMgr Bypassing connection from process: exampleapp, host: ` + host + `, srcport 1`
	}
	f := &fakeInputs{
		files: goodPolicy(),
		tails: map[string][]byte{LogPath: []byte(strings.Join([]string{
			bypassTo("media.example.com"), bypassTo("x.example.net"), bypassTo("chat.example.com"), lnSteered,
		}, "\n"))},
	}
	st, err := Adapter{}.Read(f.inputs())
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, fl := range st.Flows {
		got = append(got, fl.Decision)
	}
	want := []string{model.FlowException, model.FlowException, model.FlowBypassed, model.FlowSteered}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decisions = %v, want %v", got, want)
	}
}

func TestReadPartialPolicyFailure(t *testing.T) {
	files := goodPolicy()
	files[SteeringPath] = `{broken`
	delete(files, ExceptionPath)
	f := &fakeInputs{files: files, tails: map[string][]byte{LogPath: []byte(lnSteered + "\n")}}
	st, err := Adapter{}.Read(f.inputs())
	if err != nil {
		t.Fatalf("partial failure must not error: %v", err)
	}
	if !strings.Contains(st.PolicyErr, "nssteering.json: ") || !strings.Contains(st.PolicyErr, "nsexception.json: ") ||
		strings.Contains(st.PolicyErr, "nsbypass.json") || !strings.Contains(st.PolicyErr, "; ") {
		t.Fatalf("PolicyErr = %q", st.PolicyErr)
	}
	if st.TrafficScope != model.ScopeUnknown || len(st.AppRules) != 1 {
		t.Fatalf("state = %+v", st)
	}
}

func TestReadAllPolicyFilesFail(t *testing.T) {
	f := &fakeInputs{files: map[string]string{}, tails: map[string][]byte{LogPath: []byte(lnSteered + "\n")}}
	st, err := Adapter{}.Read(f.inputs())
	if err == nil || !strings.HasPrefix(err.Error(), "policy not readable") {
		t.Fatalf("err = %v", err)
	}
	if st.PolicyErr == "" || st.TrafficScope != model.ScopeUnknown || st.AppRules == nil || len(st.Flows) != 1 {
		t.Fatalf("state = %+v", st)
	}
	// A fact of the log format, so it holds on the error path too.
	if !reflect.DeepEqual(st.LoggedProtocols, []string{model.ProtoTCP}) {
		t.Fatalf("LoggedProtocols = %v, want [tcp]", st.LoggedProtocols)
	}
}

func TestReadRotatedLogMissingIsFine(t *testing.T) {
	f := &fakeInputs{files: goodPolicy(), tails: map[string][]byte{LogPath: []byte(lnSteered + "\n")}}
	st, err := Adapter{}.Read(f.inputs())
	if err != nil || st.FlowsErr != "" || len(st.Flows) != 1 {
		t.Fatalf("err=%v state=%+v", err, st)
	}
}

func TestReadLogErrorsReported(t *testing.T) {
	f := &fakeInputs{
		files:   goodPolicy(),
		tails:   map[string][]byte{},
		tailErr: map[string]error{RotatedLogPath: errors.New("permission denied")},
	}
	st, err := Adapter{}.Read(f.inputs())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.FlowsErr, "nsdebuglog.1.log: permission denied") || !strings.Contains(st.FlowsErr, "nsdebuglog.log: ") {
		t.Fatalf("FlowsErr = %q", st.FlowsErr)
	}
}

func TestReadUnrecognisedLogFormat(t *testing.T) {
	f := &fakeInputs{
		files: goodPolicy(),
		tails: map[string][]byte{LogPath: []byte(lnUnknown + "\n" + lnUnknown + "\n")},
	}
	st, err := Adapter{}.Read(f.inputs())
	if err != nil {
		t.Fatal(err)
	}
	if st.FlowsErr != "log format not recognised" || len(st.Flows) != 0 {
		t.Fatalf("FlowsErr=%q flows=%d", st.FlowsErr, len(st.Flows))
	}
}

func TestReadEmptyLogIsNotAnError(t *testing.T) {
	f := &fakeInputs{files: goodPolicy(), tails: map[string][]byte{LogPath: {}}}
	st, _ := Adapter{}.Read(f.inputs())
	if st.FlowsErr != "" {
		t.Fatalf("FlowsErr = %q", st.FlowsErr)
	}
}

func TestReadTailBound(t *testing.T) {
	if TailBytes != 4<<20 {
		t.Fatalf("TailBytes = %d", TailBytes)
	}
	const marker = "2026/12/01 09:00:00.000000 I BypassAppMgr Bypassing connection from process: markerapp, host: marker.example.com, srcport 1\n"
	filler := "2026/12/01 09:30:00.000000 I nothing to see here, filler line padding padding padding padding\n"
	// 5 MiB: the marker sits in the first MiB, the real line at the very end.
	var b strings.Builder
	b.WriteString(marker)
	for b.Len() < 5<<20-len(lnSteered)-1 {
		b.WriteString(filler)
	}
	b.WriteString(lnSteered + "\n")
	big := []byte(b.String())
	if len(big) < 5<<20-len(filler) {
		t.Fatalf("fixture too small: %d", len(big))
	}
	f := &fakeInputs{files: goodPolicy(), tails: map[string][]byte{RotatedLogPath: big, LogPath: big}}
	st, err := Adapter{}.Read(f.inputs())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{RotatedLogPath, LogPath} {
		if got := f.tailAsks[p]; got != TailBytes {
			t.Errorf("ReadTail(%s) asked for %d, want %d", p, got, TailBytes)
		}
	}
	for _, fl := range st.Flows {
		if fl.Process == "markerapp" || fl.Host == "marker.example.com" {
			t.Fatalf("flow from beyond the 4 MiB bound was parsed: %+v", fl)
		}
	}
	if len(st.Flows) != 2 { // the last line of each file
		t.Fatalf("flows = %d, want 2", len(st.Flows))
	}
}

func TestReadNoIPsInState(t *testing.T) {
	f := &fakeInputs{
		files: goodPolicy(),
		tails: map[string][]byte{LogPath: []byte(strings.Join([]string{lnSteered, lnBypass, lnExcept, lnPrivate, lnOpen}, "\n"))},
	}
	st, err := Adapter{}.Read(f.inputs())
	if err != nil {
		t.Fatal(err)
	}
	dump := fmt.Sprintf("%+v", st)
	for _, ip := range fixtureIPs {
		if strings.Contains(dump, ip) {
			t.Errorf("state contains address %s", ip)
		}
	}
}

func TestMatches(t *testing.T) {
	a := Adapter{}
	if !a.Matches("com.netskope.client.Netskope") || !a.Matches("COM.NETSKOPE.x") || a.Matches("com.example.app") {
		t.Fatal("Matches")
	}
}

// Every policy file is read through the bounded reader, with PolicyBytes as the bound.
func TestReadPolicyFilesAreBounded(t *testing.T) {
	f := &fakeInputs{files: goodPolicy(), tails: map[string][]byte{}}
	if _, err := (Adapter{}).Read(f.inputs()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{SteeringPath, BypassPath, ExceptionPath} {
		if got := f.readAsks[p]; got != PolicyBytes {
			t.Errorf("ReadAtMost(%s) asked for %d, want %d", p, got, PolicyBytes)
		}
	}
	files := goodPolicy()
	files[BypassPath] = `{"certPinnedAppList":[` + strings.Repeat(" ", PolicyBytes) + `]}`
	f = &fakeInputs{files: files, tails: map[string][]byte{}}
	st, err := (Adapter{}).Read(f.inputs())
	if err != nil || !strings.Contains(st.PolicyErr, "nsbypass.json") || !strings.Contains(st.PolicyErr, "too large") {
		t.Errorf("oversized policy: err %v, PolicyErr %q", err, st.PolicyErr)
	}
}
