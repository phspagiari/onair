package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/phspagiari/onair/internal/agents/netskope"
	"github.com/phspagiari/onair/internal/apps"
	"github.com/phspagiari/onair/internal/listeners"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/network"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
	"github.com/phspagiari/onair/internal/sysext"
)

// The fixture: one traffic agent with an adapter, two apps in its log. Every name,
// host and address is invented; the addresses are documentation ranges.
const (
	agentList = "1 extension(s)\n" +
		"--- com.apple.system_extension.network_extension (Go to 'System Settings > General > Login Items & Extensions > Network Extensions' to modify these system extension(s))\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"*\t*\tAAAAAAAAAA\tcom.netskope.client.example (1.0/100)\texample-agent\t[activated enabled]\n"

	agentLog = `2026/01/15 09:00:00.000000 I [t] Open flow TCP com.example.chat[{pid: 1}] remote: 198.51.100.7:443 interface en0, hostname chat.example.com, x
2026/01/15 09:00:01.000000 I [t] Tunneling flow from addr: 192.0.2.10:50001, process: exampleapp to host: chat.example.com, addr: 198.51.100.7:443 to nsProxy
2026/01/15 09:00:02.000000 I [t] Tunneling flow from addr: 192.0.2.10:50002, process: exampleapp to host: media.example.com, addr: 198.51.100.8:443 to nsProxy
2026/01/15 09:00:03.000000 I [t] BypassAppMgr Bypassing flow from process: exampleapp to private ip: 192.0.2.44, Port: 5222, host: push.example.com. Reason: private
2026/01/15 09:00:04.000000 I [t] Tunneling flow from addr: 192.0.2.10:50003, process: otherapp to host: secret.example.net, addr: 203.0.113.9:443 to nsProxy
2026/01/15 09:00:05.000000 I [t] BypassAppMgr bypassing flow to exception host: hidden.example.org, process: otherapp, Dest IP: 2001:db8::9, Dest Port: 443, x
`
)

var (
	exampleHosts = []string{"chat.example.com", "media.example.com", "push.example.com"}
	otherHosts   = []string{"secret.example.net", "hidden.example.org"}
	logIPs       = []string{"198.51.100.7", "198.51.100.8", "192.0.2.10", "192.0.2.44", "203.0.113.9", "2001:db8::9"}
)

func agentEnv(t *testing.T) (env, *runner.Fake) {
	t.Helper()
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{
		runner.Key(sysext.Path, "list"):                                {Stdout: []byte(agentList)},
		runner.Key(procs.PSPath, "-axo", "pid=,comm="):                 {Stdout: []byte("  501 /Applications/Example App.app/Contents/MacOS/exampleapp\n  777 /Applications/Other.app/Contents/MacOS/otherapp\n")},
		runner.Key(procs.PSPath, apps.OwnerArgs([]int{501})...):        {Stdout: []byte("  501   501\n")},
		runner.Key(listeners.LsofPath, apps.SocketArgs([]int{501})...): {ExitCode: 1},
	}}
	files := map[string]string{
		netskope.SteeringPath:  `{"traffic_mode":"web","steering_config_name":"Example Policy"}`,
		netskope.BypassPath:    `{"certPinnedAppList":[]}`,
		netskope.ExceptionPath: `{"names":["hidden.example.org"],"ips":[]}`,
	}
	e := testEnv(f)
	e.uid = 501
	e.readFile = func(p string) ([]byte, error) {
		if s, ok := files[p]; ok {
			return []byte(s), nil
		}
		return nil, fs.ErrNotExist
	}
	e.readTail = func(p string, n int64) ([]byte, error) {
		if p == netskope.LogPath {
			return []byte(agentLog), nil
		}
		return nil, fs.ErrNotExist
	}
	return e, f
}

// AC5: the agent's flows reveal every app's destinations. Without --app neither app's
// hosts reach the output; with --app only that app's hosts do, and no log address.
func TestAgentFlowsStayPrivate(t *testing.T) {
	for _, args := range [][]string{{"status", "--json"}, {"status"}} {
		e, _ := agentEnv(t)
		var out, errb bytes.Buffer
		if code := run(args, "darwin", e, &out, &errb); code != 0 {
			t.Fatalf("%v: code %d, stderr %q", args, code, errb.String())
		}
		if !strings.Contains(out.String(), "Netskope Client") {
			t.Fatalf("%v: the agent was not detected:\n%s", args, out.String())
		}
		for _, leak := range slices.Concat(exampleHosts, otherHosts, logIPs) {
			if strings.Contains(out.String(), leak) {
				t.Errorf("%v: output holds %q", args, leak)
			}
		}
	}

	for _, args := range [][]string{{"status", "--json", "--app", "exampleapp"}, {"status", "--app", "exampleapp"}} {
		e, _ := agentEnv(t)
		var out, errb bytes.Buffer
		if code := run(args, "darwin", e, &out, &errb); code != 0 {
			t.Fatalf("%v: code %d, stderr %q", args, code, errb.String())
		}
		for _, want := range exampleHosts {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%v: output lacks exampleapp's host %q:\n%s", args, want, out.String())
			}
		}
		for _, leak := range slices.Concat(otherHosts, logIPs) {
			if strings.Contains(out.String(), leak) {
				t.Errorf("%v: output holds %q:\n%s", args, leak, out.String())
			}
		}
	}
}

func TestStatusAppJSON(t *testing.T) {
	e, _ := agentEnv(t)
	var out, errb bytes.Buffer
	if code := run([]string{"status", "--json", "--app", "EXAMPLEAPP"}, "darwin", e, &out, &errb); code != 0 {
		t.Fatalf("code %d, stderr %q", code, errb.String())
	}
	var got struct {
		model.Snapshot
		App model.AppExposure `json:"app"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	a := got.App
	if a.Name != "Example App" || !slices.Equal(a.PIDs, []int{501}) || len(a.Agents) != 1 {
		t.Fatalf("app = %+v", a)
	}
	if v := a.Agents[0]; v.Agent != "Netskope Client" || v.Verdict != model.VerdictPartly {
		t.Errorf("verdict = %+v", v)
	}
	if !slices.Equal(a.Hosts, []string{"chat.example.com", "media.example.com", "push.example.com"}) {
		t.Errorf("hosts = %v", a.Hosts)
	}
	if strings.Contains(out.String(), "null") {
		t.Errorf("JSON has null:\n%s", out.String())
	}
}

func TestStatusAppNoMatchFails(t *testing.T) {
	e, _ := agentEnv(t)
	var out, errb bytes.Buffer
	if code := run([]string{"status", "--app", "nosuchapp"}, "darwin", e, &out, &errb); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if out.Len() != 0 || !strings.Contains(errb.String(), `no running app matches "nosuchapp"`) {
		t.Errorf("stdout %q stderr %q", out.String(), errb.String())
	}
}

func TestStatusAppEmptyIsBadUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"status", "--app", " "}, "darwin", testEnv(&runner.Fake{}), &out, &errb); code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
}

// With --app, --tls checks the app's hosts (most flows first, at most five).
func TestStatusAppTLSUsesTheAppsHosts(t *testing.T) {
	e, _ := agentEnv(t)
	var spy chainSpy
	e.chain = spy.fn(t, false)
	var out, errb bytes.Buffer
	if code := run([]string{"status", "--json", "--tls", "--app", "exampleapp"}, "darwin", e, &out, &errb); code != 0 {
		t.Fatalf("code %d, stderr %q", code, errb.String())
	}
	got := slices.Clone(spy.hosts)
	slices.Sort(got)
	if !slices.Equal(got, exampleHosts) {
		t.Errorf("checked %v, want %v", got, exampleHosts)
	}
	var snap struct {
		App model.AppExposure `json:"app"`
	}
	if err := json.Unmarshal(out.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.App.TLSCheckedAt == nil || len(snap.App.TLS) != len(exampleHosts) {
		t.Errorf("app.tls = %+v", snap.App.TLS)
	}
}

// An app with no hosts in any agent's log gets the four default hosts.
func TestStatusAppTLSFallsBackToTheFour(t *testing.T) {
	e, _ := agentEnv(t)
	e.readTail = func(string, int64) ([]byte, error) { return nil, errors.New("unreadable") }
	var spy chainSpy
	e.chain = spy.fn(t, false)
	var out, errb bytes.Buffer
	if code := run([]string{"status", "--tls", "--app", "exampleapp"}, "darwin", e, &out, &errb); code != 0 {
		t.Fatalf("code %d, stderr %q", code, errb.String())
	}
	got, want := slices.Clone(spy.hosts), slices.Clone(network.TLSHosts)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("checked %v, want %v", got, want)
	}
}

func TestStatusTLSHost(t *testing.T) {
	cases := []struct {
		args []string
		want []string
	}{
		{[]string{"status", "--tls-host", "a.example.com"}, []string{"a.example.com"}}, // implies --tls
		{[]string{"status", "--tls-host", "B.example.com", "--tls-host", "192.0.2.1", "--tls"}, []string{"192.0.2.1", "b.example.com"}},
		{[]string{"status", "--tls-host", "x.example.com", "--app", "exampleapp"}, []string{"x.example.com"}}, // beats the app's hosts
	}
	for _, c := range cases {
		e, _ := agentEnv(t)
		var spy chainSpy
		e.chain = spy.fn(t, false)
		var out, errb bytes.Buffer
		if code := run(c.args, "darwin", e, &out, &errb); code != 0 {
			t.Fatalf("%v: code %d, stderr %q", c.args, code, errb.String())
		}
		got := slices.Clone(spy.hosts)
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%v: checked %v, want %v", c.args, got, c.want)
		}
	}
}

func TestStatusTLSHostRejected(t *testing.T) {
	eleven := []string{"status"}
	for i := range 11 {
		eleven = append(eleven, "--tls-host", "h"+strings.Repeat("x", i)+".example.com")
	}
	for _, args := range [][]string{
		{"status", "--tls-host", "https://x"},
		{"status", "--tls-host", "x:8443"},
		{"status", "--tls-host", "x/y"},
		{"status", "--tls-host", ""},
		eleven,
	} {
		var spy chainSpy
		e := testEnv(&runner.Fake{})
		e.chain = spy.fn(t, true)
		var out, errb bytes.Buffer
		if code := run(args, "darwin", e, &out, &errb); code != 2 {
			t.Errorf("%v: code = %d, want 2", args[1:3], code)
		}
		if !strings.Contains(errb.String(), "--tls-host") {
			t.Errorf("%v: stderr %q", args[1:3], errb.String())
		}
	}
}
