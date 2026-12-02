package apps

import (
	"context"
	"reflect"
	"testing"

	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/procs"
	"github.com/phspagiari/onair/internal/runner"
)

func TestListGroupsByOutermostAppAndSortsByName(t *testing.T) {
	ps := append(fleet(),
		procs.Proc{PID: 600, Exe: "/Library/SystemExtensions/X/com.example.ext.systemextension/Contents/MacOS/ext"},
		procs.Proc{PID: 700, Exe: "/Applications/Aardvark.app/Contents/MacOS/Aardvark"},
	)
	got := List(ps, ids)
	var names []string
	for _, a := range got {
		names = append(names, a.Name)
	}
	// Only .app bundles: the loose executable and the system extension are not apps.
	if want := []string{"Aardvark", "Example Chat", "Other"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
	chat := got[1]
	if chat.Path != chatDir || chat.BundleID != "com.example.chat" || !reflect.DeepEqual(chat.PIDs, []int{100, 200, 300}) {
		t.Errorf("chat = %+v", chat)
	}
	if want := []string{"Example Chat", "Example Chat Helper", "Share"}; !reflect.DeepEqual(chat.Processes, want) {
		t.Errorf("processes = %v, want %v", chat.Processes, want)
	}
	if chat.Query != "" {
		t.Errorf("a listed app has no query, got %q", chat.Query)
	}
}

func TestListAppliesTheSharedProcessRule(t *testing.T) {
	ps := []procs.Proc{
		{PID: 10, Exe: "/Applications/Example Chat.app/Contents/MacOS/exampleapp"},
		{PID: 11, Exe: "/Applications/Example Chat.app/Contents/Frameworks/Updater.framework/Resources/ShipIt"},
		{PID: 20, Exe: "/Applications/Other.app/Contents/Frameworks/Updater.framework/Resources/ShipIt"},
	}
	got := List(ps, nil)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if !reflect.DeepEqual(got[0].Processes, []string{"exampleapp"}) || !reflect.DeepEqual(got[0].PIDs, []int{10, 11}) {
		t.Errorf("chat = %+v", got[0])
	}
	if len(got[1].Processes) != 0 || got[1].Processes == nil {
		t.Errorf("other = %+v: its only process name is shared, so none is its own (and never nil)", got[1])
	}
}

func TestListSameNameTwoPathsKeepsBoth(t *testing.T) {
	ps := []procs.Proc{
		{PID: 1, Exe: "/Users/x/Applications/Example.app/Contents/MacOS/Example"},
		{PID: 2, Exe: "/Applications/Example.app/Contents/MacOS/Example"},
	}
	got := List(ps, ids)
	if len(got) != 2 || got[0].Path != "/Applications/Example.app" || got[1].Path != "/Users/x/Applications/Example.app" {
		t.Fatalf("got %+v", got)
	}
}

func TestListEmpty(t *testing.T) {
	if got := List(nil, nil); got == nil || len(got) != 0 {
		t.Errorf("got %#v, want an empty, non-nil list", got)
	}
}

// ExposeApp on an app from List is what Expose returns for the same app.
func TestExposeAppMatchesExpose(t *testing.T) {
	f := exposeFake(map[string]runner.FakeResponse{
		lsofKey(400): {Stdout: []byte("p400\ncexampleapp\nf5\ntIPv4\nPTCP\nn192.0.2.10:50000->198.51.100.20:443\nTST=ESTABLISHED\n")},
	})
	in := Inputs{Root: true, Network: model.Network{Agents: []model.AgentState{agentState(t)}}}
	want, err := Expose(context.Background(), f, "exampleapp", in)
	if err != nil {
		t.Fatal(err)
	}
	app, err := Resolve("exampleapp", fleet(), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	got := ExposeApp(context.Background(), f, app, in)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ExposeApp = %+v\nExpose    = %+v", got, want)
	}
}

func TestListSortsIgnoringCase(t *testing.T) {
	ps := []procs.Proc{
		{PID: 1, Exe: "/Applications/Zed.app/Contents/MacOS/Zed"},
		{PID: 2, Exe: "/Applications/iExample.app/Contents/MacOS/iExample"},
	}
	if got := List(ps, nil); got[0].Name != "iExample" {
		t.Errorf("order = %s, %s", got[0].Name, got[1].Name)
	}
}
