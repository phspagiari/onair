package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/rows"
	"github.com/phspagiari/onair/internal/runner"
	"github.com/phspagiari/onair/internal/status"
)

const (
	canaryToken = "CANARY-TOKEN"
	canaryName  = "Example CANARY-NAME Clipper"
	extHome     = "/Users/example"
	extChrome   = extHome + "/Library/Application Support/Google/Chrome"
	extClipper  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	extAgent    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// browserFiles is a Chrome install with one all-sites extension whose name carries a
// canary (the positive control) and a policy plist whose enrollment token is a canary
// that must never leave the parser.
func browserFiles() map[string][]byte {
	return map[string][]byte{
		extChrome + "/Local State": []byte(`{"profile":{"info_cache":{"Default":{"name":"Person 1"}}}}`),
		extChrome + "/Default/Secure Preferences": []byte(`{"extensions":{"settings":{
			"` + extClipper + `":{"location":1,"path":"` + extClipper + `/1_0","manifest":{"name":"` + canaryName + `","version":"1.0"},
				"active_permissions":{"explicit_host":["<all_urls>"]}},
			"` + extAgent + `":{"location":7,"path":"` + extAgent + `/1_0","manifest":{"name":"Example Agent","version":"3.1"},
				"active_permissions":{"explicit_host":["https://agent.example.com/*"]}}}}}`),
		"/Library/Managed Preferences/com.google.Chrome.plist": []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CloudManagementEnrollmentToken</key><string>` + canaryToken + `</string>
<key>ExtensionInstallForcelist</key><array><string>` + extAgent + `;https://update.example.com/crx</string></array>
</dict></plist>`),
	}
}

func browserRead(files map[string][]byte) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		if b, ok := files[path]; ok {
			return b, nil
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
}

func TestPostureCollectsBrowserExtensions(t *testing.T) {
	f := &runner.Fake{Responses: postureResponses(nil)}
	_, mg, _ := Posture(context.Background(), f, PostureInput{ReadDir: readDirFrom(managedPrefs), ReadFile: browserRead(browserFiles()), Home: extHome})
	if len(mg.BrowserExtensions) != 2 || len(mg.BrowserProfileErrs) != 0 || len(mg.Browsers) != 1 {
		t.Fatalf("got exts=%+v errs=%+v browsers=%+v", mg.BrowserExtensions, mg.BrowserProfileErrs, mg.Browsers)
	}
	if !mg.Browsers[0].CloudManaged {
		t.Error("cloud_managed must be true")
	}
	for _, e := range mg.BrowserExtensions {
		if e.ID == extAgent && (!e.PolicyListed || e.Source != "policy") {
			t.Errorf("agent: %+v", e)
		}
	}
}

func TestPostureWithoutBrowserSourceIsAnError(t *testing.T) {
	for _, in := range []PostureInput{
		{ReadDir: readDirFrom(managedPrefs)},
		{ReadDir: readDirFrom(managedPrefs), ReadFile: browserRead(browserFiles())},
		{ReadDir: readDirFrom(managedPrefs), Home: extHome},
	} {
		_, mg, _ := Posture(context.Background(), &runner.Fake{Responses: postureResponses(nil)}, in)
		if len(mg.BrowserProfileErrs) != 1 || mg.BrowserProfileErrs[0].Browser != "" || mg.BrowserProfileErrs[0].Err == "" {
			t.Errorf("home=%q read=%v: errs=%+v", in.Home, in.ReadFile != nil, mg.BrowserProfileErrs)
		}
		if len(mg.BrowserExtensions) != 0 {
			t.Errorf("extensions without a source: %+v", mg.BrowserExtensions)
		}
	}
}

// AC4: the enrollment token's value reaches no output, while cloud_managed is true;
// the canary in an extension's name does reach every output (the positive control).
func TestEnrollmentTokenNeverLeavesTheParser(t *testing.T) {
	f := &runner.Fake{Responses: postureResponses(nil)}
	net, mg, _ := Posture(context.Background(), f, PostureInput{ReadDir: readDirFrom(managedPrefs), ReadFile: browserRead(browserFiles()), Home: extHome})
	at := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	snap := model.Snapshot{TakenAt: at, Host: "mbp", Network: net, Management: mg}
	EmptySlices(&snap)

	if len(snap.Management.Browsers) != 1 || !snap.Management.Browsers[0].CloudManaged {
		t.Fatalf("cloud_managed must be true: %+v", snap.Management.Browsers)
	}

	js, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var jsonOut bytes.Buffer
	if err := status.JSON(&jsonOut, snap); err != nil {
		t.Fatal(err)
	}
	var text bytes.Buffer
	if err := status.Text(&text, snap, at); err != nil {
		t.Fatal(err)
	}
	var rowText strings.Builder
	for _, sec := range append(rows.Device(snap.Management, snap.Network), rows.Browser(snap.Management)...) {
		rowText.WriteString(sec.Title + "\n")
		for _, r := range sec.Rows {
			rowText.WriteString(r.Marker + " " + strings.Join(r.Cells, " ") + " " + strings.Join(r.Detail, " ") + " " + r.Hint + "\n")
		}
	}

	outputs := map[string]string{
		"json.Marshal(snapshot)": string(js),
		"status --json":          jsonOut.String(),
		"status text":            text.String(),
		"rows":                   rowText.String(),
	}
	for name, out := range outputs {
		if strings.Contains(out, canaryToken) {
			t.Errorf("%s contains the enrollment token:\n%s", name, out)
		}
		if !strings.Contains(out, "CANARY-NAME") {
			t.Errorf("%s lacks the extension-name canary (positive control):\n%s", name, out)
		}
	}
	if !strings.Contains(string(js), `"cloud_managed":true`) {
		t.Errorf("json lacks cloud_managed true:\n%s", js)
	}
	if !strings.Contains(text.String(), "Cloud managed") {
		t.Errorf("status text lacks the cloud-managed row:\n%s", text.String())
	}
}

func TestEmptySlicesNestedBrowserSlices(t *testing.T) {
	s := model.Snapshot{Management: model.Management{
		BrowserExtensions: []model.BrowserExtension{{ID: extClipper}},
		Browsers:          []model.BrowserManagement{{Browser: "com.google.Chrome"}},
	}}
	EmptySlices(&s)
	js, err := json.Marshal(s.Management)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"hosts":[]`, `"forced_ids":[]`, `"browser_profile_errors":[]`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("missing %s in %s", want, js)
		}
	}
	if strings.Contains(string(js), "null") {
		t.Errorf("null in %s", js)
	}
}
