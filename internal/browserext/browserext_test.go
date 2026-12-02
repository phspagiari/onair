package browserext

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/rows"
)

const (
	idClipper   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idAgent     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idNotes     = "cccccccccccccccccccccccccccccccc"
	idComponent = "dddddddddddddddddddddddddddddddd"
	idDisabled  = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	idMsg       = "ffffffffffffffffffffffffffffffff"
	idFuture    = "gggggggggggggggggggggggggggggggg"
	idReader    = "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii"

	home      = "/Users/example"
	chromeDir = home + "/Library/Application Support/Google/Chrome"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeFS is an in-memory file system. Values that are errors are returned as errors;
// a missing path is fs.ErrNotExist. Every path asked for is recorded.
type fakeFS struct {
	files map[string]any
	reads []string
}

func (f *fakeFS) read(path string) ([]byte, error) {
	f.reads = append(f.reads, path)
	switch v := f.files[path].(type) {
	case []byte:
		return v, nil
	case error:
		return nil, v
	}
	return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
}

// chromeFS is a Chrome install with three profiles: Default reads Secure Preferences,
// Profile 2 falls back to Preferences, Profile 3 cannot be read. The machine policy
// plist force-lists Example Agent and carries a cloud enrollment token.
func chromeFS(t *testing.T) *fakeFS {
	t.Helper()
	ext := chromeDir + "/Default/Extensions/" + idMsg + "/2.0.1_0"
	return &fakeFS{files: map[string]any{
		chromeDir + "/Local State":                             fixture(t, "local_state.json"),
		chromeDir + "/Default/Secure Preferences":              fixture(t, "secure_preferences.json"),
		ext + "/manifest.json":                                 fixture(t, "ext/"+idMsg+"/2.0.1_0/manifest.json"),
		ext + "/_locales/en/messages.json":                     fixture(t, "ext/"+idMsg+"/2.0.1_0/_locales/en/messages.json"),
		chromeDir + "/Profile 2/Secure Preferences":            []byte(`{"protection":{"macs":{}}}`),
		chromeDir + "/Profile 2/Preferences":                   fixture(t, "preferences.json"),
		chromeDir + "/Profile 3/Secure Preferences":            errors.New("open: permission denied"),
		"/Library/Managed Preferences/com.google.Chrome.plist": fixture(t, "policy.plist"),
	}}
}

func byID(exts []model.BrowserExtension) map[string]model.BrowserExtension {
	m := map[string]model.BrowserExtension{}
	for _, e := range exts {
		m[e.ID] = e
	}
	return m
}

func TestCollectFixtures(t *testing.T) {
	f := chromeFS(t)
	exts, errs, browsers := Collect(home, f.read)
	got := byID(exts)

	cases := []struct {
		id, name, source  string
		enabled, allSites bool
		policyListed      bool
		hosts             []string
	}{
		{idClipper, "Example Clipper", "user", true, true, false, []string{"<all_urls>"}},
		{idAgent, "Example Agent", "policy", true, false, true, []string{"https://agent.example.com/*"}},
		{idNotes, "Example Notes", "user", true, false, false, []string{"https://notes.example.com/*"}},
		{idComponent, "Example Component", "component", true, true, false, []string{"<all_urls>"}},
		{idDisabled, "Example Disabled", "user", false, true, false, []string{"*://*/*"}},
		{idMsg, "Example Translator", "user", true, true, false, []string{"https://*/*"}},
		{idFuture, "Example Future", "location 42", true, false, false, []string{}},
		{idReader, "Example Reader", "user", true, true, false, []string{"http://*/*"}},
	}
	for _, c := range cases {
		e, ok := got[c.id]
		if !ok {
			t.Errorf("%s (%s) missing", c.name, c.id)
			continue
		}
		if e.Name != c.name || e.Source != c.source || e.Enabled != c.enabled || e.AllSites != c.allSites ||
			e.PolicyListed != c.policyListed || !reflect.DeepEqual(e.Hosts, c.hosts) || e.Browser != "com.google.Chrome" {
			t.Errorf("%s:\n got %+v\nwant name=%q source=%q enabled=%v allSites=%v policyListed=%v hosts=%v",
				c.id, e, c.name, c.source, c.enabled, c.allSites, c.policyListed, c.hosts)
		}
	}
	if _, ok := got["hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"]; ok {
		t.Error("an entry with no location, manifest or path is not an installed extension")
	}
	if len(exts) != len(cases) {
		t.Errorf("got %d extensions, want %d", len(exts), len(cases))
	}

	if e := got[idClipper]; e.Profile != "Person 1" || e.ProfileDir != "Default" || e.Version != "1.4.0" {
		t.Errorf("clipper profile/version: %+v", e)
	}
	if e := got[idReader]; e.Profile != "Person 2" || e.ProfileDir != "Profile 2" {
		t.Errorf("Preferences fallback: %+v", e)
	}

	// Profile 3: an error, and nothing that claims it has no extensions.
	wantErr := []model.BrowserProfileErr{{Browser: "com.google.Chrome", ProfileDir: "Profile 3", Err: "open: permission denied"}}
	if !reflect.DeepEqual(errs, wantErr) {
		t.Errorf("profile errors = %+v, want %+v", errs, wantErr)
	}
	for _, e := range exts {
		if e.ProfileDir == "Profile 3" {
			t.Errorf("unreadable profile produced an extension: %+v", e)
		}
	}

	wantMgmt := []model.BrowserManagement{{
		Browser:      "com.google.Chrome",
		CloudManaged: true,
		ForcedIDs:    []string{idAgent, "jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj", "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk", "llllllllllllllllllllllllllllllll", "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn"},
	}}
	if !reflect.DeepEqual(browsers, wantMgmt) {
		t.Errorf("browsers = %+v\nwant %+v", browsers, wantMgmt)
	}

	for _, p := range f.reads {
		if strings.Contains(p, "Guest Profile") || strings.Contains(p, "System Profile") {
			t.Errorf("read a skipped profile: %s", p)
		}
	}
}

func TestCollectOrder(t *testing.T) {
	exts, _, _ := Collect(home, chromeFS(t).read)
	var got []string
	for _, e := range exts {
		got = append(got, e.ProfileDir+"/"+e.Name)
	}
	want := []string{
		"Default/Example Agent", "Default/Example Clipper", "Default/Example Component",
		"Default/Example Disabled", "Default/Example Future", "Default/Example Notes",
		"Default/Example Translator", "Profile 2/Example Reader",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order:\n got %q\nwant %q", got, want)
	}
}

func TestCollectNotInstalledContributesNothing(t *testing.T) {
	f := &fakeFS{files: map[string]any{
		"/Library/Managed Preferences/com.google.Chrome.plist": fixture(t, "policy.plist"),
	}}
	exts, errs, browsers := Collect(home, f.read)
	if len(exts)+len(errs)+len(browsers) != 0 {
		t.Errorf("no browser installed: got %v %v %v", exts, errs, browsers)
	}
	for _, p := range f.reads {
		if !strings.HasSuffix(p, "/Local State") {
			t.Errorf("read %s for a browser that is not installed", p)
		}
	}
}

func TestCollectNotConfigured(t *testing.T) {
	for _, c := range []struct {
		home string
		read func(string) ([]byte, error)
	}{
		{"", chromeFS(t).read},
		{home, nil},
	} {
		exts, errs, browsers := Collect(c.home, c.read)
		if len(exts) != 0 || len(browsers) != 0 || len(errs) != 1 || errs[0].Browser != "" || errs[0].Err == "" {
			t.Errorf("home=%q nil=%v: got %v %v %v", c.home, c.read == nil, exts, errs, browsers)
		}
	}
}

func TestCollectLocalStateUnreadableIsAnError(t *testing.T) {
	f := &fakeFS{files: map[string]any{chromeDir + "/Local State": errors.New("permission denied")}}
	_, errs, _ := Collect(home, f.read)
	if len(errs) != 1 || errs[0].Browser != "com.google.Chrome" || errs[0].ProfileDir != "" {
		t.Errorf("errs = %+v", errs)
	}
	f = &fakeFS{files: map[string]any{chromeDir + "/Local State": []byte("{not json")}}
	if _, errs, _ = Collect(home, f.read); len(errs) != 1 {
		t.Errorf("unparseable Local State: errs = %+v", errs)
	}
}

func TestCollectSettingsErrors(t *testing.T) {
	cases := map[string]map[string]any{
		"both missing": {},
		"secure unparseable, no fallback": {
			chromeDir + "/Default/Secure Preferences": []byte("{broken"),
			chromeDir + "/Default/Preferences":        fixture(t, "preferences.json"),
		},
		"neither has settings": {
			chromeDir + "/Default/Secure Preferences": []byte(`{}`),
			chromeDir + "/Default/Preferences":        []byte(`{"extensions":{}}`),
		},
	}
	for name, files := range cases {
		files[chromeDir+"/Local State"] = []byte(`{"profile":{"info_cache":{"Default":{"name":"Person 1"}}}}`)
		exts, errs, _ := Collect(home, (&fakeFS{files: files}).read)
		if len(exts) != 0 || len(errs) != 1 || errs[0].ProfileDir != "Default" {
			t.Errorf("%s: exts=%v errs=%+v", name, exts, errs)
		}
	}
}

func TestCollectProfileDirMustBePlain(t *testing.T) {
	f := &fakeFS{files: map[string]any{
		chromeDir + "/Local State": []byte(`{"profile":{"info_cache":{"../../../../tmp":{"name":"x"},"..":{}}}}`),
	}}
	_, errs, _ := Collect(home, f.read)
	if len(errs) != 2 {
		t.Errorf("errs = %+v", errs)
	}
	for _, p := range f.reads {
		if strings.Contains(p, "..") || strings.Contains(p, "/tmp") {
			t.Errorf("followed a profile directory out of the data directory: %s", p)
		}
	}
}

func TestPolicyUserPlistAndErrors(t *testing.T) {
	user := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>ExtensionInstallForcelist</key><array><string>` + idClipper + `</string></array></dict></plist>`)
	f := &fakeFS{files: map[string]any{
		chromeDir + "/Local State":                                     []byte(`{}`),
		chromeDir + "/Default/Secure Preferences":                      fixture(t, "secure_preferences.json"),
		"/Library/Managed Preferences/example/com.google.Chrome.plist": user,
		"/Library/Managed Preferences/com.google.Chrome.plist":         errors.New("permission denied"),
	}}
	exts, _, browsers := Collect(home, f.read)
	if len(browsers) != 1 {
		t.Fatalf("browsers = %+v", browsers)
	}
	b := browsers[0]
	if b.CloudManaged || !reflect.DeepEqual(b.ForcedIDs, []string{idClipper}) || !strings.Contains(b.Err, "permission denied") {
		t.Errorf("browser = %+v", b)
	}
	if !byID(exts)[idClipper].PolicyListed {
		t.Error("the user plist's forcelist must mark the extension policy-listed")
	}
}

func TestPolicyMissingIsNoPolicy(t *testing.T) {
	f := &fakeFS{files: map[string]any{
		chromeDir + "/Local State":                []byte(`{}`),
		chromeDir + "/Default/Secure Preferences": []byte(`{"extensions":{"settings":{}}}`),
	}}
	_, errs, browsers := Collect(home, f.read)
	want := []model.BrowserManagement{{Browser: "com.google.Chrome", ForcedIDs: []string{}}}
	if len(errs) != 0 || !reflect.DeepEqual(browsers, want) {
		t.Errorf("errs=%+v browsers=%+v", errs, browsers)
	}
}

func TestPolicyDomains(t *testing.T) {
	// Edge's bundle id is not its policy domain; Arc and Chromium have none.
	f := &fakeFS{files: map[string]any{}}
	for _, d := range []string{"Microsoft Edge", "BraveSoftware/Brave-Browser", "Arc/User Data", "Chromium"} {
		f.files[home+"/Library/Application Support/"+d+"/Local State"] = []byte(`{}`)
	}
	_, _, browsers := Collect(home, f.read)
	var got []string
	for _, b := range browsers {
		got = append(got, b.Browser)
	}
	if want := []string{"com.microsoft.edgemac", "com.brave.Browser"}; !reflect.DeepEqual(got, want) {
		t.Errorf("browsers = %q, want %q", got, want)
	}
	var plists []string
	for _, p := range f.reads {
		if strings.HasSuffix(p, ".plist") {
			plists = append(plists, p)
		}
	}
	want := []string{
		"/Library/Managed Preferences/com.microsoft.Edge.plist",
		"/Library/Managed Preferences/example/com.microsoft.Edge.plist",
		"/Library/Managed Preferences/com.brave.Browser.plist",
		"/Library/Managed Preferences/example/com.brave.Browser.plist",
	}
	if !reflect.DeepEqual(plists, want) {
		t.Errorf("plists read:\n got %q\nwant %q", plists, want)
	}
}

func TestParseSettingsNoSettings(t *testing.T) {
	for _, doc := range []string{`{}`, `{"extensions":{}}`, `{"extensions":{"settings":null}}`} {
		if _, err := ParseSettings([]byte(doc)); !errors.Is(err, ErrNoSettings) || err.Error() != "no extensions.settings" {
			t.Errorf("%s: err = %v", doc, err)
		}
	}
	if _, err := ParseSettings([]byte(`[`)); err == nil || errors.Is(err, ErrNoSettings) {
		t.Errorf("broken JSON: err = %v", err)
	}
}

func TestParseSettingsOddFields(t *testing.T) {
	doc := `{"extensions":{"settings":{
		"` + idClipper + `":{"location":"one","manifest":{"name":7},"active_permissions":{"explicit_host":["<all_urls>",3]},"disable_reasons":0},
		"` + idAgent + `":{"location":1,"state":0},
		"` + idNotes + `":{"location":1,"disable_reasons":"weird"},
		"` + idMsg + `":"not an object"}}}`
	got, err := ParseSettings([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	if e := got[0]; e.ID != idClipper || e.Location != 0 || e.Name != "" || !e.Enabled || !reflect.DeepEqual(e.Hosts, []string{"<all_urls>"}) {
		t.Errorf("odd fields: %+v", e)
	}
	if got[1].Enabled {
		t.Error("legacy state 0 is disabled")
	}
	if !got[2].Enabled {
		t.Error("an unknown disable_reasons shape must not hide the extension")
	}
	if got[0].LocationOK || !got[1].LocationOK {
		t.Errorf("LocationOK: %v %v", got[0].LocationOK, got[1].LocationOK)
	}
}

func TestSource(t *testing.T) {
	want := map[int]string{
		1: "user", 2: "external", 3: "external", 4: "developer", 5: "component", 6: "external",
		7: "policy", 8: "developer", 9: "policy", 10: "component", 0: "location 0", 42: "location 42", -1: "location -1",
	}
	for loc, w := range want {
		if got := Source(loc); got != w {
			t.Errorf("Source(%d) = %q, want %q", loc, got, w)
		}
	}
}

func TestAllSites(t *testing.T) {
	cases := []struct {
		p    string
		want bool
	}{
		{"<all_urls>", true},
		{"*://*/*", true},
		{"https://*/*", true},
		{"http://*/*", true},
		{"https://*/", true},
		{"https://*/path/*", true},
		{"*://*.example.com/*", false},
		{"https://*.example.com/*", false},
		{"https://web.example.com/*", false},
		{"https://notes.example.com/*", false},
		{"file:///*", false},
		{"ftp://*/*", false},
		{"chrome://*/*", false},
		{"https://*", false},
		{"*://*", false},
		{"", false},
		{"garbage", false},
		{"<ALL_URLS>", false},
	}
	for _, c := range cases {
		if got := AllSites([]string{c.p}); got != c.want {
			t.Errorf("AllSites(%q) = %v, want %v", c.p, got, c.want)
		}
	}
	if !AllSites([]string{"garbage", "https://one.example.com/*", "*://*/*"}) {
		t.Error("one all-sites pattern among others is all sites")
	}
	if AllSites(nil) {
		t.Error("no pattern is not all sites")
	}
}

func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy(fixture(t, "policy.plist"))
	if err != nil {
		t.Fatal(err)
	}
	want := Policy{
		ForcedIDs:    []string{idAgent, "jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj", "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk", "llllllllllllllllllllllllllllllll", "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn"},
		CloudManaged: true,
	}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("got %+v\nwant %+v", p, want)
	}
	if strings.Contains(strings.Join(p.ForcedIDs, ""), "CANARY") {
		t.Error("token leaked")
	}

	empty := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Other</key><string>x</string></dict></plist>`)
	if p, err := ParsePolicy(empty); err != nil || p.CloudManaged || len(p.ForcedIDs) != 0 {
		t.Errorf("no keys: %+v %v", p, err)
	}
	// A token of any type is only present.
	dictToken := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CloudManagementEnrollmentToken</key><dict><key>a</key><integer>1</integer></dict></dict></plist>`)
	if p, err := ParsePolicy(dictToken); err != nil || !p.CloudManaged {
		t.Errorf("dict token: %+v %v", p, err)
	}
	if _, err := ParsePolicy([]byte("not a plist")); err == nil {
		t.Error("garbage must be an error")
	}
	// Lists of the wrong type are ignored, not fatal.
	odd := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>ExtensionInstallForcelist</key><string>x</string><key>ExtensionSettings</key><array/>
<key>CloudManagementEnrollmentToken</key><string>t</string></dict></plist>`)
	if p, err := ParsePolicy(odd); err != nil || !p.CloudManaged || len(p.ForcedIDs) != 0 {
		t.Errorf("odd types: %+v %v", p, err)
	}
}

// A malformed document must not echo the token through the error: the decoder's own
// messages quote element names and values.
func TestParsePolicyErrorsNeverQuoteTheDocument(t *testing.T) {
	head := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CloudManagementEnrollmentToken</key>`
	for _, doc := range []string{
		head + `<integer>CANARY-TOKEN</integer></dict></plist>`,
		head + `<CANARY-TOKEN/></dict></plist>`,
		head + `<string>CANARY-TOKEN</strin></dict></plist>`,
		`{CloudManagementEnrollmentToken = "CANARY-TOKEN"; X = CANARY-TOKEN y}`,
	} {
		_, err := ParsePolicy([]byte(doc))
		if err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%s: err = %v", doc, err)
		}
	}
}

func TestParseLocalState(t *testing.T) {
	got, err := ParseLocalState(fixture(t, "local_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Profile{{"Default", "Person 1"}, {"Profile 2", "Person 2"}, {"Profile 3", "Person 3"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	got, err = ParseLocalState([]byte(`{"profile":{"info_cache":{"Profile 9":{"name":5}}}}`))
	if err != nil || !reflect.DeepEqual(got, []Profile{{"Profile 9", "Profile 9"}}) {
		t.Errorf("non-string name: %+v %v", got, err)
	}
	got, err = ParseLocalState([]byte(`{}`))
	if err != nil || !reflect.DeepEqual(got, []Profile{{"Default", "Default"}}) {
		t.Errorf("no info_cache: %+v %v", got, err)
	}
}

const extRoot = "/p/Default/Extensions"

func TestResolveName(t *testing.T) {
	dir := extRoot + "/" + idMsg + "/1_0"
	f := &fakeFS{files: map[string]any{
		dir + "/manifest.json":                []byte(`{"name":"__MSG_appName__","default_locale":"pt_BR"}`),
		dir + "/_locales/pt_BR/messages.json": []byte(`{"appname":{"message":"Exemplo"}}`),
		"/opt/unpacked/manifest.json":         []byte(`{"name":"Example Unpacked"}`),
	}}
	cases := []struct {
		e    Entry
		want string
	}{
		{Entry{ID: idMsg, Name: "Plain", Path: idMsg + "/1_0", Location: 1, LocationOK: true}, "Plain"},
		{Entry{ID: idMsg, Name: "__MSG_appName__", Path: idMsg + "/1_0", Location: 1, LocationOK: true}, "Exemplo"},
		{Entry{ID: idMsg, Path: idMsg + "/1_0", Location: 1, LocationOK: true}, "Exemplo"},
		{Entry{ID: idMsg, Path: idMsg + "/1_0"}, "Exemplo"}, // unknown location: the relative path is still read
		{Entry{ID: idMsg, Name: "__MSG_missing__", Path: idMsg + "/1_0", Location: 1, LocationOK: true}, idMsg},
		{Entry{ID: idMsg, Name: "__MSG_appName__", Location: 1, LocationOK: true}, idMsg},                    // no path
		{Entry{ID: idMsg, Name: "__MSG_appName__", Path: "nowhere/1", Location: 1, LocationOK: true}, idMsg}, // no manifest
		{Entry{ID: idClipper, Path: "/opt/unpacked", Location: 4, LocationOK: true}, "Example Unpacked"},
		{Entry{ID: idClipper, Path: "/opt/unpacked", Location: 8, LocationOK: true}, "Example Unpacked"},
		{Entry{ID: idClipper, Name: "__MSG___", Path: "/opt/unpacked", Location: 4, LocationOK: true}, "__MSG___"}, // empty key
	}
	for _, c := range cases {
		if got := ResolveName(c.e, extRoot, f.read); got != c.want {
			t.Errorf("ResolveName(%+v) = %q, want %q", c.e, got, c.want)
		}
	}
}

// AC5: a hostile path or locale never makes a read outside the extension directory.
func TestResolveNameStaysInsideTheExtensionDirectory(t *testing.T) {
	cases := []Entry{
		{ID: idMsg, Name: "__MSG_appName__", Path: "../../x"},
		{ID: idMsg, Name: "__MSG_appName__", Path: "../Extensions2/x"},
		{ID: idMsg, Name: "__MSG_appName__", Path: ".."},
		{ID: idMsg, Name: "__MSG_appName__", Path: "."},
		{ID: idMsg, Name: "__MSG_appName__", Path: idMsg + "/../../../x"},
		{ID: idMsg, Name: "__MSG_appName__", Path: idMsg + "/1_0", DefaultLocale: "../x"},
		{ID: idMsg, Name: "__MSG_appName__", Path: idMsg + "/1_0", DefaultLocale: "../../../../etc"},
		{ID: idMsg, Name: "__MSG_appName__", Path: idMsg + "/1_0", DefaultLocale: "en/../../x"},
	}
	dir := extRoot + "/" + idMsg + "/1_0"
	for i := range cases {
		cases[i].Location, cases[i].LocationOK = 1, true
	}
	for _, e := range cases {
		f := &fakeFS{files: map[string]any{
			// The manifest names a hostile locale too, for the cases where it is read.
			dir + "/manifest.json": []byte(`{"name":"__MSG_appName__","default_locale":"` + e.DefaultLocale + `"}`),
		}}
		if got := ResolveName(e, extRoot, f.read); got != idMsg {
			t.Errorf("%+v resolved to %q, want the id", e, got)
		}
		for _, p := range f.reads {
			if !strings.HasPrefix(p, extRoot+"/") {
				t.Errorf("%+v read %s, outside %s", e, p, extRoot)
				continue
			}
			rel := strings.TrimPrefix(p, extRoot+"/")
			if strings.Contains(rel, "..") || !strings.HasPrefix(rel, idMsg+"/1_0/") {
				t.Errorf("%+v read %s, outside the extension directory", e, p)
			}
			// A hostile locale is never joined into a path: the only file read is the
			// manifest (a joined "../x" would clean to a path still inside dir).
			if e.DefaultLocale != "" && p != dir+"/manifest.json" {
				t.Errorf("%+v read %s: a hostile locale was followed", e, p)
			}
		}
	}
}

// An absolute path is followed only for an unpacked extension, and a component's files
// are never read.
func TestResolveNameAbsolutePathOnlyWhenUnpacked(t *testing.T) {
	for _, e := range []Entry{
		{ID: idClipper, Path: "/Users/example/anydir", Location: 1, LocationOK: true},
		{ID: idClipper, Path: "/Users/example/anydir", Location: 7, LocationOK: true},
		{ID: idClipper, Path: "/Users/example/anydir"}, // location unknown
		{ID: idComponent, Name: "__MSG_x__", Path: "/Applications/Example.app/resources/x", Location: 5, LocationOK: true},
		{ID: idComponent, Name: "__MSG_x__", Path: "x", Location: 10, LocationOK: true},
	} {
		f := &fakeFS{files: map[string]any{}}
		if got := ResolveName(e, extRoot, f.read); got != e.ID {
			t.Errorf("%+v = %q, want the id", e, got)
		}
		if len(f.reads) != 0 {
			t.Errorf("%+v read %q", e, f.reads)
		}
	}
}

func TestResolveNameExactKeyFirst(t *testing.T) {
	dir := extRoot + "/" + idMsg + "/1_0"
	f := &fakeFS{files: map[string]any{
		dir + "/manifest.json":             []byte(`{"default_locale":"en"}`),
		dir + "/_locales/en/messages.json": []byte(`{"APPNAME":{"message":"Upper"},"appname":{"message":"Lower"},"appName":{"message":"Exact"}}`),
	}}
	e := Entry{ID: idMsg, Name: "__MSG_appName__", Path: idMsg + "/1_0", Location: 1, LocationOK: true}
	for range 20 {
		if got := ResolveName(e, extRoot, f.read); got != "Exact" {
			t.Fatalf("got %q, want Exact", got)
		}
	}
	e.Name = "__MSG_AppName__"
	for range 20 {
		if got := ResolveName(e, extRoot, f.read); got != "Upper" { // sorted: APPNAME < appName < appname
			t.Fatalf("got %q, want Upper", got)
		}
	}
}

func TestCollectUnknownLocation(t *testing.T) {
	f := &fakeFS{files: map[string]any{
		chromeDir + "/Local State":                []byte(`{}`),
		chromeDir + "/Default/Secure Preferences": []byte(`{"extensions":{"settings":{"` + idClipper + `":{"location":"x","manifest":{"name":"Example Odd"}}}}}`),
	}}
	exts, _, _ := Collect(home, f.read)
	if len(exts) != 1 || exts[0].Source != "location ?" {
		t.Errorf("exts = %+v", exts)
	}
}

func TestCollectPolicyReadWhenLocalStateUnreadable(t *testing.T) {
	f := &fakeFS{files: map[string]any{
		chromeDir + "/Local State":                             errors.New("permission denied"),
		"/Library/Managed Preferences/com.google.Chrome.plist": fixture(t, "policy.plist"),
	}}
	_, errs, browsers := Collect(home, f.read)
	if len(errs) != 1 || len(browsers) != 1 || !browsers[0].CloudManaged {
		t.Errorf("errs=%+v browsers=%+v", errs, browsers)
	}
}

// Every path Collect reads is one of the sources the spec lists.
func TestCollectReadsOnlyListedSources(t *testing.T) {
	f := chromeFS(t)
	Collect(home, f.read)
	allowed := []func(string) bool{
		func(p string) bool { return strings.HasSuffix(p, "/Local State") },
		func(p string) bool {
			return strings.HasPrefix(p, chromeDir+"/") && (strings.HasSuffix(p, "/Secure Preferences") || strings.HasSuffix(p, "/Preferences"))
		},
		func(p string) bool {
			return strings.HasPrefix(p, chromeDir+"/Default/Extensions/") &&
				(strings.HasSuffix(p, "/manifest.json") || strings.HasSuffix(p, "/messages.json"))
		},
		func(p string) bool {
			return p == "/Library/Managed Preferences/com.google.Chrome.plist" ||
				p == "/Library/Managed Preferences/example/com.google.Chrome.plist"
		},
	}
	for _, p := range f.reads {
		ok := false
		for _, a := range allowed {
			ok = ok || a(p)
		}
		if !ok || strings.Contains(p, "..") {
			t.Errorf("read outside the listed sources: %s", p)
		}
	}
}

// The fixtures through the shared rows: which extensions the Browser view shows.
func TestFixturesThroughRows(t *testing.T) {
	exts, errs, browsers := Collect(home, chromeFS(t).read)
	m := model.Management{BrowserExtensions: exts, BrowserProfileErrs: errs, Browsers: browsers}
	var got []string
	for _, sec := range rows.Browser(m) {
		for _, r := range sec.Rows {
			got = append(got, sec.Title+" "+r.Marker+" "+strings.Join(r.Cells, " | ")+" || "+strings.Join(r.Detail, " | "))
		}
	}
	want := []string{
		"CLOUD MANAGEMENT ● Cloud managed | Chrome || com.google.Chrome | enrollment token present; its value is not read",
		"EXTENSIONS ● Extension | Example Agent | 1 site · policy · 1 profile || id bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb | Chrome: Person 1 | version 3.1",
		"EXTENSIONS ● Extension | Example Clipper | all sites · user · 1 profile || id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | Chrome: Person 1 | version 1.4.0",
		"EXTENSIONS ● Extension | Example Translator | all sites · user · 1 profile || id ffffffffffffffffffffffffffffffff | Chrome: Person 1 | version 2.0.1",
		"EXTENSIONS ● Extension | Example Reader | all sites · user · 1 profile || id iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii | Chrome: Person 2 | version 1",
		"EXTENSIONS ? Extensions | unknown | (Chrome Profile 3: open: permission denied) || Chrome Profile 3: open: permission denied",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rows:\n got %q\nwant %q", got, want)
	}
}
