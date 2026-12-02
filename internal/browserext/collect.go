package browserext

import (
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/phspagiari/onair/internal/browser"
	"github.com/phspagiari/onair/internal/model"
)

// ManagedPrefsDir holds the managed-preferences plists.
const ManagedPrefsDir = "/Library/Managed Preferences"

// policyDomains maps a family's bundle id to the preference domain its policy is read
// from. Chrome's keys are verified; Edge's and Brave's follow Chrome's and are not.
// Arc and Chromium have no entry: no policy file is read for them.
var policyDomains = map[string]string{
	"com.google.Chrome":     "com.google.Chrome",
	"com.microsoft.edgemac": "com.microsoft.Edge",
	"com.brave.Browser":     "com.brave.Browser",
}

// Collect reads the extensions of every profile of every browser.Families entry
// installed under home, and each browser's managed policy. A browser whose data
// directory has no Local State is not installed and contributes nothing. A profile
// whose settings cannot be read or parsed yields a BrowserProfileErr and no
// extensions: it is never reported as having none. Without a home or a reader there is
// one BrowserProfileErr with an empty Browser.
func Collect(home string, read browser.ReadFile) ([]model.BrowserExtension, []model.BrowserProfileErr, []model.BrowserManagement) {
	exts := []model.BrowserExtension{}
	errs := []model.BrowserProfileErr{}
	mgmt := []model.BrowserManagement{}
	if home == "" || read == nil {
		errs = append(errs, model.BrowserProfileErr{Err: "browser extension source not configured"})
		return exts, errs, mgmt
	}
	for _, fam := range browser.Families {
		dataDir := filepath.Join(home, "Library", "Application Support", filepath.FromSlash(fam.DataDir))
		raw, err := read(filepath.Join(dataDir, "Local State"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		// The browser is installed: its policy is read even when its profiles cannot be.
		forced := map[string]bool{}
		if domain, ok := policyDomains[fam.BundleID]; ok {
			bm := policy(home, domain, read)
			bm.Browser = fam.BundleID
			for _, id := range bm.ForcedIDs {
				forced[id] = true
			}
			mgmt = append(mgmt, bm)
		}

		var profiles []Profile
		if err == nil {
			profiles, err = ParseLocalState(raw)
		}
		if err != nil {
			errs = append(errs, model.BrowserProfileErr{Browser: fam.BundleID, Err: err.Error()})
			continue
		}

		for _, p := range profiles {
			if !plainName(p.Dir) {
				errs = append(errs, model.BrowserProfileErr{Browser: fam.BundleID, ProfileDir: p.Dir, Err: "profile directory is not a plain name; not read"})
				continue
			}
			entries, err := settings(filepath.Join(dataDir, p.Dir), read)
			if err != nil {
				errs = append(errs, model.BrowserProfileErr{Browser: fam.BundleID, ProfileDir: p.Dir, Err: err.Error()})
				continue
			}
			extRoot := filepath.Join(dataDir, p.Dir, "Extensions")
			for _, e := range entries {
				exts = append(exts, model.BrowserExtension{
					Browser:      fam.BundleID,
					Profile:      p.Name,
					ProfileDir:   p.Dir,
					ID:           e.ID,
					Name:         ResolveName(e, extRoot, read),
					Version:      e.Version,
					Source:       entrySource(e),
					PolicyListed: forced[e.ID],
					Enabled:      e.Enabled,
					AllSites:     AllSites(e.Hosts),
					Hosts:        e.Hosts,
				})
			}
		}
	}
	order := map[string]int{}
	for i, f := range browser.Families {
		order[f.BundleID] = i
	}
	sort.SliceStable(exts, func(i, j int) bool {
		a, b := exts[i], exts[j]
		if a.Browser != b.Browser {
			return order[a.Browser] < order[b.Browser]
		}
		if a.ProfileDir != b.ProfileDir {
			return a.ProfileDir < b.ProfileDir
		}
		if la, lb := strings.ToLower(a.Name), strings.ToLower(b.Name); la != lb {
			return la < lb
		}
		return a.ID < b.ID
	})
	return exts, errs, mgmt
}

// settings reads Secure Preferences, falling back to Preferences when the former is
// missing or has no extensions.settings.
func settings(profileDir string, read browser.ReadFile) ([]Entry, error) {
	raw, err := read(filepath.Join(profileDir, "Secure Preferences"))
	if err == nil {
		entries, perr := ParseSettings(raw)
		if !errors.Is(perr, ErrNoSettings) {
			return entries, perr
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	raw, err = read(filepath.Join(profileDir, "Preferences"))
	if err != nil {
		return nil, err
	}
	return ParseSettings(raw)
}

// policy merges the machine-wide and the per-user plist of one domain. A plist that
// does not exist is no policy; any other failure is recorded in Err, and what the
// other plist said is kept.
func policy(home, domain string, read browser.ReadFile) model.BrowserManagement {
	bm := model.BrowserManagement{ForcedIDs: []string{}}
	paths := []string{filepath.Join(ManagedPrefsDir, domain+".plist")}
	if user := filepath.Base(home); user != "" && user != "." && user != string(filepath.Separator) && user != ".." {
		paths = append(paths, filepath.Join(ManagedPrefsDir, user, domain+".plist"))
	}
	ids := map[string]bool{}
	var problems []string
	for _, path := range paths {
		raw, err := read(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		var p Policy
		if err == nil {
			p, err = ParsePolicy(raw)
		}
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		bm.CloudManaged = bm.CloudManaged || p.CloudManaged
		for _, id := range p.ForcedIDs {
			ids[id] = true
		}
	}
	for id := range ids {
		bm.ForcedIDs = append(bm.ForcedIDs, id)
	}
	sort.Strings(bm.ForcedIDs)
	bm.Err = strings.Join(problems, "; ")
	return bm
}

// ResolveName is the extension's display name. A recorded name that is neither empty
// nor a "__MSG_<key>__" placeholder is returned as is. Otherwise the extension's own
// manifest.json is read for its name and default_locale, and a placeholder is looked
// up, case-insensitively, in _locales/<default_locale>/messages.json. When nothing
// resolves, the name is the extension id.
//
// The extension directory is the entry's path under extRoot (<profile>/Extensions), or
// the path itself when it is absolute (an unpacked extension). A relative path that
// leaves extRoot, and a locale that is not a plain token, are never followed.
func ResolveName(e Entry, extRoot string, read browser.ReadFile) string {
	name := e.Name
	if name != "" && msgKey(name) == "" {
		return name
	}
	if e.LocationOK && (e.Location == 5 || e.Location == 10) {
		return orID(name, e.ID) // a component ships inside the browser and is never a row
	}
	// Only an unpacked extension may live at an absolute path; an entry whose location
	// is unknown is held to its relative path.
	unpacked := e.LocationOK && (e.Location == 4 || e.Location == 8)
	dir, ok := extDir(extRoot, e.Path, unpacked)
	if !ok {
		return orID(name, e.ID)
	}
	locale := e.DefaultLocale
	if raw, err := read(filepath.Join(dir, "manifest.json")); err == nil {
		var m struct {
			Name          json.RawMessage `json:"name"`
			DefaultLocale json.RawMessage `json:"default_locale"`
		}
		if json.Unmarshal(raw, &m) == nil {
			var mName, mLocale string
			_ = json.Unmarshal(m.Name, &mName)
			_ = json.Unmarshal(m.DefaultLocale, &mLocale)
			if name == "" {
				name = mName
			}
			if mLocale != "" {
				locale = mLocale
			}
		}
	}
	key := msgKey(name)
	if key == "" {
		if name == "" {
			return e.ID
		}
		return name
	}
	if !plainToken(locale) {
		return e.ID
	}
	raw, err := read(filepath.Join(dir, "_locales", locale, "messages.json"))
	if err != nil {
		return e.ID
	}
	var msgs map[string]json.RawMessage
	if json.Unmarshal(raw, &msgs) != nil {
		return e.ID
	}
	// The exact key first, then the case-insensitive matches in sorted order, so the
	// answer does not depend on map order.
	keys := make([]string, 0, len(msgs))
	for k := range msgs {
		if k != key && strings.EqualFold(k, key) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if _, ok := msgs[key]; ok {
		keys = append([]string{key}, keys...)
	}
	for _, k := range keys {
		var m struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(msgs[k], &m) == nil && m.Message != "" {
			return m.Message
		}
	}
	return e.ID
}

// msgKey is k for a name of the form "__MSG_k__", else "".
func msgKey(name string) string {
	if !strings.HasPrefix(name, "__MSG_") || !strings.HasSuffix(name, "__") || len(name) <= len("__MSG___") {
		return ""
	}
	return name[len("__MSG_") : len(name)-len("__")]
}

// extDir is the extension directory for path, and false when path is empty, absolute
// for an extension that is not unpacked, or relative and not strictly inside extRoot.
func extDir(extRoot, path string, unpacked bool) (string, bool) {
	if path == "" {
		return "", false
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path), unpacked
	}
	dir := filepath.Join(extRoot, path)
	rel, err := filepath.Rel(extRoot, dir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return dir, true
}

// plainToken reports whether s is a non-empty run of letters, digits, '_' and '-': a
// locale name that cannot name another directory.
func plainToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		ok := r == '_' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// plainName reports whether a profile directory from Local State names one directory
// inside the data directory: not empty, not "." or "..", no path separator.
func plainName(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, `/\`)
}

// orID is name, or id when name is empty or an unresolved placeholder.
func orID(name, id string) string {
	if name == "" || msgKey(name) != "" {
		return id
	}
	return name
}

// entrySource is Source of the entry's location, or "location ?" when the settings
// held no readable location: a value that was not read is not shown as one.
func entrySource(e Entry) string {
	if !e.LocationOK {
		return "location ?"
	}
	return Source(e.Location)
}
