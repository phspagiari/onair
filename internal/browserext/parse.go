// Package browserext lists the extensions of Chromium-family browsers that can read
// every site or were installed by policy, and whether the browser is cloud managed.
//
// An end-to-end encrypted messenger is plaintext inside the browser page, and an
// extension with access to every site can read that page. Everything here is read from
// files: each profile's Secure Preferences (or Preferences), the extension's own
// manifest when its name must be resolved, and the managed-preferences policy plists.
// The parsers are pure functions over bytes; Collect does the reading.
package browserext

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"howett.net/plist"
)

// Entry is one extension as recorded in a profile's extension settings.
type Entry struct {
	ID            string
	Name          string // manifest.name as recorded; may be empty or "__MSG_<key>__"
	Version       string
	DefaultLocale string // manifest.default_locale as recorded; may be empty
	Location      int    // Chromium ManifestLocation; meaningful only when LocationOK
	LocationOK    bool   // location was present and an integer
	Enabled       bool
	Hosts         []string // active explicit ∪ scriptable host patterns, sorted unique
	Path          string   // relative to <profile>/Extensions, or absolute for unpacked
}

// ErrNoSettings is returned by ParseSettings when the document has no
// extensions.settings object, so the caller can fall back to the other file.
var ErrNoSettings = errors.New("no extensions.settings")

// ParseSettings reads the extensions.settings object of a Secure Preferences or
// Preferences document. Members that are not objects, and objects that carry none of
// location, manifest or path (not an installation record), are skipped. The result is
// sorted by id.
func ParseSettings(data []byte) ([]Entry, error) {
	var doc struct {
		Extensions struct {
			Settings map[string]json.RawMessage `json:"settings"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("extension settings: %w", err)
	}
	if doc.Extensions.Settings == nil {
		return nil, ErrNoSettings
	}
	out := make([]Entry, 0, len(doc.Extensions.Settings))
	for id, raw := range doc.Extensions.Settings {
		// Each field is decoded on its own: one field of an unexpected type leaves that
		// field empty and never drops the extension.
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil {
			continue
		}
		_, hasLoc := obj["location"]
		_, hasManifest := obj["manifest"]
		_, hasPath := obj["path"]
		if !hasLoc && !hasManifest && !hasPath {
			continue
		}
		e := Entry{ID: id, Enabled: enabled(obj["disable_reasons"], obj["state"])}
		e.LocationOK = json.Unmarshal(obj["location"], &e.Location) == nil
		_ = json.Unmarshal(obj["path"], &e.Path)
		var manifest, perms map[string]json.RawMessage
		_ = json.Unmarshal(obj["manifest"], &manifest)
		_ = json.Unmarshal(manifest["name"], &e.Name)
		_ = json.Unmarshal(manifest["version"], &e.Version)
		_ = json.Unmarshal(manifest["default_locale"], &e.DefaultLocale)
		_ = json.Unmarshal(obj["active_permissions"], &perms)
		e.Hosts = hosts(perms["explicit_host"], perms["scriptable_host"])
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// enabled is false when disable_reasons is a non-empty array or a non-zero number, or
// when the legacy state is 0. An absent or null disable_reasons is no reason, and so is
// a shape we do not know: an unreadable value must not hide an extension from the rows.
func enabled(reasons, state json.RawMessage) bool {
	if strings.TrimSpace(string(state)) == "0" {
		return false
	}
	r := strings.TrimSpace(string(reasons))
	if r == "" || r == "null" {
		return true
	}
	var list []json.RawMessage
	if json.Unmarshal(reasons, &list) == nil {
		return len(list) == 0
	}
	var n json.Number
	if json.Unmarshal(reasons, &n) == nil {
		return n.String() == "0"
	}
	return true
}

// hosts is the union of the string members of the JSON arrays, sorted and unique.
func hosts(arrays ...json.RawMessage) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, a := range arrays {
		var l []json.RawMessage
		_ = json.Unmarshal(a, &l)
		for _, raw := range l {
			var s string
			if json.Unmarshal(raw, &s) != nil || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// Source names the install source of a Chromium ManifestLocation. A value with no
// known meaning is "location N", never guessed.
func Source(location int) string {
	switch location {
	case 1:
		return "user"
	case 7, 9:
		return "policy"
	case 4, 8:
		return "developer"
	case 2, 3, 6:
		return "external"
	case 5, 10:
		return "component"
	}
	return "location " + strconv.Itoa(location)
}

// AllSites reports whether any match pattern grants every site: "<all_urls>", or a
// scheme of "*", "https" or "http" with a host of exactly "*" and any path. A pattern
// for one host, or for "*.example.com", is not every site; nor is an unparseable one.
func AllSites(patterns []string) bool {
	for _, p := range patterns {
		if allSites(p) {
			return true
		}
	}
	return false
}

func allSites(p string) bool {
	if p == "<all_urls>" {
		return true
	}
	scheme, rest, ok := strings.Cut(p, "://")
	if !ok || (scheme != "*" && scheme != "https" && scheme != "http") {
		return false
	}
	host, _, ok := strings.Cut(rest, "/")
	return ok && host == "*"
}

// Policy is what one managed-preferences plist says about extensions.
type Policy struct {
	ForcedIDs    []string // ids from ExtensionInstallForcelist and ExtensionSettings, sorted unique
	CloudManaged bool     // CloudManagementEnrollmentToken is present
}

// presence records that a plist key exists. Its UnmarshalPlist never calls unmarshal,
// so the value under the key is never decoded into anything.
type presence bool

func (p *presence) UnmarshalPlist(func(interface{}) error) error {
	*p = true
	return nil
}

// ErrPolicySyntax is ParsePolicy's only error. It is fixed text on purpose: a plist
// decoder's message can quote the document, and the document holds a secret.
var ErrPolicySyntax = errors.New("policy plist could not be parsed")

// ParsePolicy reads a browser's managed-preferences plist (XML or binary). It reads
// ExtensionInstallForcelist ("<id>[;<update url>]"), ExtensionSettings (ids whose
// installation_mode is force_installed or normal_installed; the "*" default is not an
// id, and a key may list several ids separated by commas) and the presence of
// CloudManagementEnrollmentToken. The token is a secret: its value is never decoded,
// and no error carries the document's text.
// Only well-formed extension ids are kept.
func ParsePolicy(data []byte) (Policy, error) {
	// The two lists are decoded as interface{} so a value of another type is ignored
	// rather than failing the document.
	var doc struct {
		Forcelist interface{} `plist:"ExtensionInstallForcelist"`
		Settings  interface{} `plist:"ExtensionSettings"`
		Token     presence    `plist:"CloudManagementEnrollmentToken"`
	}
	if _, err := plist.Unmarshal(data, &doc); err != nil {
		// The decoder's message can quote bytes of the document, the token's among
		// them, so it is not passed on.
		return Policy{}, ErrPolicySyntax
	}
	forcelist, _ := doc.Forcelist.([]interface{})
	settings, _ := doc.Settings.(map[string]interface{})
	ids := map[string]bool{}
	for _, v := range forcelist {
		s, ok := v.(string)
		if !ok {
			continue
		}
		id, _, _ := strings.Cut(s, ";")
		if id = strings.TrimSpace(id); IsID(id) {
			ids[id] = true
		}
	}
	for key, v := range settings {
		dict, ok := v.(map[string]interface{})
		if !ok {
			continue
		}
		mode, _ := dict["installation_mode"].(string)
		if mode != "force_installed" && mode != "normal_installed" {
			continue
		}
		for _, id := range strings.Split(key, ",") {
			if id = strings.TrimSpace(id); IsID(id) {
				ids[id] = true
			}
		}
	}
	p := Policy{ForcedIDs: make([]string, 0, len(ids)), CloudManaged: bool(doc.Token)}
	for id := range ids {
		p.ForcedIDs = append(p.ForcedIDs, id)
	}
	sort.Strings(p.ForcedIDs)
	return p, nil
}

// IsID reports whether s is a Chromium extension id: 32 letters from a to p.
func IsID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'p' {
			return false
		}
	}
	return true
}

// Profile is one profile directory of a browser and its display name.
type Profile struct {
	Dir  string
	Name string
}

const defaultProfile = "Default"

// ParseLocalState lists the profiles in a Local State document's profile.info_cache,
// sorted by directory. Guest Profile and System Profile are skipped. A document with
// no info_cache lists the single profile Default; one that is not JSON is an error.
func ParseLocalState(data []byte) ([]Profile, error) {
	var doc struct {
		Profile struct {
			InfoCache map[string]json.RawMessage `json:"info_cache"`
		} `json:"profile"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("local state: %w", err)
	}
	if len(doc.Profile.InfoCache) == 0 {
		return []Profile{{defaultProfile, defaultProfile}}, nil
	}
	out := make([]Profile, 0, len(doc.Profile.InfoCache))
	for dir, raw := range doc.Profile.InfoCache {
		if dir == "Guest Profile" || dir == "System Profile" {
			continue
		}
		var info struct {
			Name json.RawMessage `json:"name"`
		}
		var name string
		if json.Unmarshal(raw, &info) == nil {
			_ = json.Unmarshal(info.Name, &name) // not a string: shown by its directory
		}
		if name == "" {
			name = dir
		}
		out = append(out, Profile{dir, name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out, nil
}
