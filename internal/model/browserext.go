package model

// BrowserExtension is one extension of one Chromium-family browser profile.
type BrowserExtension struct {
	Browser      string   `json:"browser"` // family bundle id
	Profile      string   `json:"profile"` // display name
	ProfileDir   string   `json:"profile_dir"`
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Version      string   `json:"version,omitempty"`
	Source       string   `json:"source"`        // user | policy | developer | external | component | "location N"
	PolicyListed bool     `json:"policy_listed"` // in ExtensionInstallForcelist / ExtensionSettings
	Enabled      bool     `json:"enabled"`
	AllSites     bool     `json:"all_sites"`
	Hosts        []string `json:"hosts"` // explicit ∪ scriptable host patterns, sorted unique
}

// BrowserProfileErr is a browser profile whose extension settings could not be read.
// Browser is empty when the source itself is not configured.
type BrowserProfileErr struct {
	Browser    string `json:"browser"`
	ProfileDir string `json:"profile_dir"`
	Err        string `json:"error"`
}

// BrowserManagement is what the managed-preferences policy of one browser says.
type BrowserManagement struct {
	Browser      string   `json:"browser"`
	CloudManaged bool     `json:"cloud_managed"` // the enrollment-token key is present; its value is never read
	ForcedIDs    []string `json:"forced_ids"`
	Err          string   `json:"error,omitempty"`
}
