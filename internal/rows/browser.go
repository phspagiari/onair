package rows

import (
	"strconv"
	"strings"

	"github.com/phspagiari/onair/internal/model"
)

// maxProfileNames is how many profile names an extension's detail line lists before it
// says how many more there are.
const maxProfileNames = 4

// sourceRank orders installation sources from the most privileged; any other source
// ranks after these.
var sourceRank = map[string]int{"policy": 0, "external": 1, "developer": 2, "user": 3}

func rankOf(source string) int {
	if r, ok := sourceRank[source]; ok {
		return r
	}
	return len(sourceRank)
}

// Browser builds the Browser view: which Chromium-family browsers are in cloud
// management, and the extensions worth a row, one row per browser and extension id
// however many profiles it is installed in.
func Browser(m model.Management) []Section {
	return cleanSections([]Section{
		{TitleCloudManagement, cloudRows(m)},
		{TitleBrowserExtensions, browserExtRows(m)},
	})
}

func cloudManagedRow(b model.BrowserManagement) Row {
	return Row{
		Marker: MarkerOn,
		Cells:  []string{"Cloud managed", browserName(b.Browser)},
		Detail: detail(b.Browser, "enrollment token present; its value is not read"),
		Hint:   hintBrowserManagement,
	}
}

func policyErrRow(b model.BrowserManagement) Row {
	return errRow("Browser policy", browserName(b.Browser)+": "+b.Err)
}

// cloudRows is a row for each browser in cloud management and for each browser whose
// policy could not be read. "none" only when every policy was read and none enrols the
// browser, and the browsers could be looked for at all.
func cloudRows(m model.Management) []Row {
	var rs []Row
	for _, b := range m.Browsers {
		if b.CloudManaged {
			rs = append(rs, cloudManagedRow(b))
		}
		if b.Err != "" {
			rs = append(rs, policyErrRow(b))
		}
	}
	if len(rs) > 0 {
		return rs
	}
	for _, e := range m.BrowserProfileErrs {
		if e.Browser == "" { // the source itself was not available: nothing was looked at
			return []Row{errRow("Cloud managed", e.Err)}
		}
	}
	return []Row{noneRow("Cloud managed")}
}

// extGroup is one browser extension id in one browser, across the profiles it is shown in.
type extGroup struct {
	first    model.BrowserExtension
	source   string   // the most privileged source
	others   []string // the other sources, unique, in order
	listed   bool     // policy-listed in some profile
	allSites bool
	hosts    map[string]bool
	profiles []string
	versions []string
}

func groupBrowserExtensions(exts []model.BrowserExtension) []*extGroup {
	type key struct{ browser, id string }
	var order []*extGroup
	groups := map[key]*extGroup{}
	for _, e := range exts {
		if !browserExtShown(e) {
			continue
		}
		k := key{e.Browser, e.ID}
		g := groups[k]
		if g == nil {
			g = &extGroup{first: e, source: e.Source, hosts: map[string]bool{}}
			groups[k] = g
			order = append(order, g)
		} else if rankOf(e.Source) < rankOf(g.source) {
			g.others = appendUnique(g.others, g.source)
			g.source = e.Source
		} else if e.Source != g.source {
			g.others = appendUnique(g.others, e.Source)
		}
		g.listed = g.listed || e.PolicyListed
		g.allSites = g.allSites || e.AllSites
		for _, h := range e.Hosts {
			g.hosts[h] = true
		}
		profile := e.Profile
		if profile == "" {
			profile = e.ProfileDir
		}
		g.profiles = append(g.profiles, profile)
		if e.Version != "" {
			g.versions = appendUnique(g.versions, e.Version)
		}
	}
	for _, g := range order {
		g.others = remove(g.others, g.source)
	}
	return order
}

func appendUnique(list []string, s string) []string {
	if contains(list, s) {
		return list
	}
	return append(list, s)
}

func remove(list []string, s string) []string {
	var out []string
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// reachText is "all sites", or how many sites the extension can reach.
func reachText(allSites bool, hosts int) string {
	if allSites {
		return "all sites"
	}
	return plural(hosts, "site", "sites")
}

// sourceText is the source, marked when policy lists an extension it did not install.
func sourceText(source string, listed bool) string {
	if listed && source != "policy" {
		return source + ", policy-listed"
	}
	return source
}

func (g *extGroup) row() Row {
	names := strings.Join(nonEmpty(g.profiles), ", ")
	if named := nonEmpty(g.profiles); len(named) > maxProfileNames {
		names = strings.Join(named[:maxProfileNames], ", ") + " (+" + strconv.Itoa(len(named)-maxProfileNames) + " more)"
	}
	var versions string
	switch len(g.versions) {
	case 0:
	case 1:
		versions = "version " + g.versions[0]
	default:
		versions = "versions " + strings.Join(g.versions, ", ")
	}
	var others string
	if len(g.others) > 0 {
		others = "also " + strings.Join(g.others, ", ")
	}
	return Row{
		Marker: MarkerOn,
		Cells: cellsOf("Extension", g.first.Name, joinNonEmpty(" · ",
			reachText(g.allSites, len(g.hosts)), sourceText(g.source, g.listed), plural(len(g.profiles), "profile", "profiles"))),
		Detail: detail(
			labelled("id", g.first.ID),
			joinNonEmpty(": ", browserName(g.first.Browser), names),
			joinNonEmpty(" · ", versions, others),
		),
		Hint: hintBrowserExt,
	}
}

// browserExtRows is one row per browser and extension id, then the "?" row of each
// profile that could not be read, then one "?" row when a browser policy could not be
// read (it leaves PolicyListed unknown, so the list may be short). "none" only when
// nothing is shown and nothing failed.
func browserExtRows(m model.Management) []Row {
	var rs []Row
	groups := groupBrowserExtensions(m.BrowserExtensions)
	for _, g := range groups {
		rs = append(rs, g.row())
	}
	for _, e := range m.BrowserProfileErrs {
		rs = append(rs, profileErrRow(e))
	}
	policyErr := false
	for _, b := range m.Browsers {
		policyErr = policyErr || b.Err != ""
	}
	switch {
	case policyErr:
		// The policy error rows are under CLOUD MANAGEMENT. Policy decides which
		// extensions are worth a row, so this list may be incomplete and says so.
		rs = append(rs, errRow("Extension", "browser policy unreadable"))
	case len(groups) == 0 && len(m.BrowserProfileErrs) == 0:
		rs = append(rs, noneRow("Extension"))
	}
	return rs
}

func profileErrRow(e model.BrowserProfileErr) Row {
	var prefix string
	if e.Browser != "" {
		prefix = browserName(e.Browser) + " "
		if e.ProfileDir != "" {
			prefix += e.ProfileDir
		}
		prefix = strings.TrimSuffix(prefix, " ") + ": "
	}
	return errRow("Extensions", prefix+e.Err)
}
