package rows

import (
	"github.com/phspagiari/onair/internal/model"
)

// Management builds the single Management view that Device and Browser replaced: every
// system extension of the management part under SECURITY EXTENSIONS and one BROWSER row
// per extension and profile. No view uses it.
//
// Deprecated: use Device and Browser. It is kept, with its old rows, only because tests
// of the browserext and collect packages call it; remove it with them.
func Management(m model.Management) []Section {
	return cleanSections([]Section{
		{TitleEnrollment, []Row{enrollmentRow(m.Enrollment)}},
		{TitleProfiles, profileRows(m)},
		{TitleDomains, domainRows(m)},
		{TitleExtensions, legacyExtensionRows(m)},
		{TitleBrowser, legacyBrowserRows(m)},
	})
}

func legacyExtensionRows(m model.Management) []Row {
	var rs []Row
	for _, e := range m.Extensions {
		d := detail(labelled("team", e.TeamID), labelled("version", e.Version), e.Category)
		if e.Category == categoryEndpoint {
			d = detail(esPhrase, labelled("team", e.TeamID), labelled("version", e.Version))
		}
		rs = append(rs, Row{
			Marker: present(e.Active),
			Cells:  []string{"Security ext", e.BundleID, joinNonEmpty("  ", e.Category, e.State)},
			Detail: d,
			Hint:   hintSecurity,
		})
	}
	return withStatus(rs, "Security ext", m.ExtensionsErr)
}

func legacyBrowserRows(m model.Management) []Row {
	var rs []Row
	for _, b := range m.Browsers {
		if b.CloudManaged {
			rs = append(rs, cloudManagedRow(b))
		}
	}
	shown := 0
	for _, e := range m.BrowserExtensions {
		if !browserExtShown(e) {
			continue
		}
		shown++
		rs = append(rs, Row{
			Marker: MarkerOn,
			Cells:  cellsOf("Extension", e.Name, joinNonEmpty(" · ", reachText(e.AllSites, len(e.Hosts)), sourceText(e.Source, e.PolicyListed), e.Profile)),
			Detail: detail(labelled("id", e.ID), labelled("browser", browserName(e.Browser)), labelled("version", e.Version)),
			Hint:   hintBrowserExt,
		})
	}
	policyErr := false
	for _, b := range m.Browsers {
		if b.Err != "" {
			policyErr = true
			rs = append(rs, policyErrRow(b))
		}
	}
	for _, e := range m.BrowserProfileErrs {
		rs = append(rs, profileErrRow(e))
	}
	if shown == 0 && len(m.BrowserProfileErrs) == 0 && !policyErr {
		rs = append(rs, noneRow("Extension"))
	}
	return rs
}
