package rows

import (
	"strings"

	"github.com/phspagiari/onair/internal/model"
)

const (
	categoryNetwork  = "network_extension"
	categoryEndpoint = "endpoint_security"
)

// categoryLabels are the short words for a system extension category. A category not
// listed here is shown as macOS prints it.
var categoryLabels = map[string]string{
	categoryEndpoint:   "endpoint security",
	"cmio":             "camera extension",
	"driver_extension": "driver",
}

// categoryLabel is the short word for a category, the category itself when it has none,
// and "system extension" when it is empty.
func categoryLabel(c string) string {
	if l, ok := categoryLabels[c]; ok {
		return l
	}
	if c == "" {
		return "system extension"
	}
	return c
}

// movedToNetwork is the one rule that places a system extension of the management part
// in the Network view instead of the Device view: its bundle id is a provider of a
// Network Extension configuration, or the network part lists it (the collector keeps
// there every extension it judges to be in the traffic path). Matching is by exact
// bundle id, so a bundle macOS lists under two categories moves as a whole.
func movedToNetwork(e model.SystemExtension, n model.Network) bool {
	for _, x := range n.Extensions {
		if x.BundleID == e.BundleID {
			return true
		}
	}
	for _, c := range n.Configurations {
		for _, p := range c.Providers {
			if p == e.BundleID {
				return true
			}
		}
	}
	return false
}

// splitExtensions divides the management part's system extensions between the two views
// by movedToNetwork: every extension lands in exactly one of them. Order is kept.
func splitExtensions(m model.Management, n model.Network) (network, device []model.SystemExtension) {
	for _, e := range m.Extensions {
		if movedToNetwork(e, n) {
			network = append(network, e)
		} else {
			device = append(device, e)
		}
	}
	return network, device
}

// movedCategories maps the bundle id of each moved extension to the labels of its
// categories other than network_extension, "endpoint security": unique, in order.
func movedCategories(moved []model.SystemExtension) map[string]string {
	labels := map[string][]string{}
	for _, e := range moved {
		if e.Category == categoryNetwork {
			continue
		}
		l := categoryLabel(e.Category)
		if !contains(labels[e.BundleID], l) {
			labels[e.BundleID] = append(labels[e.BundleID], l)
		}
	}
	out := make(map[string]string, len(labels))
	for id, ls := range labels {
		out[id] = strings.Join(ls, " · ")
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Device builds the Device view: how the Mac is managed and which system extensions run
// on it, less those the Network view shows. The status text prints ProfilesSummary and
// DomainsSummary in place of the PROFILES and MANAGED DOMAINS sections.
func Device(m model.Management, n model.Network) []Section {
	_, exts := splitExtensions(m, n)
	var security, other []Row
	for _, e := range exts {
		if e.Category == categoryEndpoint {
			security = append(security, Row{
				Marker: present(e.Active),
				Cells:  []string{"Security ext", e.BundleID, e.State},
				Detail: detail(esPhrase, labelled("team", e.TeamID), labelled("version", e.Version)),
				Hint:   hintSecurity,
			})
			continue
		}
		other = append(other, Row{
			Marker: present(e.Active),
			Cells:  []string{categoryLabel(e.Category), e.BundleID, e.State},
			Detail: detail(e.Name, labelled("team", e.TeamID), labelled("version", e.Version)),
			Hint:   hintExtensions,
		})
	}
	return cleanSections([]Section{
		{TitleEnrollment, []Row{enrollmentRow(m.Enrollment)}},
		{TitleProfiles, profileRows(m)},
		{TitleDomains, domainRows(m)},
		{TitleEndpointSecurity, withStatus(security, "Security ext", m.ExtensionsErr)},
		{TitleOtherExtensions, withStatus(other, "System ext", m.ExtensionsErr)},
	})
}
