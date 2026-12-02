// Package rows turns the network and management parts of a snapshot into display rows.
// `onair status` prints them as text and the live view draws the same rows, so the
// wording of every state lives here and nowhere else.
//
// A source that could not be read becomes a "?" row with its error in parentheses. An
// error can be set while the list still holds the items that did parse: the items
// come first and the "?" row after them. A list is "none" only when it is empty and
// its error is empty.
package rows

import (
	"strconv"
	"strings"
	"time"

	"github.com/phspagiari/onair/internal/format"
	"github.com/phspagiari/onair/internal/model"
)

// Markers: present, absent and could-not-be-read. A row with no marker is plain information.
const (
	MarkerOn      = "●"
	MarkerOff     = "○"
	MarkerUnknown = "?"
)

// Section titles.
const (
	TitleInPath     = "IN THE PATH"
	TitleTrust      = "TRUST"
	TitleRoute      = "ROUTE"
	TitleTLS        = "TLS CHECK"
	TitleEnrollment = "ENROLLMENT"
	TitleProfiles   = "PROFILES"
	TitleDomains    = "MANAGED DOMAINS"
	TitleExtensions = "SECURITY EXTENSIONS"
	TitleBrowser    = "BROWSER"
)

// Labels of the Network Extension configuration rows.
const (
	labelContentFilter = "Content filter"
	labelAppTunnel     = "App tunnel"
	labelDNSProxy      = "DNS proxy"
	labelNetworkConfig = "Network config"
)

// esPhrase is what an endpoint-security client can do, said once for every such extension.
const esPhrase = "sees process launches and file events"

// Row is one line of the Network or Management view.
type Row struct {
	Marker string   // MarkerOn, MarkerOff, MarkerUnknown or ""
	Cells  []string // 1 to 3 cells; the first is the label of what the row is
	Detail []string // up to 3 lines for the Selected strip: identifier, dates, error text
	Hint   string   // where to change this; may be empty
}

// Section is a titled group of rows.
type Section struct {
	Title string
	Rows  []Row
}

const (
	maxDetail = 3
	dateOnly  = "2006-01-02"

	hintProxy      = "System Settings → Network → (service) → Details → Proxies"
	hintVPN        = "System Settings → VPN"
	hintNetworkExt = "System Settings → General → Login Items & Extensions → Network Extensions"
	hintSecurity   = "System Settings → General → Login Items & Extensions → Endpoint Security Extensions"
	hintProfiles   = "System Settings → General → Device Management"
	hintCA         = "Keychain Access → System → Certificates"
	hintFirewall   = "System Settings → Network → Firewall"

	hintBrowserManagement = "chrome://management (or the browser's equivalent) shows who manages the browser"
	hintBrowserExt        = "chrome://extensions (or the browser's equivalent) → Remove; policy-installed extensions are removed by the administrator"
)

// Network builds the Network view. Times are shown in loc (nil means UTC).
func Network(n model.Network, loc *time.Location) []Section {
	if loc == nil {
		loc = time.UTC
	}
	return cleanSections([]Section{
		{TitleInPath, inPathRows(n)},
		{TitleTrust, trustRows(n, loc)},
		{TitleRoute, routeRows(n)},
		{TitleTLS, tlsRows(n, loc)},
	})
}

// Management builds the Management view. The status text prints ProfilesSummary and
// DomainsSummary in place of the PROFILES and MANAGED DOMAINS sections.
func Management(m model.Management) []Section {
	return cleanSections([]Section{
		{TitleEnrollment, []Row{enrollmentRow(m.Enrollment)}},
		{TitleProfiles, profileRows(m)},
		{TitleDomains, domainRows(m)},
		{TitleExtensions, extensionRows(m)},
		{TitleBrowser, browserRows(m)},
	})
}

// ProfilesSummary is the one-row count of installed profiles: "Profiles  12  (11 not removable)".
func ProfilesSummary(m model.Management) []Row {
	var items []Row
	if len(m.Profiles) > 0 {
		fixed := 0
		for _, p := range m.Profiles {
			if p.RemovalDisallowed {
				fixed++
			}
		}
		items = []Row{{Cells: []string{"Profiles", strconv.Itoa(len(m.Profiles)), "(" + strconv.Itoa(fixed) + " not removable)"}}}
	}
	return cleanRows(withStatus(items, "Profiles", m.ProfilesErr))
}

// DomainsSummary is the one-row count of managed preference domains.
func DomainsSummary(m model.Management) []Row {
	var items []Row
	if len(m.ManagedDomains) > 0 {
		items = []Row{{Cells: []string{"Managed domains", strconv.Itoa(len(m.ManagedDomains))}}}
	}
	return cleanRows(withStatus(items, "Managed domains", m.ManagedDomainsErr))
}

// ---- display safety

// Almost every cell is text that someone else chose: a certificate issuer taken from a
// server's handshake, a profile or extension name, a CA subject, a resolver, error
// text from a command. This is the one place the rows are made safe to print: every
// exported builder returns its rows through cleanSections or cleanRows, so `status`
// and the live view, which both render these rows, never see a control character.

func cleanSections(ss []Section) []Section {
	for i := range ss {
		ss[i].Rows = cleanRows(ss[i].Rows)
	}
	return ss
}

// cleanRows cleans into new slices: a row's Detail can alias a slice of the snapshot
// (the proxy details), and the snapshot must stay as read for the JSON output.
func cleanRows(rs []Row) []Row {
	cleanAll := func(in []string) []string {
		if in == nil {
			return nil
		}
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = format.Clean(s)
		}
		return out
	}
	for i := range rs {
		rs[i].Cells = cleanAll(rs[i].Cells)
		rs[i].Detail = cleanAll(rs[i].Detail)
		rs[i].Hint = format.Clean(rs[i].Hint)
	}
	return rs
}

// ---- shared helpers

// lines splits s into trimmed non-empty lines, at most maxDetail of them.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return capDetail(out)
}

func capDetail(l []string) []string {
	if len(l) > maxDetail {
		return l[:maxDetail]
	}
	return l
}

// nonEmpty drops empty entries.
func nonEmpty(parts []string) []string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// detail is the non-empty parts, at most maxDetail of them.
func detail(parts ...string) []string { return capDetail(nonEmpty(parts)) }

// labelled is "<prefix> <value>", or "" when value is empty.
func labelled(prefix, value string) string {
	if value == "" {
		return ""
	}
	return prefix + " " + value
}

// joinNonEmpty joins the parts that are not empty.
func joinNonEmpty(sep string, parts ...string) string {
	return strings.Join(nonEmpty(parts), sep)
}

// cellsOf is label followed by the cells that are not empty.
func cellsOf(label string, rest ...string) []string {
	return append([]string{label}, nonEmpty(rest)...)
}

// errRow is the "?" row of an unreadable source: the first line of the error in
// parentheses, the lines of the error as detail.
func errRow(label, err string) Row {
	l := lines(err)
	var text string
	if len(l) > 0 {
		text = "(" + l[0] + ")"
	}
	return Row{Marker: MarkerUnknown, Cells: cellsOf(label, "unknown", text), Detail: l}
}

func noneRow(label string) Row {
	return Row{Marker: MarkerOff, Cells: []string{label, "none"}}
}

// withStatus puts the "?" row after the items when err is set, and a "none" row when
// there are no items and no error.
func withStatus(items []Row, label, err string) []Row {
	switch {
	case err != "":
		return append(items, errRow(label, err))
	case len(items) == 0:
		return []Row{noneRow(label)}
	}
	return items
}

// orDash is s, or "—" when it is empty, for a cell that must hold its column.
func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func present(on bool) string {
	if on {
		return MarkerOn
	}
	return MarkerOff
}

// ---- network

func inPathRows(n model.Network) []Row {
	rs := []Row{proxyRow(n.Proxy)}

	var vpns []Row
	for _, v := range n.VPNs {
		third := v.State
		if v.Type != "" {
			third += "  (" + v.Type + ")"
		}
		vpns = append(vpns, Row{
			Marker: vpnMarker(v.State),
			Cells:  []string{"VPN", v.Name, third},
			Detail: detail(labelled("type", v.Type)),
			Hint:   hintVPN,
		})
	}
	rs = append(rs, withStatus(vpns, "VPN", n.VPNsErr)...)

	roles := extensionRoles(n.Configurations)
	var exts []Row
	for _, e := range n.Extensions {
		state := e.State
		if r := roles[e.BundleID]; r != "" {
			state += " · " + r
		}
		exts = append(exts, Row{
			Marker: present(e.Active),
			Cells:  []string{"Network ext", e.BundleID, state},
			Detail: detail(e.Name, labelled("team", e.TeamID), labelled("version", e.Version)),
			Hint:   hintNetworkExt,
		})
	}
	rs = append(rs, withStatus(exts, "Network ext", n.ExtensionsErr)...)
	rs = append(rs, configurationRows(n)...)

	var payloads []Row
	for _, p := range n.ManagedPayloads {
		payloads = append(payloads, Row{Marker: MarkerOn, Cells: []string{"Managed payload", p}, Hint: hintProfiles})
	}
	return append(rs, withStatus(payloads, "Managed payload", n.ManagedPayloadsErr)...)
}

// roleOrder is the kinds in the order their roles are shown, with the words for each.
var roleOrder = []struct{ kind, role string }{
	{model.NEKindContentFilter, "content filter"},
	{model.NEKindAppTunnel, "app tunnel"},
	{model.NEKindDNSProxy, "DNS proxy"},
	{model.NEKindVPN, "VPN"},
}

// extensionRoles maps a provider bundle id to the roles the configurations give it,
// "content filter · app tunnel": unique, in roleOrder. Matching is exact.
func extensionRoles(configs []model.NEConfig) map[string]string {
	kinds := map[string]map[string]bool{}
	for _, c := range configs {
		for _, p := range c.Providers {
			if kinds[p] == nil {
				kinds[p] = map[string]bool{}
			}
			kinds[p][c.Kind] = true
		}
	}
	out := make(map[string]string, len(kinds))
	for p, ks := range kinds {
		var roles []string
		for _, o := range roleOrder {
			if ks[o.kind] {
				roles = append(roles, o.role)
			}
		}
		out[p] = strings.Join(roles, " · ")
	}
	return out
}

// configurationRows is one row per content filter, app tunnel and DNS proxy
// configuration, then the "?" row of the source error. VPN configurations are
// not rows: the VPN rows already come from scutil. With nothing to show there is no
// row at all, not a "none" row.
func configurationRows(n model.Network) []Row {
	var rs []Row
	for _, c := range n.Configurations {
		var label string
		switch c.Kind {
		case model.NEKindContentFilter:
			label = labelContentFilter
		case model.NEKindAppTunnel:
			label = labelAppTunnel
		case model.NEKindDNSProxy:
			label = labelDNSProxy
		default:
			continue
		}
		rs = append(rs, configurationRow(label, c))
	}
	if n.ConfigurationsErr != "" {
		rs = append(rs, errRow(labelNetworkConfig, n.ConfigurationsErr))
	}
	return rs
}

func configurationRow(label string, c model.NEConfig) Row {
	if c.Err != "" {
		l := lines(c.Err)
		var text string
		if len(l) > 0 {
			text = "(" + l[0] + ")"
		}
		return Row{Marker: MarkerUnknown, Cells: cellsOf(label, orDash(c.Name), text), Detail: l, Hint: hintNetworkExt}
	}
	marker := MarkerUnknown
	if c.Enabled != nil {
		marker = present(*c.Enabled)
	}
	profile := "not from a profile"
	switch {
	case c.ProfileOrg != "":
		profile = "profile " + c.ProfileOrg
	case c.ProfileID != "":
		profile = "profile " + c.ProfileID
	}
	var app string
	switch {
	case c.ApplicationName != "" && c.Application != "":
		app = "app " + c.ApplicationName + " (" + c.Application + ")"
	case c.ApplicationName != "":
		app = "app " + c.ApplicationName
	case c.Application != "":
		app = "app " + c.Application
	}
	var providers string
	if len(c.Providers) > 0 {
		providers = "providers " + strings.Join(c.Providers, ", ")
	}
	return Row{
		Marker: marker,
		Cells:  []string{label, orDash(c.Name), scopeText(c)},
		Detail: detail(providers, profile, app),
		Hint:   hintNetworkExt,
	}
}

// scopeText says which apps a configuration lists. No list is "no per-app list", never
// "all apps": a provider can choose its flows at run time.
func scopeText(c model.NEConfig) string {
	if c.Kind == model.NEKindDNSProxy {
		// The DNS proxy payload is unverified: only Enabled is read, so nothing is
		// known about which apps it covers.
		return "per-app list not read"
	}
	apps := strconv.Itoa(len(c.PerApp)) + " apps"
	if len(c.PerApp) == 1 {
		apps = "1 app"
	}
	var s string
	switch {
	case !c.PerAppListed:
		s = "no per-app list"
	case c.PerAppComplete:
		s = apps
	default:
		s = apps + " (format not recognised)"
	}
	if x := len(c.ExceptionApps) + len(c.ExcludedDomains); x > 0 {
		s += ", " + strconv.Itoa(x) + " excluded"
	}
	if !c.PerAppListed && !c.PerAppComplete {
		// No per-app list, so what could not be read is in the exception list.
		s += ", exceptions (format not recognised)"
	}
	return s
}

// vpnMarker: only a state macOS prints as Connected is in the path and only
// Disconnected is out of it. Connecting, Invalid, an empty or a new state is not known.
func vpnMarker(state string) string {
	switch state {
	case "Connected":
		return MarkerOn
	case "Disconnected":
		return MarkerOff
	}
	return MarkerUnknown
}

func proxyRow(p model.Proxy) Row {
	const label = "System proxy"
	switch {
	case !p.Known:
		return errRow(label, p.Err)
	case p.Enabled:
		return Row{Marker: MarkerOn, Cells: []string{label, strings.Join(p.Details, ", ")}, Detail: capDetail(p.Details), Hint: hintProxy}
	}
	return noneRow(label)
}

func trustRows(n model.Network, loc *time.Location) []Row {
	var cas []Row
	for _, c := range n.CAs {
		var expires, expiry string
		if !c.NotAfter.IsZero() {
			at := c.NotAfter.In(loc)
			expires = "expires " + at.Format(dateOnly)
			expiry = "expires " + at.Format("2006-01-02 15:04 MST")
		}
		self := "not self-signed"
		if c.SelfSigned {
			self = "self-signed"
		}
		cas = append(cas, Row{
			Marker: MarkerOn,
			Cells:  cellsOf("Extra CA", c.Subject, joinNonEmpty("  ", c.Organization, expires)),
			Detail: detail(self, expiry),
			Hint:   hintCA,
		})
	}
	return withStatus(cas, "Extra CA", n.CAsErr)
}

func routeRows(n model.Network) []Row {
	var dns []Row
	for _, r := range n.DNS {
		servers := strings.Join(r.Nameservers, ", ")
		if servers == "" {
			servers = "none"
		}
		dns = append(dns, Row{
			Cells:  cellsOf("DNS", servers, joinNonEmpty("  ", r.Interface, labelled("domain", r.Domain))),
			Detail: detail(labelled("nameservers", servers), labelled("domain", r.Domain), labelled("interface", r.Interface)),
		})
	}
	rs := withStatus(dns, "DNS", n.DNSErr)

	var routes []Row
	for _, r := range n.Routes {
		routes = append(routes, Row{
			Cells:  cellsOf("Default route", orDash(r.Gateway), r.Interface),
			Detail: detail(labelled("gateway", r.Gateway), labelled("interface", r.Interface)),
		})
	}
	rs = append(rs, withStatus(routes, "Default route", n.RoutesErr)...)

	var tunnels []Row
	if len(n.Tunnels) > 0 {
		tunnels = []Row{{
			Cells:  []string{"Tunnels", strconv.Itoa(len(n.Tunnels)), "(" + tunnelNames(n.Tunnels) + ")"},
			Detail: detail(strings.Join(n.Tunnels, ", ")),
		}}
	}
	rs = append(rs, withStatus(tunnels, "Tunnels", n.TunnelsErr)...)

	return append(rs, firewallRow(n))
}

// tunnelNames lists every name when there are four or fewer, else "first … last".
func tunnelNames(t []string) string {
	if len(t) <= 4 {
		return strings.Join(t, ", ")
	}
	return t[0] + " … " + t[len(t)-1]
}

func firewallRow(n model.Network) Row {
	const label = "Firewall"
	switch {
	case n.FirewallErr != "" || (n.Firewall != model.On && n.Firewall != model.Off):
		return errRow(label, n.FirewallErr)
	case n.Firewall == model.On:
		state := "on"
		if n.FirewallDetail != "" {
			state += " (" + n.FirewallDetail + ")"
		}
		return Row{Marker: MarkerOn, Cells: []string{label, state}, Hint: hintFirewall}
	}
	return Row{Marker: MarkerOff, Cells: []string{label, "off"}, Hint: hintFirewall}
}

// tlsRows is "not run" before a check, or a heading row followed by one row per host.
// A hit says only that the chain comes from a CA in the System keychain.
func tlsRows(n model.Network, loc *time.Location) []Row {
	const label = "TLS check"
	if n.TLSCheckedAt == nil {
		return []Row{{Cells: []string{label, "not run"}}}
	}
	rs := []Row{{Cells: []string{label, n.TLSCheckedAt.In(loc).Format("15:04:05") + ", as seen by this process"}}}
	for _, r := range n.TLS {
		switch {
		case r.Err != "":
			rs = append(rs, errRow(r.Host, r.Err))
		case r.LocalCA != "":
			rs = append(rs, Row{
				Marker: MarkerOn,
				Cells:  []string{r.Host, "LOCAL CA", r.LocalCA},
				Detail: detail(labelled("issuer", r.IssuerOrg), labelled("issuer CN", r.IssuerCN), labelled("matches System-keychain CA", r.LocalCA)),
			})
		default:
			issuer := r.IssuerOrg
			if issuer == "" {
				issuer = r.IssuerCN
			}
			if issuer == "" { // no local match and nothing to call public
				rs = append(rs, Row{Marker: MarkerUnknown, Cells: []string{r.Host, "unknown"}, Detail: []string{"no issuer in the presented certificate"}})
				continue
			}
			rs = append(rs, Row{
				Marker: MarkerOff,
				Cells:  cellsOf(r.Host, "public", issuer),
				Detail: detail(labelled("issuer", r.IssuerOrg), labelled("issuer CN", r.IssuerCN)),
			})
		}
	}
	return rs
}

// ---- management

func enrollmentRow(e model.Enrollment) Row {
	const label = "MDM"
	switch {
	case !e.Known:
		return errRow(label, e.Err)
	case !e.Enrolled:
		return Row{Marker: MarkerOff, Cells: []string{label, "not enrolled"}, Hint: hintProfiles}
	}
	approved, dep := "not user approved", "not DEP"
	if e.UserApproved {
		approved = "user approved"
	}
	if e.DEP {
		dep = "DEP"
	}
	return Row{
		Marker: MarkerOn,
		Cells:  cellsOf(label, "enrolled, "+approved+", "+dep, e.Server),
		Detail: detail(labelled("server", e.Server)),
		Hint:   hintProfiles,
	}
}

func profileRows(m model.Management) []Row {
	var rs []Row
	for _, p := range m.Profiles {
		count := strconv.Itoa(len(p.PayloadTypes)) + " payloads"
		if len(p.PayloadTypes) == 1 {
			count = "1 payload"
		}
		rs = append(rs, Row{
			Cells:  []string{p.Name, orDash(p.Organization), count}, // always three: the count keeps its column
			Detail: detail(p.Identifier, labelled("installed", p.InstallDate), strings.Join(p.PayloadTypes, ", ")),
			Hint:   hintProfiles,
		})
	}
	return withStatus(rs, "Profiles", m.ProfilesErr)
}

func domainRows(m model.Management) []Row {
	var rs []Row
	for _, d := range m.ManagedDomains {
		rs = append(rs, Row{Cells: []string{d}})
	}
	return withStatus(rs, "Managed domains", m.ManagedDomainsErr)
}

func extensionRows(m model.Management) []Row {
	var rs []Row
	for _, e := range m.Extensions {
		rs = append(rs, Row{
			Marker: present(e.Active),
			Cells:  []string{"Security ext", e.BundleID, joinNonEmpty("  ", e.Category, e.State)},
			Detail: extensionDetail(e),
			Hint:   hintSecurity,
		})
	}
	return withStatus(rs, "Security ext", m.ExtensionsErr)
}

// browserNames maps the bundle id of a Chromium-family browser to the name people know it by.
var browserNames = map[string]string{
	"com.google.Chrome":          "Chrome",
	"com.microsoft.edgemac":      "Edge",
	"com.brave.Browser":          "Brave",
	"company.thebrowser.Browser": "Arc",
	"org.chromium.Chromium":      "Chromium",
}

// browserName is the display name of a browser, or the bundle id as read when it is not one we know.
func browserName(bundleID string) string {
	if n, ok := browserNames[bundleID]; ok {
		return n
	}
	return bundleID
}

// browserExtShown is the extensions worth a row: enabled, not one the browser ships,
// and able to read every site or put there (or listed) by policy. An extension limited
// to a few sites that the user installed is in the JSON and not here.
func browserExtShown(e model.BrowserExtension) bool {
	return e.Enabled && e.Source != "component" && (e.AllSites || e.Source == "policy" || e.PolicyListed)
}

func browserRows(m model.Management) []Row {
	var rs []Row
	for _, b := range m.Browsers {
		if b.CloudManaged {
			rs = append(rs, Row{
				Marker: MarkerOn,
				Cells:  []string{"Cloud managed", browserName(b.Browser)},
				Detail: detail(b.Browser, "enrollment token present; its value is not read"),
				Hint:   hintBrowserManagement,
			})
		}
	}

	shown := 0
	for _, e := range m.BrowserExtensions {
		if !browserExtShown(e) {
			continue
		}
		shown++
		reach := "all sites"
		if !e.AllSites {
			reach = strconv.Itoa(len(e.Hosts)) + " sites"
			if len(e.Hosts) == 1 {
				reach = "1 site"
			}
		}
		source := e.Source
		if e.PolicyListed && e.Source != "policy" {
			source += ", policy-listed"
		}
		rs = append(rs, Row{
			Marker: MarkerOn,
			Cells:  cellsOf("Extension", e.Name, joinNonEmpty(" · ", reach, source, e.Profile)),
			Detail: detail(labelled("id", e.ID), labelled("browser", browserName(e.Browser)), labelled("version", e.Version)),
			Hint:   hintBrowserExt,
		})
	}

	for _, b := range m.Browsers {
		if b.Err != "" {
			rs = append(rs, errRow("Browser policy", browserName(b.Browser)+": "+b.Err))
		}
	}
	for _, e := range m.BrowserProfileErrs {
		var prefix string
		if e.Browser != "" {
			prefix = browserName(e.Browser) + " "
			if e.ProfileDir != "" {
				prefix += e.ProfileDir
			}
			prefix = strings.TrimSuffix(prefix, " ") + ": "
		}
		rs = append(rs, errRow("Extensions", prefix+e.Err))
	}
	policyErr := false
	for _, b := range m.Browsers {
		policyErr = policyErr || b.Err != ""
	}
	// An unreadable policy leaves PolicyListed unknown, so "none" would be a guess.
	if shown == 0 && len(m.BrowserProfileErrs) == 0 && !policyErr {
		rs = append(rs, noneRow("Extension"))
	}
	return rs
}

// extensionDetail says what an endpoint-security extension can see; any other
// category keeps the team, the version and the category.
func extensionDetail(e model.SystemExtension) []string {
	if e.Category == "endpoint_security" {
		return detail(esPhrase, labelled("team", e.TeamID), labelled("version", e.Version))
	}
	return detail(labelled("team", e.TeamID), labelled("version", e.Version), e.Category)
}
