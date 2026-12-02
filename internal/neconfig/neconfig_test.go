package neconfig_test

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"testing"

	"howett.net/plist"

	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/neconfig"
	"github.com/phspagiari/onair/internal/neconfig/archivetest"
	"github.com/phspagiari/onair/internal/rows"
)

const (
	uuidA = "11111111-2222-3333-4444-555555555555"
	uuidB = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
	uuidC = "01234567-89AB-CDEF-0123-456789ABCDEF"
)

func parse(t *testing.T, b *archivetest.Builder) []model.NEConfig {
	t.Helper()
	got, err := neconfig.Parse(b.Bytes())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return got
}

func one(t *testing.T, got []model.NEConfig) model.NEConfig {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("got %d configurations, want 1: %+v", len(got), got)
	}
	return got[0]
}

func boolIs(p *bool, want bool) bool { return p != nil && *p == want }

// contentFilter is an enabled content filter with a data and a packet provider,
// installed by a profile from Example Corp.
func contentFilter(b *archivetest.Builder) {
	provider := b.Obj("NEFilterProviderConfiguration", map[string]any{
		"DataProviderBundleIdentifier":   "com.example.filter.data",
		"PacketProviderBundleIdentifier": "com.example.filter.packet",
		"Organization":                   "Example Corp",
		"FilterSockets":                  true,
		"FilterPackets":                  false,
	})
	filter := b.Obj("NEContentFilter", map[string]any{"Enabled": true, "PerApp": plist.UID(0), "Provider": provider})
	profile := b.Obj("NEProfileIngestionPayloadInfo", map[string]any{
		"PayloadOrganization": "Example Corp",
		"ProfileIdentifier":   "com.example.profile.filter",
	})
	b.Config(uuidA, map[string]any{
		"Name":            "Example Filter",
		"Application":     "com.example.agent",
		"ApplicationName": "Example Agent",
		"ContentFilter":   filter,
		"ProfileInfo":     profile,
	})
}

func TestParseContentFilterWithTwoProvidersAndAProfile(t *testing.T) {
	b := archivetest.New()
	contentFilter(b)
	c := one(t, parse(t, b))
	want := model.NEConfig{
		Identifier: uuidA, Name: "Example Filter", Kind: model.NEKindContentFilter,
		Application: "com.example.agent", ApplicationName: "Example Agent",
		Providers:    []string{"com.example.filter.data", "com.example.filter.packet"},
		Organization: "Example Corp", ProfileOrg: "Example Corp", ProfileID: "com.example.profile.filter",
		PerAppComplete: true,
	}
	if !boolIs(c.Enabled, true) || !boolIs(c.FilterSockets, true) || !boolIs(c.FilterPackets, false) {
		t.Errorf("Enabled %v FilterSockets %v FilterPackets %v", c.Enabled, c.FilterSockets, c.FilterPackets)
	}
	c.Enabled, c.FilterSockets, c.FilterPackets = nil, nil, nil
	if !reflect.DeepEqual(c, want) {
		t.Errorf("got  %+v\nwant %+v", c, want)
	}
}

func appTunnel(b *archivetest.Builder, rules any) {
	proto := b.Obj("NETunnelProviderProtocol", map[string]any{
		"NEProviderBundleIdentifier": "com.example.tunnel.provider",
		"IncludeAllNetworks":         false,
	})
	app := b.Obj("NEVPNApp", map[string]any{
		"Enabled":         true,
		"Rules":           rules,
		"ExceptionApps":   plist.UID(0),
		"ExcludedDomains": b.Strings(),
		"Protocol":        proto,
		"TunnelType":      int64(1),
	})
	b.Config(uuidB, map[string]any{"Name": "Example Tunnel", "AppVPN": app})
}

func TestParseAppTunnelWithNullRulesHasNoPerAppList(t *testing.T) {
	b := archivetest.New()
	appTunnel(b, plist.UID(0))
	c := one(t, parse(t, b))
	if c.Kind != model.NEKindAppTunnel || c.PerAppListed || len(c.PerApp) != 0 {
		t.Errorf("kind %q listed %v per-app %v: a null Rules is no per-app list", c.Kind, c.PerAppListed, c.PerApp)
	}
	if !reflect.DeepEqual(c.Providers, []string{"com.example.tunnel.provider"}) || !boolIs(c.IncludeAllNetworks, false) {
		t.Errorf("providers %v include-all %v", c.Providers, c.IncludeAllNetworks)
	}
	// The row must say so, and never read as "all apps".
	net := model.Network{Proxy: model.Proxy{Known: true}, Firewall: model.Off, Configurations: []model.NEConfig{c}}
	var found bool
	for _, sec := range rows.Network(net, nil, model.Management{}) {
		for _, r := range sec.Rows {
			line := strings.Join(r.Cells, " | ")
			if strings.Contains(strings.ToLower(line), "all apps") {
				t.Errorf("row reads as all apps: %q", line)
			}
			if r.Cells[0] == "App tunnel" {
				found = true
				if !strings.Contains(line, "no per-app list") {
					t.Errorf("row = %q, want it to say no per-app list", line)
				}
			}
		}
	}
	if !found {
		t.Error("no App tunnel row")
	}
}

func TestParseAppTunnelWithAbsentRulesHasNoPerAppList(t *testing.T) {
	b := archivetest.New()
	proto := b.Obj("NETunnelProviderProtocol", map[string]any{"NEProviderBundleIdentifier": "com.example.tunnel.provider"})
	b.Config(uuidB, map[string]any{"Name": "Example Tunnel", "AppVPN": b.Obj("NEVPNApp", map[string]any{"Enabled": false, "Protocol": proto})})
	c := one(t, parse(t, b))
	if c.PerAppListed || !boolIs(c.Enabled, false) || c.Err != "" {
		t.Errorf("%+v", c)
	}
}

func rule(b *archivetest.Builder, signing string) plist.UID {
	return b.Obj("NEAppRule", map[string]any{"SigningIdentifier": signing})
}

func TestParseAppTunnelWithTwoSigningIdentifierRules(t *testing.T) {
	b := archivetest.New()
	appTunnel(b, b.Array(rule(b, "com.example.browser"), rule(b, "com.example.mail")))
	c := one(t, parse(t, b))
	if !c.PerAppListed || !c.PerAppComplete || !reflect.DeepEqual(c.PerApp, []string{"com.example.browser", "com.example.mail"}) {
		t.Errorf("listed %v complete %v per-app %v", c.PerAppListed, c.PerAppComplete, c.PerApp)
	}
}

func TestParseRuleOfUnknownShapeMakesThePerAppListIncomplete(t *testing.T) {
	cases := map[string]func(b *archivetest.Builder) plist.UID{
		"no SigningIdentifier": func(b *archivetest.Builder) plist.UID {
			return b.Obj("NEAppRule", map[string]any{"MatchPath": "/Applications/Example.app"})
		},
		"SigningIdentifier not text": func(b *archivetest.Builder) plist.UID {
			return b.Obj("NEAppRule", map[string]any{"SigningIdentifier": int64(3)})
		},
		"element is a string": func(b *archivetest.Builder) plist.UID { return b.Str("com.example.bare") },
		"element is $null":    func(*archivetest.Builder) plist.UID { return plist.UID(0) },
	}
	for name, odd := range cases {
		t.Run(name, func(t *testing.T) {
			b := archivetest.New()
			appTunnel(b, b.Array(rule(b, "com.example.browser"), odd(b)))
			c := one(t, parse(t, b))
			if !c.PerAppListed || c.PerAppComplete || !reflect.DeepEqual(c.PerApp, []string{"com.example.browser"}) {
				t.Errorf("listed %v complete %v per-app %v", c.PerAppListed, c.PerAppComplete, c.PerApp)
			}
			if c.Err != "" {
				t.Errorf("an unrecognised rule is not an error: %q", c.Err)
			}
		})
	}
}

func TestParseContentFilterPerAppAndExceptionApps(t *testing.T) {
	b := archivetest.New()
	provider := b.Obj("NEFilterProviderConfiguration", map[string]any{"DataProviderBundleIdentifier": "com.example.filter.data"})
	b.Config(uuidA, map[string]any{"Name": "Example Filter", "ContentFilter": b.Obj("NEContentFilter", map[string]any{
		"Enabled": true, "PerApp": b.Array(rule(b, "com.example.browser")), "Provider": provider,
	})})
	vpnProto := b.Obj("NETunnelProviderProtocol", map[string]any{"NEProviderBundleIdentifier": "com.example.vpn.provider", "IncludeAllNetworks": true})
	b.Config(uuidC, map[string]any{"Name": "Example VPN", "VPN": b.Obj("NEVPN", map[string]any{
		"Enabled": false, "ExceptionApps": b.Array(rule(b, "com.example.call"), b.Str("odd")), "Protocol": vpnProto,
	})})
	got := parse(t, b)
	if len(got) != 2 || got[0].Kind != model.NEKindContentFilter || got[1].Kind != model.NEKindVPN {
		t.Fatalf("%+v", got)
	}
	if !got[0].PerAppListed || !reflect.DeepEqual(got[0].PerApp, []string{"com.example.browser"}) {
		t.Errorf("filter per-app %+v", got[0])
	}
	v := got[1]
	if !reflect.DeepEqual(v.ExceptionApps, []string{"com.example.call"}) || v.PerAppComplete || !boolIs(v.IncludeAllNetworks, true) {
		t.Errorf("vpn %+v", v)
	}
	if !reflect.DeepEqual(v.Providers, []string{"com.example.vpn.provider"}) {
		t.Errorf("vpn providers %v", v.Providers)
	}
}

func TestParsePathControllerOnlyIsNotReported(t *testing.T) {
	b := archivetest.New()
	pathRule := b.Obj("NEPathRule", map[string]any{"SigningIdentifier": "com.example.app"})
	b.Config(uuidC, map[string]any{"Name": "Cellular", "PathController": b.Obj("NEPathController", map[string]any{"PathRules": b.Array(pathRule)})})
	b.Config(uuidB, map[string]any{"Name": "Push", "AppPush": b.Obj("NEAppPush", map[string]any{"Enabled": true})})
	if got := parse(t, b); len(got) != 0 {
		t.Errorf("got %+v, want nothing", got)
	}
}

func TestParseOnePerPayloadKindSortedByKindNameIdentifier(t *testing.T) {
	b := archivetest.New()
	provider := b.Obj("NEFilterProviderConfiguration", map[string]any{"DataProviderBundleIdentifier": "com.example.filter.data"})
	proto := b.Obj("NETunnelProviderProtocol", map[string]any{"NEProviderBundleIdentifier": "com.example.vpn.provider"})
	b.Config(uuidB, map[string]any{
		"Name":          "B both",
		"ContentFilter": b.Obj("NEContentFilter", map[string]any{"Enabled": true, "Provider": provider}),
		"VPN":           b.Obj("NEVPN", map[string]any{"Enabled": true, "Protocol": proto}),
	})
	b.Config(uuidC, map[string]any{"Name": "A filter", "ContentFilter": b.Obj("NEContentFilter", map[string]any{"Enabled": false, "Provider": provider})})
	b.Config(uuidA, map[string]any{"Name": "A filter", "ContentFilter": b.Obj("NEContentFilter", map[string]any{"Enabled": false, "Provider": provider})})
	b.Config("99999999-9999-9999-9999-999999999999", map[string]any{"Name": "DNS", "DNSProxy": b.Obj("NEDNSProxy", map[string]any{"Enabled": true})})
	got := parse(t, b)
	var keys []string
	for _, c := range got {
		keys = append(keys, c.Kind+"/"+c.Name+"/"+c.Identifier)
	}
	want := []string{
		"content_filter/A filter/" + uuidC,
		"content_filter/A filter/" + uuidA,
		"content_filter/B both/" + uuidB,
		"dns_proxy/DNS/99999999-9999-9999-9999-999999999999",
		"vpn/B both/" + uuidB,
	}
	// Identifiers compare as strings: "0…" sorts before "1…".
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("order\n got %v\nwant %v", keys, want)
	}
}

func TestParseDNSProxy(t *testing.T) {
	t.Run("bool Enabled", func(t *testing.T) {
		b := archivetest.New()
		b.Config(uuidA, map[string]any{"Name": "Example DNS", "DNSProxy": b.Obj("NEDNSProxy", map[string]any{"Enabled": true, "Server": "10.0.0.1"})})
		c := one(t, parse(t, b))
		if c.Kind != model.NEKindDNSProxy || !boolIs(c.Enabled, true) || c.Err != "" || len(c.Providers) != 0 {
			t.Errorf("%+v", c)
		}
	})
	t.Run("no Enabled", func(t *testing.T) {
		b := archivetest.New()
		b.Config(uuidA, map[string]any{"Name": "Example DNS", "DNSProxy": b.Obj("NEDNSProxy", map[string]any{"On": true})})
		c := one(t, parse(t, b))
		if c.Kind != model.NEKindDNSProxy || c.Enabled != nil || !strings.Contains(c.Err, "format not recognised") {
			t.Errorf("%+v", c)
		}
	})
}

func TestParseWrongTypeKeepsTheConfigurationWithAnError(t *testing.T) {
	cases := map[string]func(b *archivetest.Builder){
		"Name is a number": func(b *archivetest.Builder) {
			b.Config(uuidA, map[string]any{"Name": int64(4), "ContentFilter": b.Obj("NEContentFilter", map[string]any{"Enabled": true})})
		},
		"Enabled is a string": func(b *archivetest.Builder) {
			b.Config(uuidA, map[string]any{"Name": "Example Filter", "ContentFilter": b.Obj("NEContentFilter", map[string]any{"Enabled": "yes"})})
		},
		"payload of another class": func(b *archivetest.Builder) {
			b.Config(uuidA, map[string]any{"Name": "Example Filter", "ContentFilter": b.Obj("NEVPN", map[string]any{"Enabled": true})})
		},
		"payload not an object": func(b *archivetest.Builder) {
			b.Config(uuidA, map[string]any{"Name": "Example Filter", "ContentFilter": int64(1)})
		},
		"provider bundle id is a number": func(b *archivetest.Builder) {
			p := b.Obj("NEFilterProviderConfiguration", map[string]any{"DataProviderBundleIdentifier": int64(9)})
			b.Config(uuidA, map[string]any{"Name": "Example Filter", "ContentFilter": b.Obj("NEContentFilter", map[string]any{"Enabled": true, "Provider": p})})
		},
		"ExcludedDomains holds a number": func(b *archivetest.Builder) {
			arr := b.Array(b.Add(int64(5)))
			b.Config(uuidA, map[string]any{"Name": "Example Filter", "AppVPN": b.Obj("NEVPNApp", map[string]any{"Enabled": true, "ExcludedDomains": arr})})
		},
		"Identifier is not a UUID": func(b *archivetest.Builder) {
			u := b.Config(uuidA, map[string]any{"Name": "Example Filter", "ContentFilter": b.Obj("NEContentFilter", map[string]any{"Enabled": true})})
			b.Objects[u].(map[string]any)["Identifier"] = b.Str("not-a-uuid")
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			b := archivetest.New()
			build(b)
			c := one(t, parse(t, b))
			if c.Err == "" {
				t.Errorf("Err is empty: %+v", c)
			}
			t.Log(c.Err)
			if c.Identifier != uuidA {
				t.Errorf("identifier %q: the $top key stands in for an unreadable one", c.Identifier)
			}
		})
	}
}

func TestParseStructuralErrors(t *testing.T) {
	cycle := archivetest.New()
	self := cycle.Config(uuidA, map[string]any{"Name": "Example Filter"})
	cycle.Objects[self].(map[string]any)["ContentFilter"] = self

	chain := archivetest.New()
	loop := chain.Add(nil)
	chain.Objects[loop] = loop // a UID that points at itself
	chain.Config(uuidA, map[string]any{"Name": "Example Filter", "ContentFilter": loop})

	deep := archivetest.New()
	prev := deep.Add("end")
	for range 200 {
		prev = deep.Add(prev)
	}
	deep.Config(uuidA, map[string]any{"Name": prev, "ContentFilter": deep.Obj("NEContentFilter", map[string]any{"Enabled": true})})

	outTop := archivetest.New()
	outTop.Top[uuidA] = plist.UID(9999)

	outField := archivetest.New()
	outField.Config(uuidA, map[string]any{"Name": "Example Filter", "ContentFilter": plist.UID(9999)})

	wrongArchiver := archivetest.New()
	contentFilter(wrongArchiver)
	wrongArchiver.Archiver = "NSArchiver"

	encode := func(m map[string]any) []byte {
		out, err := plist.Marshal(m, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	cases := map[string][]byte{
		"not a plist":                 []byte("this is not a plist"),
		"empty":                       nil,
		"a plist, no archive":         encode(map[string]any{"Hello": "world"}),
		"wrong $archiver":             wrongArchiver.Bytes(),
		"no $objects":                 encode(map[string]any{"$archiver": "NSKeyedArchiver", "$top": map[string]any{}}),
		"$objects not array":          encode(map[string]any{"$archiver": "NSKeyedArchiver", "$top": map[string]any{}, "$objects": "x"}),
		"no $top":                     encode(map[string]any{"$archiver": "NSKeyedArchiver", "$objects": []any{"$null"}}),
		"$top not dict":               encode(map[string]any{"$archiver": "NSKeyedArchiver", "$top": []any{}, "$objects": []any{"$null"}}),
		"UID out of range in $top":    outTop.Bytes(),
		"UID out of range in field":   outField.Bytes(),
		"UID cycle":                   cycle.Bytes(),
		"UID pointing at itself":      chain.Bytes(),
		"UID chain deeper than bound": deep.Bytes(),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := neconfig.Parse(data)
			if err == nil {
				t.Fatalf("no error; got %+v", got)
			}
			t.Log(err)
			if got != nil {
				t.Errorf("an error comes with a nil list, got %+v", got)
			}
		})
	}
}

func TestParseNullAndMissingFieldsAreAbsent(t *testing.T) {
	b := archivetest.New()
	b.Config(uuidA, map[string]any{
		"Name":          plist.UID(0),
		"Application":   plist.UID(0),
		"ContentFilter": b.Obj("NEContentFilter", map[string]any{"Provider": plist.UID(0)}),
		"ProfileInfo":   plist.UID(0),
	})
	c := one(t, parse(t, b))
	if c.Err != "" || c.Enabled != nil || c.Name != "" || len(c.Providers) != 0 || c.ProfileOrg != "" {
		t.Errorf("%+v", c)
	}
}

func TestParseXMLFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/filter.xml")
	if err != nil {
		t.Fatal(err)
	}
	c := one(t, func() []model.NEConfig {
		got, err := neconfig.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}())
	if c.Name != "Example Filter" || c.Kind != model.NEKindContentFilter || !boolIs(c.Enabled, true) ||
		!reflect.DeepEqual(c.Providers, []string{"com.example.filter.data"}) || c.ProfileOrg != "Example Corp" ||
		c.Identifier != uuidA || c.Application != "com.example.agent" {
		t.Errorf("%+v", c)
	}
}

// ---- secrets

const canary = archivetest.Canary

func TestParseNeverCopiesASecret(t *testing.T) {
	got, err := neconfig.Parse(archivetest.Secrets("Example Filter"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	out, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), canary) {
		t.Errorf("a secret reached the parser's output:\n%s", out)
	}
}

// ---- Collect

func TestCollect(t *testing.T) {
	b := archivetest.New()
	contentFilter(b)
	data := b.Bytes()
	var asked string
	got, err := neconfig.Collect(func(p string) ([]byte, error) { asked = p; return data, nil })
	if err != nil || len(got) != 1 || asked != neconfig.Path {
		t.Errorf("got %+v err %v read %q", got, err, asked)
	}
	if neconfig.Path != "/Library/Preferences/com.apple.networkextension.plist" {
		t.Errorf("Path = %q", neconfig.Path)
	}
}

func TestCollectMissingFileIsAnEmptyList(t *testing.T) {
	got, err := neconfig.Collect(func(p string) ([]byte, error) {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
	})
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("got %#v err %v, want an empty list and no error", got, err)
	}
}

func TestCollectReadErrorsAreErrors(t *testing.T) {
	for name, read := range map[string]func(string) ([]byte, error){
		"permission": func(p string) ([]byte, error) { return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission} },
		"other":      func(string) ([]byte, error) { return nil, errors.New("i/o error") },
		"bad bytes":  func(string) ([]byte, error) { return []byte("not a plist"), nil },
		"nil reader": nil,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := neconfig.Collect(read)
			if err == nil || got != nil {
				t.Errorf("got %+v err %v, want an error", got, err)
			}
		})
	}
}

// ---- review findings

func TestParsePerAppCompleteOnlyWhereAListWasRead(t *testing.T) {
	b := archivetest.New()
	b.Config(uuidA, map[string]any{"Name": "Example DNS", "DNSProxy": b.Obj("NEDNSProxy", map[string]any{"Enabled": true})})
	b.Config(uuidB, map[string]any{"Name": "Example Filter", "ContentFilter": b.Obj("NERenamedFilter", map[string]any{"Enabled": true})})
	for _, c := range parse(t, b) {
		if c.PerAppComplete {
			t.Errorf("%s (%s): per_app_complete is true though no list was read", c.Name, c.Kind)
		}
	}
}

func TestParseArrayHoldingItselfIsACycle(t *testing.T) {
	for _, key := range []string{"Rules", "ExcludedDomains"} {
		t.Run(key, func(t *testing.T) {
			b := archivetest.New()
			arr := b.Array()
			b.Objects[arr].(map[string]any)["NS.objects"] = []any{arr}
			b.Config(uuidA, map[string]any{"Name": "Example Tunnel", "AppVPN": b.Obj("NEVPNApp", map[string]any{"Enabled": true, key: arr})})
			if got, err := neconfig.Parse(b.Bytes()); err == nil || !strings.Contains(err.Error(), "cycle") {
				t.Errorf("got %+v err %v, want a cycle error", got, err)
			}
		})
	}
}

func TestParseTwoTopKeysForOneConfigurationReportItOnce(t *testing.T) {
	b := archivetest.New()
	contentFilter(b)
	b.Top[uuidB] = b.Top[uuidA]
	one(t, parse(t, b))
}

func TestParseInlineTopDictionaryDoesNotPanic(t *testing.T) {
	b := archivetest.New()
	b.Top[uuidA] = map[string]any{"$class": b.Class("NEConfiguration"), "Name": b.Str("Example Filter"),
		"ContentFilter": b.Obj("NEContentFilter", map[string]any{"Enabled": true})}
	if c := one(t, parse(t, b)); c.Name != "Example Filter" {
		t.Errorf("%+v", c)
	}
}

// A secret in an allowlisted key of the wrong type becomes an error naming the key,
// never the value.
func TestParseWrongTypedSecretsStayOutOfErrors(t *testing.T) {
	b := archivetest.New()
	keychain := b.Obj("NEKeychainItem", map[string]any{"Password": canary + "-password"})
	secretDict := b.Obj("NSDictionary", map[string]any{"NS.keys": []any{b.Str("k")}, "NS.objects": []any{b.Str(canary + "-dict")}})
	proto := b.Obj("NETunnelProviderProtocol", map[string]any{"NEProviderBundleIdentifier": keychain, "IncludeAllNetworks": canary + "-bool"})
	b.Config(uuidA, map[string]any{"Name": keychain, "Application": secretDict, "AppVPN": b.Obj("NEVPNApp", map[string]any{
		"Enabled": canary + "-enabled", "Rules": secretDict, "ExceptionApps": keychain, "ExcludedDomains": b.Array(keychain), "Protocol": proto,
	})})
	b.Config(uuidB, map[string]any{"Name": "Example DNS", "DNSProxy": keychain, "ProfileInfo": keychain})
	b.Config(uuidC, map[string]any{"Name": "Example Filter", "ContentFilter": b.Obj("NEContentFilter", map[string]any{
		"Enabled": true, "PerApp": b.Array(keychain), "Provider": keychain,
	})})
	got := parse(t, b)
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	out, _ := json.Marshal(got)
	if strings.Contains(string(out), canary) {
		t.Errorf("a secret reached the output:\n%s", out)
	}
	errs := 0
	for _, c := range got {
		if c.Err != "" {
			errs++
		}
	}
	if errs < 2 {
		t.Errorf("the wrong-typed fields must be errors: %+v", got)
	}
}
