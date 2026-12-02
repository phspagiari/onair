// Package archivetest builds synthetic NSKeyedArchiver plists for tests. It is imported
// only by tests; nothing in it reads a real file.
package archivetest

import (
	"encoding/hex"
	"strings"

	"howett.net/plist"
)

// Builder holds an $objects graph. Index 0 is "$null", as in a real archive.
type Builder struct {
	Objects  []any
	Top      map[string]any
	Archiver string // "$archiver"; empty means NSKeyedArchiver
	classes  map[string]plist.UID
}

// New returns a Builder with "$null" at index 0 and the non-configuration $top keys a
// real store carries.
func New() *Builder {
	b := &Builder{Objects: []any{"$null"}, Top: map[string]any{}, classes: map[string]plist.UID{}}
	b.Top["Version"] = plist.UID(b.Add(int64(1)))
	b.Top["Generation"] = plist.UID(b.Add(int64(7)))
	return b
}

// Add appends v to $objects and returns its UID.
func (b *Builder) Add(v any) plist.UID {
	b.Objects = append(b.Objects, v)
	return plist.UID(len(b.Objects) - 1)
}

// Str is a string object.
func (b *Builder) Str(s string) plist.UID { return b.Add(s) }

// Class is the class object for name, shared by every object of that class.
func (b *Builder) Class(name string) plist.UID {
	if u, ok := b.classes[name]; ok {
		return u
	}
	u := b.Add(map[string]any{"$classname": name, "$classes": []any{name, "NSObject"}})
	b.classes[name] = u
	return u
}

// Obj is an object of class with the given fields. String values are stored as their
// own objects and referenced by UID, as NSKeyedArchiver does; every other value is
// stored inline.
func (b *Builder) Obj(class string, fields map[string]any) plist.UID {
	m := map[string]any{"$class": b.Class(class)}
	for k, v := range fields {
		if s, ok := v.(string); ok {
			m[k] = b.Str(s)
			continue
		}
		m[k] = v
	}
	return b.Add(m)
}

// Array is an NSArray of the given elements.
func (b *Builder) Array(elems ...plist.UID) plist.UID {
	objs := make([]any, len(elems))
	for i, e := range elems {
		objs[i] = e
	}
	return b.Obj("NSArray", map[string]any{"NS.objects": objs})
}

// Strings is an NSArray of string objects.
func (b *Builder) Strings(ss ...string) plist.UID {
	var us []plist.UID
	for _, s := range ss {
		us = append(us, b.Str(s))
	}
	return b.Array(us...)
}

// UUID is an NSUUID for an "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX" string.
func (b *Builder) UUID(s string) plist.UID {
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		panic("archivetest: bad uuid " + s)
	}
	return b.Obj("NSUUID", map[string]any{"NS.uuidbytes": raw})
}

// Config adds an NEConfiguration under $top keyed by its uuid. fields go in as with
// Obj; Identifier is set from uuid.
func (b *Builder) Config(uuid string, fields map[string]any) plist.UID {
	f := map[string]any{"Identifier": b.UUID(uuid)}
	for k, v := range fields {
		f[k] = v
	}
	u := b.Obj("NEConfiguration", f)
	b.Top[uuid] = u
	return u
}

// Bytes is the archive as a binary plist.
func (b *Builder) Bytes() []byte { return b.encode(plist.BinaryFormat) }

// XML is the archive as an XML plist.
func (b *Builder) XML() []byte { return b.encode(plist.XMLFormat) }

func (b *Builder) encode(format int) []byte {
	archiver := b.Archiver
	if archiver == "" {
		archiver = "NSKeyedArchiver"
	}
	out, err := plist.Marshal(map[string]any{
		"$archiver": archiver,
		"$version":  int64(100000),
		"$top":      b.Top,
		"$objects":  b.Objects,
	}, format)
	if err != nil {
		panic("archivetest: " + err.Error())
	}
	return out
}

// Bool is a pointer to v.
func Bool(v bool) *bool { return &v }

// Canary marks every secret in Secrets.
const Canary = "CANARY-SECRET"

// Secrets is a content filter named name and an app tunnel whose credentials, and
// fields outside the parser's allowlist, all hold Canary. Nothing the parser reads
// holds it, unless name does.
func Secrets(name string) []byte {
	b := New()
	keychain := b.Obj("NEKeychainItem", map[string]any{
		"Password": Canary + "-keychain-password", "Username": Canary + "-keychain-user",
		"KeychainAccessGroup": Canary + "-group", "IdentityData": []byte(Canary + "-identity"),
		"PasswordReference": []byte(Canary + "-keychain-ref"),
	})
	vendor := b.Obj("NSDictionary", map[string]any{"NS.keys": []any{b.Str("k")}, "NS.objects": []any{b.Str(Canary + "-vendor")}})
	provider := b.Obj("NEFilterProviderConfiguration", map[string]any{
		"DataProviderBundleIdentifier":   "com.example.filter.data",
		"PacketProviderBundleIdentifier": "com.example.filter.packet",
		"Organization":                   "Example Corp",
		"Password":                       Canary + "-password",
		"PasswordReference":              []byte(Canary + "-ref"),
		"Username":                       Canary + "-username",
		"VendorConfiguration":            vendor,
		"ServerAddress":                  Canary + "-server",
		"Identity":                       keychain,
		"IdentityData":                   []byte(Canary + "-filter-identity"),
		"DesignatedRequirement":          Canary + "-requirement",
	})
	profile := b.Obj("NEProfileIngestionPayloadInfo", map[string]any{
		"PayloadOrganization": "Example Corp", "ProfileIdentifier": "com.example.profile",
		"PayloadUUID": Canary + "-payload",
	})
	b.Config("11111111-2222-3333-4444-555555555555", map[string]any{
		"Name": name, "Application": "com.example.agent", "ExternalIdentifierString": Canary + "-external",
		"ContentFilter": b.Obj("NEContentFilter", map[string]any{
			"Enabled": true, "Provider": provider, "VendorInfo": Canary + "-vendorinfo",
		}),
		"ProfileInfo": profile,
	})
	proto := b.Obj("NETunnelProviderProtocol", map[string]any{
		"NEProviderBundleIdentifier": "com.example.tunnel.provider",
		"Password":                   keychain,
		"Username":                   Canary + "-tunnel-user",
		"ServerAddress":              Canary + "-tunnel-server",
		"IdentityData":               []byte(Canary + "-tunnel-identity"),
		"VendorConfiguration":        vendor,
		"KeychainAccessGroup":        Canary + "-tunnel-group",
		"DesignatedRequirement":      Canary + "-tunnel-requirement",
	})
	b.Config("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", map[string]any{
		"Name": "Example Tunnel", "AppVPN": b.Obj("NEVPNApp", map[string]any{"Enabled": true, "Protocol": proto}),
	})
	return b.Bytes()
}
