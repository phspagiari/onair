// Package neconfig reads the Network Extension configuration store: which content
// filters, app tunnels, DNS proxies and VPNs macOS has been told to run, which provider
// runs each, which app owns it and whether a configuration profile installed it.
//
// The store is a binary NSKeyedArchiver plist that also holds the credentials of those
// configurations (passwords, keychain references, identities, usernames, vendor
// configuration, server addresses). The parser decodes by allowlist: it follows only
// the keys named in this file, and nothing else in the archive is ever copied into a
// value that leaves the package, or into an error text.
package neconfig

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"howett.net/plist"

	"github.com/phspagiari/onair/internal/browser"
	"github.com/phspagiari/onair/internal/model"
)

// Path is the configuration store. It is readable without root.
const Path = "/Library/Preferences/com.apple.networkextension.plist"

// maxDepth bounds a chain of references, so a malformed archive cannot loop.
const maxDepth = 32

// Collect reads Path through read and parses it. A missing file is an empty list: the
// store is created the first time something is configured.
func Collect(read browser.ReadFile) ([]model.NEConfig, error) {
	if read == nil {
		return nil, errors.New("no file reader configured")
	}
	data, err := read(Path)
	if errors.Is(err, fs.ErrNotExist) {
		return []model.NEConfig{}, nil
	}
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse decodes the store. It fails, and returns no list, when the bytes are not a
// keyed archive or the archive's references are broken (out of range, a cycle, a chain
// deeper than maxDepth). A configuration whose allowlisted fields have an unexpected
// type is kept, with Err set. Configurations with no content filter, app tunnel, VPN or
// DNS proxy payload (Apple's per-app cellular policy, push providers) are not reported.
// The result is sorted by kind, then name, then identifier.
func Parse(data []byte) ([]model.NEConfig, error) {
	var root map[string]any
	if _, err := plist.Unmarshal(data, &root); err != nil {
		// The decoder's message can quote bytes of the file, and the file holds secrets.
		return nil, errors.New(Path + ": not a property list with a dictionary at its root")
	}
	if s, _ := root["$archiver"].(string); s != "NSKeyedArchiver" {
		return nil, errors.New(Path + ": not a keyed archive ($archiver is not NSKeyedArchiver)")
	}
	objects, ok := root["$objects"].([]any)
	if !ok {
		return nil, errors.New(Path + ": $objects is missing or not an array")
	}
	top, ok := root["$top"].(map[string]any)
	if !ok {
		return nil, errors.New(Path + ": $top is missing or not a dictionary")
	}
	a := &archive{objects: objects}

	keys := make([]string, 0, len(top))
	for k := range top {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := []model.NEConfig{}
	seen := map[uint64]bool{} // two $top keys naming one configuration report it once
	for _, key := range keys {
		cfg, ok, err := a.resolve(top[key], nil)
		if err != nil {
			return nil, fmt.Errorf("%s: $top: %w", Path, err)
		}
		if !ok || cfg.dict() == nil {
			continue // Version, Generation and the like
		}
		class, err := cfg.class()
		if err != nil {
			return nil, fmt.Errorf("%s: $top: %w", Path, err)
		}
		if class != "NEConfiguration" {
			continue
		}
		if len(cfg.path) > 0 {
			at := cfg.path[len(cfg.path)-1]
			if seen[at] {
				continue
			}
			seen[at] = true
		}
		got, err := a.configuration(cfg, key)
		if err != nil {
			return nil, fmt.Errorf("%s: configuration %s: %w", Path, key, err)
		}
		out = append(out, got...)
	}
	slices.SortFunc(out, func(x, y model.NEConfig) int {
		return cmp.Or(
			cmp.Compare(kindOrder(x.Kind), kindOrder(y.Kind)),
			cmp.Compare(x.Name, y.Name),
			cmp.Compare(x.Identifier, y.Identifier),
		)
	})
	return out, nil
}

func kindOrder(k string) int {
	switch k {
	case model.NEKindContentFilter:
		return 0
	case model.NEKindAppTunnel:
		return 1
	case model.NEKindDNSProxy:
		return 2
	}
	return 3
}

// ---- the archive

type archive struct{ objects []any }

// errBroken marks a structural fault in the archive: it fails the whole parse.
var errBroken = errors.New("broken archive")

func broken(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errBroken}, args...)...)
}

// node is a value read from the archive with the chain of objects that led to it. The
// chain is what detects a cycle: a reference back to an object already on it.
type node struct {
	a    *archive
	v    any
	path []uint64
}

func (n node) dict() map[string]any {
	m, _ := n.v.(map[string]any)
	return m
}

// resolve follows v when it is a reference. ok is false when the value is absent: a
// missing key, or a reference to "$null".
func (a *archive) resolve(v any, path []uint64) (node, bool, error) {
	for {
		uid, isRef := v.(plist.UID)
		if !isRef {
			if v == nil {
				return node{}, false, nil
			}
			return node{a: a, v: v, path: path}, true, nil
		}
		i := uint64(uid)
		if i >= uint64(len(a.objects)) {
			return node{}, false, broken("reference %d out of range (%d objects)", i, len(a.objects))
		}
		if slices.Contains(path, i) {
			return node{}, false, broken("reference cycle through object %d", i)
		}
		if len(path) >= maxDepth {
			return node{}, false, broken("references nested deeper than %d", maxDepth)
		}
		path = append(slices.Clip(path), i)
		v = a.objects[i]
		if s, ok := v.(string); ok && i == 0 && s == "$null" {
			return node{}, false, nil
		}
	}
}

// field resolves key of the object n.
func (n node) field(key string) (node, bool, error) {
	return n.a.resolve(n.dict()[key], n.path)
}

// class is the $classname of the object n.
func (n node) class() (string, error) {
	c, ok, err := n.field("$class")
	if err != nil {
		return "", err
	}
	if !ok {
		return "", nil
	}
	name, ok, err := c.field("$classname")
	if err != nil || !ok {
		return "", err
	}
	s, _ := name.v.(string)
	return s, nil
}

// object resolves key and checks it is an object of class want. ok is false when the
// key is absent. A value of another shape is a field error.
func (n node) object(key, want string) (node, bool, error) {
	o, ok, err := n.field(key)
	if err != nil || !ok {
		return node{}, ok, err
	}
	if o.dict() == nil {
		return node{}, false, fieldErr(key, "not an object")
	}
	class, err := o.class()
	if err != nil {
		return node{}, false, err
	}
	if class != want {
		return node{}, false, fieldErr(key, "not a "+want)
	}
	return o, true, nil
}

func (n node) str(key string) (string, error) {
	v, ok, err := n.field(key)
	if err != nil || !ok {
		return "", err
	}
	s, isStr := v.v.(string)
	if !isStr {
		return "", fieldErr(key, "not a string")
	}
	return s, nil
}

func (n node) boolean(key string) (*bool, error) {
	v, ok, err := n.field(key)
	if err != nil || !ok {
		return nil, err
	}
	b, isBool := v.v.(bool)
	if !isBool {
		return nil, fieldErr(key, "not a boolean")
	}
	return &b, nil
}

// array resolves key as an NSArray and returns it with its elements, unresolved; the
// elements are resolved under the array's own path, so an array holding itself is a
// cycle. listed is false when the key is absent or null.
func (n node) array(key string) (arr node, elems []any, listed bool, err error) {
	o, ok, err := n.field(key)
	if err != nil || !ok {
		return node{}, nil, false, err
	}
	if o.dict() == nil {
		return node{}, nil, false, fieldErr(key, "not an array")
	}
	class, err := o.class()
	if err != nil {
		return node{}, nil, false, err
	}
	if class != "NSArray" && class != "NSMutableArray" {
		return node{}, nil, false, fieldErr(key, "not an array")
	}
	objs, isArr := o.dict()["NS.objects"].([]any)
	if !isArr {
		return node{}, nil, false, fieldErr(key, "array format not recognised")
	}
	return o, objs, true, nil
}

// strings resolves key as an array of strings.
func (n node) strings(key string) ([]string, error) {
	arr, elems, _, err := n.array(key)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range elems {
		v, ok, err := n.a.resolve(e, arr.path)
		if err != nil {
			return nil, err
		}
		s, isStr := v.v.(string)
		if !ok || !isStr {
			return nil, fieldErr(key, "holds a value that is not a string")
		}
		out = append(out, s)
	}
	return out, nil
}

// apps reads a per-app list: for each element its SigningIdentifier when that is a
// string. The element class is not verified on any machine, so anything else is
// counted as unrecognised rather than guessed at.
func (n node) apps(key string) (ids []string, listed bool, unrecognised int, err error) {
	arr, elems, listed, err := n.array(key)
	if err != nil || !listed {
		return nil, listed, 0, err
	}
	for _, e := range elems {
		el, ok, err := n.a.resolve(e, arr.path)
		if err != nil {
			return nil, false, 0, err
		}
		if !ok || el.dict() == nil {
			unrecognised++
			continue
		}
		sid, ok, err := el.field("SigningIdentifier")
		if err != nil {
			return nil, false, 0, err
		}
		s, isStr := sid.v.(string)
		if !ok || !isStr {
			unrecognised++
			continue
		}
		ids = append(ids, s)
	}
	return ids, true, unrecognised, nil
}

func (n node) uuid(key string) (string, error) {
	o, ok, err := n.object(key, "NSUUID")
	if err != nil || !ok {
		return "", err
	}
	raw, isData := o.dict()["NS.uuidbytes"].([]byte)
	if !isData || len(raw) != 16 {
		return "", fieldErr(key, "not a UUID")
	}
	h := fmt.Sprintf("%X", raw)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

// ---- field errors

// A fieldErr is a value of the wrong shape in one configuration: the configuration is
// kept and the error recorded on it. Its text names only the key, never a value.
type fieldError struct{ key, what string }

func (e *fieldError) Error() string { return e.key + ": " + e.what }

func fieldErr(key, what string) error { return &fieldError{key, what} }

// errs collects the field errors of one configuration and passes a broken archive on.
type errs struct {
	list []string
	err  error // errBroken
}

// add records err and reports whether decoding may go on.
func (e *errs) add(err error) bool {
	if err == nil {
		return true
	}
	var fe *fieldError
	if errors.As(err, &fe) {
		e.list = append(e.list, fe.Error())
		return true
	}
	if e.err == nil {
		e.err = err
	}
	return false
}

func (e *errs) text() string { return strings.Join(e.list, "; ") }

// ---- configurations

// configuration decodes one NEConfiguration into one NEConfig per payload kind.
func (a *archive) configuration(cfg node, topKey string) ([]model.NEConfig, error) {
	var common errs
	var base model.NEConfig
	var err error

	base.Identifier, err = cfg.uuid("Identifier")
	common.add(err)
	if base.Identifier == "" {
		base.Identifier = topKey
	}
	base.Name, err = cfg.str("Name")
	common.add(err)
	base.Application, err = cfg.str("Application")
	common.add(err)
	base.ApplicationName, err = cfg.str("ApplicationName")
	common.add(err)
	if prof, ok, err := cfg.object("ProfileInfo", "NEProfileIngestionPayloadInfo"); common.add(err) && ok {
		base.ProfileOrg, err = prof.str("PayloadOrganization")
		common.add(err)
		base.ProfileID, err = prof.str("ProfileIdentifier")
		common.add(err)
	}
	if common.err != nil {
		return nil, common.err
	}

	payloads := []struct {
		key, kind string
		decode    func(node, *model.NEConfig, *errs)
	}{
		{"ContentFilter", model.NEKindContentFilter, contentFilter},
		{"AppVPN", model.NEKindAppTunnel, appTunnel},
		{"VPN", model.NEKindVPN, vpn},
		{"DNSProxy", model.NEKindDNSProxy, dnsProxy},
	}
	var out []model.NEConfig
	for _, p := range payloads {
		v, ok, err := cfg.field(p.key)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		c := base
		c.Kind = p.kind
		e := errs{list: slices.Clone(common.list)}
		if v.dict() == nil {
			e.add(fieldErr(p.key, "not an object"))
		} else {
			p.decode(v, &c, &e)
		}
		if e.err != nil {
			return nil, e.err
		}
		c.Err = e.text()
		c.Providers = sortedUnique(c.Providers)
		out = append(out, c)
	}
	return out, nil
}

// checkClass records a field error when the payload n is not of class want.
func checkClass(n node, key, want string, e *errs) bool {
	class, err := n.class()
	if !e.add(err) {
		return false
	}
	if class != want {
		e.add(fieldErr(key, "not a "+want))
		return false
	}
	return true
}

func contentFilter(n node, c *model.NEConfig, e *errs) {
	if !checkClass(n, "ContentFilter", "NEContentFilter", e) {
		return
	}
	c.PerAppComplete = true // until a list proves otherwise
	var err error
	c.Enabled, err = n.boolean("Enabled")
	e.add(err)
	perApp(n, "PerApp", c, e)
	prov, ok, err := n.object("Provider", "NEFilterProviderConfiguration")
	if !e.add(err) || !ok {
		return
	}
	for _, key := range []string{"DataProviderBundleIdentifier", "PacketProviderBundleIdentifier"} {
		s, err := prov.str(key)
		e.add(err)
		if s != "" {
			c.Providers = append(c.Providers, s)
		}
	}
	c.Organization, err = prov.str("Organization")
	e.add(err)
	c.FilterSockets, err = prov.boolean("FilterSockets")
	e.add(err)
	c.FilterPackets, err = prov.boolean("FilterPackets")
	e.add(err)
}

func appTunnel(n node, c *model.NEConfig, e *errs) {
	if !checkClass(n, "AppVPN", "NEVPNApp", e) {
		return
	}
	c.PerAppComplete = true // until a list proves otherwise
	var err error
	c.Enabled, err = n.boolean("Enabled")
	e.add(err)
	perApp(n, "Rules", c, e)
	exceptionApps(n, c, e)
	c.ExcludedDomains, err = n.strings("ExcludedDomains")
	e.add(err)
	// An app tunnel is always run by a provider: a protocol of another kind is a
	// format this parser does not know.
	tunnelProtocol(n, c, e, true)
}

func vpn(n node, c *model.NEConfig, e *errs) {
	if !checkClass(n, "VPN", "NEVPN", e) {
		return
	}
	c.PerAppComplete = true // until a list proves otherwise
	var err error
	c.Enabled, err = n.boolean("Enabled")
	e.add(err)
	exceptionApps(n, c, e)
	// A built-in IKEv2 or IPSec VPN has no provider: only a tunnel provider protocol is read.
	tunnelProtocol(n, c, e, false)
}

// dnsProxy: the payload's class and fields are unverified, so only a bool Enabled is
// read; anything else is reported as a format this parser does not know.
func dnsProxy(n node, c *model.NEConfig, e *errs) {
	v, ok, err := n.field("Enabled")
	if !e.add(err) {
		return
	}
	if b, isBool := v.v.(bool); ok && isBool {
		c.Enabled = &b
		return
	}
	e.add(fieldErr("DNSProxy", "format not recognised"))
}

func tunnelProtocol(n node, c *model.NEConfig, e *errs, required bool) {
	proto, ok, err := n.field("Protocol")
	if !e.add(err) || !ok {
		return
	}
	class := ""
	if proto.dict() != nil {
		class, err = proto.class()
		if !e.add(err) {
			return
		}
	}
	if class != "NETunnelProviderProtocol" {
		if required {
			e.add(fieldErr("Protocol", "format not recognised"))
		}
		return
	}
	s, err := proto.str("NEProviderBundleIdentifier")
	e.add(err)
	if s != "" {
		c.Providers = append(c.Providers, s)
	}
	c.IncludeAllNetworks, err = proto.boolean("IncludeAllNetworks")
	e.add(err)
}

// perApp reads the per-app list. Absent or null is "no per-app list", which is not
// "all apps": an app proxy can choose its flows at run time.
func perApp(n node, key string, c *model.NEConfig, e *errs) {
	ids, listed, unrecognised, err := n.apps(key)
	if err != nil {
		markComplete(c, 1) // a list that cannot be read is not complete
	}
	if !e.add(err) {
		return
	}
	c.PerApp, c.PerAppListed = ids, listed
	markComplete(c, unrecognised)
}

func exceptionApps(n node, c *model.NEConfig, e *errs) {
	ids, _, unrecognised, err := n.apps("ExceptionApps")
	if err != nil {
		markComplete(c, 1)
	}
	if !e.add(err) {
		return
	}
	c.ExceptionApps = ids
	markComplete(c, unrecognised)
}

// markComplete lowers PerAppComplete when a list held an element it could not read.
// PerAppComplete starts false; a payload whose lists are read sets it true first, so a
// payload that was not read (a DNS proxy, an unknown class) never claims completeness.
func markComplete(c *model.NEConfig, unrecognised int) {
	if unrecognised > 0 {
		c.PerAppComplete = false
	}
}

func sortedUnique(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}
