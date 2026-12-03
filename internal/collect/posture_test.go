package collect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/phspagiari/onair/internal/management"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/neconfig"
	"github.com/phspagiari/onair/internal/neconfig/archivetest"
	"github.com/phspagiari/onair/internal/network"
	"github.com/phspagiari/onair/internal/runner"
	"github.com/phspagiari/onair/internal/sensors"
	"github.com/phspagiari/onair/internal/sysext"
)

var (
	sysextKey    = runner.Key(sysext.Path, "list")
	enrollKey    = runner.Key(management.ProfilesPath, "status", "-type", "enrollment")
	profilesKey  = runner.Key(management.ProfilerPath, "SPConfigurationProfileDataType", "-json")
	proxyKey     = runner.Key(network.ScutilPath, "--proxy")
	vpnKey       = runner.Key(network.ScutilPath, "--nc", "list")
	dnsKey       = runner.Key(network.ScutilPath, "--dns")
	routesKey    = runner.Key(network.NetstatPath, "-rn", "-f", "inet")
	tunnelsKey   = runner.Key(network.IfconfigPath, "-l")
	firewallKey  = runner.Key(network.FirewallPath, "--getglobalstate")
	keychainKey  = runner.Key(network.SecurityPath, "find-certificate", "-a", "-p", network.SystemKeychain)
	postureKeys  = []string{sysextKey, enrollKey, profilesKey, proxyKey, vpnKey, dnsKey, routesKey, tunnelsKey, firewallKey, keychainKey}
	managedPrefs = fstest.MapFS{"Library/Managed Preferences/com.example.app.plist": {}}
)

const (
	sysextOut = "2 extension(s)\n" +
		"--- com.apple.system_extension.network_extension (hint)\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"*\t*\tAAAAAAAAAA\tcom.example.vpn.nwextension (3.2.1/3210)\texample-vpn\t[activated enabled]\n" +
		"--- com.apple.system_extension.endpoint_security (hint)\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"*\t*\tBBBBBBBBBB\tcom.example.edr.agent (4.22/120.55)\tExample Shield\t[activated enabled]\n"

	profilesJSON = `{"SPConfigurationProfileDataType":[{"_items":[{"_name":"Example Profile",
"spconfigprofile_organization":"Example Corp","spconfigprofile_profile_identifier":"com.example.profile",
"spconfigprofile_RemovalDisallowed":"yes",
"_items":[{"_name":"com.apple.webcontent-filter"},{"_name":"com.apple.dock"}]}]}]}`

	enrollmentOut = "Enrolled via DEP: No\nMDM enrollment: Yes (User Approved)\nMDM server: https://mdm.example.com/command\n"
	proxyOut      = "<dictionary> {\n  HTTPEnable : 0\n}\n"
	vpnOut        = "Available network connection services in the current set (*=enabled):\n" +
		"* (Disconnected)   0B0F2A1E-0000-4000-8000-000000000001 VPN (com.example.vpn) \"Corp VPN\"   [VPN:com.example.vpn]\n"
	dnsOut    = "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.168.10.1\n  if_index : 7 (en1)\n"
	routesOut = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.168.10.1       UGScg                 en1\n"
)

// postureResponses answers every command Posture runs. caPEM is the System keychain.
func postureResponses(caPEM []byte) map[string]runner.FakeResponse {
	return map[string]runner.FakeResponse{
		sysextKey:   {Stdout: []byte(sysextOut)},
		enrollKey:   {Stdout: []byte(enrollmentOut)},
		profilesKey: {Stdout: []byte(profilesJSON)},
		proxyKey:    {Stdout: []byte(proxyOut)},
		vpnKey:      {Stdout: []byte(vpnOut)},
		dnsKey:      {Stdout: []byte(dnsOut)},
		routesKey:   {Stdout: []byte(routesOut)},
		tunnelsKey:  {Stdout: []byte("lo0 en0 utun0\n")},
		firewallKey: {Stdout: []byte("Firewall is enabled. (State = 1)\n")},
		keychainKey: {Stdout: caPEM},
	}
}

func readDirFrom(fsys fstest.MapFS) func(string) ([]os.DirEntry, error) {
	return func(p string) ([]os.DirEntry, error) { return fs.ReadDir(fsys, strings.TrimPrefix(p, "/")) }
}

func withPosture(m map[string]runner.FakeResponse, caPEM []byte) map[string]runner.FakeResponse {
	for k, v := range postureResponses(caPEM) {
		m[k] = v
	}
	return m
}

// ---- certificates built at test time

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func mintCert(t *testing.T, tmpl *x509.Certificate, parent *testCert) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCert{c, key}
}

func newCA(t *testing.T) testCert {
	return mintCert(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "ca.office.example.com", Organization: []string{"Example Corp"}},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil)
}

func newLeaf(t *testing.T, ca testCert, host string) *x509.Certificate {
	return mintCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}}, &ca).cert
}

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// ---- Posture

func posture(t *testing.T, m map[string]runner.FakeResponse) (model.Network, model.Management, []*x509.Certificate, *runner.Fake) {
	t.Helper()
	f := &runner.Fake{Responses: m}
	n, mg, certs := Posture(context.Background(), f, PostureInput{ReadDir: readDirFrom(managedPrefs)})
	return n, mg, certs, f
}

func TestPostureHappyPath(t *testing.T) {
	ca := newCA(t)
	n, m, certs, f := posture(t, postureResponses(pemOf(ca.cert)))

	if len(n.Extensions) != 1 || n.Extensions[0].BundleID != "com.example.vpn.nwextension" {
		t.Errorf("network extensions = %+v", n.Extensions)
	}
	if len(m.Extensions) != 1 || m.Extensions[0].BundleID != "com.example.edr.agent" {
		t.Errorf("security extensions = %+v", m.Extensions)
	}
	if !m.Enrollment.Known || !m.Enrollment.Enrolled || m.Enrollment.Server != "mdm.example.com" {
		t.Errorf("enrollment = %+v", m.Enrollment)
	}
	if len(m.Profiles) != 1 || len(m.ManagedDomains) != 1 || m.ManagedDomains[0] != "com.example.app" {
		t.Errorf("profiles %+v domains %v", m.Profiles, m.ManagedDomains)
	}
	if !slices.Equal(n.ManagedPayloads, []string{"com.apple.webcontent-filter"}) {
		t.Errorf("managed payloads = %v", n.ManagedPayloads)
	}
	if !n.Proxy.Known || len(n.VPNs) != 1 || len(n.DNS) != 1 || len(n.Routes) != 1 || n.Firewall != model.On || len(n.CAs) != 1 {
		t.Errorf("network = %+v", n)
	}
	if len(certs) != 1 || !certs[0].Equal(ca.cert) {
		t.Errorf("raw certificates = %d, want the System keychain CA", len(certs))
	}
	if m.ProfilesErr+m.ManagedDomainsErr+m.ExtensionsErr+n.ExtensionsErr+n.ManagedPayloadsErr+n.CAsErr != "" {
		t.Errorf("unexpected errors: %+v %+v", m, n)
	}
	// Each source is read once, whoever consumes it.
	for _, k := range []string{sysextKey, profilesKey} {
		if c := count(f.Calls, k); c != 1 {
			t.Errorf("%s ran %d times, want 1", k, c)
		}
	}
	if len(f.Calls) != len(postureKeys) {
		t.Errorf("calls = %d, want %d: %v", len(f.Calls), len(postureKeys), f.Calls)
	}
}

func count(calls []string, key string) int {
	n := 0
	for _, c := range calls {
		if c == key {
			n++
		}
	}
	return n
}

func TestPostureSysextFailureMarksBothExtensionErrors(t *testing.T) {
	cases := map[string]runner.FakeResponse{
		"exit code": {ExitCode: 1},
		"drifted":   {Stdout: []byte("something else entirely\n")},
	}
	for name, resp := range cases {
		t.Run(name, func(t *testing.T) {
			m := postureResponses(nil)
			m[sysextKey] = resp
			n, mg, _, _ := posture(t, m)
			if n.ExtensionsErr == "" || mg.ExtensionsErr == "" {
				t.Errorf("ExtensionsErr network %q management %q, want both set", n.ExtensionsErr, mg.ExtensionsErr)
			}
			if len(n.Extensions) != 0 || len(mg.Extensions) != 0 {
				t.Errorf("extensions must be empty on error: %+v %+v", n.Extensions, mg.Extensions)
			}
			if mg.ProfilesErr != "" || !mg.Enrollment.Known {
				t.Errorf("other sources must be unaffected: %+v", mg)
			}
		})
	}
}

func TestPostureProfilesFailureMarksProfilesAndManagedPayloads(t *testing.T) {
	m := postureResponses(nil)
	m[profilesKey] = runner.FakeResponse{ExitCode: 1}
	n, mg, _, _ := posture(t, m)
	if mg.ProfilesErr == "" || n.ManagedPayloadsErr == "" {
		t.Errorf("ProfilesErr %q ManagedPayloadsErr %q, want both set", mg.ProfilesErr, n.ManagedPayloadsErr)
	}
	if mg.ProfilesErr != n.ManagedPayloadsErr {
		t.Errorf("both come from the same failure: %q vs %q", mg.ProfilesErr, n.ManagedPayloadsErr)
	}
	if len(n.Extensions) != 1 || !n.Proxy.Known {
		t.Errorf("other sources must be unaffected: %+v", n)
	}
}

func TestPostureNilReadDirIsAnErrorNotAnEmptyList(t *testing.T) {
	f := &runner.Fake{Responses: postureResponses(nil)}
	_, mg, _ := Posture(context.Background(), f, PostureInput{})
	if mg.ManagedDomainsErr == "" {
		t.Error("ManagedDomainsErr is empty: a missing directory reader must read as unknown")
	}
}

func TestPostureEverythingFailing(t *testing.T) {
	n, mg, certs := Posture(context.Background(), &runner.Fake{}, PostureInput{ReadDir: readDirFrom(fstest.MapFS{})})
	if n.Proxy.Known || n.VPNsErr == "" || n.CAsErr == "" || n.FirewallErr == "" || mg.Enrollment.Known || mg.ProfilesErr == "" {
		t.Errorf("every failing source must mark itself: %+v %+v", n, mg)
	}
	if certs == nil {
		t.Error("certs must be a non-nil slice")
	}
}

// ---- AttachVia

const (
	chromeID = "com.google.Chrome"
	home     = "/Users/example"
	chromeUD = home + "/Library/Application Support/Google/Chrome"
)

func chromeMicros(t time.Time) string {
	return strconv.FormatInt((t.Unix()+11644473600)*1_000_000, 10)
}

func prefsWith(section, origin string, lastUsed time.Time) []byte {
	return []byte(fmt.Sprintf(`{"profile":{"content_settings":{"exceptions":{%q:{%q:{"last_used":%q,"setting":1}}}}}}`,
		section, origin+",*", chromeMicros(lastUsed)))
}

var holdStart = time.Date(2026, 1, 15, 13, 30, 0, 0, time.UTC)

func chromeHold(kind model.Kind, pids ...int) model.Hold {
	return model.Hold{Kind: kind, BundleID: chromeID, Name: "Google Chrome", Since: holdStart, SinceKnown: true, PIDs: pids}
}

func readFrom(files map[string][]byte) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if b, ok := files[p]; ok {
			return b, nil
		}
		return nil, os.ErrNotExist
	}
}

func psKeyFor(pids string) string { return "/bin/ps -o pid=,command= -p " + pids }

func psChrome(pids ...int) runner.FakeResponse {
	var b strings.Builder
	for _, p := range pids {
		fmt.Fprintf(&b, "%d /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n", p)
	}
	return runner.FakeResponse{Stdout: []byte(b.String())}
}

func TestAttachViaBrowserHolderGetsSite(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{psKeyFor("105"): psChrome(105)}}
	read := readFrom(map[string][]byte{
		chromeUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://meet.example.com:443", holdStart.Add(-time.Minute)),
	})
	st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindCamera, 105)}}
	AttachVia(context.Background(), f, &st, home, read)

	v := st.Active[0].Via
	if v == nil {
		t.Fatal("Via is nil for a browser camera hold")
	}
	if v.Origin != "https://meet.example.com" || v.Confidence != model.ConfLikely || v.PID != 105 || v.Profile != "Default" {
		t.Errorf("Via = %+v", *v)
	}
}

func TestAttachViaSkips(t *testing.T) {
	read := readFrom(map[string][]byte{
		chromeUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://meet.example.com:443", holdStart),
	})
	cases := []struct {
		name string
		hold model.Hold
	}{
		{"non-browser holder", model.Hold{Kind: model.KindCamera, BundleID: "com.example.rec", Since: holdStart, SinceKnown: true, PIDs: []int{35100}}},
		{"browser hold without PIDs", chromeHold(model.KindCamera)},
		{"browser screen hold", chromeHold(model.KindScreen, 105)},
		{"browser system-audio hold", chromeHold(model.KindAudio, 105)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &runner.Fake{Responses: map[string]runner.FakeResponse{psKeyFor("105"): psChrome(105)}}
			st := model.SensorState{Known: true, Active: []model.Hold{c.hold}}
			AttachVia(context.Background(), f, &st, home, read)
			if st.Active[0].Via != nil {
				t.Errorf("Via = %+v, want nil", *st.Active[0].Via)
			}
			if len(f.Calls) != 0 {
				t.Errorf("ps called for a hold that cannot be attributed: %v", f.Calls)
			}
		})
	}
}

func TestAttachViaPassesExactlyTheHoldsPIDs(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{
		psKeyFor("105,106"): psChrome(105, 106),
		psCaptureKey:        {},
	}}
	read := readFrom(map[string][]byte{
		chromeUD + "/Default/Preferences": prefsWith("media_stream_mic", "https://meet.example.com:443", holdStart),
	})
	st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindMic, 105, 106)}}
	AttachVia(context.Background(), f, &st, home, read)
	// The holder is chosen first (none here), then the site is looked up for every PID.
	if !slices.Equal(f.Calls, []string{psCaptureKey, psKeyFor("105,106")}) {
		t.Errorf("calls = %v", f.Calls)
	}
	if st.Active[0].Via == nil {
		t.Error("Via is nil")
	}
}

// ---- holder by elimination

const psCaptureKey = "/bin/ps -axo pid=,ppid=,command="

const (
	helperCmd = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
	videoSvc  = "--type=utility --utility-sub-type=video_capture.mojom.VideoCaptureService"
	audioSvc  = "--type=utility --utility-sub-type=audio.mojom.AudioService"
)

func psTable(lines ...string) runner.FakeResponse {
	return runner.FakeResponse{Stdout: []byte(strings.Join(lines, "\n") + "\n")}
}

func holderFake(capture runner.FakeResponse) *runner.Fake {
	return &runner.Fake{Responses: map[string]runner.FakeResponse{
		psKeyFor("105,2001"): psChrome(105, 2001),
		psKeyFor("105"):      psChrome(105), // the holder's own lookup, once elimination chose 105
		psCaptureKey:         capture,
	}}
}

func TestAttachViaHolderByElimination(t *testing.T) {
	read := readFrom(map[string][]byte{
		chromeUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://meet.example.com:443", holdStart.Add(-time.Hour)),
	})
	capture := psTable(
		"  105     1 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"  106   105 "+helperCmd+" "+videoSvc,
		"  2001    1 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/tmp/auto",
		"  2002 2001 "+helperCmd+" --type=utility --utility-sub-type=network.mojom.NetworkService",
	)
	f := holderFake(capture)
	st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindCamera, 105, 2001)}}
	AttachVia(context.Background(), f, &st, home, read)

	h := st.Active[0]
	if h.HolderPID != 105 {
		t.Errorf("HolderPID = %d, want 105", h.HolderPID)
	}
	// The site attribution is independent of the choice of process.
	if h.Via == nil || h.Via.Origin != "https://meet.example.com" {
		t.Errorf("Via = %+v", h.Via)
	}
}

func TestAttachViaHolderUsesTheMicrophoneService(t *testing.T) {
	capture := psTable(
		"  106   105 "+helperCmd+" "+videoSvc,
		"  2002 2001 "+helperCmd+" "+audioSvc,
	)
	st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindMic, 105, 2001)}}
	AttachVia(context.Background(), holderFake(capture), &st, home, readFrom(nil))
	if got := st.Active[0].HolderPID; got != 2001 {
		t.Errorf("HolderPID = %d, want 2001", got)
	}
}

func TestAttachViaHolderNeedsExactlyOneCandidate(t *testing.T) {
	cases := []struct {
		name    string
		capture runner.FakeResponse
	}{
		{"two candidates", psTable("  106   105 "+helperCmd+" "+videoSvc, "  2002 2001 "+helperCmd+" "+videoSvc)},
		{"no candidate", psTable("  106   105 " + helperCmd + " --type=utility")},
		{"runner error", runner.FakeResponse{Err: errors.New("boom")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindCamera, 105, 2001)}}
			AttachVia(context.Background(), holderFake(c.capture), &st, home, readFrom(nil))
			if got := st.Active[0].HolderPID; got != 0 {
				t.Errorf("HolderPID = %d, want 0", got)
			}
		})
	}
}

// The holder is chosen first and does not need a site lookup: with no home and no reader
// there is no site, and the holder is still named.
func TestAttachViaHolderDoesNotNeedASiteLookup(t *testing.T) {
	capture := psTable("  106   105 " + helperCmd + " " + videoSvc)
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{psCaptureKey: capture}}
	st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindCamera, 105, 2001)}}
	AttachVia(context.Background(), f, &st, "", nil) // no home, no reader: no site, still a holder
	if st.Active[0].HolderPID != 105 || st.Active[0].Via != nil {
		t.Errorf("HolderPID = %d, Via = %+v", st.Active[0].HolderPID, st.Active[0].Via)
	}
}

// Two instances with their own data directories. Elimination says 105 is the only one
// that can be capturing; the only in-window site record is in 2001's directory. That
// record must not be shown (least of all as "likely") beside a holder it cannot belong to.
func TestAttachViaSiteComesOnlyFromTheHolderWhenEliminationChoseOne(t *testing.T) {
	const otherUD = "/tmp/auto"
	capture := psTable(
		"  105     1 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"  106   105 "+helperCmd+" "+videoSvc,
		"  2001    1 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir="+otherUD,
	)
	newFake := func() *runner.Fake {
		return &runner.Fake{Responses: map[string]runner.FakeResponse{
			psKeyFor("105,2001"): {Stdout: []byte("105 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n2001 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=" + otherUD + "\n")},
			psKeyFor("105"):      psChrome(105),
			psCaptureKey:         capture,
		}}
	}
	// The only in-window entry is in 2001's directory.
	read := readFrom(map[string][]byte{
		otherUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://other.example.com:443", holdStart.Add(-time.Minute)),
	})
	st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindCamera, 105, 2001)}}
	AttachVia(context.Background(), newFake(), &st, home, read)
	if h := st.Active[0]; h.HolderPID != 105 || h.Via != nil {
		t.Errorf("HolderPID = %d, Via = %+v: a site from the other instance was shown beside the holder", h.HolderPID, h.Via)
	}

	// A record in the holder's own directory is used, and only that.
	read = readFrom(map[string][]byte{
		otherUD + "/Default/Preferences":  prefsWith("media_stream_camera", "https://other.example.com:443", holdStart.Add(-time.Minute)),
		chromeUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://meet.example.com:443", holdStart.Add(-time.Hour)),
	})
	st = model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindCamera, 105, 2001)}}
	AttachVia(context.Background(), newFake(), &st, home, read)
	if h := st.Active[0]; h.Via == nil || h.Via.Origin != "https://meet.example.com" || h.Via.PID != 105 {
		t.Errorf("Via = %+v, want the holder's own site", h.Via)
	}
}

// Without a holder (no elimination result) every instance is searched, as before.
func TestAttachViaWithoutAHolderSearchesEveryInstance(t *testing.T) {
	const otherUD = "/tmp/auto"
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{
		psKeyFor("105,2001"): {Stdout: []byte("105 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n2001 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=" + otherUD + "\n")},
		psCaptureKey: psTable( // both instances have a capture helper: no single candidate
			"  106   105 "+helperCmd+" "+videoSvc,
			"  2002 2001 "+helperCmd+" "+videoSvc,
		),
	}}
	read := readFrom(map[string][]byte{
		otherUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://other.example.com:443", holdStart.Add(-time.Minute)),
	})
	st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindCamera, 105, 2001)}}
	AttachVia(context.Background(), f, &st, home, read)
	if h := st.Active[0]; h.HolderPID != 0 || h.Via == nil || h.Via.Origin != "https://other.example.com" {
		t.Errorf("HolderPID = %d, Via = %+v", h.HolderPID, h.Via)
	}
}

func TestAttachViaHolderNotLookedUpWithoutChoice(t *testing.T) {
	cases := []struct {
		name string
		hold model.Hold
	}{
		{"one PID", chromeHold(model.KindCamera, 105)},
		{"no PIDs", chromeHold(model.KindCamera)},
		{"screen hold", chromeHold(model.KindScreen, 105, 2001)},
		{"system audio hold", chromeHold(model.KindAudio, 105, 2001)},
		{"non-browser", model.Hold{Kind: model.KindCamera, BundleID: "com.example.rec", Since: holdStart, SinceKnown: true, PIDs: []int{1, 2}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &runner.Fake{Responses: map[string]runner.FakeResponse{psKeyFor("105"): psChrome(105)}}
			st := model.SensorState{Known: true, Active: []model.Hold{c.hold}}
			AttachVia(context.Background(), f, &st, home, readFrom(nil))
			for _, call := range f.Calls {
				if call == psCaptureKey {
					t.Errorf("CaptureCandidates called: %v", f.Calls)
				}
			}
			if st.Active[0].HolderPID != 0 {
				t.Errorf("HolderPID = %d", st.Active[0].HolderPID)
			}
		})
	}
}

// Each hold is attributed against its own start: the same permission store can mean "likely"
// for the camera that just started and only "last used" for a microphone held since the morning.
func TestAttachViaUsesEachHoldsOwnSince(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{psKeyFor("105"): psChrome(105)}}
	prefs := `{"profile":{"content_settings":{"exceptions":{` +
		`"media_stream_camera":{"https://meet.example.com:443,*":{"last_used":"` + chromeMicros(holdStart) + `","setting":1}},` +
		`"media_stream_mic":{"https://meet.example.com:443,*":{"last_used":"` + chromeMicros(holdStart) + `","setting":1}}}}}}`
	read := readFrom(map[string][]byte{chromeUD + "/Default/Preferences": []byte(prefs)})

	mic := chromeHold(model.KindMic, 105)
	mic.Since = holdStart.Add(2 * time.Hour) // the stamp is long before this hold started
	st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindCamera, 105), mic}}
	AttachVia(context.Background(), f, &st, home, read)

	if v := st.Active[0].Via; v == nil || v.Confidence != model.ConfLikely {
		t.Errorf("camera Via = %+v, want likely", v)
	}
	if v := st.Active[1].Via; v == nil || v.Confidence != model.ConfLastUsed {
		t.Errorf("mic Via = %+v, want last_used", v)
	}
}

func TestAttachViaUsesOriginalStartAfterShortGap(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{psKeyFor("105"): psChrome(105)}}
	h := chromeHold(model.KindCamera, 105)
	entry := sensors.Entry{Kind: h.Kind, BundleID: h.BundleID, Name: h.Name}
	st := sensors.Reduce([]sensors.Event{
		{At: holdStart.Add(-time.Second)},
		{At: holdStart, Entries: []sensors.Entry{entry}},
		{At: holdStart.Add(time.Second)},
		{At: holdStart.Add(2 * time.Second), Entries: []sensors.Entry{entry}},
	})
	if len(st.Active) != 1 {
		t.Fatalf("Active = %+v, want one holder", st.Active)
	}
	st.Active[0].PIDs = h.PIDs
	read := readFrom(map[string][]byte{
		chromeUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://meet.example.com:443", holdStart.Add(-2*time.Minute)),
	})
	AttachVia(context.Background(), f, &st, home, read)
	if v := st.Active[0].Via; v == nil || v.Confidence != model.ConfLikely {
		t.Errorf("Via = %+v, want likely from the start of the merged hold", v)
	}
}

func TestAttachViaKnownSinceWithZeroTimeIsNotKnown(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.FakeResponse{psKeyFor("105"): psChrome(105)}}
	read := readFrom(map[string][]byte{
		chromeUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://meet.example.com:443", holdStart),
	})
	h := chromeHold(model.KindCamera, 105)
	h.Since = time.Time{} // SinceKnown stays true: a corrupt hold must not make every stamp "in the window"
	st := model.SensorState{Known: true, Active: []model.Hold{h}}
	AttachVia(context.Background(), f, &st, home, read)
	if v := st.Active[0].Via; v == nil || v.Confidence != model.ConfLastUsed {
		t.Errorf("Via = %+v, want last_used", v)
	}
}

func TestAttachViaFailuresLeaveViaNil(t *testing.T) {
	read := readFrom(map[string][]byte{
		chromeUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://meet.example.com:443", holdStart),
	})
	cases := []struct {
		name string
		resp map[string]runner.FakeResponse
		home string
		read func(string) ([]byte, error)
	}{
		{"ps fails", map[string]runner.FakeResponse{psKeyFor("105"): {Err: errors.New("boom")}}, home, read},
		{"ps lists nothing", map[string]runner.FakeResponse{psKeyFor("105"): {}}, home, read},
		{"preferences unreadable", map[string]runner.FakeResponse{psKeyFor("105"): psChrome(105)}, home, readFrom(nil)},
		{"no home", map[string]runner.FakeResponse{}, "", read},
		{"no reader", map[string]runner.FakeResponse{}, home, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := model.SensorState{Known: true, Active: []model.Hold{chromeHold(model.KindCamera, 105)}}
			AttachVia(context.Background(), &runner.Fake{Responses: c.resp}, &st, c.home, c.read)
			if st.Active[0].Via != nil {
				t.Errorf("Via = %+v, want nil", *st.Active[0].Via)
			}
		})
	}
}

// ---- Snapshot

// chainRecorder is a Chain that records the hosts it was asked for.
type chainRecorder struct {
	mu    sync.Mutex
	hosts []string
	chain func(host string) ([]*x509.Certificate, error)
}

func (c *chainRecorder) fn(_ context.Context, host string) ([]*x509.Certificate, error) {
	c.mu.Lock()
	c.hosts = append(c.hosts, host)
	c.mu.Unlock()
	return c.chain(host)
}

func failingChain(err error) *chainRecorder {
	return &chainRecorder{chain: func(string) ([]*x509.Certificate, error) { return nil, err }}
}

func postureOpts() Options {
	o := opts()
	o.ReadDir = readDirFrom(managedPrefs)
	o.ReadFile = readFrom(nil)
	o.Home = home
	return o
}

func TestSnapshotFillsNetworkAndManagement(t *testing.T) {
	s, _ := snapshot(t, withPosture(happyResponses(t), nil), postureOpts())
	if !s.Network.Proxy.Known || len(s.Network.VPNs) != 1 || len(s.Network.Extensions) != 1 {
		t.Errorf("network = %+v", s.Network)
	}
	if !s.Management.Enrollment.Enrolled || len(s.Management.Profiles) != 1 || len(s.Management.Extensions) != 1 {
		t.Errorf("management = %+v", s.Management)
	}
}

func TestSnapshotWithoutTLSMakesNoConnection(t *testing.T) {
	chain := &chainRecorder{chain: func(host string) ([]*x509.Certificate, error) {
		t.Errorf("Chain called for %q without --tls", host)
		return nil, errors.New("must not be called")
	}}
	o := postureOpts()
	o.Chain = chain.fn
	s, _ := snapshot(t, withPosture(happyResponses(t), nil), o)

	if s.Network.TLSCheckedAt != nil || len(s.Network.TLS) != 0 || s.Network.TLS == nil {
		t.Errorf("TLS = %#v at %v, want an empty non-nil slice and no time", s.Network.TLS, s.Network.TLSCheckedAt)
	}
	if len(chain.hosts) != 0 {
		t.Errorf("chain hosts = %v", chain.hosts)
	}
}

func TestSnapshotWithTLSChecksEveryHostOnce(t *testing.T) {
	ca := newCA(t)
	chain := &chainRecorder{chain: func(host string) ([]*x509.Certificate, error) {
		return []*x509.Certificate{newLeaf(t, ca, host)}, nil
	}}
	o := postureOpts()
	o.TLS = true
	o.Chain = chain.fn
	s, _ := snapshot(t, withPosture(happyResponses(t), pemOf(ca.cert)), o)

	got := slices.Clone(chain.hosts)
	slices.Sort(got)
	want := slices.Clone(network.TLSHosts)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("chain called for %v, want each of %v exactly once", got, want)
	}
	if s.Network.TLSCheckedAt == nil || !s.Network.TLSCheckedAt.Equal(o.Now()) {
		t.Errorf("TLSCheckedAt = %v, want %v", s.Network.TLSCheckedAt, o.Now())
	}
	if len(s.Network.TLS) != len(network.TLSHosts) {
		t.Fatalf("TLS = %+v", s.Network.TLS)
	}
	for i, r := range s.Network.TLS {
		if r.Host != network.TLSHosts[i] || r.LocalCA != "ca.office.example.com" || r.Err != "" {
			t.Errorf("TLS[%d] = %+v: the keychain CAs from Posture must reach CheckTLS", i, r)
		}
	}
}

// When the System keychain could not be read in full, "not a local CA" is not known.
func TestSnapshotTLSWithUnreadableKeychainIsUnknownNotPublic(t *testing.T) {
	ca := newCA(t)
	other := newCA(t)
	chain := &chainRecorder{chain: func(host string) ([]*x509.Certificate, error) {
		if host == network.TLSHosts[0] {
			return []*x509.Certificate{newLeaf(t, ca, host)}, nil // still matches the CA that did parse
		}
		return []*x509.Certificate{newLeaf(t, other, host)}, nil
	}}
	o := postureOpts()
	o.TLS = true
	o.Chain = chain.fn
	m := withPosture(happyResponses(t), append(pemOf(ca.cert), []byte("-----BEGIN CERTIFICATE-----\nbm90IGRlcg==\n-----END CERTIFICATE-----\n")...))
	s, _ := snapshot(t, m, o)

	if s.Network.CAsErr == "" {
		t.Fatal("CAsErr is empty: the fixture should leave one certificate unparsed")
	}
	for i, r := range s.Network.TLS {
		switch {
		case i == 0 && (r.LocalCA == "" || r.Err != ""):
			t.Errorf("a positive match stays valid: %+v", r)
		case i > 0 && (r.LocalCA != "" || !strings.Contains(r.Err, "System keychain")):
			t.Errorf("TLS[%d] = %+v, want unknown with the keychain reason", i, r)
		}
	}
}

// RunTLSCheck is the one function behind `status --tls` and the live view's t key.
func TestRunTLSCheckDowngradesPublicWhenTheKeychainWasIncomplete(t *testing.T) {
	ca := newCA(t)
	other := newCA(t)
	chain := &chainRecorder{chain: func(host string) ([]*x509.Certificate, error) {
		return []*x509.Certificate{newLeaf(t, other, host)}, nil
	}}
	at := time.Date(2026, 1, 15, 17, 0, 0, 0, time.UTC)
	now := func() time.Time { return at }

	t.Run("complete keychain: public stays public", func(t *testing.T) {
		n := model.Network{}
		RunTLSCheck(context.Background(), &n, []*x509.Certificate{ca.cert}, chain.fn, now)
		if n.TLSCheckedAt == nil || !n.TLSCheckedAt.Equal(at) || len(n.TLS) != len(network.TLSHosts) {
			t.Fatalf("network = %+v", n)
		}
		for _, r := range n.TLS {
			if r.Err != "" || r.LocalCA != "" {
				t.Errorf("result = %+v, want a public result", r)
			}
		}
	})
	t.Run("incomplete keychain: unknown, never public", func(t *testing.T) {
		n := model.Network{CAsErr: "1 certificate could not be parsed\nmore"}
		RunTLSCheck(context.Background(), &n, []*x509.Certificate{ca.cert}, chain.fn, now)
		for _, r := range n.TLS {
			if r.LocalCA != "" || !strings.Contains(r.Err, "System keychain") || strings.Contains(r.Err, "more") {
				t.Errorf("result = %+v, want unknown with the first line of the reason", r)
			}
		}
	})
	t.Run("no dialer", func(t *testing.T) {
		n := model.Network{}
		RunTLSCheck(context.Background(), &n, nil, nil, now)
		for _, r := range n.TLS {
			if r.Err == "" {
				t.Errorf("result = %+v, want an error", r)
			}
		}
	})
}

func TestSnapshotWithTLSAndNoChainFuncReportsErrors(t *testing.T) {
	o := postureOpts()
	o.TLS = true
	s, _ := snapshot(t, withPosture(happyResponses(t), nil), o)
	if len(s.Network.TLS) != len(network.TLSHosts) {
		t.Fatalf("TLS = %+v", s.Network.TLS)
	}
	for _, r := range s.Network.TLS {
		if r.Err == "" || r.LocalCA != "" {
			t.Errorf("result = %+v, want an error", r)
		}
	}
}

func TestSnapshotChainErrorsAreResults(t *testing.T) {
	chain := failingChain(errors.New("dial tcp: i/o timeout"))
	o := postureOpts()
	o.TLS = true
	o.Chain = chain.fn
	s, _ := snapshot(t, withPosture(happyResponses(t), nil), o)
	for _, r := range s.Network.TLS {
		if r.Err != "dial tcp: i/o timeout" {
			t.Errorf("result = %+v", r)
		}
	}
}

func TestSnapshotAttachesVia(t *testing.T) {
	m := withPosture(happyResponses(t), nil)
	m[psKeyFor("105")] = psChrome(105)
	o := postureOpts()
	o.ReadFile = readFrom(map[string][]byte{
		chromeUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://meet.example.com:443", time.Date(2026, 1, 15, 13, 29, 0, 0, time.FixedZone("ZZT", -7*3600))),
	})
	s, _ := snapshot(t, m, o)
	if len(s.Sensors.Active) != 1 {
		t.Fatalf("active = %+v", s.Sensors.Active)
	}
	if v := s.Sensors.Active[0].Via; v == nil || v.Origin != "https://meet.example.com" {
		t.Errorf("Via = %+v", v)
	}
}

func TestSnapshotViaIsSkippedWhenPIDsAreUnknown(t *testing.T) {
	m := withPosture(happyResponses(t), nil)
	m[psKey] = runner.FakeResponse{ExitCode: 1}
	o := postureOpts()
	o.ReadFile = readFrom(map[string][]byte{
		chromeUD + "/Default/Preferences": prefsWith("media_stream_camera", "https://meet.example.com:443", holdStart),
	})
	s, f := snapshot(t, m, o)
	if s.Sensors.Active[0].Via != nil {
		t.Errorf("Via = %+v with no PIDs", s.Sensors.Active[0].Via)
	}
	for _, c := range f.Calls {
		if strings.HasPrefix(c, "/bin/ps -o") {
			t.Errorf("browser ps ran without PIDs: %s", c)
		}
	}
}

func TestSnapshotSurvivesEveryPostureCollectorFailing(t *testing.T) {
	s, _ := snapshot(t, happyResponses(t), Options{Backfill: backfill, Now: opts().Now, Host: "mbp-test"})
	if !s.Sensors.Known || len(s.Sensors.Active) != 1 || len(s.Services) != 6 {
		t.Errorf("the sensor and service parts must be unaffected: sensors %+v", s.Sensors)
	}
	if s.Network.Proxy.Known || s.Network.VPNsErr == "" || s.Management.Enrollment.Known || s.Management.ProfilesErr == "" || s.Management.ExtensionsErr == "" {
		t.Errorf("each posture source must be marked on its own: %+v %+v", s.Network, s.Management)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("JSON contains null: %s", b)
	}
}

// ---- Network Extension configurations

func TestPostureReadsTheNetworkExtensionConfigurations(t *testing.T) {
	b := archivetest.New()
	provider := b.Obj("NEFilterProviderConfiguration", map[string]any{"DataProviderBundleIdentifier": "com.example.filter.data"})
	b.Config("11111111-2222-3333-4444-555555555555", map[string]any{
		"Name": "Example Filter", "ContentFilter": b.Obj("NEContentFilter", map[string]any{"Enabled": true, "Provider": provider}),
	})
	data := b.Bytes()
	var asked []string
	read := func(p string) ([]byte, error) { asked = append(asked, p); return data, nil }
	f := &runner.Fake{Responses: postureResponses(nil)}
	n, _, _ := Posture(context.Background(), f, PostureInput{ReadDir: readDirFrom(managedPrefs), ReadFile: read})
	if n.ConfigurationsErr != "" || len(n.Configurations) != 1 || n.Configurations[0].Name != "Example Filter" {
		t.Errorf("configurations %+v err %q", n.Configurations, n.ConfigurationsErr)
	}
	if !slices.Equal(asked, []string{neconfig.Path}) {
		t.Errorf("read %v, want only %s", asked, neconfig.Path)
	}
}

func TestPostureConfigurationSources(t *testing.T) {
	cases := map[string]struct {
		read    func(string) ([]byte, error)
		wantErr bool
	}{
		"nil reader is unknown": {nil, true},
		"missing file is empty": {func(p string) ([]byte, error) {
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
		}, false},
		"permission is unknown": {func(p string) ([]byte, error) {
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}, true},
		"garbage is unknown": {func(string) ([]byte, error) { return []byte("not a plist"), nil }, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := &runner.Fake{Responses: postureResponses(nil)}
			n, _, _ := Posture(context.Background(), f, PostureInput{ReadDir: readDirFrom(managedPrefs), ReadFile: c.read})
			if (n.ConfigurationsErr != "") != c.wantErr {
				t.Errorf("ConfigurationsErr = %q, want error %v", n.ConfigurationsErr, c.wantErr)
			}
			if n.Configurations == nil || len(n.Configurations) != 0 {
				t.Errorf("Configurations = %#v, want an empty list", n.Configurations)
			}
			if !n.Proxy.Known || len(n.Extensions) != 1 {
				t.Errorf("other sources must be unaffected: %+v", n)
			}
		})
	}
}

func TestEmptySlicesCoversConfigurations(t *testing.T) {
	s := model.Snapshot{Network: model.Network{Configurations: []model.NEConfig{{Name: "Example Filter"}}}}
	EmptySlices(&s)
	c := s.Network.Configurations[0]
	if c.Providers == nil || c.PerApp == nil || c.ExceptionApps == nil || c.ExcludedDomains == nil {
		t.Errorf("nil slices left: %#v", c)
	}
	var empty model.Snapshot
	EmptySlices(&empty)
	if empty.Network.Configurations == nil {
		t.Error("Configurations stays nil")
	}
}
