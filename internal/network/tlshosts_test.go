package network

import (
	"reflect"
	"strings"
	"testing"
)

func TestTLSHostList(t *testing.T) {
	eleven := make([]string, 11)
	for i := range eleven {
		eleven[i] = "h" + strings.Repeat("x", i) + ".example.com"
	}
	reject := map[string][]string{
		"scheme":         {"https://x"},
		"port":           {"x:8443"},
		"path":           {"x/y"},
		"empty host":     {""},
		"no hosts":       {},
		"eleven hosts":   eleven,
		"space":          {"chat example.com"},
		"bracketed v6":   {"[2001:db8::1]"},
		"v6 with port":   {"[2001:db8::1]:443"},
		"leading dash":   {"-x.example.com"},
		"empty label":    {"a..example.com"},
		"control char":   {"x\x1b.example.com"},
		"query":          {"x?y"},
		"user info":      {"user@x"},
		"underscore":     {"_x.example.com"},
		"one bad of two": {"chat.example.com", "x:1"},
	}
	for name, hosts := range reject {
		if got, err := TLSHostList(hosts); err == nil {
			t.Errorf("%s: %q accepted as %q", name, hosts, got)
		}
	}
	got, err := TLSHostList([]string{"Chat.Example.com", "192.0.2.10", "2001:db8::1", "chat.example.com", "x"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"chat.example.com", "192.0.2.10", "2001:db8::1", "x"}; !reflect.DeepEqual(got, want) {
		t.Errorf("TLSHostList = %q, want %q", got, want)
	}
	ten := eleven[:10]
	if _, err := TLSHostList(ten); err != nil {
		t.Errorf("ten hosts rejected: %v", err)
	}
}

func TestAppTLSHostsSkipsInvalidAndCaps(t *testing.T) {
	got := AppTLSHosts([]string{"a.example.com", "bad host", "b.example.com:443", "B.example.com", "a.example.com", "c.example.com", "d.example.com", "e.example.com", "f.example.com"}, 5)
	want := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("AppTLSHosts = %q, want %q", got, want)
	}
}
