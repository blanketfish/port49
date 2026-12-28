package inventory

import (
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// CallerOf names a workload by a hierarchical URI SAN and any other caller by its common name. A person never connects: an email SAN
// and no URI SAN names no one, and one URI SAN with an email SAN names the workload. The error never carries the certificate's text.
func TestCallerOf(t *testing.T) {
	ca, err := testpki.NewCA("caller CA", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cas, err := NewClientCAs([]*x509.Certificate{ca.Cert})
	if err != nil {
		t.Fatal(err)
	}
	state := func(l testpki.Leaf) *tls.ConnectionState {
		t.Helper()
		if !l.Client && !l.NoExtKeyUsage && l.CommonName != "server" {
			l.Client = true
		}
		l.NotBefore, l.NotAfter = now.Add(-time.Minute), now.Add(time.Minute)
		c, err := ca.Issue(l)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c.Leaf, ca.Cert}}}
	}
	uris := func(ss ...string) []*url.URL {
		var out []*url.URL
		for _, s := range ss {
			out = append(out, uri(s))
		}
		return out
	}
	ofHosts := state
	for _, c := range []struct {
		name string
		cs   *tls.ConnectionState
		at   time.Time
		want string // "" is refused
	}{
		{"no connection state", nil, now, ""},
		{"no verified chain", &tls.ConnectionState{}, now, ""},
		{"an empty verified chain", &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}, now, ""},
		{"a URI SAN", state(testpki.Leaf{URIs: uris("spiffe://port49.test/port49d")}), now,
			"spiffe://port49.test/port49d"},
		{"an email SAN", state(testpki.Leaf{Emails: []string{"Alice@Example.com"}}), now, ""},
		{"no extended key usage is any purpose", state(testpki.Leaf{NoExtKeyUsage: true,
			URIs: uris("spiffe://port49.test/port49d")}), now, "spiffe://port49.test/port49d"},
		{"one URI SAN and one email SAN name the workload", state(testpki.Leaf{
			URIs: uris("spiffe://port49.test/port49d"), Emails: []string{"alice@example.com"}}), now,
			"spiffe://port49.test/port49d"},
		{"a URI SAN user:alice@example.com", state(testpki.Leaf{URIs: uris("user:alice@example.com")}), now, ""},
		{"a URI SAN user://alice@example.com", state(testpki.Leaf{URIs: uris("user://alice@example.com")}), now, ""},
		{"an opaque URI SAN", state(testpki.Leaf{URIs: uris("urn:alice:example")}), now, ""},
		{"a user: URI SAN beside an email SAN", state(testpki.Leaf{URIs: uris("user:alice@example.com"),
			Emails: []string{"alice@example.com"}}), now, ""},
		{"two URI SANs", state(testpki.Leaf{URIs: uris("spiffe://a.test/x", "spiffe://a.test/y")}), now, ""},
		{"two email SANs", state(testpki.Leaf{Emails: []string{"alice@example.com", "bob@example.com"}}), now, ""},
		{"a common name of any shape", state(testpki.Leaf{CommonName: "alice@example.com"}), now, "cn:alice@example.com"},
		{"a common name of client_ca_file", ofHosts(testpki.Leaf{CommonName: "port49d"}), now, "cn:port49d"},
		{"a common name beside a URI SAN", ofHosts(testpki.Leaf{CommonName: "port49d", URIs: uris("spiffe://port49.test/x")}), now,
			"spiffe://port49.test/x"},
		{"a person of client_ca_file", ofHosts(testpki.Leaf{CommonName: "port49d", Emails: []string{"alice@example.com"}}), now, ""},
		{"no name at all", ofHosts(testpki.Leaf{}), now, ""},
		{"a common name with a space", ofHosts(testpki.Leaf{CommonName: "port49d x"}), now, ""},
		{"a URI SAN cn://x", ofHosts(testpki.Leaf{URIs: uris("cn://x")}), now, ""},
		{"a server-only certificate", state(testpki.Leaf{CommonName: "server",
			URIs: uris("spiffe://port49.test/port49d")}), now, ""},
		{"outside its validity now", state(testpki.Leaf{URIs: uris("spiffe://port49.test/port49d")}),
			now.Add(time.Hour), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			caller, err := cas.CallerOf(c.cs, c.at)
			got := caller.Name
			if c.want == "" {
				if err == nil {
					t.Fatalf("named %q", got)
				}
				if strings.Contains(err.Error(), "alice") || strings.Contains(err.Error(), "example") {
					t.Fatalf("the error quotes the certificate: %v", err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %q, %v; want %q", got, err, c.want)
			}
		})
	}
}
