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

// CallerOf names a workload only by a hierarchical URI SAN, and a person
// (`user:`) only by an email SAN: the two never share a name, so a URI SAN
// cannot take a person's rights. One URI SAN and one email SAN name the
// workload, never the person. The error never carries the certificate's text.
func TestCallerOf(t *testing.T) {
	ca, err := testpki.NewCA("caller CA", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	people, err := testpki.NewCA("people CA", now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	cas, err := NewClientCAs([]*x509.Certificate{ca.Cert}, people.Cert)
	if err != nil {
		t.Fatal(err)
	}
	issuer := people
	state := func(l testpki.Leaf) *tls.ConnectionState {
		t.Helper()
		if !l.Client && !l.NoExtKeyUsage && l.CommonName != "server" {
			l.Client = true
		}
		l.NotBefore, l.NotAfter = now.Add(-time.Minute), now.Add(time.Minute)
		c, err := issuer.Issue(l)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c.Leaf, issuer.Cert}}}
	}
	uris := func(ss ...string) []*url.URL {
		var out []*url.URL
		for _, s := range ss {
			out = append(out, uri(s))
		}
		return out
	}
	ofHosts := func(l testpki.Leaf) *tls.ConnectionState {
		issuer = ca
		defer func() { issuer = people }()
		return state(l)
	}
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
		{"an email SAN, lower-cased", state(testpki.Leaf{Emails: []string{"Alice@Example.com"}}), now,
			"user:alice@example.com"},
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
		{"no SAN", state(testpki.Leaf{CommonName: "alice@example.com"}), now, ""},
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

// A certificate of client_ca_file never passes for one of syncer_ca_file, whatever CA certificates the caller sends along.
func TestACallerOfBothCAsIsRefused(t *testing.T) {
	now := time.Now()
	from, to := now.Add(-time.Hour), now.Add(time.Hour)
	newCA := func(cn string) *testpki.CA {
		ca, err := testpki.NewCA(cn, from, to)
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
	issued := func(by *testpki.CA, cn string) *testpki.CA {
		ca, err := by.IssueCA(cn, from, to)
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
	root := newCA("root")
	middle := issued(root, "middle")
	etcd := issued(middle, "etcd") // two steps below root, so that the check at the start can't see it
	cas, err := NewClientCAs([]*x509.Certificate{etcd.Cert}, root.Cert)
	if err != nil {
		t.Fatal(err)
	}
	for _, email := range []string{"", "alice@example.com"} {
		l := testpki.Leaf{CommonName: "port49d", Client: true, NotBefore: from, NotAfter: to}
		if email != "" {
			l.Emails = []string{email}
		}
		leaf, err := etcd.Issue(l)
		if err != nil {
			t.Fatal(err)
		}
		for _, sent := range [][]*x509.Certificate{nil, {etcd.Cert}, {middle.Cert, etcd.Cert}} {
			mid := x509.NewCertPool()
			for _, c := range sent {
				mid.AddCert(c)
			}
			chains, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: cas.Pool(), Intermediates: mid, CurrentTime: now,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
			if err != nil {
				t.Fatal(err)
			}
			if len(sent) == 2 && len(chains) < 2 {
				t.Fatalf("%d chain(s): the test shows nothing", len(chains))
			}
			got, err := cas.CallerOf(&tls.ConnectionState{VerifiedChains: chains}, now)
			if got.MaySync || strings.HasPrefix(got.Name, "user:") || (len(sent) == 2 || email != "") != (err != nil) {
				t.Errorf("email %q, %d CAs sent: %+v, %v", email, len(sent), got, err)
			}
			// The old etcd CA expired, and only the chain through the new certificate of its key is left.
			if len(sent) == 2 {
				for _, chain := range chains {
					if got, err := cas.CallerOf(&tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{chain}}, now); got.MaySync {
						t.Errorf("a chain of %d alone: %+v, %v", len(chain), got, err)
					}
				}
			}
		}
	}

	other := newCA("other")
	below := issued(root, "below")
	again, err := below.CrossSign(other) // below's key in a certificate of another CA
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		clients []*x509.Certificate
		syncer  *x509.Certificate
		ok      bool
	}{
		"two CAs":                    {[]*x509.Certificate{root.Cert}, other.Cert, true},
		"none for syncers":           {[]*x509.Certificate{root.Cert}, nil, true},
		"the same":                   {[]*x509.Certificate{root.Cert}, root.Cert, false},
		"the same as the second":     {[]*x509.Certificate{other.Cert, root.Cert}, root.Cert, false},
		"the same key":               {[]*x509.Certificate{below.Cert}, again, false},
		"the syncers' signed it":     {[]*x509.Certificate{below.Cert}, root.Cert, false},
		"it signed the syncers'":     {[]*x509.Certificate{root.Cert}, below.Cert, false},
		"the second signed syncers'": {[]*x509.Certificate{other.Cert, root.Cert}, below.Cert, false},
	} {
		if _, err := NewClientCAs(c.clients, c.syncer); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
