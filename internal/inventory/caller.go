package inventory

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/bundle"
)

var errUntrusted = errors.New("no client certificate the trust anchor verified")

// MaxClientCAs is how many certificates client_ca_file may hold: the old CA and the new one while it is replaced.
const MaxClientCAs = 2

// ClientCAs is the CA or CAs of client_ca_file, which issue the certificates of port49d and the brokers.
type ClientCAs struct {
	clients []*x509.Certificate
}

// NewClientCAs is the CAs of client_ca_file.
func NewClientCAs(clients []*x509.Certificate) (*ClientCAs, error) {
	if len(clients) == 0 {
		return nil, errors.New("client_ca_file holds no CA certificate")
	}
	return &ClientCAs{clients: clients}, nil
}

// Clients is how many CAs client_ca_file holds.
func (cas *ClientCAs) Clients() int { return len(cas.clients) }

// Pool is every one of the CAs, for the handshake.
func (cas *ClientCAs) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range cas.clients {
		p.AddCert(c)
	}
	return p
}

// Caller is who sends a request, by the name of its certificate.
type Caller struct {
	Name string
}

// uriIdentity is the shape of a workload's name: a hierarchical URI, scheme
// and `://`, printable ASCII with no space. port49-inventory.yaml's entries
// and CallerOf's URI SANs share it (identityShape). An opaque URI such as
// `user:alice@example.com` does not have it, so a URI SAN can never be
// spelled as a person's name.
const uriIdentity = `[a-z][a-z0-9+.-]*://[!-~]+`

var uriIdentityShape = regexp.MustCompile(`^` + uriIdentity + `$`)

// CallerOf names a request's caller by its verified client certificate
// (design §17, "Internal interfaces"; spec §10): the leaf's one URI SAN,
// verbatim, as a workload is named (design §7), or, with no URI SAN, `cn:` and
// its common name, as etcd names a client. A URI SAN must be hierarchical
// (uriIdentity) and not of the `user` or `cn` scheme, so a workload's certificate
// cannot pass for a person or for a common name. A person never connects here:
// a certificate with an email and no URI SAN is refused, not named.
//
// Several URI SANs, none and no common name, a URI SAN of another shape, a certificate
// outside its validity now, or a leaf not issued for client authentication
// is refused: ambiguity fails closed. Only VerifiedChains is read. An error
// is fixed text and a count, never the certificate's text.
func (cas *ClientCAs) CallerOf(cs *tls.ConnectionState, now time.Time) (Caller, error) {
	if cas == nil || cs == nil || len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return Caller{}, errUntrusted
	}
	// One good chain is enough: with two certificates of one CA in the file, the old one may have expired.
	if !slices.ContainsFunc(cs.VerifiedChains, func(chain []*x509.Certificate) bool {
		return !slices.ContainsFunc(chain, func(c *x509.Certificate) bool { return now.Before(c.NotBefore) || now.After(c.NotAfter) })
	}) {
		return Caller{}, errors.New("a certificate in the chain is outside its validity")
	}
	name, err := callerName(cs.VerifiedChains[0][0])
	return Caller{Name: name}, err
}

func callerName(leaf *x509.Certificate) (string, error) {
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return "", errors.New("the certificate is not issued for client authentication")
	}
	switch {
	case len(leaf.URIs) > 1:
		return "", fmt.Errorf("the certificate names %d URI SANs; a caller is one", len(leaf.URIs))
	case len(leaf.URIs) == 1:
		id := leaf.URIs[0].String()
		if !bundle.NameOK(id) || !uriIdentityShape.MatchString(id) || strings.HasPrefix(id, "user:") ||
			strings.HasPrefix(id, "cn:") {
			return "", errors.New("the certificate's URI SAN is not a workload's name: scheme://..., printable " +
				"ASCII, not user: or cn:")
		}
		return id, nil
	case len(leaf.EmailAddresses) > 0:
		return "", errors.New("the certificate names a person by email. A person doesn't connect to port49-inventory: " +
			"they sync through the broker, with the right sync_inventory")
	case leaf.Subject.CommonName == "":
		return "", errors.New("the certificate names no URI SAN and no common name")
	case !bundle.NameOK(leaf.Subject.CommonName):
		return "", errors.New("the certificate's common name is not printable ASCII without a space")
	}
	return "cn:" + leaf.Subject.CommonName, nil
}
