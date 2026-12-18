package inventory

import (
	"bytes"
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

// ClientCAs is the CAs that issue callers' certificates. Which of the two a certificate is from decides what it may do (spec
// §13, decision 69): one of client_ca_file only reads, since that CA is usually etcd's, whose certificates every host has.
type ClientCAs struct {
	clients []*x509.Certificate
	syncer  *x509.Certificate // nil for no syncer_ca_file
}

// NewClientCAs is the CAs of client_ca_file and of syncer_ca_file, nil for none. It refuses a pair where a certificate of the
// first could pass for one of the second: the same key, or one CA signed by the other.
func NewClientCAs(clients []*x509.Certificate, syncer *x509.Certificate) (*ClientCAs, error) {
	if len(clients) == 0 {
		return nil, errors.New("client_ca_file holds no CA certificate")
	}
	const fix = ". Use another CA for one of them. Or leave syncer_ca_file and syncers out, and run `port49-inventory sync` on this " +
		"host to start a sync or allow a held change"
	for _, c := range clients {
		switch {
		case syncer == nil:
		case sameKey(c, syncer):
			return nil, errors.New("client_ca_file and syncer_ca_file are the same CA. If that is etcd's CA, a person's " +
				"certificate is good for etcd too" + fix)
		case signed(c, syncer), signed(syncer, c):
			return nil, errors.New("one of the CAs in client_ca_file and syncer_ca_file signed the other, so port49-inventory " +
				"can't tell whose certificate a caller has" + fix)
		}
	}
	return &ClientCAs{clients: clients, syncer: syncer}, nil
}

func sameKey(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo)
}

// signed is whether parent's key signed child, whatever parent may sign by its own fields.
func signed(parent, child *x509.Certificate) bool {
	return parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil
}

// Clients is how many CAs client_ca_file holds.
func (cas *ClientCAs) Clients() int { return len(cas.clients) }

// Pool is every one of the CAs, for the handshake.
func (cas *ClientCAs) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range cas.clients {
		p.AddCert(c)
	}
	if cas.syncer != nil {
		p.AddCert(cas.syncer)
	}
	return p
}

// fromSyncerCA is whether chains, every way the handshake verified one certificate, are syncer_ca_file's. Chains with a key
// of both files are refused: a CA between the two, which the caller sends, can join them where NewClientCAs saw nothing.
func (cas *ClientCAs) fromSyncerCA(chains [][]*x509.Certificate) (bool, error) {
	client, syncer := false, false
	for _, chain := range chains {
		for _, c := range chain[min(1, len(chain)):] {
			syncer = syncer || cas.syncer != nil && sameKey(c, cas.syncer)
			client = client || slices.ContainsFunc(cas.clients, func(a *x509.Certificate) bool { return sameKey(c, a) })
		}
	}
	switch {
	case client && syncer:
		return false, errors.New("the certificate comes from both client_ca_file and syncer_ca_file")
	case !client && !syncer:
		return false, errUntrusted
	}
	return syncer, nil
}

// Caller is who sends a request. MaySync is whether the certificate is from syncer_ca_file.
type Caller struct {
	Name    string
	MaySync bool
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
// verbatim — a workload (design §7, the workload x509 row of spec §2) — or,
// with no URI SAN, `user:` and its one email SAN, lower-cased, as the broker
// names a person, or, with neither, `cn:` and its common name, as etcd names
// a client. No two kinds share a name: a URI SAN must be hierarchical
// (uriIdentity) and not of the `user` or `cn` scheme, so a workload's certificate
// cannot take a person's rights, and `user:` comes only from an email SAN.
// `user:` needs a certificate of syncer_ca_file, and `cn:` one of client_ca_file.
//
// A leaf with one URI SAN and one email SAN is the workload, by the rule
// above; its email grants nothing. It is not refused: one name, fixed by
// the certificate alone, cannot match under the other, and a workload
// certificate that also carries a contact address is common.
//
// Several of either, none of the three, a URI SAN of another shape, a certificate
// outside its validity now, or a leaf not issued for client authentication
// is refused: ambiguity fails closed. Only VerifiedChains is read. An error
// is fixed text and a count, never the certificate's text.
func (cas *ClientCAs) CallerOf(cs *tls.ConnectionState, now time.Time) (Caller, error) {
	if cas == nil || cs == nil || len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return Caller{}, errUntrusted
	}
	syncer, err := cas.fromSyncerCA(cs.VerifiedChains)
	if err != nil {
		return Caller{}, err
	}
	// One good chain is enough: with two certificates of one CA in the file, the old one may have expired.
	if !slices.ContainsFunc(cs.VerifiedChains, func(chain []*x509.Certificate) bool {
		return !slices.ContainsFunc(chain, func(c *x509.Certificate) bool { return now.Before(c.NotBefore) || now.After(c.NotAfter) })
	}) {
		return Caller{}, errors.New("a certificate in the chain is outside its validity")
	}
	name, err := callerName(cs.VerifiedChains[0][0], syncer)
	return Caller{Name: name, MaySync: syncer}, err
}

func callerName(leaf *x509.Certificate, syncer bool) (string, error) {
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
	case len(leaf.EmailAddresses) == 1 && !syncer:
		return "", errors.New("the certificate names a person by email, and client_ca_file issued it. A person needs a certificate " +
			"of syncer_ca_file")
	case len(leaf.EmailAddresses) == 1:
		// Lower-cased because an email's case names no one different in
		// practice, and the broker names a person the same way; Load refuses
		// a `user:` entry with a capital, so API.gate's exact match
		// compares like with like.
		e := strings.ToLower(leaf.EmailAddresses[0])
		if !bundle.NameOK(e) || strings.Count(e, "@") != 1 {
			return "", errors.New("the certificate's email SAN is not one printable address")
		}
		return "user:" + e, nil
	case len(leaf.EmailAddresses) > 1:
		return "", fmt.Errorf("the certificate names %d email SANs and no URI SAN; a caller is one", len(leaf.EmailAddresses))
	case leaf.Subject.CommonName == "":
		return "", errors.New("the certificate names no URI SAN, no email SAN and no common name")
	case syncer:
		return "", errors.New("the certificate has only a common name, and syncer_ca_file issued it. It needs an email or a URI SAN")
	case !bundle.NameOK(leaf.Subject.CommonName):
		return "", errors.New("the certificate's common name is not printable ASCII without a space")
	}
	return "cn:" + leaf.Subject.CommonName, nil
}
