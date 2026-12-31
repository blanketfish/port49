package broker

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/issuer"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/printsafe"
	"github.com/blanketfish/port49/internal/spiffe"
	"github.com/blanketfish/port49/internal/store"
)

// Workload is the broker's workload certificate verifier (plan 8; spec §13
// decision 40 ruling 1): its one trust anchor, and the SPIFFE trust domains
// a certificate it verifies may name. It is used through a pointer: Tasks 5
// and 7 add the state it keeps under a mutex.
type Workload struct {
	Anchor       *x509.Certificate
	TrustDomains []string

	// mu guards late (and, from Task 7, issuers).
	mu sync.Mutex
	// late is when each certificate's late renewal was last said, by
	// fingerprint: a map of its own, since sayOnce prunes its map by each
	// caller's window, which would drop these 24h keys in a large fleet
	// (pre-flight M-3).
	late map[string]time.Time
	// issuers are the leaf issuers seen on verified workload chains since the
	// start, at most maxIssuers: an intermediate under the anchor, which the
	// revoke note must know (pre-flight M-1). Per replica.
	issuers map[string]bool
}

// maxIssuers bounds Workload.issuers: a workload CA has a handful.
const maxIssuers = 64

// noteIssuer records a verified workload chain's leaf issuer.
func (w *Workload) noteIssuer(dn string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.issuers == nil {
		w.issuers = map[string]bool{}
	}
	if len(w.issuers) < maxIssuers {
		w.issuers[dn] = true
	}
}

// Issued reports whether a certificate whose issuer is dn is a workload's as
// far as this broker knows: the anchor issued it, or dn issued a verified
// workload chain here.
func (w *Workload) Issued(dn string) bool {
	if dn == w.Anchor.Subject.String() {
		return true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.issuers[dn]
}

// lateWindow is how often one certificate's late renewal is said.
const lateWindow = 24 * time.Hour

// lateOnce reports whether fp's late renewal was not said in the last
// lateWindow, and notes it said now. Past 4096 certificates it tries to prune
// the ones said a window ago or more; it does not cap the map, so a fleet
// whose certificates are all inside the window keeps them all.
func (w *Workload) lateOnce(fp string, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if at, ok := w.late[fp]; ok && now.Sub(at) < lateWindow {
		return false
	}
	if w.late == nil {
		w.late = map[string]time.Time{}
	}
	if len(w.late) >= 4096 {
		for k, at := range w.late {
			if now.Sub(at) >= lateWindow {
				delete(w.late, k)
			}
		}
	}
	w.late[fp] = now
	return true
}

// noteRenewal says a workload certificate presented late in its life, once
// per certificate per 24h, and counts it (decision 40 ruling 9). It never
// refuses: expiry does that.
func (b *Broker) noteRenewal(cc CertCaller, now time.Time) {
	if cc.Domain != DomainWorkloads || cc.Leaf == nil || b.Workload == nil || !api.LateRenewal(cc.Leaf, now) ||
		!b.Workload.lateOnce(cc.Cred.Fingerprint, now) {
		return
	}
	b.logf("identity: workload certificate %s (serial %s) expires %s with under a quarter of its validity left: "+
		"its renewal is late; check the workload's renewal against its CA", printsafe.Line(cc.Principal, 300),
		cc.Cred.Serial, cc.Leaf.NotAfter.UTC().Format(time.RFC3339))
	b.Metrics.WorkloadRenewalLate.Inc()
}

// The trust domains, as broker.identity's lists name them.
const (
	DomainHumans    = "humans"
	DomainWorkloads = "workloads"
)

// ErrWorkloadUnmapped is a certificate the workload anchor verified that names
// no workload: identity_unmapped (spec §5.7; decision 40 ruling 3), answered
// 401 at bind over HTTP, never as a TLS alert.
var ErrWorkloadUnmapped = errors.New("broker: the workload certificate names no principal")

// CertCaller is a connection's verified client certificate as the broker
// reads it (plan 8).
type CertCaller struct {
	// Domain is DomainHumans or DomainWorkloads: the list whose anchor the
	// chain ends at (decision 40 ruling 2).
	Domain string
	// Principal is a workload's SPIFFE ID; a person's user: and email SAN
	// without a directory; "" for a person under a directory, whom the
	// listener's Map names at bind.
	Principal string
	// Legacy is a person's email-SAN principal under a directory, for the
	// marks made before it (pre-flight I-16); "" otherwise, and always "" for
	// a workload.
	Legacy string
	Cred   store.Credential
	Leaf   *x509.Certificate
	// Issued is the sign-in a certificate this broker issued carries, as an
	// assertion (plan 9b; decision 43 ruling 10); nil for any other
	// certificate.
	Issued *oidc.Assertion
	// SignIn is the sign-in a certificate this broker issued carries, either
	// method (plan 9e; decision 47); nil for any other certificate. Issued is
	// set for the OIDC method alone.
	SignIn *issuer.SignIn
}

// CertCallerOf reads cs's verified certificate. A chain ending at the broker's
// own issuing CA is read first (issuedCaller). With no workload verifier it
// is exactly what the broker read before plan 8: Identity, or, under a
// directory, CertIdentity and the legacy principal. With one, the chain's
// anchor decides the domain first (workloadChain); a person's certificate is
// then read as before, and a workload's principal is its SPIFFE ID
// (WorkloadPrincipal). A refusal of a chain an anchor verified keeps the
// credential and the leaf, so the record can say whose certificate it was.
func (b *Broker) CertCallerOf(cs *tls.ConnectionState, now time.Time) (CertCaller, error) {
	// A chain ending at the broker's own issuing CA is a person's, read from
	// the sign-in it carries (decision 43 ruling 10); one ending there and at
	// another anchor is no one's.
	if cs != nil {
		switch issued, mixed := b.Issuer.Ends(cs.VerifiedChains); {
		case mixed:
			cred, leaf, _ := CertIdentity(cs, now)
			return CertCaller{Cred: cred, Leaf: leaf}, fmt.Errorf("%w: the certificate chains to this broker's "+
				"issuing CA and to another trust anchor, so neither may take it", ErrUntrusted)
		case issued:
			return b.issuedCaller(cs, now)
		}
	}
	workload, chainErr := b.workloadChain(cs)
	if workload || chainErr != nil {
		cred, leaf, err := CertIdentity(cs, now)
		cc := CertCaller{Domain: DomainWorkloads, Cred: cred, Leaf: leaf}
		if chainErr != nil {
			cc.Domain = ""
			return cc, chainErr
		}
		if err != nil {
			return cc, err
		}
		p, err := WorkloadPrincipal(leaf, b.Workload.TrustDomains)
		if err != nil {
			return cc, err
		}
		// Set before the pin: the SPIFFE ID is validated, so a pin refusal's
		// record names the workload refused (pre-flight M-4).
		cc.Principal = p
		// The workload mapping is weak, so its issuer is pinned at every
		// reading of the certificate, before any search (decision 41 ruling 2).
		if b.Directory != nil && b.Directory.Cfg.Workload != nil {
			if err := b.Directory.Cfg.Workload.Pinned(leaf); err != nil {
				return cc, fmt.Errorf("%w: %v", ErrWorkloadUnmapped, err)
			}
		}
		b.Workload.noteIssuer(leaf.Issuer.String())
		return cc, nil
	}
	if b.Directory != nil {
		cred, leaf, err := CertIdentity(cs, now)
		cc := CertCaller{Domain: DomainHumans, Cred: cred, Leaf: leaf}
		if leaf != nil {
			cc.Legacy = legacyPrincipal(leaf)
		}
		return cc, err
	}
	p, cred, err := Identity(cs, now)
	cc := CertCaller{Domain: DomainHumans, Principal: p, Cred: cred}
	if cs != nil && len(cs.VerifiedChains) > 0 && len(cs.VerifiedChains[0]) > 0 {
		cc.Leaf = cs.VerifiedChains[0][0]
	}
	return cc, err
}

// workloadChain reports whether cs's verified chains end at the workload
// anchor. crypto/tls verified them against one pool of both anchors (Server),
// so a chain ends at one or the other; chains ending at both are no one's,
// since exactly one verifier must accept (decision 40 ruling 2). On a broker
// with no human certificate verifier, a chain not ending at the workload anchor has
// none. With no workload verifier, or no verified chain (CertIdentity refuses
// that), it is false and nil.
func (b *Broker) workloadChain(cs *tls.ConnectionState) (bool, error) {
	if b.Workload == nil || cs == nil || len(cs.VerifiedChains) == 0 {
		return false, nil
	}
	var human, workload bool
	for _, ch := range cs.VerifiedChains {
		if len(ch) == 0 {
			continue
		}
		if bytes.Equal(ch[len(ch)-1].Raw, b.Workload.Anchor.Raw) {
			workload = true
		} else {
			human = true
		}
	}
	switch {
	case human && workload:
		// The start refuses an anchor that signs the other directly; one
		// further down the other's hierarchy is found only here (M-2).
		return false, fmt.Errorf("%w: the certificate chains to both the human and the workload trust anchor, so "+
			"neither verifier may take it; anchor each list at its own issuing CA, in unrelated hierarchies (the "+
			"start refuses only an anchor that signs the other directly)", ErrUntrusted)
	case human && b.NoX509:
		return false, fmt.Errorf("%w: this broker has no human certificate verifier, and the certificate does not chain to "+
			"the workload trust anchor", ErrUntrusted)
	}
	return workload, nil
}

// WorkloadPrincipal is a workload certificate's principal (spec §2; decision
// 40 rulings 3 and 4): its one URI SAN, verbatim, a SPIFFE ID with a path in
// one of trustDomains. A CA certificate, zero or several URI SANs, another
// URI, an ID with no path or an unlisted trust domain is ErrWorkloadUnmapped,
// saying which. Its email SANs are never read.
func WorkloadPrincipal(leaf *x509.Certificate, trustDomains []string) (string, error) {
	if leaf.BasicConstraintsValid && leaf.IsCA {
		return "", fmt.Errorf("%w: it is a CA certificate, which no workload presents (X.509-SVID §4.1)",
			ErrWorkloadUnmapped)
	}
	uris, err := rawURISANs(leaf)
	if err != nil {
		return "", fmt.Errorf("%w: its subjectAltName cannot be read: %v", ErrWorkloadUnmapped, err)
	}
	// The parser that enforced the name constraints must read what this one
	// reads; any disagreement is a refusal.
	if len(uris) != len(leaf.URIs) {
		return "", fmt.Errorf("%w: its URI SANs read %d ways in the raw extension and %d to crypto/x509",
			ErrWorkloadUnmapped, len(uris), len(leaf.URIs))
	}
	if len(uris) != 1 {
		return "", fmt.Errorf("%w: it carries %d URI SANs; exactly one SPIFFE ID names a workload",
			ErrWorkloadUnmapped, len(uris))
	}
	raw := uris[0]
	id, err := spiffe.ParseWorkload(raw)
	if err != nil {
		return "", fmt.Errorf("%w: its URI SAN is %v", ErrWorkloadUnmapped, err)
	}
	if !slices.Contains(trustDomains, id.TrustDomain) {
		return "", fmt.Errorf("%w: %s is outside broker.identity.workloads spiffe_trust_domains (%s)",
			ErrWorkloadUnmapped, raw, strings.Join(trustDomains, ", "))
	}
	return raw, nil
}

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// rawURISANs is leaf's URI SANs as the certificate carries them, byte for
// byte. crypto/x509's URIs have been through url.Parse, which lower-cases the
// scheme and drops an empty fragment, so a SAN the SPIFFE grammar refuses
// would read as one it accepts; a workload's principal is never read from
// them. A subjectAltName that does not parse is an error, never a fallback.
func rawURISANs(leaf *x509.Certificate) ([]string, error) {
	var ext []byte
	for _, e := range leaf.Extensions {
		if e.Id.Equal(oidSubjectAltName) {
			ext = e.Value
			break
		}
	}
	if ext == nil {
		return nil, nil
	}
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(ext, &seq); err != nil || len(rest) != 0 ||
		seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, errors.New("not a GeneralNames sequence")
	}
	var uris []string
	for rest := seq.Bytes; len(rest) > 0; {
		var gn asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &gn); err != nil {
			return nil, err
		}
		if gn.Class == asn1.ClassContextSpecific && gn.Tag == 6 { // uniformResourceIdentifier
			// An IA5String is primitive. crypto/x509 skips the constructed
			// form, so a name constraint never sees it: refuse it, never count it.
			if gn.IsCompound {
				return nil, errors.New("a URI name in the constructed form")
			}
			uris = append(uris, string(gn.Bytes))
		}
	}
	return uris, nil
}
