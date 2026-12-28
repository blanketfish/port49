// Package livecert keeps a certificate and its key that are read from files again, so that a renewed pair is used by the next
// connection without a restart.
package livecert

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/blanketfish/port49/internal/keyfile"
)

// Options say where the pair is, and what to do with a new one.
type Options struct {
	CertFile, KeyFile string
	// What names the certificate in a log line that says a new pair is not used, such as "the broker's HTTPS certificate".
	What string
	Now  func() time.Time                 // time.Now when nil
	Say  func(format string, args ...any) // one line, without the newline; nothing when nil
	// Accept judges a new certificate that is valid and matches its key. nil accepts. Its error is the reason in the log
	// line. When the one in use has ended too, old has no names, so that a wrong set of names doesn't keep an ended
	// certificate in use; whatever else Accept compares (a common name) is still there.
	Accept func(old, new *x509.Certificate) error
	// Probe, when set, is run with a new pair that Accept took, before it is used: the pair is tried against the service that will
	// get it. An error wrapping ErrNoAnswer is no verdict: the pair is not used yet, and is tried again at the next look. Any
	// other error is the service's refusal, and is the reason in the log line.
	Probe func(ctx context.Context, pair tls.Certificate) error
	// Note, when set, is text added to the line that says the new certificate is in use, such as a change of issuer.
	Note func(old, new *x509.Certificate) string
}

// ErrNoAnswer is what a Probe returns when nothing answered it, which says nothing about the pair.
var ErrNoAnswer = errors.New("nothing answered")

// Cert is a certificate and key that Look reads again.
type Cert struct {
	o       Options
	cur     atomic.Pointer[tls.Certificate]
	refused atomic.Bool
	fault   string // the last look's, and
	said    bool   // whether it was said
	waiting string // the new certificate that no member answered, which was said once, whatever the text of each try
}

// New is the certificate in o's files, of which cert is the first read.
func New(cert tls.Certificate, o Options) *Cert {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Say == nil {
		o.Say = func(string, ...any) {}
	}
	if o.What == "" {
		o.What = "the certificate"
	}
	c := &Cert{o: o}
	c.cur.Store(&cert)
	return c
}

// Get is a tls.Config's GetCertificate.
func (c *Cert) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) { return c.cur.Load(), nil }

// GetClient is a tls.Config's GetClientCertificate.
func (c *Cert) GetClient(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return c.cur.Load(), nil
}

// Current is the pair in use.
func (c *Cert) Current() tls.Certificate { return *c.cur.Load() }

// Refused is whether the files hold something other than the pair in use, which is not used.
func (c *Cert) Refused() bool { return c.refused.Load() }

// Look reads the files again, and reports whether it took a new pair. Files that don't load leave the old certificate in use.
// They are said at the second look that finds them so, since a renewal writes one file after the other. A pair that loads
// and is refused is said at once, once. One caller at a time.
func (c *Cert) Look() (changed bool) { return c.LookContext(context.Background()) }

// LookContext is Look, with ctx bounding the probe of a new pair.
func (c *Cert) LookContext(ctx context.Context) (changed bool) {
	cert, err := keyfile.LoadX509KeyPair(c.o.CertFile, c.o.KeyFile)
	if err == nil && len(cert.Certificate) == 0 {
		err = errors.New("no certificate")
	}
	var leaf *x509.Certificate
	if err == nil {
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			err = fmt.Errorf("the certificate in %s can't be parsed", c.o.CertFile)
		}
	}
	if err != nil {
		c.refused.Store(true)
		if why := oneLine(err); why != c.fault {
			c.fault, c.said = why, false
			return false
		}
		if !c.said {
			c.said = true
			c.o.Say("the certificate in %s with the key in %s can't be read again: %s. The service goes on with the one it has, "+
				"which is valid until %s", c.o.CertFile, c.o.KeyFile, c.fault, c.NotAfter().UTC().Format(time.RFC3339))
		}
		return false
	}
	// The whole chain: a CA certificate below the service's own can be replaced alone.
	if slices.EqualFunc(cert.Certificate, c.cur.Load().Certificate, bytes.Equal) {
		if c.said {
			c.o.Say("the certificate in %s can be read again", c.o.CertFile)
		}
		c.fault, c.said, c.waiting = "", false, ""
		c.refused.Store(false)
		return false
	}
	if why := c.judge(leaf); why != nil {
		c.refused.Store(true)
		if text := oneLine(why); text != c.fault || !c.said {
			c.fault, c.said = text, true
			c.o.Say("%s in %s is not used: %s. The service goes on with the one it has, which is valid until %s", c.o.What,
				c.o.CertFile, text, c.NotAfter().UTC().Format(time.RFC3339))
		}
		return false
	}
	if c.o.Probe != nil {
		if err := c.o.Probe(ctx, cert); err != nil {
			c.refused.Store(true)
			text := oneLine(err)
			if !errors.Is(err, ErrNoAnswer) {
				c.waiting = ""
			}
			if errors.Is(err, ErrNoAnswer) {
				text = "no member answered the new certificate yet"
				if key := string(cert.Certificate[0]); key != c.waiting {
					c.fault, c.said, c.waiting = text, true, key
					c.o.Say("%s in %s is not used yet: %s. The service goes on with the one it has, which is valid until %s, "+
						"and tries again at the next look", c.o.What, c.o.CertFile, text, c.NotAfter().UTC().Format(time.RFC3339))
				}
				return false
			}
			if text != c.fault || !c.said {
				c.fault, c.said = text, true
				c.o.Say("%s in %s is not used: %s. The service goes on with the one it has, which is valid until %s", c.o.What,
					c.o.CertFile, text, c.NotAfter().UTC().Format(time.RFC3339))
			}
			return false
		}
	}
	c.fault, c.said, c.waiting = "", false, ""
	c.refused.Store(false)
	note := ""
	if c.o.Note != nil {
		if old, err := x509.ParseCertificate(c.cur.Load().Certificate[0]); err == nil {
			note = c.o.Note(old, leaf)
		}
	}
	c.cur.Store(&cert)
	c.o.Say("new connections get the new certificate in %s, valid until %s%s", c.o.CertFile, c.NotAfter().UTC().Format(time.RFC3339), note)
	return true
}

// judge is why new is not taken, or nil.
func (c *Cert) judge(next *x509.Certificate) error {
	now := c.o.Now()
	if now.After(next.NotAfter) {
		return fmt.Errorf("it has ended (on %s). Put a certificate that is valid in its place", next.NotAfter.UTC().Format(time.RFC3339))
	}
	if now.Before(next.NotBefore) {
		return fmt.Errorf("it isn't valid yet (from %s). Check the clock of this host, or wait", next.NotBefore.UTC().Format(time.RFC3339))
	}
	if c.o.Accept == nil {
		return nil
	}
	old, err := x509.ParseCertificate(c.cur.Load().Certificate[0])
	if err != nil {
		return nil // the one in use came from a load that worked, so this doesn't happen
	}
	if now.After(old.NotAfter) {
		bare := *old
		bare.DNSNames, bare.IPAddresses = nil, nil
		old = &bare
	}
	return c.o.Accept(old, next)
}

// NotAfter is when the first of the certificates that the listener sends expires.
func (c *Cert) NotAfter() time.Time {
	var first time.Time
	for _, der := range c.cur.Load().Certificate {
		if cert, err := x509.ParseCertificate(der); err == nil && (first.IsZero() || cert.NotAfter.Before(first)) {
			first = cert.NotAfter
		}
	}
	return first
}

// KeepsNames is nil when every DNS name and IP address of old is in next. A clients that asked for one of them would
// be refused otherwise.
func KeepsNames(old, next *x509.Certificate) error {
	var lost []string
	for _, name := range old.DNSNames {
		if !slices.ContainsFunc(next.DNSNames, func(n string) bool { return strings.EqualFold(n, name) }) {
			lost = append(lost, name)
		}
	}
	for _, ip := range old.IPAddresses {
		if !slices.ContainsFunc(next.IPAddresses, func(n net.IP) bool { return n.Equal(ip) }) {
			lost = append(lost, ip.String())
		}
	}
	if len(lost) > 0 {
		return fmt.Errorf("it lacks %s, which the one in use has, so a client that uses that name would be refused. "+
			"Put a certificate that names everything the old one did", strings.Join(lost, ", "))
	}
	return nil
}

// KeepsUser is nil when old and next have the same common name. The name of an etcd client certificate is the etcd user,
// so another name could give port49 more than it is allowed.
func KeepsUser(old, next *x509.Certificate) error {
	if old.Subject.CommonName != next.Subject.CommonName {
		return fmt.Errorf("its common name is %q and the one in use has %q. Another name is another user, so it is never taken "+
			"without a restart", next.Subject.CommonName, old.Subject.CommonName)
	}
	return nil
}

// oneLine is err's text on one line.
func oneLine(err error) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(err.Error(), "\n", "; ")), " ")
}
