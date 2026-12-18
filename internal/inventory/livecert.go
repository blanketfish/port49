package inventory

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync/atomic"
	"time"

	"github.com/blanketfish/port49/internal/keyfile"
)

// LiveCert is a listener's certificate, read again by Look, so that a renewed one is used without a restart.
type LiveCert struct {
	certFile, keyFile string
	log               io.Writer
	cur               atomic.Pointer[tls.Certificate]
	fault             string // the last look's, and
	said              bool   // whether it was said
}

// NewLiveCert is the certificate in certFile and keyFile, of which cert is the first read.
func NewLiveCert(cert tls.Certificate, certFile, keyFile string, log io.Writer) *LiveCert {
	l := &LiveCert{certFile: certFile, keyFile: keyFile, log: log}
	l.cur.Store(&cert)
	return l
}

// Get is a tls.Config's GetCertificate.
func (l *LiveCert) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) { return l.cur.Load(), nil }

// Look reads the files again. Files that don't load leave the old certificate in use. They are said at the second look that finds
// them so, since a renewal writes one file after the other. One caller at a time.
func (l *LiveCert) Look() {
	cert, err := keyfile.LoadX509KeyPair(l.certFile, l.keyFile)
	if err == nil && len(cert.Certificate) == 0 {
		err = errors.New("no certificate")
	}
	if err != nil {
		if l.fault == "" {
			l.fault, l.said = oneLine(err), false
			return
		}
		if !l.said {
			l.said = true
			fmt.Fprintf(l.log, "port49-inventory: the certificate in %s with the key in %s can't be read again: %s. The service goes on "+
				"with the one it has, which is valid until %s\n", l.certFile, l.keyFile, oneLine(err), l.NotAfter().UTC().Format(time.RFC3339))
		}
		return
	}
	was := l.said
	l.fault, l.said = "", false
	// The whole chain: a CA certificate below the service's own can be replaced alone.
	if slices.EqualFunc(cert.Certificate, l.cur.Load().Certificate, bytes.Equal) {
		if was {
			fmt.Fprintf(l.log, "port49-inventory: the certificate in %s can be read again\n", l.certFile)
		}
		return
	}
	l.cur.Store(&cert)
	fmt.Fprintf(l.log, "port49-inventory: new connections get the new certificate in %s, valid until %s\n", l.certFile,
		l.NotAfter().UTC().Format(time.RFC3339))
}

// NotAfter is when the first of the certificates that the listener sends expires.
func (l *LiveCert) NotAfter() time.Time {
	var first time.Time
	for _, der := range l.cur.Load().Certificate {
		if c, err := x509.ParseCertificate(der); err == nil && (first.IsZero() || c.NotAfter.Before(first)) {
			first = c.NotAfter
		}
	}
	return first
}
