package port49d

import (
	"crypto/x509"
	"fmt"
	"time"
)

// The faults a start goes on with, each one line without the process's name. The start says them on stderr and
// check-config prints the same words as a warning (spec §12, "Warnings at a start").

// serverCertWarning is the broker's server certificate outside its validity, or "".
func serverCertWarning(leaf *x509.Certificate, file string, now time.Time) string {
	switch {
	case leaf == nil:
	case now.After(leaf.NotAfter):
		return fmt.Sprintf("broker: server certificate expired at %s (tls_cert_file %s); logins will fail until you "+
			"replace it and restart", leaf.NotAfter.UTC().Format(time.RFC3339), file)
	case now.Before(leaf.NotBefore):
		return fmt.Sprintf("broker: server certificate is not valid until %s (tls_cert_file %s); logins will fail "+
			"until then; check this host's clock", leaf.NotBefore.UTC().Format(time.RFC3339), file)
	}
	return ""
}

// tlsCertWarning is the TLS listener's server certificate expired, or "".
func tlsCertWarning(leaf *x509.Certificate, now time.Time) string {
	if leaf == nil || !now.After(leaf.NotAfter) {
		return ""
	}
	return fmt.Sprintf("tls_listener: the server certificate expired at %s: devices that check it refuse this listener "+
		"until cert_file is replaced", leaf.NotAfter.UTC().Format(time.RFC3339))
}
