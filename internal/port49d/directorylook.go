package port49d

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/keyfile"
	"github.com/blanketfish/port49/internal/livecert"
)

// directoryLogin is the broker's login to the directory as a file that is read again (decision 82): a changed password, keytab or
// client certificate is offered to the pool, which makes one bind with it. A file that is half written, missing or wrong is never
// offered, and the old login goes on. A file that can't prove itself (a password, a keytab) is offered once two looks in a row read
// the same bytes. One look at a time.
type directoryLogin struct {
	what string // "password", "keytab" or "certificate"
	file string // what the log names
	pool *directory.Pool
	say  func(string, ...any)
	now  func() time.Time

	// read is the material as bytes. A certificate's is its leaf, from a pair that loads: it proves itself.
	read func() ([]byte, error)
	// dialer is the Dialer for raw, or why it is no credential.
	dialer func(raw []byte) (directory.Dialer, func(), error)
	// accept judges a changed certificate against the one in use; nil for the others.
	accept func(old, next []byte) error
	// used is called with the material when it becomes the login in use.
	used func(raw []byte)

	settled  *livecert.Settled // nil for a certificate
	inUse    []byte
	fault    string // the last look's, and
	said     bool   // whether it was said
	fromRead bool   // the fault was the file not reading, not a credential refused
	// What was offered last: raw, the Dialer when no server answered (to try again), and whether the refusal was said.
	offeredRaw []byte
	retry      directory.Dialer
	retryFree  func() // frees what retry holds, when it is dropped for another
	refusal    bool
	retrySaid  bool // the "no server answered" line was said for this file
}

// look is one look. It returns whether the file was changed and its credential is not in use.
func (l *directoryLogin) look(ctx context.Context) (notInUse bool) {
	raw, err := l.read()
	if err == nil && len(raw) == 0 {
		err = errors.New("it is empty")
	}
	if err != nil {
		l.failed(oneLineErr(err), true)
		return true
	}
	if l.fromRead {
		if l.said {
			l.say("directory: the %s in %s can be read again", l.what, l.file)
		}
		l.fault, l.said, l.fromRead = "", false, false
	}
	if bytes.Equal(raw, l.inUse) {
		// The file holds the login in use again: what was offered is withdrawn, and a password that was put back later is new again.
		l.fault, l.said = "", false
		if l.offeredRaw != nil {
			l.pool.Withdraw()
			l.dropRetry()
			l.offeredRaw, l.refusal = nil, false
		}
		if l.settled != nil { // what the file held before is forgotten: the same bad file again is new again
			l.settled = livecert.NewSettled(l.inUse)
		}
		return false
	}
	if bytes.Equal(raw, l.offeredRaw) && l.retry == nil {
		// The directory refused it, and the pool is the one that tries it again, in the old one's place. When it takes it,
		// the pool has nothing left to offer.
		if l.pool.Offered() {
			return true
		}
		l.adopt(raw)
		return false
	}
	var dial directory.Dialer
	var free func()
	switch {
	case bytes.Equal(raw, l.offeredRaw): // no server answered it last time
		dial, free = l.retry, l.retryFree
	case l.settled != nil && !l.settled.Seen(raw):
		return true // new, and perhaps still being written
	default:
		if dial, free, err = l.dialer(raw); err == nil && l.accept != nil {
			err = l.accept(l.inUse, raw)
			if err != nil && free != nil {
				free()
			}
		}
		if err != nil {
			l.failed(oneLineErr(err), false)
			return true
		}
		l.fault, l.said = "", false
		l.dropRetry()
		l.offeredRaw, l.refusal = raw, false
	}
	l.retry, l.retryFree = nil, nil // from here the pool, or this look's own retry below, holds it
	switch err := l.pool.OfferWith(ctx, dial, free); {
	case err == nil:
		l.adopt(raw)
		return false
	case errors.Is(err, directory.ErrLoginRefused):
		if !l.refusal {
			l.refusal = true
			l.say("directory: %s refused the new %s in %s. port49 goes on with the old one, and tries the new one again if the old one "+
				"is refused", strings.TrimPrefix(err.Error(), directory.ErrLoginRefused.Error()+" by "), l.what, l.file)
		}
	case errors.Is(err, directory.ErrOfferSuperseded):
		l.retry, l.retryFree = dial, free
	default:
		if !l.retrySaid {
			l.retrySaid = true
			l.say("directory: no server answered the new %s in %s yet. port49 goes on with the old one, and tries again each minute",
				l.what, l.file)
		}
		l.retry, l.retryFree = dial, free
	}
	return true
}

// dropRetry frees the credentials that no server answered, when the file no longer holds them.
func (l *directoryLogin) dropRetry() {
	if l.retryFree != nil {
		l.retryFree()
	}
	l.retry, l.retryFree, l.retrySaid = nil, nil, false
}

// adopt records raw as the login in use.
func (l *directoryLogin) adopt(raw []byte) {
	l.say("directory: the new %s in %s is in use", l.what, l.file)
	l.inUse, l.offeredRaw, l.retry, l.retryFree, l.refusal, l.retrySaid = raw, nil, nil, nil, false, false
	if l.used != nil {
		l.used(raw)
	}
}

// failed is a look that found the file unusable: said once, at the second look that finds it so, since a renewal writes one file
// after the other.
func (l *directoryLogin) failed(why string, fromRead bool) {
	switch {
	case why != l.fault:
		l.fault, l.said, l.fromRead = why, false, fromRead
		if !fromRead { // the file read the same twice, or is a pair that loads: no second look will find it any different
			l.said = true
			l.say("directory: the %s in %s can't be used: %s. port49 goes on with the one it has", l.what, l.file, why)
		}
	case !l.said:
		l.said = true
		l.say("directory: the %s in %s can't be used: %s. port49 goes on with the one it has", l.what, l.file, why)
	}
}

// newDirectoryLogin is the login of cfg's directory as a file that is read again, or nil when there is no directory.
func newDirectoryLogin(cfg config.Config, pool *directory.Pool, m *metrics.Metrics, say func(string, ...any)) *directoryLogin {
	if cfg.Broker == nil || cfg.Broker.Directory == nil || pool == nil {
		return nil
	}
	d := cfg.Broker.Directory
	b := d.Bind
	l := &directoryLogin{pool: pool, say: say, now: time.Now}
	load := func(resolve func(string) ([]byte, error)) (directory.Dialer, func(), error) {
		cr, err := directory.LoadCredentials(b, resolve)
		if err != nil {
			return nil, nil, err
		}
		dial, err := directory.NewDialer(*d, cr)
		if err != nil {
			cr.Close()
			return nil, nil, err
		}
		return dial, cr.Close, nil
	}
	switch b.Mechanism {
	case "simple":
		l.what, l.file = "password", b.PasswordRef
		l.read = func() ([]byte, error) {
			return cfg.ResolveSecret("broker.directory.bind.password_secret_ref", b.PasswordRef)
		}
		l.dialer = func(raw []byte) (directory.Dialer, func(), error) {
			return load(func(string) ([]byte, error) { return raw, nil })
		}
	case "gssapi":
		l.what, l.file = "keytab", b.KeytabFile
		l.read = func() ([]byte, error) {
			kt, err := keyfile.ReadSecret(b.KeytabFile)
			if err != nil {
				return nil, err
			}
			conf, err := fence.Read(b.KRB5Conf, fence.TrustFileMax, "broker.directory.bind.krb5_conf")
			if err != nil {
				return nil, err
			}
			return append(append(kt, 0), conf...), nil // krb5.conf is read with the keytab: a keytab for another realm needs it
		}
		l.dialer = func([]byte) (directory.Dialer, func(), error) { return load(nil) }
	case "external":
		l.what, l.file = "certificate", b.TLSCertFile
		l.read = func() ([]byte, error) { return loadPair(b.TLSCertFile, b.TLSKeyFile) }
		l.dialer = func([]byte) (directory.Dialer, func(), error) { return load(nil) }
		l.accept = func(old, next []byte) error { return acceptDirectoryCert(old, next, l.now()) }
		l.used = func(raw []byte) {
			if c, err := x509.ParseCertificate(raw); err == nil {
				m.DirectoryClientCertExpiry.WithLabelValues().Set(float64(c.NotAfter.Unix()))
			}
		}
	default:
		return nil
	}
	if raw, err := l.read(); err == nil {
		l.inUse = raw
		if l.used != nil {
			l.used(raw)
		}
	}
	if b.Mechanism != "external" {
		l.settled = livecert.NewSettled(l.inUse)
	}
	return l
}

// acceptDirectoryCert is whether a changed client certificate for the directory may be offered: valid now, and for the same name,
// since the directory maps the name to an account and a change could widen what port49 may read.
func acceptDirectoryCert(old, next []byte, now time.Time) error {
	n, err := x509.ParseCertificate(next)
	if err != nil {
		return fmt.Errorf("it does not parse")
	}
	switch {
	case now.After(n.NotAfter):
		return fmt.Errorf("it has ended (on %s). Put a certificate that is valid in its place", n.NotAfter.UTC().Format(time.RFC3339))
	case now.Before(n.NotBefore):
		return fmt.Errorf("it isn't valid yet (from %s). Check the clock of this host, or wait", n.NotBefore.UTC().Format(time.RFC3339))
	}
	if o, err := x509.ParseCertificate(old); err == nil {
		return livecert.KeepsUser(o, n)
	}
	return nil
}

// loadPair is the leaf of the pair in certFile and keyFile, which loads only when the two match.
func loadPair(certFile, keyFile string) ([]byte, error) {
	pair, err := keyfile.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return pair.Certificate[0], nil
}

// liveDirectoryLogin registers the directory login with lf, as directory_login.
func liveDirectoryLogin(cfg config.Config, pool *directory.Pool, m *metrics.Metrics, lf *liveFiles, proc string) {
	if dl := newDirectoryLogin(cfg, pool, m, func(format string, args ...any) {
		fmt.Fprintf(stderr, proc+": "+format+"\n", args...)
	}); dl != nil {
		lf.add("directory_login", dl.look)
	}
}
