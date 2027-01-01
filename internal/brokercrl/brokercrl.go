// Package brokercrl checks the certificate a broker presents against the CRLs
// that certificate and its issuers name, before the client writes a request
// to it: a revoked broker never sees a bearer ID token or a signature (plan
// 9c, ruling 9). It is the client side of certstatus, which port49d's broker
// runs for client certificates.
package brokercrl

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/certstatus"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/printsafe"
)

// Mode is broker_crl.
type Mode string

const (
	ModeCheck   Mode = "check"   // revoked refuses; unavailable is said and goes on
	ModeRequire Mode = "require" // revoked and unavailable both refuse
	ModeOff     Mode = "off"
)

// ParseMode reads broker_crl: empty is the default, check. A value it refuses can be a command's
// argument (--broker-crl), so it is not said back.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "":
		return ModeCheck, nil
	case ModeCheck, ModeRequire, ModeOff:
		return Mode(s), nil
	}
	return "", errors.New("broker_crl must be check, require or off")
}

const (
	// fetchWait bounds the wait on a CRL server, once per Checker minute.
	fetchWait = 5 * time.Second
	// retryAfter is how long a failed fetch is remembered, so a CRL server
	// that is down costs one wait, not one per connection.
	retryAfter = time.Minute
	// refreshEvery is how old the last ask for a held list gets before a newer
	// list is asked for, as port49d and the broker do: a list can be good for a
	// week after a revocation it does not know. refreshWait bounds that ask,
	// which nobody needs to wait long for: the held list answers.
	refreshEvery = 10 * time.Minute
	refreshWait  = 2 * time.Second
	// slowLimit bounds a list that goes on loading after refreshWait, in a
	// process that lives on.
	slowLimit = 30 * time.Second
)

// RevokedError is a broker certificate a list names.
type RevokedError struct{ Subject, Serial, List string }

func (e *RevokedError) Error() string {
	return fmt.Sprintf("the broker's certificate %s (serial %s) is revoked by %s; nothing was sent to it; "+
		"tell the broker's operator", e.Subject, e.Serial, e.List)
}

// UncheckedError is a broker certificate whose revocation could not be
// checked under broker_crl: require.
type UncheckedError struct{ Detail string }

func (e *UncheckedError) Error() string {
	return "the broker certificate's revocation could not be checked (" + e.Detail + "); broker_crl: require " +
		"refuses it, so nothing was sent to the broker; get the CRL server back, or set broker_crl: check"
}

// NoDistributionPointError is a certificate of the broker's chain that names
// no fetchable (http or https) CRL distribution point, refused under
// broker_crl: require.
type NoDistributionPointError struct{ Subject string }

func (e *NoDistributionPointError) Error() string {
	return "broker certificate " + e.Subject + " names no http(s) CRL distribution point; broker_crl: require " +
		"refuses it, so nothing was sent to the broker — add an HTTP CDP to the CA, or set broker_crl: check"
}

// Checker checks the broker's verified chain against the CRLs its
// certificates name, keeping the last good list of each in dir. It is safe
// for concurrent use; connections wait on one another, so a CRL server that
// is down is waited on once.
type Checker struct {
	dir  string
	mode Mode
	now  func() time.Time
	warn func(string)

	mu     sync.Mutex
	sets   map[string]*set
	warned bool

	// note is where a process that lives on says that a list is slow or could
	// not be had; nil for a command that ends, where nothing goes on loading.
	noteMu   sync.Mutex
	note     func(string)
	slowSaid bool
	failSaid bool

	loads sync.WaitGroup // asks under way, for a test to wait for
}

// said calls note with msg, once for each flag, and says whether a note is set.
func (c *Checker) said(flag *bool, msg string) bool {
	c.noteMu.Lock()
	defer c.noteMu.Unlock()
	if c.note == nil {
		return false
	}
	if !*flag {
		*flag = true
		c.note(msg)
	}
	return true
}

func (c *Checker) lives() bool {
	c.noteMu.Lock()
	defer c.noteMu.Unlock()
	return c.note != nil
}

// LoadInBackground is for a process that lives on (the agent): a list that
// takes longer than the two seconds a sign-in waits for goes on loading, and
// note says, once, that the held list is still used.
func (c *Checker) LoadInBackground(note func(string)) {
	c.noteMu.Lock()
	c.note = note
	c.noteMu.Unlock()
}

// set is one distinct group of lists: a certstatus.Checker over them and when
// they last failed to load.
type set struct {
	chk       *certstatus.Checker
	persisted bool
	failedAt  time.Time
	failure   string            // the last failed load, said with any unknown
	keptErr   string            // why a kept list was not put in force at start
	asked     string            // the file whose time is the last ask; "" when nothing is kept
	urls      map[string]string // source name -> its url, as said

	fm      sync.Mutex // guards askedAt and stamp, which an ask in the background sets
	askedAt time.Time  // the last ask this process knows of, by the wall clock
	stamp   string     // what the kept lists were when this process last read them
}

func (s *set) lastAsked() time.Time { s.fm.Lock(); defer s.fm.Unlock(); return s.askedAt }
func (s *set) setAsked(t time.Time) { s.fm.Lock(); s.askedAt = t; s.fm.Unlock() }
func (s *set) seen() string         { s.fm.Lock(); defer s.fm.Unlock(); return s.stamp }
func (s *set) setSeen(stamp string) { s.fm.Lock(); s.stamp = stamp; s.fm.Unlock() }

// link is one certificate of the chain and the one that issued it.
type link struct{ cert, issuer *x509.Certificate }

// New builds a Checker. dir keeps each list ("" keeps none); warn says, once,
// that a list could not be had under check.
func New(dir string, mode Mode, now func() time.Time, warn func(string)) *Checker {
	if now == nil {
		now = time.Now
	}
	if warn == nil {
		warn = func(string) {}
	}
	return &Checker{dir: dir, mode: mode, now: now, warn: warn, sets: map[string]*set{}}
}

// VerifyConnection is a tls.Config.VerifyConnection: it runs after the
// chain verified and before any request is written.
func (c *Checker) VerifyConnection(cs tls.ConnectionState) error {
	if c.mode == ModeOff {
		return nil
	}
	if len(cs.VerifiedChains) == 0 {
		// Not reachable while every tls.Config sets RootCAs; if it ever
		// were, there is nothing to check, and require reads that as
		// unchecked.
		if c.mode == ModeRequire {
			return &UncheckedError{Detail: "the connection has no verified certificate chain"}
		}
		return nil
	}
	chain := cs.VerifiedChains[0]
	var links []link
	var srcs []certstatus.CRLSource
	urls := map[string]string{}
	// Link by link (pre-flight I10): a certificate that names no fetchable
	// distribution point is passed over under check, and the certificate it
	// issued is still checked. Check(ctx, chain) would read it as unknown
	// under any mode. Under require it is refused instead (the owner, 2026-10-12):
	// every link but the trust anchor, which the loop never reaches, must
	// name a list. A revoked link outranks it, so the first refusal below
	// is the stronger one.
	var noDP *NoDistributionPointError
	for i := 0; i+1 < len(chain); i++ {
		named := false
		for _, raw := range chain[i].CRLDistributionPoints {
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				continue
			}
			named = true
			sum := sha256.Sum256([]byte(raw))
			name := strings.ToLower(u.Host) + "-" + hex.EncodeToString(sum[:4])
			srcs = append(srcs, certstatus.CRLSource{Name: name, URL: raw, Issuer: chain[i+1], IssuerWord: "the issuing CA's"})
			urls[name] = say(u)
		}
		if named {
			links = append(links, link{chain[i], chain[i+1]})
		} else if noDP == nil {
			noDP = &NoDistributionPointError{Subject: printsafe.Line(chain[i].Subject.String(), 200)}
		}
	}
	if c.mode != ModeRequire {
		noDP = nil
	}
	if len(links) == 0 {
		if noDP != nil {
			return noDP
		}
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.setFor(srcs, urls)
	if !s.persisted {
		s.persisted = true
		// A kept list that does not load is replaced by the fetch below; if
		// that fails too, the operator is told why the kept one was no use.
		if errs := s.chk.LoadPersisted(); len(errs) > 0 {
			s.keptErr = errs[0].Error()
		}
		s.setSeen(s.chk.KeptStamp())
	}
	// Times are the wall clock's: the elapsed-time reading stops while a
	// computer sleeps, and a time from another process has none.
	now := c.now().Round(0)
	if s.lastAsked().After(now) {
		s.setAsked(time.Time{}) // the clock was set back: that ask is not believed
	}
	at, stamp := s.lastAsk(now), s.chk.KeptStamp()
	if stamp != s.seen() || at.After(s.lastAsked()) {
		// Another process kept a list, or asked: read what it kept. Its ask
		// is this one's only if that can be read here.
		ok := s.readKept()
		s.setSeen(stamp)
		if ok && at.After(s.lastAsked()) {
			s.setAsked(at)
		}
	}
	rev, unknown := s.check(links)
	if rev == nil && unknown == "" && now.Sub(s.lastAsked()) >= refreshEvery {
		// The held list answers, and it may not know a revocation made since. Ask
		// for a newer one, for a short time; whatever is in force then decides. A
		// failed or older list leaves the held one in force.
		s.refresh(c)
		rev, unknown = s.check(links)
	}
	if rev == nil && unknown != "" && (s.failedAt.IsZero() || c.now().Sub(s.failedAt) >= retryAfter) {
		ctx, cancel := context.WithTimeout(context.Background(), fetchWait)
		errs := s.chk.LoadEach(ctx)
		cancel()
		s.noteAsked(c.now().Round(0))
		rev, unknown = s.check(links)
		s.failedAt, s.failure = time.Time{}, ""
		if len(errs) > 0 {
			s.failure = errs[0].Error()
		}
		// A list that loaded but cannot answer (past its next update, or
		// scoped away) is remembered like a failed fetch: a stuck publisher
		// must not cost a download per connection.
		if len(errs) > 0 || rev == nil && unknown != "" {
			s.failedAt = c.now()
		}
	}
	if rev != nil {
		return rev
	}
	if noDP != nil {
		return noDP
	}
	if unknown == "" {
		return nil
	}
	if s.failure != "" {
		unknown = s.failure + "; " + unknown
	}
	if s.keptErr != "" {
		unknown += "; the list kept from before was not used: " + s.keptErr
	}
	if c.mode == ModeRequire {
		return &UncheckedError{Detail: unknown}
	}
	if !c.warned {
		c.warned = true
		c.warn("could not check the broker certificate's revocation (" + unknown + "); going on, because broker_crl " +
			"is check; set broker_crl: require to refuse a broker whose lists cannot be had")
	}
	return nil
}

// setFor is the kept group of lists for srcs, made on first use.
func (c *Checker) setFor(srcs []certstatus.CRLSource, urls map[string]string) *set {
	keys := make([]string, 0, len(srcs))
	for _, s := range srcs {
		h := sha256.Sum256(s.Issuer.Raw)
		keys = append(keys, s.Name+"/"+hex.EncodeToString(h[:4]))
	}
	sort.Strings(keys)
	key := strings.Join(keys, " ")
	if s, ok := c.sets[key]; ok {
		return s
	}
	chk := certstatus.New(certstatus.Config{CRLs: srcs, StateDir: c.dir}, c.now,
		metrics.New(prometheus.NewRegistry()), func(string, ...any) {})
	s := &set{chk: chk, urls: urls}
	if c.dir != "" {
		h := sha256.Sum256([]byte(key))
		s.asked = filepath.Join(c.dir, "asked-"+hex.EncodeToString(h[:8]))
	}
	c.sets[key] = s
	return s
}

// lastAsk is when any process of this user last asked for these lists: the
// time of an empty file kept beside them. Zero for never, and for a file that
// is not a plain file or is dated in the future: it is not believed, so it
// can neither stop an ask nor start one on every connection.
func (s *set) lastAsk(now time.Time) time.Time {
	if s.asked == "" {
		return time.Time{}
	}
	fi, err := os.Lstat(s.asked)
	if err != nil || !fi.Mode().IsRegular() || fi.ModTime().After(now) {
		return time.Time{}
	}
	return fi.ModTime()
}

// readKept puts the lists another process kept in force, and says whether they
// could be read: an older list than the one in force is no fault, and anything
// else (nothing readable, a list that does not verify) is.
func (s *set) readKept() bool {
	for _, err := range s.chk.LoadPersisted() {
		if !errors.Is(err, certstatus.ErrOlderList) {
			return false
		}
	}
	return true
}

// refresh asks for a newer list. The caller waits refreshWait at most. Where
// the process lives on, a list that is slower goes on loading and the held one
// is used meanwhile.
func (s *set) refresh(c *Checker) {
	ctx, cancel := context.WithCancel(context.Background())
	if c.lives() {
		ctx, cancel = context.WithTimeout(context.Background(), slowLimit)
	}
	done := make(chan struct{})
	c.loads.Add(1)
	go func() {
		defer c.loads.Done()
		defer close(done)
		errs := s.chk.LoadEach(ctx)
		cancel()
		s.finishAsk(c, errs)
	}()
	timer := time.NewTimer(refreshWait)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-timer.C:
	}
	if !c.lives() {
		cancel() // a command that ends has no use for a list that comes later
		<-done
		return
	}
	// The ask goes on. It is dated now, so that the person's other processes do
	// not each wait for it; the lists it keeps are read when they change.
	s.noteAsked(c.now().Round(0))
	c.said(&c.slowSaid, "the broker certificate's list is slow to answer (more than "+refreshWait.String()+"); the held list "+
		"is still used and the new one goes on loading")
}

// finishAsk ends an ask: it is dated, and a failure is said once where there is a log.
func (s *set) finishAsk(c *Checker, errs []error) {
	s.noteAsked(c.now().Round(0))
	if len(errs) > 0 {
		c.said(&c.failSaid, "could not ask for a newer list of the broker certificate ("+
			printsafe.Line(errs[0].Error(), 200)+"); the held list is still used")
	}
}

// noteAsked is the time of this process's last ask and, if what it kept can be
// read back, of the person's other processes' too. It never fails: a file that
// cannot be written leaves the ask to this process alone.
func (s *set) noteAsked(now time.Time) {
	s.setAsked(now)
	s.setSeen(s.chk.KeptStamp())
	if s.asked == "" || !s.chk.KeptCurrent() {
		return
	}
	if fi, err := os.Lstat(s.asked); err == nil && !fi.Mode().IsRegular() {
		return
	}
	f, err := os.OpenFile(s.asked, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_ = f.Close()
	_ = os.Chtimes(s.asked, now, now)
}

// check is the first revoked link, else the first unknown one's reason.
func (s *set) check(links []link) (*RevokedError, string) {
	var unknown string
	for _, l := range links {
		r := s.chk.Check(context.Background(), []*x509.Certificate{l.cert, l.issuer})
		switch r.Verdict {
		case certstatus.Revoked:
			list := "a CRL"
			if u, ok := s.urls[r.Name]; ok {
				list = "the CRL at " + u
			}
			return &RevokedError{Subject: printsafe.Line(l.cert.Subject.String(), 200),
				Serial: l.cert.SerialNumber.Text(16), List: list}, ""
		case certstatus.Unknown:
			if unknown == "" {
				unknown = r.Detail
			}
		}
	}
	return nil, unknown
}

// say is a distribution point as a message may carry it: no credentials, no
// query.
func say(u *url.URL) string {
	v := *u
	v.User, v.RawQuery, v.Fragment, v.RawFragment = nil, "", "", ""
	return printsafe.Line(v.String(), 200)
}
