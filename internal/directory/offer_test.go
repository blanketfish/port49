package directory

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/testpki"
)

// account is a directory with one service account. It accepts one password at a time, which a test changes, and counts the
// binds each dialer makes by the name the test gave it, never by the password. The passwords are made by the test.
type account struct {
	mu    sync.Mutex
	right string
	down  bool
	dir   *fakeDir
	binds map[string]int
	conns []*fakeConn
}

func newAccount(t *testing.T) (a *account, pw func() string) {
	t.Helper()
	pw = func() string {
		s, err := testpki.RandomSecret(16)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return &account{right: pw(), dir: newFakeDir(), binds: map[string]int{}}, pw
}

// dialer binds with password pw, and is counted as name.
func (a *account) dialer(name, pw string) Dialer {
	return func(_ context.Context, _ Server) (Client, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.binds[name]++
		switch {
		case a.down:
			return nil, ldap.NewError(ldap.ErrorNetwork, errors.New("dial tcp: connection refused"))
		case pw != a.right:
			return nil, ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
		}
		c := &fakeConn{d: a.dir, closed: make(chan struct{})}
		a.conns = append(a.conns, c)
		return c, nil
	}
}

func (a *account) set(right string) { a.mu.Lock(); a.right = right; a.mu.Unlock() }
func (a *account) setDown(d bool)   { a.mu.Lock(); a.down = d; a.mu.Unlock() }

// dropConns closes every connection, as a directory restart does.
func (a *account) dropConns() {
	a.mu.Lock()
	cs := append([]*fakeConn(nil), a.conns...)
	a.mu.Unlock()
	for _, c := range cs {
		_ = c.Close()
	}
}

func (a *account) total() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, c := range a.binds {
		n += c
	}
	return n
}

func (a *account) by(name string) int { a.mu.Lock(); defer a.mu.Unlock(); return a.binds[name] }

type offerRig struct {
	a   *account
	p   *Pool
	m   *metrics.Metrics
	say *lines
	clk *fakeClock
	srv Server
}

func newOfferRig(t *testing.T, servers ...Server) (*offerRig, func() string, string) {
	t.Helper()
	a, pw := newAccount(t)
	if len(servers) == 0 {
		servers = []Server{west1}
	}
	r := &offerRig{a: a, m: metrics.New(prometheus.NewRegistry()), say: &lines{}, clk: newClock(), srv: servers[0]}
	old := a.right
	r.p = NewPool(poolCfg("us-west", servers...), a.dialer("old", old), noCheck, r.clk.Now, r.m, r.say.say)
	return r, pw, old
}

func (r *offerRig) up() float64 {
	return testutil.ToFloat64(r.m.DirectoryServerUp.WithLabelValues(r.srv.Label()))
}

func (r *offerRig) query() error {
	_, err := r.p.Do(context.Background(), searchFor("(x)"))
	return err
}

// reconnect is a query after every connection went: the first finds its connection closed, and the second binds a new one.
func (r *offerRig) reconnect() error { _ = r.query(); return r.query() }

func (r *offerRig) cleanOf(t *testing.T, secrets ...string) {
	t.Helper()
	r.say.mu.Lock()
	defer r.say.mu.Unlock()
	for _, l := range r.say.l {
		for _, s := range secrets {
			if strings.Contains(l, s) {
				t.Fatalf("a log line holds a password: %q", l)
			}
		}
	}
}

func TestAChangedPasswordIsUsedWithoutARestart(t *testing.T) {
	r, pw, _ := newOfferRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	next := pw()
	r.a.set(next) // the directory first: the bound connection still answers
	if err := r.query(); err != nil {
		t.Fatalf("the bound connection should answer: %v", err)
	}
	if err := r.p.Offer(context.Background(), r.a.dialer("new", next)); err != nil {
		t.Fatalf("the new password is accepted: %v", err)
	}
	// The connection goes, and the next one binds with the new password at once, with no hold-off.
	r.a.dropConns()
	before := r.a.by("old")
	if err := r.reconnect(); err != nil {
		t.Fatalf("after the change: %v", err)
	}
	if r.a.by("old") != before || r.a.by("new") != 2 {
		t.Fatalf("binds with the old password %d (was %d), with the new one %d", r.a.by("old"), before, r.a.by("new"))
	}
	if r.up() != 1 {
		t.Fatal("server_up is not 1")
	}
}

func TestFileFirstThenDirectory(t *testing.T) {
	r, pw, _ := newOfferRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	next := pw()
	// The file changes while the directory still holds the old password: one refused bind, and nothing else changes.
	err := r.p.Offer(context.Background(), r.a.dialer("new", next))
	if !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("the directory has the old password: %v", err)
	}
	if !r.p.Offered() {
		t.Fatal("a refused offer isn't kept")
	}
	if r.a.by("new") != 1 || r.up() != 1 || r.p.holding() {
		t.Fatalf("a refused offer: %d binds, up %v, holding %v", r.a.by("new"), r.up(), r.p.holding())
	}
	if err := r.query(); err != nil { // the old password and the bound connection go on
		t.Fatal(err)
	}
	// Now the directory changes. The old password is refused, and the new one is tried in its place, inside the hold-off.
	r.a.set(next)
	r.a.dropConns()
	if err := r.reconnect(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("the old password after the directory changed: %v", err)
	}
	if r.up() != 0 {
		t.Fatal("a refused login left server_up at 1")
	}
	oldBinds := r.a.by("old")
	r.clk.Add(2 * time.Minute)
	if err := r.query(); err != nil {
		t.Fatalf("the probe bind should take the new password: %v", err)
	}
	if r.a.by("old") != oldBinds || r.a.by("new") != 2 {
		t.Fatalf("the probe used the old password again: old %d (was %d), new %d", r.a.by("old"), oldBinds, r.a.by("new"))
	}
	if r.up() != 1 || r.p.holding() || r.p.Offered() {
		t.Fatalf("after the new password was accepted: up %v, holding %v, still offered %v", r.up(), r.p.holding(), r.p.Offered())
	}
	// It is the password from now on.
	r.a.dropConns()
	if err := r.reconnect(); err != nil || r.a.by("old") != oldBinds {
		t.Fatalf("%v, old binds %d (was %d)", err, r.a.by("old"), oldBinds)
	}
	r.cleanOf(t, next, r.a.right)
}

func TestDirectoryFirstThenFile(t *testing.T) {
	r, pw, _ := newOfferRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	next := pw()
	r.a.set(next)
	r.a.dropConns()
	// The old password is refused, and the hold-off is running.
	if err := r.reconnect(); !errors.Is(err, ErrUnavailable) || !r.p.holding() || r.up() != 0 {
		t.Fatalf("%v, holding %v, up %v", err, r.p.holding(), r.up())
	}
	// The file follows, in the middle of the hold-off: one bind is made for it all the same, and it ends every hold-off.
	if err := r.p.Offer(context.Background(), r.a.dialer("new", next)); err != nil {
		t.Fatal(err)
	}
	if r.p.holding() || r.up() != 1 {
		t.Fatalf("holding %v, up %v", r.p.holding(), r.up())
	}
	if err := r.reconnect(); err != nil {
		t.Fatal(err)
	}
	if r.a.by("old") != 2 || r.a.by("new") != 2 { // the first bind, and the refused one
		t.Fatalf("old %d, new %d", r.a.by("old"), r.a.by("new"))
	}
}

// A wrong new password in the file costs one failed bind, and nothing more however long it stays there.
func TestAWrongNewPasswordCostsOneBind(t *testing.T) {
	run := func(offer bool) int {
		r, pw, _ := newOfferRig(t)
		if err := r.query(); err != nil {
			t.Fatal(err)
		}
		if offer {
			if err := r.p.Offer(context.Background(), r.a.dialer("new", pw())); !errors.Is(err, ErrLoginRefused) {
				t.Fatal(err)
			}
		}
		for at := time.Duration(0); at < 30*time.Minute; at += 6 * time.Second {
			if err := r.query(); err != nil {
				t.Fatalf("at %v: %v", at, err)
			}
			if (at/(6*time.Second))%5 == 4 {
				r.p.Check(context.Background())
			}
			r.clk.Add(6 * time.Second)
		}
		if offer && r.a.by("new") != 1 {
			t.Fatalf("the wrong password was sent %d times", r.a.by("new"))
		}
		return r.a.total()
	}
	if with, without := run(true), run(false); with != without+1 {
		t.Fatalf("%d binds in 30 minutes with a wrong new password, %d without: want one more", with, without)
	}
}

// Every server refusing is at most N+4 failed binds in the first 30 minutes. A changed file adds one for itself, and the new
// password taken in the old one's place adds none.
func TestTheBindBudgetIsNPlus4AndOneForEachChange(t *testing.T) {
	servers := dcs(3)
	r, pw, _ := newOfferRig(t, servers...)
	r.a.set(pw()) // the directory changed, and the file didn't
	var wrong []string
	offers := 0
	for at := time.Duration(0); at < 30*time.Minute; at += 6 * time.Second {
		if err := r.query(); err != nil && !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
		if (at/(6*time.Second))%5 == 4 {
			r.p.Check(context.Background())
		}
		if at == 5*time.Minute || at == 12*time.Minute || at == 20*time.Minute {
			w := pw()
			wrong = append(wrong, w)
			if err := r.p.Offer(context.Background(), r.a.dialer("new", w)); !errors.Is(err, ErrLoginRefused) {
				t.Fatalf("at %v: %v", at, err)
			}
			offers++
		}
		r.clk.Add(6 * time.Second)
	}
	if got, most := r.a.total(), len(servers)+4+offers; got > most {
		t.Fatalf("%d failed binds in 30 minutes, want at most N+4 plus one for each of %d changes = %d", got, offers, most)
	}
	if r.a.by("new") < offers {
		t.Fatalf("%d binds with new passwords for %d changes", r.a.by("new"), offers)
	}
	r.cleanOf(t, append(wrong, r.a.right)...)
}

func TestAnUnreachableDirectoryIsNoVerdict(t *testing.T) {
	r, pw, _ := newOfferRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	next := pw()
	r.a.set(next)
	r.a.setDown(true)
	err := r.p.Offer(context.Background(), r.a.dialer("new", next))
	if err == nil || errors.Is(err, ErrLoginRefused) {
		t.Fatalf("a directory that doesn't answer: %v", err)
	}
	if r.up() != 1 || r.p.holding() || r.p.srv[0].faults != 0 {
		t.Fatalf("no answer was held against the server: up %v, holding %v, faults %d", r.up(), r.p.holding(), r.p.srv[0].faults)
	}
	// It is tried again at the next look, and then it is in use.
	r.a.setDown(false)
	if err := r.p.Offer(context.Background(), r.a.dialer("new", next)); err != nil {
		t.Fatal(err)
	}
	// With every breaker open there is no server to ask, and that is no verdict either.
	r2, _, _ := newOfferRig(t)
	r2.p.srv[0].open = true
	if err := r2.p.Offer(context.Background(), r2.a.dialer("new", r2.a.right)); err == nil || errors.Is(err, ErrLoginRefused) {
		t.Fatalf("every breaker open: %v", err)
	}
	if r2.a.by("new") != 0 {
		t.Fatal("a bind was made with every breaker open")
	}
}

func TestARefusedLoginSetsServerUpToZero(t *testing.T) {
	r, pw, _ := newOfferRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	r.a.set(pw())
	r.clk.Add(time.Minute)
	r.p.Check(context.Background()) // a health bind, refused; the connection that is bound still answers
	if r.up() != 0 {
		t.Fatal("server_up is still 1 after the directory refused the login")
	}
	if err := r.query(); err != nil {
		t.Fatalf("the bound connection should still answer: %v", err)
	}
	if r.p.srv[0].open {
		t.Fatal("a refused login opened the breaker")
	}
}

func TestAnAcceptedLoginSetsItBack(t *testing.T) {
	r, pw, old := newOfferRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	r.a.set(pw())
	r.clk.Add(time.Minute)
	r.p.Check(context.Background())
	if r.up() != 0 {
		t.Fatal("not refused")
	}
	// The directory takes the old password again (a mistake undone), and the next probe is accepted.
	r.a.set(old)
	r.clk.Add(20 * time.Minute)
	r.p.Check(context.Background())
	if r.up() != 1 {
		t.Fatal("an accepted bind left server_up at 0")
	}
}

func TestNoLineHoldsTheSecret(t *testing.T) {
	r, pw, old := newOfferRig(t)
	next, wrong := pw(), pw()
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	var errs []error
	errs = append(errs, r.p.Offer(context.Background(), r.a.dialer("new", wrong)))
	r.a.set(next)
	r.a.dropConns()
	errs = append(errs, r.reconnect())
	errs = append(errs, r.p.Offer(context.Background(), r.a.dialer("new", next)))
	r.a.setDown(true)
	errs = append(errs, r.p.Offer(context.Background(), r.a.dialer("new", next)))
	for _, err := range errs {
		for _, s := range []string{old, next, wrong} {
			if err != nil && strings.Contains(err.Error(), s) {
				t.Fatalf("an error holds a password: %v", err)
			}
		}
	}
	r.cleanOf(t, old, next, wrong)
}

// A new password that the directory never takes must not keep the old one from being tried: the old one is the one that works
// again when the directory is put back.
func TestAnOfferedPasswordDoesNotStarveTheOldOne(t *testing.T) {
	r, pw, old := newOfferRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	if err := r.p.Offer(context.Background(), r.a.dialer("new", pw())); !errors.Is(err, ErrLoginRefused) {
		t.Fatal(err)
	}
	r.a.set(pw()) // the directory takes neither
	r.a.dropConns()
	if err := r.reconnect(); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	r.a.set(old) // and is put back
	for range 6 {
		r.clk.Add(16 * time.Minute)
		if r.reconnect() == nil {
			return
		}
	}
	t.Fatal("the old password was never tried again")
}
