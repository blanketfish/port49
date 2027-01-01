package brokercrl

// The list asked for again: what one process, many processes, a slow list server, two
// addresses and a changed clock do to it. The CA, the list server and the
// broker certificate are made here, on 127.0.0.1, and the folder is private.

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

type listRig struct {
	t     *testing.T
	cs    tls.ConnectionState
	hits  atomic.Int32
	serve atomic.Value // func(http.ResponseWriter, *http.Request)
	clock *fakeClock
	dir   string
	start time.Time
	stop  chan struct{}
	list  func(num int64, at, next time.Time, revoked bool) []byte
	other func() []byte
	procs []*Checker
}

func newListRig(t *testing.T, paths ...string) *listRig {
	t.Helper()
	if len(paths) == 0 {
		paths = []string{"/ca.crl"}
	}
	r := &listRig{t: t, clock: &fakeClock{t: time.Now()}, dir: privateDir(t), start: time.Now(), stop: make(chan struct{})}
	root, err := testpki.NewCA("root", r.start.Add(-time.Hour), r.start.Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var serial *big.Int
	r.list = func(num int64, at, next time.Time, revoked bool) []byte {
		tmpl := &x509.RevocationList{Number: big.NewInt(num), ThisUpdate: at, NextUpdate: next}
		if revoked {
			tmpl.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: serial, RevocationTime: at}}
		}
		der, err := x509.CreateRevocationList(rand.Reader, tmpl, root.Cert, root.Key)
		if err != nil {
			t.Error(err)
		}
		return der
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.hits.Add(1)
		r.serve.Load().(func(http.ResponseWriter, *http.Request))(w, req)
	}))
	t.Cleanup(func() {
		close(r.stop)
		srv.Close()
		for _, c := range r.procs { // a load in the background still writes to dir, which goes next
			c.loads.Wait()
		}
	})
	var dps []string
	for _, p := range paths {
		dps = append(dps, srv.URL+p)
	}
	r.other = func() []byte { // a list of another CA of the same name
		ca, err := testpki.NewCA("root", r.start.Add(-time.Hour), r.start.Add(30*24*time.Hour))
		if err != nil {
			t.Error(err)
			return nil
		}
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(9), ThisUpdate: r.start,
			NextUpdate: r.week()}, ca.Cert, ca.Key)
		if err != nil {
			t.Error(err)
		}
		return der
	}
	leaf, err := root.Issue(testpki.Leaf{CommonName: "broker", IPs: testpki.Loopback(), NotBefore: r.start.Add(-time.Hour),
		NotAfter: r.start.Add(29 * 24 * time.Hour), CRLDistributionPoints: dps})
	if err != nil {
		t.Fatal(err)
	}
	serial = leaf.Leaf.SerialNumber
	r.cs = tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf.Leaf, root.Cert}}}
	r.good()
	return r
}

func (r *listRig) week() time.Time { return r.start.Add(7 * 24 * time.Hour) }

// good serves list 5, good for a week, which does not name the certificate.
func (r *listRig) good() {
	r.serve.Store(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(r.list(5, r.start.Add(-time.Minute), r.week(), false))
	})
}

// revokes serves list 6, which names the certificate.
func (r *listRig) revokes() {
	r.serve.Store(func(w http.ResponseWriter, _ *http.Request) { w.Write(r.list(6, r.start, r.week(), true)) })
}

func (r *listRig) proc(mode Mode) *Checker {
	c := New(r.dir, mode, r.clock.Now, nil)
	r.procs = append(r.procs, c)
	return c
}

func (r *listRig) ask(c *Checker) (err error, fetches int32, took time.Duration) {
	before, at := r.hits.Load(), time.Now()
	err = c.VerifyConnection(r.cs)
	return err, r.hits.Load() - before, time.Since(at)
}

func isRevoked(err error) bool {
	var rev *RevokedError
	return errors.As(err, &rev)
}

func keptLists(t *testing.T, r *listRig) []string {
	t.Helper()
	kept, _ := filepath.Glob(filepath.Join(r.dir, "crl-*.der"))
	return kept
}

// A process that connects while another's ask is under way asks for itself
// within its two seconds, and reads what the other keeps once it is kept: the
// list in the folder changing is what makes it read it again.
func TestAProcessReadsAListAnotherKeptWhileItWasAsking(t *testing.T) {
	r := newListRig(t)
	agent := r.proc(ModeRequire)
	if err, _, _ := r.ask(agent); err != nil {
		t.Fatal(err)
	}
	arrived, release := make(chan struct{}, 4), make(chan struct{})
	r.serve.Store(func(w http.ResponseWriter, req *http.Request) {
		arrived <- struct{}{}
		select {
		case <-release:
			w.Write(r.list(6, r.start, r.week(), true))
		case <-req.Context().Done():
		case <-r.stop:
		}
	})
	r.clock.Advance(11 * time.Minute)
	jobSaid := make(chan error, 1)
	job := r.proc(ModeRequire)
	job.LoadInBackground(func(string) {}) // the job's ask goes on after its two seconds
	go func() { jobSaid <- job.VerifyConnection(r.cs) }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the job never asked")
	}
	during, fetches, took := r.ask(agent)
	if during != nil || fetches != 1 || took > refreshWait+time.Second {
		t.Fatalf("the agent, while the job's ask was under way: %v, %d fetches, %v", during, fetches, took)
	}
	<-jobSaid
	close(release)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if kept := keptLists(t, r); len(kept) == 1 {
			if b, _ := os.ReadFile(kept[0]); len(b) > 0 {
				if l, err := x509.ParseRevocationList(b); err == nil && len(l.RevokedCertificateEntries) == 1 {
					break
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.revokes()
	r.clock.Advance(time.Minute)
	if err, _, _ := r.ask(agent); !isRevoked(err) {
		t.Fatalf("the agent did not read the list the job kept: %v", err)
	}
}

// A list that cannot be kept is not another process's answer: the person's
// other processes ask for themselves, so none goes on accepting what the asker
// was refused for.
func TestAnAskWhoseListCouldNotBeKeptDoesNotCountForOthers(t *testing.T) {
	r := newListRig(t)
	agent := r.proc(ModeRequire)
	if err, _, _ := r.ask(agent); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(r.dir, 0o700) })
	r.revokes()
	accepted, asked := 0, int32(0)
	for cycle := 0; cycle < 6; cycle++ {
		r.clock.Advance(10*time.Minute + time.Second)
		r.ask(r.proc(ModeRequire)) // a job, a new process each time
		r.clock.Advance(time.Minute)
		err, n, _ := r.ask(agent)
		asked += n
		if err == nil {
			accepted++
		}
	}
	if accepted != 0 || asked < 1 {
		t.Fatalf("the agent accepted the revoked certificate %d times and asked %d times in 6 cycles", accepted, asked)
	}
}

// The time of the last ask is the wall clock's, and one in the future is no ask:
// after the clock is set back the process asks again within ten minutes.
func TestAClockSetBackDoesNotStopTheAsking(t *testing.T) {
	r := newListRig(t)
	agent := r.proc(ModeRequire)
	if err, _, _ := r.ask(agent); err != nil {
		t.Fatal(err)
	}
	r.clock.Advance(2 * time.Hour)
	if err, n, _ := r.ask(r.proc(ModeRequire)); err != nil || n != 1 { // a job asks and keeps the same list
		t.Fatalf("the job: %v, %d fetches", err, n)
	}
	if err, n, _ := r.ask(agent); err != nil || n != 0 { // the agent takes the job's time
		t.Fatalf("the agent: %v, %d fetches", err, n)
	}
	r.clock.Advance(-90 * time.Minute)
	r.revokes()
	for i := 0; i < 3; i++ {
		r.clock.Advance(10*time.Minute + time.Second)
		if err, _, _ := r.ask(agent); isRevoked(err) {
			return
		}
	}
	t.Fatal("30 minutes after the clock was set back the agent had not asked")
}

// A certificate that names two addresses for its list: the second is asked
// while the first is silent, within the same two seconds.
func TestTheListsOfOneAskAreFetchedAtTheSameTime(t *testing.T) {
	r := newListRig(t, "/first.crl", "/mirror.crl")
	c := r.proc(ModeCheck)
	if err := c.VerifyConnection(r.cs); err != nil {
		t.Fatal(err)
	}
	var mirror atomic.Int32
	r.serve.Store(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/mirror.crl" {
			mirror.Add(1)
			w.Write(r.list(6, r.start, r.week(), true))
			return
		}
		select { // the first address has stopped answering
		case <-req.Context().Done():
		case <-r.stop:
		}
	})
	r.clock.Advance(11 * time.Minute)
	err, _, took := r.ask(c)
	if !isRevoked(err) || mirror.Load() != 1 || took > refreshWait+time.Second {
		t.Fatalf("the mirror was asked %d times, %v after %v", mirror.Load(), err, took)
	}
}

// A list that takes longer than two seconds goes on loading where the process
// lives on, a line says the held list is still used, and the next connection
// uses the new one. The person waits two seconds.
func TestASlowListGoesOnLoadingAndIsSaid(t *testing.T) {
	r := newListRig(t)
	var said []string
	var mu sync.Mutex
	c := r.proc(ModeRequire)
	c.LoadInBackground(func(m string) { mu.Lock(); said = append(said, m); mu.Unlock() })
	if err := c.VerifyConnection(r.cs); err != nil {
		t.Fatal(err)
	}
	r.serve.Store(func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-time.After(2500 * time.Millisecond):
			w.Write(r.list(6, r.start, r.week(), true))
		case <-req.Context().Done():
		case <-r.stop:
		}
	})
	r.clock.Advance(11 * time.Minute)
	err, n, took := r.ask(c)
	if err != nil || n != 1 || took > refreshWait+time.Second {
		t.Fatalf("the slow ask: %v, %d fetches, %v", err, n, took)
	}
	mu.Lock()
	if len(said) != 1 || !strings.Contains(said[0], "held list") || !strings.Contains(said[0], "still used") {
		t.Fatalf("the line said: %q", said)
	}
	mu.Unlock()
	time.Sleep(1500 * time.Millisecond) // the load finishes in the background
	r.clock.Advance(time.Minute)
	if err, n, _ := r.ask(c); !isRevoked(err) || n != 0 {
		t.Fatalf("the next connection: %v, %d fetches", err, n)
	}
}

// The person's other processes do not wait for a list that is slow: the ask is
// dated when its caller stops waiting.
func TestASlowAskIsDatedWhenItsCallerStopsWaiting(t *testing.T) {
	r := newListRig(t)
	c := r.proc(ModeRequire)
	c.LoadInBackground(func(string) {})
	if err := c.VerifyConnection(r.cs); err != nil {
		t.Fatal(err)
	}
	r.serve.Store(func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-time.After(2500 * time.Millisecond):
		case <-req.Context().Done():
		case <-r.stop:
		}
	})
	r.clock.Advance(11 * time.Minute)
	if err, _, _ := r.ask(c); err != nil {
		t.Fatal(err)
	}
	if err, n, _ := r.ask(r.proc(ModeRequire)); err != nil || n != 0 {
		t.Fatalf("another process: %v, %d fetches", err, n)
	}
}

// Where nothing says the process lives on, the ask is cut off at two seconds and
// nothing goes on loading.
func TestACommandThatEndsCutsASlowListOff(t *testing.T) {
	r := newListRig(t)
	c := r.proc(ModeRequire)
	if err := c.VerifyConnection(r.cs); err != nil {
		t.Fatal(err)
	}
	var cut atomic.Bool
	r.serve.Store(func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-time.After(2500 * time.Millisecond):
		case <-req.Context().Done():
			cut.Store(true)
		case <-r.stop:
		}
	})
	r.clock.Advance(11 * time.Minute)
	if err, _, took := r.ask(c); err != nil || took > refreshWait+time.Second {
		t.Fatalf("%v after %v", err, took)
	}
	time.Sleep(200 * time.Millisecond)
	if !cut.Load() {
		t.Fatal("the request was not cut off")
	}
}

// With no list in force yet, the lists of the first ask are fetched at the same time too.
func TestTheListsOfTheFirstAskAreFetchedAtTheSameTime(t *testing.T) {
	r := newListRig(t, "/first.crl", "/mirror.crl")
	r.serve.Store(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/mirror.crl" {
			w.Write(r.list(6, r.start, r.week(), true))
			return
		}
		select {
		case <-req.Context().Done():
		case <-r.stop:
		}
	})
	err, _, took := r.ask(r.proc(ModeRequire))
	if !isRevoked(err) || took > fetchWait+time.Second {
		t.Fatalf("%v after %v", err, took)
	}
}

// A failed ask is said once per process where there is a log for it, and the
// held list is said to answer.
func TestAFailedAskIsSaidOnce(t *testing.T) {
	r := newListRig(t)
	var said []string
	c := r.proc(ModeRequire)
	c.LoadInBackground(func(m string) { said = append(said, m) })
	if err := c.VerifyConnection(r.cs); err != nil {
		t.Fatal(err)
	}
	r.serve.Store(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusInternalServerError) })
	for i := 0; i < 3; i++ {
		r.clock.Advance(11 * time.Minute)
		if err, _, _ := r.ask(c); err != nil {
			t.Fatal(err)
		}
	}
	if len(said) != 1 || !strings.Contains(said[0], "held list") {
		t.Fatalf("said %q", said)
	}
}

// Ten processes that start together each ask and each refuse the revoked
// certificate; none goes on with a list another one was refused for.
func TestTenProcessesAtOnceAllRefuse(t *testing.T) {
	r := newListRig(t)
	if err, _, _ := r.ask(r.proc(ModeRequire)); err != nil {
		t.Fatal(err)
	}
	r.revokes()
	r.clock.Advance(11 * time.Minute)
	said := make(chan error, 10)
	start := make(chan struct{})
	for i := 0; i < 10; i++ {
		c := r.proc(ModeRequire)
		go func() { <-start; said <- c.VerifyConnection(r.cs) }()
	}
	close(start)
	refused := 0
	for i := 0; i < 10; i++ {
		if isRevoked(<-said) {
			refused++
		}
	}
	if refused != 10 {
		t.Fatalf("%d of 10 refused", refused)
	}
}

// Another process's ask counts only if what it kept can be read here: with a
// kept list that does not read, the process asks for itself.
func TestAnotherProcessesAskIsNotTakenWhenItsListCannotBeRead(t *testing.T) {
	r := newListRig(t)
	agent := r.proc(ModeRequire)
	if err, _, _ := r.ask(agent); err != nil {
		t.Fatal(err)
	}
	r.revokes()
	r.clock.Advance(11 * time.Minute)
	kept := keptLists(t, r)
	stamp, _ := filepath.Glob(filepath.Join(r.dir, "asked-*"))
	if len(kept) != 1 || len(stamp) != 1 {
		t.Fatalf("kept %v, time file %v", kept, stamp)
	}
	if err := os.WriteFile(kept[0], []byte("not a list"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(stamp[0], r.clock.Now(), r.clock.Now()); err != nil {
		t.Fatal(err)
	}
	err, n, _ := r.ask(agent)
	if !isRevoked(err) || n != 1 {
		t.Fatalf("%v, %d fetches", err, n)
	}
}
