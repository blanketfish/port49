package brokercrl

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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// refreshRig is a broker certificate whose list is good for a week, and a list
// server that answers as r.mode says: good, revoked, silent, error or old.
type refreshRig struct {
	cs    tls.ConnectionState
	srv   *httptest.Server
	hits  atomic.Int32
	mode  atomic.Value
	clock *fakeClock
	dir   string
}

func newRefreshRig(t *testing.T) *refreshRig {
	t.Helper()
	r := &refreshRig{clock: &fakeClock{t: time.Now()}, dir: privateDir(t)}
	r.mode.Store("good")
	start := time.Now()
	root, err := testpki.NewCA("root", start.Add(-time.Hour), start.Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var serial *big.Int
	stop := make(chan struct{})
	list := func(num int64, at time.Time, revoked bool) []byte {
		tmpl := &x509.RevocationList{Number: big.NewInt(num), ThisUpdate: at, NextUpdate: at.Add(7 * 24 * time.Hour)}
		if revoked {
			tmpl.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: serial, RevocationTime: at}}
		}
		der, err := x509.CreateRevocationList(rand.Reader, tmpl, root.Cert, root.Key)
		if err != nil {
			t.Error(err)
		}
		return der
	}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.hits.Add(1)
		switch r.mode.Load() {
		case "good":
			w.Write(list(5, start.Add(-time.Minute), false))
		case "old": // older than the good list, and naming the leaf
			w.Write(list(4, start.Add(-time.Hour), true))
		case "revoked":
			w.Write(list(6, start, true))
		case "silent":
			select {
			case <-stop:
			case <-req.Context().Done():
			}
		default:
			http.Error(w, "no", http.StatusInternalServerError)
		}
	}))
	t.Cleanup(func() { close(stop); r.srv.Close() })
	leaf, err := root.Issue(testpki.Leaf{CommonName: "broker", IPs: testpki.Loopback(), NotBefore: start.Add(-time.Hour),
		NotAfter: start.Add(29 * 24 * time.Hour), CRLDistributionPoints: []string{r.srv.URL + "/ca.crl"}})
	if err != nil {
		t.Fatal(err)
	}
	serial = leaf.Leaf.SerialNumber
	r.cs = tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf.Leaf, root.Cert}}}
	return r
}

func (r *refreshRig) proc(mode Mode) *Checker { return New(r.dir, mode, r.clock.Now, nil) }

// ask is one connection's check: the error, the fetches it made, how long it waited.
func (r *refreshRig) ask(c *Checker) (error, int32, time.Duration) {
	before, at := r.hits.Load(), time.Now()
	err := c.VerifyConnection(r.cs)
	return err, r.hits.Load() - before, time.Since(at)
}

func revoked(err error) bool {
	var rev *RevokedError
	return errors.As(err, &rev)
}

// When the held list answers and the last ask is ten minutes old, the client
// asks again, so a revocation the held list does not know is seen.
func TestAHeldListIsAskedAgainAfterTenMinutes(t *testing.T) {
	for _, mode := range []Mode{ModeCheck, ModeRequire} {
		r := newRefreshRig(t)
		agent := r.proc(mode)
		if err, _, _ := r.ask(agent); err != nil {
			t.Fatalf("%s: first sign-in: %v", mode, err)
		}
		r.mode.Store("revoked")
		if err, n, _ := r.ask(agent); err != nil || n != 0 {
			t.Fatalf("%s: a minute on, nothing is asked: %v, %d fetches", mode, err, n)
		}
		r.clock.Advance(11 * time.Minute)
		if err, n, _ := r.ask(agent); !revoked(err) || n != 1 {
			t.Fatalf("%s: the agent's next connection: %v, %d fetches", mode, err, n)
		}
		if err, _, _ := r.ask(r.proc(mode)); !revoked(err) {
			t.Fatalf("%s: a new process: %v", mode, err)
		}
	}
}

// One person's processes share the ask: a second process within ten minutes
// fetches nothing, and still judges with what the first kept.
func TestAPersonsProcessesShareTheAsk(t *testing.T) {
	r := newRefreshRig(t)
	if err, _, _ := r.ask(r.proc(ModeCheck)); err != nil {
		t.Fatal(err)
	}
	r.mode.Store("revoked")
	r.clock.Advance(11 * time.Minute)
	if err, n, _ := r.ask(r.proc(ModeCheck)); !revoked(err) || n != 1 {
		t.Fatalf("the process that is due: %v, %d fetches", err, n)
	}
	r.mode.Store("good") // not asked again: what the first process kept decides
	r.clock.Advance(time.Minute)
	if err, n, _ := r.ask(r.proc(ModeCheck)); !revoked(err) || n != 0 {
		t.Fatalf("the next process: %v, %d fetches", err, n)
	}
}

// A long-lived agent is never the one that is due while a job keeps asking:
// it still sees what the job kept.
func TestAnAgentSeesWhatAJobKept(t *testing.T) {
	r := newRefreshRig(t)
	agent := r.proc(ModeCheck)
	if err, _, _ := r.ask(agent); err != nil {
		t.Fatal(err)
	}
	r.mode.Store("revoked")
	r.clock.Advance(11 * time.Minute)
	if err, _, _ := r.ask(r.proc(ModeCheck)); !revoked(err) {
		t.Fatal("the job did not see the revocation")
	}
	r.clock.Advance(time.Minute)
	if err, n, _ := r.ask(agent); !revoked(err) || n != 0 {
		t.Fatalf("the agent: %v, %d fetches", err, n)
	}
}

// A list server that is silent, refuses or fails costs a valid held list
// nothing but the ask, which is bounded; the held list stays in use.
func TestAFailedAskLeavesTheHeldListInForce(t *testing.T) {
	for _, mode := range []Mode{ModeCheck, ModeRequire} {
		for _, down := range []string{"silent", "error", "gone"} {
			r := newRefreshRig(t)
			if err, _, _ := r.ask(r.proc(mode)); err != nil {
				t.Fatal(err)
			}
			r.clock.Advance(11 * time.Minute)
			if down == "gone" {
				r.srv.Close()
			} else {
				r.mode.Store(down)
			}
			err, _, waited := r.ask(r.proc(mode))
			if err != nil || waited > 2*time.Second+time.Second {
				t.Fatalf("%s, %s: %v after %v", mode, down, err, waited)
			}
			// The next process, a minute on: the ask is not made again.
			r.clock.Advance(time.Minute)
			if err, n, waited := r.ask(r.proc(mode)); err != nil || n != 0 || waited > time.Second {
				t.Fatalf("%s, %s: the next process: %v, %d fetches, %v", mode, down, err, n, waited)
			}
		}
	}
}

// An older list never replaces a newer one, even if it names the certificate.
func TestAnOlderListNeverReplacesANewerOne(t *testing.T) {
	r := newRefreshRig(t)
	if err, _, _ := r.ask(r.proc(ModeCheck)); err != nil {
		t.Fatal(err)
	}
	r.mode.Store("old")
	r.clock.Advance(11 * time.Minute)
	if err, n, _ := r.ask(r.proc(ModeCheck)); err != nil || n != 1 {
		t.Fatalf("an older list was served: %v, %d fetches", err, n)
	}
	if err, _, _ := r.ask(r.proc(ModeRequire)); err != nil {
		t.Fatalf("a later process: %v", err)
	}
}

// A time file that is a directory, a link, dated in the future, or cannot be
// written never stops a sign-in, and never stops the asking either.
func TestABadTimeFileNeitherStopsASignInNorTheAsking(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, file string, due time.Time){
		"future": func(t *testing.T, file string, due time.Time) {
			future := time.Now().Add(100 * 365 * 24 * time.Hour)
			if err := os.Chtimes(file, future, future); err != nil {
				t.Fatal(err)
			}
		},
		"a directory": func(t *testing.T, file string, due time.Time) {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(file, 0o700); err != nil {
				t.Fatal(err)
			}
			// dated as if it were an ask a moment ago
			if err := os.Chtimes(file, due, due); err != nil {
				t.Fatal(err)
			}
		},
		"a link": func(t *testing.T, file string, due time.Time) {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(t.TempDir(), "other")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			old := time.Unix(1e9, 0)
			if err := os.Chtimes(target, old, old); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { // what the link points at is not touched
				if fi, err := os.Stat(target); err != nil || !fi.ModTime().Equal(old) {
					t.Errorf("the file the link points at was changed: %v", err)
				}
			})
			if err := os.Symlink(target, file); err != nil {
				t.Fatal(err)
			}
		},
		"with other content": func(t *testing.T, file string, due time.Time) {
			if err := os.WriteFile(file, []byte("\x00\xffnot a time"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"read-only": func(t *testing.T, file string, due time.Time) {
			if err := os.Chmod(file, 0o400); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRefreshRig(t)
			agent := r.proc(ModeRequire)
			if err, _, _ := r.ask(agent); err != nil {
				t.Fatal(err)
			}
			files, _ := filepath.Glob(filepath.Join(r.dir, "asked-*"))
			if len(files) != 1 {
				t.Fatalf("time files: %v", files)
			}
			r.mode.Store("revoked")
			r.clock.Advance(11 * time.Minute)
			damage(t, files[0], r.clock.Now())
			for _, who := range []*Checker{agent, r.proc(ModeRequire)} {
				if err, _, waited := r.ask(who); !revoked(err) || waited > 2*time.Second+time.Second {
					t.Fatalf("a revocation is still seen when the ask is due: %v after %v", err, waited)
				}
			}
			// Asked again after the next ten minutes too.
			r.mode.Store("good")
			r.clock.Advance(11 * time.Minute)
			if err, n, _ := r.ask(r.proc(ModeRequire)); n < 1 && err == nil {
				t.Fatalf("the asking stopped: %v, %d fetches", err, n)
			}
		})
	}
}

// A time file that can't be created (no directory) leaves the ask in memory:
// still once in ten minutes for that process.
func TestWithNoDirectoryTheAskStillHappensOncePerTenMinutes(t *testing.T) {
	r := newRefreshRig(t)
	r.dir = ""
	agent := r.proc(ModeCheck)
	if err, n, _ := r.ask(agent); err != nil || n != 1 {
		t.Fatalf("%v, %d", err, n)
	}
	r.mode.Store("revoked")
	if _, n, _ := r.ask(agent); n != 0 {
		t.Fatalf("asked again at once: %d", n)
	}
	r.clock.Advance(11 * time.Minute)
	if err, n, _ := r.ask(agent); !revoked(err) || n != 1 {
		t.Fatalf("%v, %d", err, n)
	}
}

// No sign-in waits more than the ask's bound for a silent list server, one
// process or ten at once.
func TestASilentListServerSlowsNoSignInMoreThanTwoSeconds(t *testing.T) {
	r := newRefreshRig(t)
	if err, _, _ := r.ask(r.proc(ModeCheck)); err != nil {
		t.Fatal(err)
	}
	r.mode.Store("silent")
	r.clock.Advance(11 * time.Minute)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var worst time.Duration
	var failed []error
	start := make(chan struct{})
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := r.proc(ModeRequire)
			<-start
			err, _, waited := r.ask(c)
			mu.Lock()
			defer mu.Unlock()
			worst = max(worst, waited)
			if err != nil {
				failed = append(failed, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if len(failed) > 0 || worst > 2*time.Second+700*time.Millisecond {
		t.Fatalf("ten processes at once: worst wait %v, errors %v", worst, failed)
	}
}
