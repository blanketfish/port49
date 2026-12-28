package port49d

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/directory"
)

// A look that never returns holds up no other look, a later round, nor the stop, and is not started a second time while it runs.
func TestALookThatNeverReturnsHoldsUpNoOtherLook(t *testing.T) {
	old := lookTimeout
	lookTimeout = 200 * time.Millisecond
	defer func() { lookTimeout = old }()
	m := metrics.New(prometheus.NewRegistry())
	lf := newLiveFiles(m)
	stuck := make(chan struct{})
	defer close(stuck)
	var starts, others atomic.Int32
	lf.add("directory_login", func(context.Context) bool { starts.Add(1); <-stuck; return true })
	lf.add("broker_https", func(context.Context) bool { others.Add(1); return false })
	begun := time.Now()
	lf.look(context.Background())
	lf.look(context.Background())
	if time.Since(begun) > 3*time.Second || others.Load() != 2 || starts.Load() != 1 {
		t.Fatalf("after %v: the other look ran %d times, the stuck one was started %d times", time.Since(begun), others.Load(), starts.Load())
	}
}

// silentListener accepts connections and never answers.
func silentListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				c.Close()
			}
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	return ln.Addr().String()
}

// A directory that accepts the connection and says nothing holds its own look for no longer than the health timeout.
func TestASilentDirectoryHoldsItsLookForTheHealthTimeoutOnly(t *testing.T) {
	r, _ := newLoginRig(t)
	addr := silentListener(t)
	d := *r.dlConfig()
	d.Servers = []directory.Server{{URI: "ldaps://" + addr, Priority: 1}}
	d.HealthTimeout = 500 * time.Millisecond
	cfg := config.Config{Broker: &config.BrokerConfig{Directory: &d}}
	pool := directory.NewPool(d, func(context.Context, directory.Server) (directory.Client, error) { return nil, os.ErrClosed },
		directory.RootDSE, time.Now, r.m, func(string, ...any) {})
	dl := newDirectoryLogin(cfg, pool, r.m, func(string, ...any) {})
	lf := newLiveFiles(r.m)
	lf.add("directory_login", dl.look)
	other := make(chan struct{})
	var once sync.Once
	lf.add("broker_https", func(context.Context) bool { once.Do(func() { close(other) }); return false })
	r.write(r.secret())
	lf.look(context.Background())
	begun := time.Now()
	lf.look(context.Background()) // the second read of the same bytes: offered, to a server that says nothing
	if time.Since(begun) > 5*time.Second {
		t.Fatalf("a silent directory held the look for %v", time.Since(begun))
	}
	select {
	case <-other:
	default:
		t.Fatal("the other look did not run")
	}
}

// The file holds the login in use again: what was offered is forgotten, and a password put back later is new again.
func TestAWithdrawnPasswordIsNeverSentAndAnEarlyOneIsOfferedAgain(t *testing.T) {
	r, first := newLoginRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	wrong := r.secret()
	r.write(wrong)
	r.look()
	r.look()
	if !r.pool.Offered() {
		t.Fatal("the refused password is not kept")
	}
	r.write(first)
	r.look()
	if r.pool.Offered() {
		t.Fatal("the pool still holds a password the file no longer has")
	}
	r.srv.set("something else entirely") // the directory refuses the old one for a while
	_ = r.reconnect()
	for range 60 {
		r.advance(time.Minute)
		r.look()
		_ = r.query()
	}
	if n := r.srv.binds(wrong); n != 1 {
		t.Fatalf("%d binds with the withdrawn password", n)
	}
	// The password that the directory takes after it was written early, put back, and written again.
	r.srv.set(first)
	r.write(first)
	_ = r.reconnect()
	next := r.secret()
	r.write(next)
	r.look() // first look: new
	r.look() // second: offered, refused (the directory still wants first)
	r.write(first)
	r.look()
	r.srv.set(next)
	r.write(next)
	in := false
	for range 6 {
		r.advance(time.Minute)
		if !r.look() {
			in = true
			break
		}
	}
	if !in {
		t.Fatal("a right password that was put back and written again is not offered, and nothing says so")
	}
}

// A keytab that is no keytab is said at once, with no second look.
func TestABadKeytabIsSaidAtOnce(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	kt, conf := filepath.Join(dir, "a.kt"), filepath.Join(dir, "krb5.conf")
	os.WriteFile(kt, []byte("first"), 0o600)
	os.WriteFile(conf, []byte("[libdefaults]\n default_realm = CORP.EXAMPLE.COM\n"), 0o600)
	d := directory.Config{Servers: []directory.Server{{URI: "ldaps://127.0.0.1:1"}}, HealthInterval: time.Minute, HealthTimeout: time.Second,
		Bind: directory.Bind{Mechanism: "gssapi", KeytabFile: kt, KRB5Conf: conf, Principal: "p@CORP.EXAMPLE.COM"}}
	m := metrics.New(prometheus.NewRegistry())
	pool := directory.NewPool(d, nil, directory.RootDSE, time.Now, m, func(string, ...any) {})
	var said bytes.Buffer
	l := newDirectoryLogin(config.Config{Broker: &config.BrokerConfig{Directory: &d}}, pool, m, func(f string, a ...any) { said.WriteString(sprintf(f, a...) + "\n") })
	os.WriteFile(kt, []byte("not a keytab"), 0o600)
	l.look(context.Background()) // new: perhaps still being written
	l.look(context.Background()) // settled and bad
	if said.Len() == 0 {
		t.Fatal("a bad keytab, settled, and nothing in the log")
	}
	n := bytes.Count(said.Bytes(), []byte("\n"))
	l.look(context.Background())
	l.look(context.Background())
	if bytes.Count(said.Bytes(), []byte("\n")) != n {
		t.Fatalf("said again: %s", said.String())
	}
	// The old keytab back, and then the same bad one again: it is said again.
	os.WriteFile(kt, []byte("first"), 0o600)
	l.look(context.Background())
	os.WriteFile(kt, []byte("not a keytab"), 0o600)
	l.look(context.Background())
	l.look(context.Background())
	if bytes.Count(said.Bytes(), []byte("\n")) != n+1 {
		t.Fatalf("the same bad keytab a second time is not said again: %s", said.String())
	}
}

// A refused offer is counted.
func TestARefusedNewPasswordIsCounted(t *testing.T) {
	r, _ := newLoginRig(t)
	wrong := r.secret()
	r.write(wrong)
	r.look()
	r.look()
	if got := testutil.ToFloat64(r.m.DirectoryQueries.WithLabelValues(r.srvLabel(), "refused")); got != 1 {
		t.Fatalf("refused offers counted: %v", got)
	}
}

// While a look hangs, a store that opens late can still register its look, and a round of the other looks still runs.
func TestRegisteringALookWorksWhileAnotherHangs(t *testing.T) {
	old := lookTimeout
	lookTimeout = 5 * time.Second
	defer func() { lookTimeout = old }()
	m := metrics.New(prometheus.NewRegistry())
	lf := newLiveFiles(m)
	stuck := make(chan struct{})
	defer close(stuck)
	in := make(chan struct{})
	lf.add("directory_login", func(context.Context) bool { close(in); <-stuck; return false })
	go lf.look(context.Background())
	<-in
	added := make(chan struct{})
	go func() { lf.add("directory_store_client", func(context.Context) bool { return false }); close(added) }()
	select {
	case <-added:
	case <-time.After(2 * time.Second):
		t.Fatal("registering waited for a look that hangs")
	}
}
