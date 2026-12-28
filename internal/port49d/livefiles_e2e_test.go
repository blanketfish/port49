package port49d

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/config"
)

// The whole path of decision 82 in one process: a broker serving HTTPS, a store on an embedded etcd with TLS, and a directory
// bind on a password file, all under one liveFiles. While a loop asks the broker for its config on a new connection each time,
// reads the store and queries the directory, the HTTPS certificate, the etcd certificate and the directory password are replaced,
// the password in both orders. No request fails and nothing restarts. (It is not port49d's own start: the pieces are the ones
// it starts, joined by the same liveFiles.)
func TestARenewalOfEveryFileFailsNoRequest(t *testing.T) {
	h := newHTTPSRig(t, true)
	l, first := newLoginRig(t)
	h.lf.add("directory_login", l.dl.look)

	cfgPath, proxy, srv := etcdSplitServer(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(withLiveFiles(context.Background(), h.lf))
	defer cancel()
	st, err := attempt(ctx, cfg, sessionRef(cfg), h.m, &out, true)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var failures atomic.Int64
	var first1 sync.Once
	var firstFail string
	fail := func(what string, err error) {
		failures.Add(1)
		first1.Do(func() { firstFail = what + ": " + err.Error() })
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	loop := func(name string, f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := f(); err != nil {
					fail(name, err)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	loop("https", func() error {
		c, err := tls.Dial("tcp", h.addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			return err
		}
		defer c.Close()
		if _, err := io.WriteString(c, "GET /v1/config HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
			return err
		}
		reply, err := io.ReadAll(c)
		if err != nil || !strings.Contains(string(reply), "200 OK") {
			return errors.Join(err, errors.New(http.StatusText(500)))
		}
		return nil
	})
	loop("store", func() error {
		pctx, c := context.WithTimeout(ctx, 3*time.Second)
		defer c()
		return st.Ping(pctx)
	})
	loop("directory", func() error { return l.query() })
	time.Sleep(200 * time.Millisecond)

	// 1. The HTTPS certificate.
	cert, _ := h.putCert(h.ca, 30, "a.example")
	h.look()
	if h.serial() != serialOf(t, cert) {
		t.Fatal("the HTTPS certificate was not taken")
	}
	// 2. The etcd certificate, and every connection of the store goes at once, so each next one presents it.
	srv.ClientFiles(t, "port49-daemon")
	h.look()
	proxy.Drop()
	time.Sleep(500 * time.Millisecond)
	// 3a. The directory password, directory first, then the file.
	next := l.secret()
	l.srv.set(next)
	l.write(next)
	h.look()
	h.look()
	if !strings.Contains(l.said.String(), "is in use") {
		t.Fatalf("the new password is not in use: %s", l.said.String())
	}
	// 3b. File first, then the directory: the file is refused once; no request fails meanwhile, and the old password goes on.
	third := l.secret()
	l.write(third)
	h.look()
	h.look()
	if !strings.Contains(l.said.String(), "refused the new password") {
		t.Fatalf("%s", l.said.String())
	}
	time.Sleep(200 * time.Millisecond)

	close(stop)
	wg.Wait()
	if n := failures.Load(); n != 0 {
		t.Fatalf("%d requests failed, the first %s\n%s", n, firstFail, h.lines())
	}
	for _, f := range []string{"broker_https", "store_client"} {
		if got := testutil.ToFloat64(h.m.ChangedFileNotInUse.WithLabelValues(f)); got != 0 {
			t.Errorf("%s: %v changed files not in use", f, got)
		}
	}
	// 3b ends: the directory takes the new password, the old is refused, the new one is tried in its place.
	l.srv.set(third)
	l.srv.drop()
	_ = l.query()
	_ = l.query()
	l.advance(2 * time.Minute)
	if err := l.query(); err != nil {
		t.Fatalf("after the directory changed: %v", err)
	}
	if h.look(); testutil.ToFloat64(h.m.ChangedFileNotInUse.WithLabelValues("directory_login")) != 0 {
		t.Fatalf("the password is not in use: %s", l.said.String())
	}
	l.clean(first, next, third)
}
