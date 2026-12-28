package port49d

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	etypeID "github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/testpki"
)

// sets liveFileEvery for the test.
func looksEvery(t *testing.T, d time.Duration) {
	t.Helper()
	old := liveFileEvery
	liveFileEvery = d
	t.Cleanup(func() { liveFileEvery = old })
}

func sighup(t *testing.T) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
}

const renewed = "new connections get the new certificate in "

// The broker, started as a process does, takes a renewed store certificate by itself at the minute's look, with no restart.
func TestARunningBrokerTakesARenewedStoreCertificateAtTheMinute(t *testing.T) {
	looksEvery(t, 300*time.Millisecond)
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	f := splitFleet(t)
	startBroker(t, f.broker, &out, 1)
	f.srv.ClientFiles(t, "port49-broker") // a renewal: the same files, a new pair
	waitCountWithin(t, &out, "port49-broker: ", 1, time.Second)
	waitCountWithin(t, &out, renewed, 1, 20*time.Second)
	if strings.Count(out.String(), "port49-broker: listening on ") != 1 {
		t.Fatalf("the broker started again: %s", out.String())
	}
}

// The same at SIGHUP, with no minute look in the way.
func TestARunningBrokerTakesARenewedStoreCertificateAtSIGHUP(t *testing.T) {
	looksEvery(t, time.Hour)
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	f := splitFleet(t)
	startBroker(t, f.broker, &out, 1)
	f.srv.ClientFiles(t, "port49-broker")
	time.Sleep(300 * time.Millisecond)
	if strings.Contains(out.String(), renewed) {
		t.Fatalf("taken without a look: %s", out.String())
	}
	sighup(t)
	waitCountWithin(t, &out, renewed, 1, 20*time.Second)
}

// port49d, started as a process does, takes its renewed store certificate at the minute's look.
func TestARunningPort49dTakesARenewedStoreCertificateAtTheMinute(t *testing.T) {
	looksEvery(t, 300*time.Millisecond)
	out := captureStderr(t)
	f := splitFleet(t)
	stop := runDaemon(t, f.daemon, out)
	defer stop()
	f.srv.ClientFiles(t, "port49-daemon")
	waitCountWithin(t, out, renewed, 1, 20*time.Second)
}

func TestARunningPort49dTakesARenewedStoreCertificateAtSIGHUP(t *testing.T) {
	looksEvery(t, time.Hour)
	out := captureStderr(t)
	f := splitFleet(t)
	stop := runDaemon(t, f.daemon, out)
	defer stop()
	f.srv.ClientFiles(t, "port49-daemon")
	time.Sleep(300 * time.Millisecond)
	if strings.Contains(out.String(), renewed) {
		t.Fatalf("taken without a look: %s", out.String())
	}
	sighup(t)
	waitCountWithin(t, out, renewed, 1, 20*time.Second)
}

// A keytab and a certificate for the directory are made into a login that is tried on the directory, like a password is: a
// changed file that is valid reaches the pool, and nothing says it can't be used.
func TestAChangedKeytabAndCertificateAreOfferedToTheDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	conf := filepath.Join(dir, "krb5.conf")
	os.WriteFile(conf, []byte("[libdefaults]\n default_realm = CORP.EXAMPLE.COM\n udp_preference_limit = 1\n[realms]\n CORP.EXAMPLE.COM = {\n  kdc = "+ln.Addr().String()+"\n }\n"), 0o600)
	ktFile := filepath.Join(dir, "a.keytab")
	writeKT := func(secret string) {
		kt := keytab.New()
		if err := kt.AddEntry("port49$", "CORP.EXAMPLE.COM", secret, time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96); err != nil {
			t.Fatal(err)
		}
		raw, _ := kt.Marshal()
		if err := os.WriteFile(ktFile, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	certFile, keyFile := filepath.Join(dir, "bind.pem"), filepath.Join(dir, "bind-key.pem")
	now := time.Now()
	ca, err := testpki.NewCA("bind CA", now.Add(-time.Hour), now.Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	writeCert := func(days int) {
		c, err := ca.Issue(testpki.Leaf{CommonName: "port49-broker", Client: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Duration(days) * 24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		cert, key, _ := testpki.PEMs(c)
		os.WriteFile(certFile, cert, 0o600)
		os.WriteFile(keyFile, key, 0o600)
	}
	for _, mech := range []string{"gssapi", "external"} {
		writeKT(mustSecret(t))
		writeCert(10)
		d := directory.Config{Servers: []directory.Server{{URI: "ldaps://" + ln.Addr().String()}}, CAFile: filepath.Join(dir, "none.pem"),
			QueryTimeout: time.Second, HealthTimeout: time.Second, HealthInterval: time.Minute, FailureThreshold: 3, ProbeInterval: time.Minute,
			StabilityWindow: time.Minute, Bind: directory.Bind{Mechanism: directory.BindMechanism(mech), KeytabFile: ktFile, KRB5Conf: conf, Principal: "port49$@CORP.EXAMPLE.COM",
				TLSCertFile: certFile, TLSKeyFile: keyFile}}
		m := metrics.New(prometheus.NewRegistry())
		pool := directory.NewPool(d, func(context.Context, directory.Server) (directory.Client, error) { return nil, os.ErrClosed },
			directory.RootDSE, time.Now, m, func(string, ...any) {})
		var said bytes.Buffer
		l := newDirectoryLogin(config.Config{Broker: &config.BrokerConfig{Directory: &d}}, pool, m, func(f string, a ...any) { said.WriteString(sprintf(f, a...) + "\n") })
		if l == nil {
			t.Fatal(mech, ": no login")
		}
		if mech == "gssapi" {
			writeKT(mustSecret(t))
		} else {
			writeCert(20)
		}
		l.look(context.Background())
		l.look(context.Background())
		if strings.Contains(said.String(), "can't be used") || !strings.Contains(said.String(), "no server answered") {
			t.Errorf("%s: %s", mech, said.String())
		}
	}
}

func mustSecret(t *testing.T) string {
	t.Helper()
	s, err := testpki.RandomSecret(16)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// runDaemon runs port49d on cfgPath until stop, once it listens for devices.
func runDaemon(t *testing.T, cfgPath string, out *syncBuffer) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("run did not return")
		}
	}
	waitCountWithin(t, out, "port49d: listening on ", 1, 30*time.Second)
	return stop
}
