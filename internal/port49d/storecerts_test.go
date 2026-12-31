package port49d

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/testpki"
)

// tlsMember is a listener that completes a TLS handshake with leaf and closes, as an etcd member does for the probe.
func tlsMember(t *testing.T, leaf tls.Certificate) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return "https://" + l.Addr().String()
}

// Each member's certificate and the CA above it are gauged from the handshake, the member by its place in the
// endpoints and never its address, and a member that does not answer has no series.
func TestRecordServerCertsGaugesMembersAndTheCA(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	caEnd := now.Add(100 * 24 * time.Hour)
	ca, err := testpki.NewCA("etcd CA", now.Add(-time.Hour), caEnd)
	if err != nil {
		t.Fatal(err)
	}
	leaf := func(days time.Duration) tls.Certificate {
		c, err := ca.Issue(testpki.Leaf{CommonName: "etcd", IPs: testpki.Loopback(), NoExtKeyUsage: true,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(days * 24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first, second := tlsMember(t, leaf(10)), tlsMember(t, leaf(20))
	dead := "https://127.0.0.1:1"
	m := metrics.New(prometheus.NewRegistry())
	tc := &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}
	recordServerCerts(context.Background(), []string{first, dead, second}, tc, time.Second, m, "daemon")

	got := func(member string) float64 {
		return testutil.ToFloat64(m.StoreMemberCertExpiry.WithLabelValues("daemon", member))
	}
	if v, want := got("1"), float64(now.Add(10*24*time.Hour).Unix()); v != want {
		t.Errorf("member 1 expires %v, want %v", v, want)
	}
	if v, want := got("3"), float64(now.Add(20*24*time.Hour).Unix()); v != want {
		t.Errorf("member 3 expires %v, want %v", v, want)
	}
	if n := testutil.CollectAndCount(m.StoreMemberCertExpiry); n != 2 {
		t.Errorf("%d member series, want 2: the member that did not answer has none", n)
	}
	if v, want := testutil.ToFloat64(m.StoreCACertExpiry.WithLabelValues("daemon")), float64(caEnd.Unix()); v != want {
		t.Errorf("the CA expires %v, want %v (the CA's, not a member's)", v, want)
	}
	if n := testutil.CollectAndCount(m.StoreCACertExpiry); n != 1 {
		t.Errorf("%d CA series, want 1", n)
	}
}

// No member answers: nothing is gauged, so no alert reads a value that was never seen.
func TestRecordServerCertsGaugesNothingWhenNoMemberAnswers(t *testing.T) {
	m := metrics.New(prometheus.NewRegistry())
	recordServerCerts(context.Background(), []string{"https://127.0.0.1:1"}, &tls.Config{MinVersion: tls.VersionTLS12}, 200*time.Millisecond, m, "broker")
	if n := testutil.CollectAndCount(m.StoreMemberCertExpiry) + testutil.CollectAndCount(m.StoreCACertExpiry); n != 0 {
		t.Errorf("%d series with no member answering, want 0", n)
	}
}

// A server start gauges what etcd's members and CA show, labelled as the component's own certificate is; an
// offline command does not, because its registry is thrown away. Against an embedded etcd with TLS.
func TestAnAttemptGaugesWhatEtcdShowsOnlyAtAServerStart(t *testing.T) {
	cfgPath, _ := etcdSplit(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ref := sessionRef(cfg)
	off := metrics.New(prometheus.NewRegistry())
	s, err := attempt(context.Background(), cfg, ref, off, io.Discard, false)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	time.Sleep(300 * time.Millisecond)
	if n := testutil.CollectAndCount(off.StoreMemberCertExpiry); n != 0 {
		t.Errorf("an offline attempt gauged %d member certificates", n)
	}

	on := metrics.New(prometheus.NewRegistry())
	s, err = attempt(context.Background(), cfg, ref, on, io.Discard, true)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	deadline := time.Now().Add(5 * time.Second)
	for testutil.CollectAndCount(on.StoreMemberCertExpiry) == 0 || testutil.CollectAndCount(on.StoreCACertExpiry) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("a server start gauged no member or CA certificate within 5s")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if v := testutil.ToFloat64(on.StoreMemberCertExpiry.WithLabelValues("port49d", "1")); v < float64(time.Now().Unix()) {
		t.Errorf("member 1 expires at %v, which is in the past", v)
	}
	if v := testutil.ToFloat64(on.StoreCACertExpiry.WithLabelValues("port49d")); v < float64(time.Now().Unix()) {
		t.Errorf("the CA expires at %v, which is in the past", v)
	}
}

// The broker gauges the expiry of its own HTTPS certificate file at its start, and a process with no broker has no
// such series (a value of 0 would read as expired).
func TestTheBrokerGaugesItsOwnHTTPSCertificate(t *testing.T) {
	cfg := brokerConfig(t, minimalPolicy)
	reg := prometheus.NewRegistry()
	m := metrics.New(reg)
	if _, _, err := buildBroker(cfg, "inventory_file", memory.New(time.Now), seedMinter(), decision.NewJSONLines(io.Discard), m); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg.Broker.TLSCertFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if v, want := testutil.ToFloat64(m.BrokerTLSCertExpiry.WithLabelValues()), float64(leaf.NotAfter.Unix()); v != want {
		t.Errorf("the broker's certificate expires %v, the gauge says %v", want, v)
	}
	none := metrics.New(prometheus.NewRegistry())
	if n := testutil.CollectAndCount(none.BrokerTLSCertExpiry); n != 0 {
		t.Errorf("a process that built no broker has %d series for the broker's certificate, want 0", n)
	}
}
