package port49d

import (
	"context"
	"crypto/x509"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/certstatus"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/testpki"
)

type countingStatus struct{ asked atomic.Int32 }

func (*countingStatus) Check(context.Context, []*x509.Certificate) certstatus.Result {
	return certstatus.Result{Verdict: certstatus.Good, Source: "ocsp"}
}

func (c *countingStatus) Recheck(context.Context, *x509.Certificate, *x509.Certificate) certstatus.Result {
	c.asked.Add(1)
	return certstatus.Result{Verdict: certstatus.Good, Source: "ocsp", Name: "http://ocsp.test"}
}

func (*countingStatus) CoveredByCRL(*x509.Certificate, *x509.Certificate) (certstatus.Result, bool) {
	return certstatus.Result{}, false
}

func (*countingStatus) ResponderOf(*x509.Certificate) string { return "http://ocsp.test" }

// The runner's duties ask about the certificates in use, every
// certificate_status.refresh_interval; a replica that is not running them
// (its duty context is never started) asks nothing.
func TestTheRunnersDutyAsksAboutCertificatesInUse(t *testing.T) {
	ca, err := testpki.NewCA("ca", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.Issue(testpki.Leaf{CommonName: "alice", Client: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	mem := memory.New(time.Now)
	cs := &countingStatus{}
	brk := &broker.Broker{Store: mem, Now: time.Now, Metrics: metrics.New(prometheus.NewRegistry()), CertStatus: cs,
		CertRecs: crypt.SealCertRecords(mem, crypt.Keys{Current: crypt.NewKey("k", [32]byte{1})}, nil)}
	key := store.CertKey(leaf.Leaf.Issuer.String(), leaf.Leaf.SerialNumber.Text(16))
	if err := brk.CertRecs.PutCertRecord(context.Background(), store.CertRecord{Key: key, Leaf: leaf.Leaf.Raw, Issuer: ca.Cert.Raw, WrittenAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := mem.IndexContext(context.Background(), "user:alice", "", key, store.ContextRef{NAS: "leaf1", Username: "alice"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	r := &runner{brk: brk, cfg: config.Config{Broker: &config.BrokerConfig{CertificateStatus: &config.CertificateStatusConfig{RefreshInterval: 50 * time.Millisecond}}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.recheckDuty(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for cs.asked.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("asked %d times", cs.asked.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	// With no OCSP configured there are no records to read and the duty returns at once.
	(&runner{brk: &broker.Broker{}, cfg: config.Config{Broker: &config.BrokerConfig{}}}).recheckDuty(context.Background())
}
