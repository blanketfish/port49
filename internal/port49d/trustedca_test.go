package port49d

import (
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

func caEnd(m *metrics.Metrics, kind string) float64 {
	return testutil.ToFloat64(m.TrustedCAExpiry.WithLabelValues(kind))
}

func TestTheEarliestEndOfADevicesCAFileIsReported(t *testing.T) {
	p := writeDevicePKI(t)
	now := time.Now().Truncate(time.Second)
	soon, err := testpki.NewCA("Soon CA", now.Add(-time.Hour), now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	later, err := testpki.NewCA("Later CA", now.Add(-time.Hour), now.Add(900*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// The later one first: the earliest end is not the first CA in the file.
	if err := os.WriteFile(p.caFile, append(later.PEM(), soon.PEM()...), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{TLSListener: ptr(p.listenerCfg())}
	m := metrics.New(prometheus.NewRegistry())
	// The server certificate is the old CA's, which this file doesn't hold: the listener still builds, since trust is the file's.
	if _, _, err := tlsListenerOf(cfg, m, func(string, ...any) {}, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := caEnd(m, "tls_devices"), float64(now.Add(48*time.Hour).Unix()); got != want {
		t.Fatalf("the gauge is %v, want the earliest end %v", got, want)
	}
}

func TestTheGaugeFollowsAReloadOfTheDevicesCA(t *testing.T) {
	p := writeDevicePKI(t)
	cfg := config.Config{TLSListener: ptr(p.listenerCfg())}
	m := metrics.New(prometheus.NewRegistry())
	l, _, err := tlsListenerOf(cfg, m, func(string, ...any) {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := caEnd(m, "tls_devices")
	now := time.Now().Truncate(time.Second)
	next, err := testpki.NewCA("Next CA", now.Add(-time.Hour), now.Add(500*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.caFile, append(p.ca.PEM(), next.PEM()...), 0o600); err != nil {
		t.Fatal(err)
	}
	l.reload("test")
	if got := caEnd(m, "tls_devices"); got != first {
		t.Fatalf("the earliest end is still the old CA's: %v, was %v", got, first)
	}
	// The old CA goes, and the next one is all there is.
	if err := os.WriteFile(p.caFile, next.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	l.reload("test")
	if got, want := caEnd(m, "tls_devices"), float64(now.Add(500*time.Hour).Unix()); got != want {
		t.Fatalf("the gauge is %v after the reload, want %v", got, want)
	}
}

func TestNoGaugeWithoutThatKindOfSignIn(t *testing.T) {
	cfg := brokerConfig(t, minimalPolicy)
	m := metrics.New(prometheus.NewRegistry())
	if _, _, err := buildBroker(cfg, "inventory_file", memory.New(time.Now), seedMinter(), decision.NewJSONLines(io.Discard), m); err != nil {
		t.Fatal(err)
	}
	if n := testutil.CollectAndCount(m.TrustedCAExpiry); n != 1 {
		t.Fatalf("%d series, want only people's", n)
	}
	if got := caEnd(m, "people"); got <= float64(time.Now().Unix()) {
		t.Fatalf("people's CA ends %v", got)
	}
}

func ptr[T any](v T) *T { return &v }
