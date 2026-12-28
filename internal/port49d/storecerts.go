package port49d

import (
	"context"
	"crypto/tls"
	"net/url"
	"strconv"
	"time"

	"github.com/blanketfish/port49/internal/daemon/metrics"
)

// serverCertsEvery is how often the members' certificates are looked at again.
const serverCertsEvery = time.Hour

// keepServerCerts is recordServerCerts now and then every interval, until ctx ends. A member that is down keeps its last date: the
// series are set, never deleted.
func keepServerCerts(ctx context.Context, endpoints []string, tc *tls.Config, timeout time.Duration, m *metrics.Metrics,
	component string, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		recordServerCerts(ctx, endpoints, tc, timeout, m, component)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// recordServerCerts dials each of an etcd store's endpoints once, as the component whose identity tc carries, and
// gauges what each shows: the member's certificate in port49_store_member_cert_expiry_timestamp_seconds (member is its
// place in the endpoints, counting from 1, because an address is not a label), and the earliest expiry among the CA
// certificates above it in the chain tc's RootCAs verified, in port49_store_ca_cert_expiry_timestamp_seconds.
// A member that does not answer is skipped and keeps what it had. Each dial is bounded by timeout. A certificate renewed
// later shows at the next run of keepServerCerts.
//
// It never reads etcd's root client certificate: port49 does not hold it.
func recordServerCerts(ctx context.Context, endpoints []string, tc *tls.Config, timeout time.Duration, m *metrics.Metrics,
	component string) {
	var ca time.Time
	for i, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil {
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := (&tls.Dialer{Config: tc}).DialContext(dctx, "tcp", u.Host)
		cancel()
		if err != nil {
			continue
		}
		tconn, ok := conn.(*tls.Conn)
		if !ok {
			conn.Close()
			continue
		}
		st := tconn.ConnectionState()
		conn.Close()
		if len(st.PeerCertificates) == 0 {
			continue
		}
		m.StoreMemberCertExpiry.WithLabelValues(component, strconv.Itoa(i+1)).Set(float64(st.PeerCertificates[0].NotAfter.Unix()))
		if len(st.VerifiedChains) > 0 && len(st.VerifiedChains[0]) > 1 {
			for _, c := range st.VerifiedChains[0][1:] {
				if ca.IsZero() || c.NotAfter.Before(ca) {
					ca = c.NotAfter
				}
			}
		}
	}
	if !ca.IsZero() {
		m.StoreCACertExpiry.WithLabelValues(component).Set(float64(ca.Unix()))
	}
}
