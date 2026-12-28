package port49d

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/livecert"
)

// liveBrokerHTTPS makes the broker's HTTPS certificate and tls_ca_bundle_file live (decision 82): a renewed pair is served to new
// connections, and the bundle that GET /v1/config sends is read again against the certificate in use. A pair or a bundle that is
// half written, missing or wrong never replaces one that works: port49 goes on with the old one and says so, once, at the second
// look that finds it so. trust_anchor_file is not read again here: it decides who gets in, so it changes at a restart.
// start is the bundle problem said at the start, "" for none.
func liveBrokerHTTPS(cfg config.Config, cert tls.Certificate, srv *http.Server, b *broker.Broker, m *metrics.Metrics, lf *liveFiles,
	bundle []byte, bundleRefused bool) {
	bc := cfg.Broker
	out := stderr
	say := func(format string, args ...any) {
		fmt.Fprintf(out, procOf(cfg)+": broker: "+format+"\n", args...)
	}
	live := livecert.New(cert, livecert.Options{CertFile: bc.TLSCertFile, KeyFile: bc.TLSKeyFile, What: "the broker's HTTPS certificate",
		Say: say, Accept: livecert.KeepsNames})
	srv.TLSConfig.Certificates, srv.TLSConfig.GetCertificate = nil, live.Get
	if lf == nil {
		return
	}
	// What the bundle's file says at the start, so a bundle that was refused then and still is, is no change.
	startFault := ""
	if bundleRefused {
		if _, err := judgeCABundle(bc.TLSCABundleFile, cert); err != nil {
			startFault = oneLineErr(err)
		}
	}
	inUse, inUseRefused := bundle, bundleRefused
	pending, saidPending := startFault, startFault != ""
	lf.add("broker_https", func(ctx context.Context) bool {
		live.Look()
		m.BrokerTLSCertExpiry.WithLabelValues().Set(float64(leafEnd(live.Current())))
		notInUse := live.Refused()
		if bc.TLSCABundleFile == "" {
			return notInUse
		}
		certs, err := judgeCABundle(bc.TLSCABundleFile, live.Current())
		if err != nil {
			fault := oneLineErr(err)
			switch {
			case inUseRefused && fault == startFault:
				// Refused at the start for this reason, and still: no change to say.
			case fault != pending:
				pending, saidPending = fault, false
				notInUse = true
			default:
				notInUse = true
				if !saidPending {
					saidPending = true
					say("tls_ca_bundle_file %s is not used: %s. port49 goes on with the CA bundle it has, so clients keep the CAs they hold",
						bc.TLSCABundleFile, fault)
				}
			}
			return notInUse
		}
		pending, saidPending = "", false
		if pem := encodeBundle(certs); inUseRefused || !bytes.Equal(pem, inUse) {
			b.SetCABundle(pem, false)
			inUse, inUseRefused = pem, false
			loadCABundle(bc.TLSCABundleFile, live.Current(), say) // the line that says which CAs are sent
		}
		return notInUse
	})
}
