package port49d

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/broker/api"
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
	inUse, inUseRefused := bundle, bundleRefused
	var live *livecert.Cert
	live = livecert.New(cert, livecert.Options{CertFile: bc.TLSCertFile, KeyFile: bc.TLSKeyFile, What: "the broker's HTTPS certificate",
		Say: say, Accept: livecert.KeepsNames,
		Probe: func(_ context.Context, pair tls.Certificate) error {
			return httpsServes(bc.TLSCABundleFile, inUse, inUseRefused, live.Current(), pair, time.Now())
		},
		Note: func(old, next *x509.Certificate) string {
			if (bc.TLSCABundleFile != "" && !inUseRefused && len(inUse) > 0) || old.Issuer.String() == next.Issuer.String() {
				return ""
			}
			return fmt.Sprintf(". It is issued by %q, and the old one was by %q: a client that trusts only the old CA refuses it, and "+
				"tls_ca_bundle_file would give clients the new CA", next.Issuer.CommonName, old.Issuer.CommonName)
		}})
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
	pending, saidPending := startFault, startFault != ""
	lf.add("broker_https", func(ctx context.Context) bool {
		live.LookContext(ctx)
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

// httpsServes is why a new pair is not a certificate to serve to clients, or nil: it must be for servers, and when the broker sends
// a CA bundle, a client that holds one of the bundle's CAs must be able to verify it. The bundle in use and the one in the file
// both count, since a rotation puts the new CA in the bundle before or with the certificate.
func httpsServes(bundleFile string, inUse []byte, inUseRefused bool, current, pair tls.Certificate, now time.Time) error {
	if len(pair.Certificate) == 0 {
		return errors.New("no certificate")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.ContainsFunc(leaf.ExtKeyUsage, func(u x509.ExtKeyUsage) bool {
		return u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny
	}) {
		return errors.New("it is not for servers (its key usage lacks server authentication): a client refuses it")
	}
	if bundleFile == "" {
		return nil
	}
	// The bundle says something about a new certificate only when it covers the one in use: a bundle that was wrong at the start
	// (said then, and no bundle was sent) or one the old certificate has outlived says nothing, and the renewal is taken, with the
	// warning about the bundle kept.
	if old, err := x509.ParseCertificate(current.Certificate[0]); err == nil && now.After(old.NotAfter) {
		return nil
	}
	var inUseCerts []*x509.Certificate
	if !inUseRefused && len(inUse) > 0 {
		inUseCerts, _ = api.ParseCABundle(inUse)
	}
	fileCerts, _ := readCABundle(bundleFile)
	if verifiesServer(inUseCerts, current) != nil && verifiesServer(fileCerts, current) != nil {
		return nil
	}
	if verifiesServer(inUseCerts, pair) == nil || verifiesServer(fileCerts, pair) == nil {
		return nil
	}
	return errors.New("no CA in the CA bundle that clients hold, or in tls_ca_bundle_file, issued it: clients would refuse it. " +
		"Put its CA in tls_ca_bundle_file first")
}
