package port49d

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/advice"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/livecert"
	"github.com/blanketfish/port49/internal/store"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// liveStoreClient makes the etcd client certificate in tc live (decision 82): the next connection presents the renewed pair, and
// a connection that is open goes on. A new certificate is never taken when it has another common name, since the name is the etcd
// user and a change could give port49 more than its role allows, and never when it is etcd's administrator. A file that is half
// written, missing or wrong keeps the old pair, and is said once. The label is store_client, or directory_store_client for a
// directory store of its own.
func liveStoreClient(lf *liveFiles, tc *tls.Config, id config.EtcdIdentity, ref storeRef, name string, m *metrics.Metrics, out io.Writer, proc string,
	members func(context.Context)) {
	file := "store_client"
	if ref.dir {
		file = "directory_store_client"
	}
	live := livecert.New(tc.Certificates[0], livecert.Options{CertFile: id.CertFile, KeyFile: id.KeyFile,
		What: "the etcd client certificate", Accept: acceptStoreClient,
		// A client certificate that etcd does not take (another CA, a user it does not know) is found by a handshake, which
		// is what etcd answers with, so the new pair is tried against the members before it is used.
		Probe: func(ctx context.Context, pair tls.Certificate) error {
			probe := tc.Clone()
			probe.Certificates = []tls.Certificate{pair}
			probe.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
			err := probeTLS(ctx, ref.at+".etcd", ref.cfg.Etcd.Endpoints, probe, 4*ref.cfg.Etcd.CallTimeout)
			if errors.Is(err, store.ErrUnavailable) {
				return fmt.Errorf("%w: %v", livecert.ErrNoAnswer, err)
			}
			if err != nil && strings.Contains(err.Error(), "unknown authority") {
				// The members show certificates of a CA that this process doesn't trust: the files may all be right, and what is
				// missing is a restart, since ca_file is read only at the start.
				return errors.New("port49 doesn't trust the CA of etcd's own certificate. Put that CA in ca_file and restart port49 " +
					advice.StoreFirst + ". ca_file is read only at the start")
			}
			return err
		},
		Say: func(format string, args ...any) { fmt.Fprintf(out, proc+": "+ref.what()+": "+format+"\n", args...) }})
	// Certificates stays: the etcd store reads the user's name from it (userOf), and a new certificate has that name or is not taken.
	// crypto/tls asks GetClientCertificate first, so the pair in Certificates is never presented.
	tc.GetClientCertificate = live.GetClient
	last := time.Now() // the start looked at the members just now
	lf.add(file, func(ctx context.Context) bool {
		if members != nil && time.Since(last) >= serverCertsEvery {
			last = time.Now()
			members(ctx)
		}
		live.LookContext(ctx)
		m.StoreCertExpiry.WithLabelValues(ref.certLabel(name)).Set(float64(leafEnd(live.Current())))
		return live.Refused()
	})
}

// acceptStoreClient is whether a new etcd client certificate may replace the one in use.
func acceptStoreClient(old, next *x509.Certificate) error {
	if next.Subject.CommonName == etcdstore.RootUser {
		return fmt.Errorf("its common name is %q, etcd's administrator, which bypasses every role: give the component a "+
			"certificate of its own", etcdstore.RootUser)
	}
	return livecert.KeepsUser(old, next)
}
