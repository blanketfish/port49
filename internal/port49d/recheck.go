package port49d

import (
	"time"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
)

// sealedCertRecords is raw with each certificate's leaf and issuer sealed under
// keys, a record that will not open said as any other is (unopenableSayer).
func sealedCertRecords(raw store.CertRecords, keys crypt.Keys, m *metrics.Metrics, proc string) store.CertRecords {
	return crypt.SealCertRecords(raw, keys, m.CryptOpenFailures,
		crypt.OnUnopenable(unopenableSayer(proc, keys, stderr, time.Now)))
}
