//go:build linux

package port49d

import (
	"os"
	"testing"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/fence"
)

// In check mode the key file is stat'ed, never read; the certificate and the CA are read as at a start.
func TestReadTLSFilesInCheckModeReadsNoKey(t *testing.T) {
	p := writeDevicePKI(t)
	tc := config.TLSListenerConfig{CertFile: p.certFile, KeyFile: p.keyFile, ClientCAFile: p.caFile}
	defer func(f func(string)) { fence.BeforeSecretRead = f }(fence.BeforeSecretRead)
	fence.BeforeSecretRead = func(path string) { t.Errorf("read %s", path) }
	f, _, err := readTLSFiles(tc, true)
	if err != nil || f.key != nil || f.cert == nil || f.ca == nil {
		t.Fatalf("%v", err)
	}
	if err := os.Remove(p.keyFile); err != nil {
		t.Fatal(err)
	}
	_, _, cerr := readTLSFiles(tc, true)
	fence.BeforeSecretRead = func(string) {}
	_, _, rerr := readTLSFiles(tc, false)
	if cerr == nil || rerr == nil || cerr.Error() != rerr.Error() {
		t.Fatalf("check %v, read %v", cerr, rerr)
	}
}
