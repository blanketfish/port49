package testpki

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// RenewEtcd gives new certificates and keys for the same names, signed by the CA that ca.pem holds, and leaves ca.pem as it was.
func TestRenewEtcdIssuesNewFilesFromTheSameCA(t *testing.T) {
	dir := t.TempDir()
	cas, err := WriteComposeCAs(dir, "alice@example.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, "etcd", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ca := read("ca.pem")
	oldMember, oldKey := read("etcd-2.pem"), read("etcd-2-key.pem")
	if err := cas.RenewEtcd(dir, time.Now(), 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	if string(read("ca.pem")) != string(ca) {
		t.Error("ca.pem changed")
	}
	if string(read("etcd-2.pem")) == string(oldMember) || string(read("etcd-2-key.pem")) == string(oldKey) {
		t.Error("the member's certificate or key is the old one")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	for _, n := range []string{"etcd-1", "etcd-2", "etcd-3", "root", "port49d", "port49-broker", "port49-inventory"} {
		blk, _ := pem.Decode(read(n + ".pem"))
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			t.Errorf("%s does not verify under the old CA: %v", n, err)
		}
		if c.NotAfter.Before(time.Now().Add(40 * time.Hour)) {
			t.Errorf("%s ends %v, want about 48h from now", n, c.NotAfter)
		}
	}
}
