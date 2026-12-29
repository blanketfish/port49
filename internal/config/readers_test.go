package config

import (
	"crypto/ed25519"
	"crypto/rand"

	"github.com/blanketfish/port49/internal/edkey"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const defaultedServiceBlock = "inventory:\n  service:\n    url: https://inv.example.com:8445\n    verify_key_files: [/etc/port49/inventory-signing.pub]\n"

// Every reader of the raw file takes the defaults Load takes, so a SIGHUP that re-reads a part of the file reads what the
// start did: a config that leaves out etcd's CA and certificate loads, and so does its inventory.service.
func TestEveryReaderOfTheRawFileTakesTheDefaultsLoadTakes(t *testing.T) {
	l := layoutIn(t)
	defer UseLayout(l)()
	os.Chmod(filepath.Dir(l.Etc), 0o755) // the fence refuses a group-writable ancestor
	pub := filepath.Join(l.Etc, "inventory-signing.pub")
	if err := os.WriteFile(pub, []byte(mustPub(t)), 0o644); err != nil {
		t.Fatal(err)
	}
	block := strings.Replace(defaultedServiceBlock, "/etc/port49/inventory-signing.pub", pub, 1)
	for name, c := range map[string]struct {
		role Role
		body string
	}{
		"port49d":       {RoleDaemon, minimalDaemon + block},
		"port49-broker": {RoleBroker, minimalBroker + block},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadRole(t, c.role, c.body); err != nil {
				t.Fatalf("the start refuses it: %v", err)
			}
			svc, err := InventoryServiceOf([]byte(c.body), c.role)
			if err != nil || svc == nil || len(svc.VerifyKeyFiles) != 1 || svc.VerifyKeyFiles[0] != pub {
				t.Fatalf("a reload reads %+v, %v", svc, err)
			}
			if svc.CAFile != l.EtcdCA() {
				t.Errorf("the service's CA is %q, want etcd's default %q", svc.CAFile, l.EtcdCA())
			}
		})
	}
}

// init-revocations refuses the paths Load refuses, the default policy and inventory files among them.
func TestRevocationsFileRefusesTheDefaultPaths(t *testing.T) {
	l := layoutIn(t)
	defer UseLayout(l)()
	for name, path := range map[string]string{"policy": l.PolicyFile(), "inventory": l.InventoryFile()} {
		body := "broker:\n  revocations_file: " + path + "\n"
		written := "inventory_file: " + l.InventoryFile() + "\nbroker:\n  policy_file: " + l.PolicyFile() + "\n  revocations_file: " + path + "\n"
		_, errWritten := RevocationsFile([]byte(written))
		_, errDefault := RevocationsFile([]byte(body))
		if errWritten == nil {
			t.Fatalf("%s: the paths written out are not refused: the premise of this test is wrong", name)
		}
		if errDefault == nil {
			t.Errorf("%s: revocations_file at the default %s is accepted, and refused when the path is written out", name, path)
		}
	}
}

func loadRole(t *testing.T, role Role, body string) (Config, error) {
	t.Helper()
	if role == RoleBroker {
		return loadBrokerRole(t, body)
	}
	return loadDaemonRole(t, body)
}

// mustPub is the text of a public key file that VerifyKeys accepts.
func mustPub(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := edkey.EncodeEd25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pub)
}

// store-roles reads the etcd identities from the files, so it takes the ones a config leaves out from the layout too.
func TestStoreRolesSeesTheDefaultedEtcdIdentities(t *testing.T) {
	l := layoutIn(t)
	defer UseLayout(l)()
	d, err := StoresBlocksFor([]byte(minimalDaemon), RoleDaemon)
	if err != nil || d.Directory.Etcd.Port49d.CertFile != l.EtcdCert("port49d") || d.Directory.Etcd.CAFile != l.EtcdCA() {
		t.Fatalf("port49d.yaml: %+v, %v", d.Directory.Etcd, err)
	}
	b, err := StoresBlocksFor([]byte(minimalBroker), RoleBroker)
	if err != nil || b.Directory.Etcd.Broker == nil || b.Directory.Etcd.Broker.CertFile != l.EtcdCert("port49-broker") {
		t.Fatalf("port49-broker.yaml: %+v, %v", b.Directory.Etcd, err)
	}
}
