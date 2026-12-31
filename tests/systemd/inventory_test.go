//go:build systemd

package systemd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
	"github.com/blanketfish/port49/tests/systemd/sdtest"
)

// inventoryCell moves the running install from inventory.yaml to a NetBox, with the commands of the page "First sync". The
// NetBox is the recorded one, served by this test on the bridge's address.
func inventoryCell(t *testing.T, u stack) {
	t.Helper()
	b := u.b
	must := func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	const daemon, broker = "127.0.0.1:9049", "127.0.0.1:9050"
	login := func(when, device string) {
		t.Helper()
		if st := u.dev.Login("alice", shapetest.Mint(t, u.brokerDir, "127.0.0.1:8443", device)); st != wire.AuthenStatusPass {
			t.Fatalf("%s: a login on %s: status %d", when, device, st)
		}
	}

	// The file: this host as smoke1, and eleven devices that NetBox has too.
	b.put("/etc/port49/policy.yaml", "root:root", "0644", must(shapetest.WithKeyGroup(b.sh("cat /etc/port49/policy.yaml"), shapetest.FleetCIDR, "k")))
	b.put("/etc/port49/inventory.yaml", "root:root", "0644", shapetest.FleetFile(gateway))
	b.sh("systemctl restart port49d port49-broker")
	shapetest.Ready(t, broker)
	shapetest.Ready(t, daemon)
	login("with the file", "smoke1")

	// A NetBox whose token sees two devices only. This host is leaf-01 there.
	nb := shapetest.NewNetBox(t, gateway, "18443")
	nb.Serve(2, gateway)

	// The service's files, with the owners and modes of the page.
	const dir = "/etc/port49-inventory"
	b.putFile(dir+"/server.pem", "root:root", "0644", filepath.Join(u.pki, "etcd", "port49-inventory.pem"))
	b.putFile(dir+"/server-key.pem", "port49-inventory:port49-inventory", "0400", filepath.Join(u.pki, "etcd", "port49-inventory-key.pem"))
	b.put(dir+"/source-ca.pem", "root:root", "0644", string(nb.CA))
	b.put(dir+"/source-token", "port49-inventory:port49-inventory", "0400", shapetest.NetBoxToken)
	b.sh("sudo -u port49-inventory port49d key inventory --dir " + dir + "/signing")
	b.sh("sudo install -m 0644 " + dir + "/signing/signing.pub /etc/port49/inventory-signing.pub")
	shipped := readHost(t, filepath.Join(u.root, "deploy", "systemd", "config", "port49-inventory.yaml"))
	b.put(dir+"/port49-inventory.yaml", "root:root", "0644", must(shapetest.WithNetBox(shipped, nb.URL)))
	b.sh("sudo -u port49-inventory port49-inventory check-config")
	if out, err := b.exec("", "port49-inventory", "check-config"); err == nil || !strings.Contains(out, "sudo -u port49-inventory port49-inventory check-config") {
		t.Fatalf("check-config as root must refuse and name the command (%v): %s", err, filter(out))
	}

	// The readers first. They go on with the file's devices while there is no service.
	for _, name := range []string{"port49d.yaml", "port49-broker.yaml"} {
		body := must(shapetest.UseInventoryService(b.sh("cat /etc/port49/" + name)))
		b.put("/etc/port49/"+name, "root:root", "0644", must(shapetest.Replace(body, sdtest.InventoryURL, "https://localhost:")))
	}
	b.sh("sudo -u port49d port49d check-config && sudo -u port49-broker port49-broker check-config")
	b.sh("systemctl restart port49d port49-broker")
	shapetest.Ready(t, broker)
	shapetest.Ready(t, daemon)
	login("after the switch, with no service", "smoke1")

	b.sh("systemctl enable --now port49-inventory")
	m := shapetest.Move{NetBox: nb, Self: gateway, Daemon: daemon, Broker: broker, Login: login,
		Sync: func(args ...string) (string, error) {
			return b.exec("", append([]string{"sudo", "port49-inventory", "sync"}, args...)...)
		}}
	seq := m.Run(t, filter)

	// The comparison of the old file with NetBox's devices. Only port49d may read its key, so root can't export.
	b.sh("sudo -u port49d port49 inventory export --service https://localhost:8445 --ca /etc/port49/etcd/ca.pem " +
		"--cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem --verify-key /etc/port49/inventory-signing.pub > /root/netbox.yaml")
	diff := b.sh("port49 inventory diff --policy /etc/port49/policy.yaml --port49d-config /etc/port49/port49d.yaml --old /etc/port49/inventory.yaml --new /root/netbox.yaml")
	if !strings.Contains(diff, "device removed smoke1") || !strings.Contains(diff, "ok: port49d would take the new inventory") {
		t.Fatalf("the diff must name smoke1 and accept the move: %s", filter(diff))
	}
	m.Removed(t, m.Held(t, seq, filter), filter)

	// The service may be down while the two restart.
	b.sh("systemctl stop port49-inventory && systemctl restart port49d port49-broker")
	shapetest.Ready(t, broker)
	shapetest.Ready(t, daemon)
	login("after a restart without the service", "leaf-01")
}
