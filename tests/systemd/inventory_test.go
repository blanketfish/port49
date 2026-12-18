//go:build systemd

package systemd

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/sot/sottest"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/testpki"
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
	b.put("/etc/port49/policy.yaml", "root:root", "0644", must(sdtest.WithKeyGroup(b.sh("cat /etc/port49/policy.yaml"), "10.5.0.0/16", "k")))
	file := "devices:\n  - {name: smoke1, platform: arista_eos, addresses: [" + gateway + "]}\n"
	for i := 2; i <= 12; i++ {
		file += fmt.Sprintf("  - {name: %s, platform: arista_eos, addresses: [%s]}\n", sottest.Name(i), strings.TrimSuffix(sottest.Addr(i, 5), "/32"))
	}
	b.put("/etc/port49/inventory.yaml", "root:root", "0644", file)
	b.sh("systemctl restart port49d port49-broker")
	shapetest.Ready(t, broker)
	shapetest.Ready(t, daemon)
	login("with the file", "smoke1")

	// A NetBox whose token sees two devices only. This host is leaf-01 there.
	ca, err := testpki.NewCA("netbox CA", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue(testpki.Leaf{CommonName: "netbox", IPs: []net.IP{net.ParseIP(gateway)}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", gateway+":0")
	if err != nil {
		t.Fatalf("listening on the bridge: %v", err)
	}
	nb := sottest.NewOn(t, "netbox-4", 2, l, cert)
	nb.SetAddr(1, gateway+"/32")

	// The service's files, with the owners and modes of the page.
	const dir = "/etc/port49-inventory"
	b.putFile(dir+"/server.pem", "root:root", "0644", filepath.Join(u.pki, "etcd", "port49-inventory.pem"))
	b.putFile(dir+"/server-key.pem", "port49-inventory:port49-inventory", "0400", filepath.Join(u.pki, "etcd", "port49-inventory-key.pem"))
	b.put(dir+"/netbox-ca.pem", "root:root", "0644", string(ca.PEM()))
	b.put(dir+"/netbox-token", "port49-inventory:port49-inventory", "0400", "not-a-real-token\n")
	b.sh("sudo -u port49-inventory port49d key inventory --dir " + dir + "/signing")
	b.sh("sudo install -m 0644 " + dir + "/signing/signing.pub /etc/port49/inventory-signing.pub")
	shipped := readHost(t, filepath.Join(u.root, "deploy", "systemd", "config", "port49-inventory.yaml"))
	b.put(dir+"/port49-inventory.yaml", "root:root", "0644", must(sdtest.Inventory(shipped, nb.URL)))
	b.sh("sudo -u port49-inventory port49-inventory check-config")
	if out, err := b.exec("", "port49-inventory", "check-config"); err == nil || !strings.Contains(out, "sudo -u port49-inventory port49-inventory check-config") {
		t.Fatalf("check-config as root must refuse and name the command (%v): %s", err, filter(out))
	}

	// The readers first. They go on with the file's devices while there is no service.
	for _, name := range []string{"port49d.yaml", "port49-broker.yaml"} {
		body := must(shapetest.UseInventoryService(b.sh("cat /etc/port49/" + name)))
		b.put("/etc/port49/"+name, "root:root", "0644", strings.Replace(body, "https://port49-inventory.example.com:", "https://localhost:", 1))
	}
	b.sh("sudo -u port49d port49d check-config && sudo -u port49-broker port49-broker check-config")
	b.sh("systemctl restart port49d port49-broker")
	shapetest.Ready(t, broker)
	shapetest.Ready(t, daemon)
	login("after the switch, with no service", "smoke1")

	// Two devices in place of twelve: both readers refuse that inventory and go on.
	b.sh("systemctl enable --now port49-inventory")
	for _, at := range []string{daemon, broker} {
		shapetest.WaitFor(t, "the reader at "+at+" to refuse an inventory without most devices", 2*time.Minute, func() bool {
			return shapetest.Gauge(t, at, "port49_inventory_bundle_refused") == 1
		})
	}
	login("with a NetBox that has too few devices", "smoke1")

	// The token sees them all now. smoke1 goes, and leaf-01, which no file had, comes.
	nb.SetDevices(12)
	b.sh("sudo port49-inventory sync")
	taken := func(seq float64) {
		t.Helper()
		for _, at := range []string{daemon, broker} {
			shapetest.WaitFor(t, fmt.Sprintf("the reader at %s to take inventory %v", at, seq), 2*time.Minute, func() bool {
				return shapetest.Gauge(t, at, "port49_inventory_bundle_sequence") == seq && shapetest.Gauge(t, at, "port49_inventory_bundle_refused") == 0
			})
		}
	}
	taken(2)
	login("on a device that only NetBox has", "leaf-01")

	// The comparison of the old file with NetBox's devices. Only port49d may read its key, so root can't export.
	b.sh("sudo -u port49d port49 inventory export --service https://localhost:8445 --ca /etc/port49/etcd/ca.pem " +
		"--cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem --verify-key /etc/port49/inventory-signing.pub > /root/netbox.yaml")
	diff := b.sh("port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml /etc/port49/inventory.yaml /root/netbox.yaml")
	if !strings.Contains(diff, "device removed smoke1") || !strings.Contains(diff, "ok: port49d would take the new inventory") {
		t.Fatalf("the diff must name smoke1 and accept the move: %s", filter(diff))
	}

	// Four devices get another address: one more than the limit, so the service holds them until someone allows it.
	for i := 2; i <= 5; i++ {
		nb.SetAddr(i, fmt.Sprintf("10.5.9.%d/32", i))
	}
	out, err := b.exec("", "sudo", "port49-inventory", "sync", "--dry-run", "--json")
	id := regexp.MustCompile(`"allow_id": *"([0-9a-f]{16})"`).FindStringSubmatch(out)
	if err == nil || id == nil {
		t.Fatalf("the dry run must hold the four changes (%v): %s", err, filter(out))
	}
	b.sh("sudo port49-inventory sync --allow-changes " + id[1])
	taken(3)

	// The service may be down while the two restart.
	b.sh("systemctl stop port49-inventory && systemctl restart port49d port49-broker")
	shapetest.Ready(t, broker)
	shapetest.Ready(t, daemon)
	login("after a restart without the service", "leaf-01")
}
