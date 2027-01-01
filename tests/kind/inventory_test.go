//go:build kind

package kind

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// Cell 10: the devices from a recorded NetBox on this host, with the steps of the page "First sync": the service alone, the
// comparison, the switch, a held change, another signing key, a restart while the service is down, and the way back.
func (s *smoke) cellInventory(t *testing.T) {
	must := func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	rollout := func(names ...string) {
		t.Helper()
		for _, name := range names {
			s.c.Kubectl("-n", ns, "rollout", "status", "statefulset/"+release+"-"+name, "--timeout=6m")
		}
	}
	login := func(when, device string) {
		t.Helper()
		api := s.forward("pod/t-broker-0", 8443)
		if st := s.device("t-port49d-0").Login("alice", shapetest.Mint(t, s.brokerDir, api, device)); st != wire.AuthenStatusPass {
			t.Fatalf("%s: a login on %s: status %d", when, device, st)
		}
	}
	sync := func(args ...string) (string, error) {
		return s.c.KubectlTry("", append([]string{"-n", ns, "exec", "t-inventory-0", "--", "port49-inventory", "sync"}, args...)...)
	}

	// The file: this host as smoke1, and eleven devices that NetBox has too. Every pod has to have taken it before the move.
	writeFile(t, s.policy, must(shapetest.WithKeyGroup(readFile(t, s.policy), shapetest.FleetCIDR, "k")))
	writeFile(t, filepath.Join(filepath.Dir(s.policy), "inventory.yaml"), shapetest.FleetFile(s.gateway))
	s.install()
	for _, p := range []string{"t-port49d-0", "t-port49d-1", "t-broker-0", "t-broker-1"} {
		shapetest.WaitFor(t, p+" to take the policy and the inventory", 4*time.Minute, func() bool {
			log := s.c.Kubectl("-n", ns, "logs", p)
			return strings.Contains(log, "sha256:"+sha(s.policy)) && strings.Contains(log, "inventory reloaded")
		})
	}
	login("with the file", "smoke1")

	// From here on, the commands are the page's. The NetBox's token sees two devices only.
	nb := shapetest.NewNetBox(t, s.gateway, "18443")
	nb.Serve(2, s.gateway)
	page := s.newPageCommands(t, readFile(t, filepath.Join(s.root, "docs/site/install/devices/netbox-nautobot.md"))+
		readFile(t, filepath.Join(s.root, "docs/site/operate/devices/start-a-sync.md"))+readFile(t, filepath.Join(s.root, "docs/site/install/devices/move-from-a-file.md"))+
		readFile(t, filepath.Join(s.root, "docs/site/troubleshoot/inventory-key.md")))
	home := func(name string) string { return filepath.Join(page.home, "port49-inventory", name) }
	page.run("mkdir -m 0700 ~/port49-inventory ~/port49-inventory/signing ~/port49-inventory-tls\n")
	for name, body := range map[string]string{"source-token": shapetest.NetBoxToken, "source-ca.pem": string(nb.CA),
		"../port49-inventory-tls/tls.crt": readFile(t, s.pkiFile("etcd/port49-inventory.pem")), "../port49-inventory-tls/tls.key": readFile(t, s.pkiFile("etcd/port49-inventory-key.pem"))} {
		writeFile(t, home(name), body)
	}
	page.run("port49d key inventory --dir ~/port49-inventory/signing\n")
	page.run("create secret tls port49-inventory-tls \\\n")
	// The page's own values, with this NetBox, this key and this cluster's storage.
	key := func(name, file string) func(map[string]any) {
		return func(service map[string]any) { service[name] = readFile(t, home(file)) }
	}
	example := parseValues(t, must(shapetest.WithNetBox(readFile(t, filepath.Join(s.root, "deploy/helm/port49/examples/values-inventory.yaml")), nb.URL)))

	// A cell that stops halfway leaves the service in the release, and the next cells then log in against a config they did not set up. So
	// the way back is also taken when this cell fails, and its own failure is the only one that is reported.
	const back, cmd = "sync: []", "rollout status statefulset/t-broker"
	noService := func(values map[string]any) { // a service that somebody wrote into config.port49d
		config, _ := values["config"].(map[string]any)
		port49d, _ := config["port49d"].(map[string]any)
		inventory, _ := port49d["inventory"].(map[string]any)
		delete(inventory, "service")
	}
	finished := false
	t.Cleanup(func() {
		if finished {
			return
		}
		// A cleanup only says what went wrong, as a log: a second failure here would hide the first.
		if err := page.tryEdit(noService); err != nil {
			t.Logf("putting the release back on the file after a failed cell: the values can't be read: %v", err)
			return
		}
		if out, err := page.tryUpgrade(back, cmd, nil); err != nil {
			t.Logf("putting the release back on the file after a failed cell: %v: %s", err, kindtest.Filter(out))
			return
		}
		rollout("port49d", "broker")
	})

	// The service alone. No other pod restarts, and the comparison says that port49d would refuse two devices in place of twelve.
	uids := func() string {
		return s.c.Kubectl("-n", ns, "get", "pods", "t-port49d-0", "t-port49d-1", "t-broker-0", "t-broker-1", "-o", "jsonpath={.items[*].metadata.uid}")
	}
	before := uids()
	page.upgrade("startOnly: true", "rollout status statefulset/t-inventory --timeout", func(service map[string]any) {
		key("signingPublicKey", "signing/signing.pub")(service)
		service["sync"] = example["inventoryService"].(map[string]any)["sync"]
		service["state"] = map[string]any{"storageClassName": scName}
	})
	shapetest.WaitFor(t, "the service to publish its first list", 3*time.Minute, func() bool {
		return strings.Contains(s.c.Kubectl("-n", ns, "logs", "t-inventory-0"), "published bundle")
	})
	if uids() != before {
		t.Error("starting the service alone replaced another pod")
	}
	// No pod restarted, so the kubelet adds the key's file to the running ones, up to two minutes later. The image has no shell to look with: the
	// command itself says that the file isn't there.
	shapetest.WaitFor(t, "the inventory signing key's public file in the running pod t-port49d-0", 4*time.Minute, func() bool {
		_, err := s.c.KubectlTry("", "-n", ns, "exec", "t-port49d-0", "--", "port49d", "inventory", "compare", "--config", "/etc/port49/config/port49d.yaml",
			"--verify-key", "/etc/port49/config/inventory-signing.pub", "https://t-inventory."+ns+".svc:8445")
		return err == nil || !keyFileMissing(err.Error())
	})
	if out, err := page.try("inventory compare --config"); err == nil || !strings.Contains(out, "smoke1") ||
		(!strings.Contains(out, "Don't switch yet") && !strings.Contains(out, "would refuse this list")) {
		t.Fatalf("compare must name smoke1 and not call the move safe (%v): %s", err, kindtest.Filter(out))
	}

	// The switch.
	const metrics = "'^port49_inventory_bundle_sequence'\ndone"
	page.upgrade("startOnly: false", "rollout status statefulset/t-broker", nil)
	m := shapetest.Move{NetBox: nb, Self: s.gateway, Daemon: s.forward("pod/t-port49d-0", 9049), Broker: s.forward("pod/t-broker-0", 9050),
		Brokers: []string{s.forward("pod/t-broker-1", 9050)}, Login: login, Sync: sync}
	seq := m.Removed(t, m.Held(t, m.Run(t, kindtest.Filter), kindtest.Filter), kindtest.Filter)
	page.run(metrics)

	// "Move devices to another source", Helm: the new source by the page's blocks, and the way back.
	seq = s.changeSource(t, page, nb, m, seq, example["inventoryService"].(map[string]any)["sync"], home)

	// Both keys leaked. First the service gets a name that the stolen certificate doesn't have.
	if out, err := page.try("get secret port49-inventory-tls"); err != nil || !strings.Contains(out, "*."+ns+".svc") || strings.Contains(out, "cluster.local") {
		t.Fatalf("the old certificate must not have the new name (%v): %s", err, kindtest.Filter(out))
	}
	writeFile(t, home("../port49-inventory-tls/tls.crt"), readFile(t, s.pkiFile("etcd/port49-inventory-new.pem")))
	writeFile(t, home("../port49-inventory-tls/tls.key"), readFile(t, s.pkiFile("etcd/port49-inventory-new-key.pem")))
	page.run("create secret tls port49-inventory-tls --dry-run")
	page.run("'^port49_inventory_persist_failed'\ndone")
	page.upgrade("cluster.local:8445", "rollout status statefulset/t-broker", func(service map[string]any) {
		service["url"] = "https://t-inventory." + ns + ".svc.cluster.local:8445"
	})
	m.Daemon, m.Broker = s.forward("pod/t-port49d-0", 9049), s.forward("pod/t-broker-0", 9050)
	m.Brokers = []string{s.forward("pod/t-broker-1", 9050)}
	// Only an answer under the new name brings port49d a newer inventory.
	nb.SetAddr(6, "10.5.9.6/32")
	if out, err := sync(); err != nil {
		t.Fatalf("sync: %v: %s", err, kindtest.Filter(out))
	}
	seq = m.Taken(t, seq)
	login("after the new name", "leaf-01")
	s.inventoryCertificateRenewed(t, page, home, sync, login, func() { seq = m.Taken(t, seq) }, nb)

	// The signing key leaked. Until the service has signed with the new one, no reader restarts.
	oldPublic := readFile(t, home("signing/signing.pub"))
	before = uids()
	page.run("port49d key inventory --dir ~/port49-inventory/signing-new")
	newPublic := readFile(t, home("signing-new/signing.pub"))
	if readFile(t, home("old.pub")) != oldPublic {
		t.Fatal("old.pub isn't the key in use")
	}
	page.run(`signing.key="$HOME/port49-inventory/signing-new/signing.key"`)
	page.upgrade("the old key, while you replace it", "rollout restart statefulset/t-inventory", key("previousSigningPublicKey", "old.pub"))
	shapetest.WaitFor(t, "the service to sign with the new key", 3*time.Minute, func() bool {
		_, err := page.try("logs t-inventory-0 | grep 'first one signed")
		return err == nil
	})
	if uids() != before {
		t.Error("the service's new key replaced another pod")
	}
	login("while the service signs with a key that port49d doesn't accept", "leaf-01")
	page.upgrade("the new key", "rollout status statefulset/t-broker", key("signingPublicKey", "signing-new/signing.pub"))
	for _, cm := range []string{"t-port49d", "t-broker"} {
		if got := s.c.Kubectl("-n", ns, "get", "configmap", cm, "-o", `jsonpath={.data.inventory-signing\.pub}`); got != newPublic {
			t.Errorf("%s has another public key than the one in use", cm)
		}
	}
	page.edit(func(values map[string]any) {
		delete(values["inventoryService"].(map[string]any), "previousSigningPublicKey")
	})
	page.run("mv ~/port49-inventory/signing-new ~/port49-inventory/signing")
	rollout("inventory")
	login("after a new signing key", "leaf-01")
	m.Daemon, m.Broker = s.forward("pod/t-port49d-0", 9049), s.forward("pod/t-broker-0", 9050)
	m.Brokers = []string{s.forward("pod/t-broker-1", 9050)}
	seq = m.Taken(t, seq)

	// The Secret is lost, and the key comes from the saved files.
	s.c.Kubectl("-n", ns, "delete", "secret", "port49-inventory")
	page.run("--dry-run=client -o yaml \\\n  --from-file=signing.key=\"$HOME/port49-inventory/signing/signing.key\"")
	rollout("inventory")

	// The service starts without its saved inventory, and with the key of a restored volume.
	page.run("delete pvc data-")
	rollout("inventory")
	// It counts from 1 again, so a reader that has its number, and not the one from before, has taken an inventory of the new volume.
	service := s.forward("pod/t-inventory-0", 9051)
	shapetest.WaitFor(t, "port49d and the broker to take the first inventory of the new volume", 2*time.Minute, func() bool {
		now := shapetest.Gauge(t, service, "port49_inventory_published_sequence")
		for _, at := range append([]string{m.Daemon, m.Broker}, m.Brokers...) {
			if shapetest.Gauge(t, at, "port49_inventory_bundle_sequence") != now || shapetest.Gauge(t, at, "port49_inventory_bundle_refused") != 0 {
				return false
			}
		}
		return now > 0 && now < seq
	})
	writeFile(t, home("old-backup.pub"), oldPublic)
	page.upgrade("the old signing.pub", "helm upgrade", key("previousSigningPublicKey", "old-backup.pub"))
	rollout("inventory")
	login("after the service's volume was lost", "leaf-01")

	// The service may be down while the others restart.
	s.c.Kubectl("-n", ns, "scale", "statefulset/t-inventory", "--replicas=0")
	s.c.Kubectl("-n", ns, "rollout", "restart", "statefulset/t-port49d", "statefulset/t-broker")
	rollout("port49d", "broker")
	login("after a restart without the service", "leaf-01")

	// The way back. port49d doesn't start with the file and a service that somebody wrote into config.port49d. So the upgrade stops before
	// any pod does, and says to take the service out.
	before = uids()
	page.edit(func(values map[string]any) {
		if err := applyValues(values, "config:\n  port49d:\n    inventory:\n      service: {url: https://t-inventory."+ns+".svc.cluster.local:8445}\n"); err != nil {
			t.Fatal(err)
		}
	})
	if out, err := page.tryUpgrade(back, cmd, nil); err == nil || !strings.Contains(out, "Take it out of your values") {
		t.Fatalf("the file beside a service in config.port49d (%v): %s", err, kindtest.Filter(out))
	}
	if uids() != before {
		t.Error("a refused upgrade replaced a pod")
	}
	page.edit(noService)
	page.upgrade(back, cmd, nil)
	login("back on the file", "smoke1")
	finished = true
}
