//go:build kind

package kind

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	page := s.newPageCommands(t)
	home := func(name string) string { return filepath.Join(page.home, "port49-inventory", name) }
	page.run("mkdir -m 0700 ~/port49-inventory ~/port49-inventory/signing\n")
	for name, body := range map[string]string{"netbox-token": shapetest.NetBoxToken, "netbox-ca.pem": string(nb.CA),
		"tls.crt": readFile(t, s.pkiFile("etcd/port49-inventory.pem")), "tls.key": readFile(t, s.pkiFile("etcd/port49-inventory-key.pem"))} {
		writeFile(t, home(name), body)
	}
	page.run("port49d key inventory --dir ~/port49-inventory/signing\n")
	page.run("create secret tls port49-inventory-tls")
	page.run("examples/values-inventory.yaml ~/port49-inventory/values.yaml")
	writeFile(t, home("values.yaml"), must(shapetest.WithNetBox(readFile(t, home("values.yaml")), nb.URL))+"  state: {storageClassName: "+scName+"}\n")

	// The service alone. No other pod restarts, and the comparison says that port49d would refuse two devices in place of twelve.
	uids := func() string {
		return s.c.Kubectl("-n", ns, "get", "pods", "t-port49d-0", "t-port49d-1", "t-broker-0", "t-broker-1", "-o", "jsonpath={.items[*].metadata.uid}")
	}
	before := uids()
	page.run("inventoryService.startOnly=true")
	page.run("logs t-inventory-0 | grep 'published bundle'")
	if uids() != before {
		t.Error("starting the service alone replaced another pod")
	}
	if out, err := page.try("exec -i t-port49d-0"); err == nil || !strings.Contains(out, "device removed smoke1") || !strings.Contains(out, "refused") {
		t.Fatalf("the diff must name smoke1 and refuse the move (%v): %s", err, kindtest.Filter(out))
	}

	// The switch.
	const metrics = "'^port49_inventory_bundle_sequence'\ndone"
	page.run("inventoryService.startOnly=false")
	m := shapetest.Move{NetBox: nb, Self: s.gateway, Daemon: s.forward("pod/t-port49d-0", 9049), Broker: s.forward("pod/t-broker-0", 9050),
		Login: login, Sync: sync}
	seq := m.Held(t, m.Run(t, kindtest.Filter), kindtest.Filter)
	page.run(metrics)

	// The signing key leaked.
	taken := func(key string) {
		t.Helper()
		for _, p := range []string{"t-port49d-0", "t-port49d-1"} {
			s.c.WaitReady(ns, p, 4*time.Minute)
		}
		m.Daemon, m.Broker = s.forward("pod/t-port49d-0", 9049), s.forward("pod/t-broker-0", 9050)
		seq = m.Taken(t, seq)
		if got := s.c.Kubectl("-n", ns, "get", "configmap", "t-port49d", "-o", `jsonpath={.data.inventory-signing\.pub}`); got != key {
			t.Error("port49d has another public key than the one in use")
		}
	}
	oldPublic := readFile(t, home("signing/signing.pub"))
	page.run("signing-new/signing.pub")
	newPublic := readFile(t, home("signing-new/signing.pub"))
	page.run(`signing.key="$HOME/port49-inventory/signing-new/signing.key"`)
	shapetest.WaitFor(t, "the service to sign with the new key", 3*time.Minute, func() bool {
		_, err := page.try("logs t-inventory-0 | grep 'first one signed")
		return err == nil
	})
	taken(newPublic)
	page.run("inventoryService.previousSigningPublicKey=\n")
	rollout("port49d", "broker", "inventory")
	page.run("mv ~/port49-inventory/signing-new ~/port49-inventory/signing")
	if cm := s.c.Kubectl("-n", ns, "get", "configmap", "t-port49d", "t-broker", "-o", "yaml"); strings.Contains(cm, "inventory-signing-old.pub") {
		t.Error("port49d or the broker still accepts the leaked key")
	}
	login("after a new signing key", "leaf-01")
	m.Daemon, m.Broker = s.forward("pod/t-port49d-0", 9049), s.forward("pod/t-broker-0", 9050)
	seq = shapetest.Gauge(t, m.Daemon, "port49_inventory_bundle_sequence")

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
		for _, at := range []string{m.Daemon, m.Broker} {
			if shapetest.Gauge(t, at, "port49_inventory_bundle_sequence") != now || shapetest.Gauge(t, at, "port49_inventory_bundle_refused") != 0 {
				return false
			}
		}
		return now > 0 && now < seq
	})
	writeFile(t, home("old-backup.pub"), oldPublic)
	page.run("inventoryService.backupSigningPublicKey=")
	rollout("inventory")
	login("after the service's volume was lost", "leaf-01")

	// The service may be down while the others restart.
	s.c.Kubectl("-n", ns, "scale", "statefulset/t-inventory", "--replicas=0")
	s.c.Kubectl("-n", ns, "rollout", "restart", "statefulset/t-port49d", "statefulset/t-broker")
	rollout("port49d", "broker")
	login("after a restart without the service", "leaf-01")

	// The way back.
	page.run("inventoryService.sync=[]")
	rollout("port49d", "broker")
	login("back on the file", "smoke1")
}

// pageCommands runs the shell commands of the Helm tabs of First sync on the test's cluster. The release there is port49, and t here.
type pageCommands struct {
	t         *testing.T
	s         *smoke
	home, bin string
	blocks    []string
}

var pageRelease = []struct {
	from *regexp.Regexp
	to   string
}{
	{regexp.MustCompile(`helm upgrade port49 `), "helm upgrade t "},
	{regexp.MustCompile(`port49-((?:port49d|broker|inventory)-\d)`), "t-$1"},
	{regexp.MustCompile(`(statefulset/|configmap |https://)port49-`), "${1}t-"},
}

func (s *smoke) newPageCommands(t *testing.T) pageCommands {
	t.Helper()
	p := pageCommands{t: t, s: s, home: t.TempDir(), bin: t.TempDir()}
	for name, run := range map[string]string{
		"kubectl": kindtest.Bin(t, "KUBECTL_BIN") + "' --kubeconfig '" + s.c.Kubeconfig + "' --context '" + s.c.Context(),
		"helm":    kindtest.Bin(t, "HELM_BIN") + "' --kubeconfig '" + s.c.Kubeconfig + "' --kube-context '" + s.c.Context(),
		"port49d": filepath.Join(s.root, "bin", "port49d"),
	} {
		if err := os.WriteFile(filepath.Join(p.bin, name), []byte("#!/bin/sh\nexec '"+run+"' \"$@\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range regexp.MustCompile("(?s)( *)```sh\n(.*?)```").FindAllStringSubmatch(readFile(t, filepath.Join(s.root, "docs/site/operate/first-sync.md")), -1) {
		b := strings.ReplaceAll("\n"+m[2], "\n"+m[1], "\n")[1:]
		for _, r := range pageRelease {
			b = r.from.ReplaceAllString(b, r.to)
		}
		p.blocks = append(p.blocks, b)
	}
	return p
}

// try runs the one block of the page that contains text, from the repository root as the page says. inventory.yaml and policy.yaml are the
// test's.
func (p pageCommands) try(text string) (string, error) {
	p.t.Helper()
	var found []string
	for _, b := range p.blocks {
		if strings.Contains(b, text) {
			found = append(found, b)
		}
	}
	if len(found) != 1 {
		p.t.Fatalf("First sync has %d blocks of commands with %q, want one", len(found), text)
	}
	block := strings.ReplaceAll(found[0], "inventory=inventory.yaml", "inventory="+filepath.Join(filepath.Dir(p.s.policy), "inventory.yaml"))
	cmd := exec.Command("sh", "-ec", block)
	cmd.Dir = p.s.root
	cmd.Env = append(os.Environ(), "HOME="+p.home, "PATH="+p.bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (p pageCommands) run(text string) {
	p.t.Helper()
	if out, err := p.try(text); err != nil {
		p.t.Fatalf("the commands of First sync with %q: %v: %s", text, err, kindtest.Filter(out))
	}
}
