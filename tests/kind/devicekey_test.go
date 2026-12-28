//go:build kind

package kind

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const deviceKeyPage = "operate/keys/device-key.md"

// Cell device_key: operate/keys/device-key.md, the Helm tab, steps 1 to 6 with the page's own blocks: the new key made in ~/port49-secrets, put into the
// Secret (by hand, or with External Secrets and a stand-in `vault`), named in the policy, which the page "Put a policy in place" puts in place; a device
// logs in with each key; `port49 keys status` on the logs saved as the page says shows the device on the old version, and after it logs in with the new key
// on the new one; then the old key leaves the policy and the Secret, and the old key's login is refused while the new key's works. The page's names
// (core_v1, core_v2, the key set example) are the stack's own: the ExternalSecret stack uses core_v1; the by-hand stack's Secret has tacacs_v1.
func (s *smoke) cellDeviceKey(t *testing.T) {
	root := s.root
	page := readFile(t, filepath.Join(root, "docs", "site", "operate", "keys", "device-key.md"))
	putPage := readFile(t, filepath.Join(root, "docs", "site", "operate", "policy", "put-in-place.md"))
	// The page's names are core_v1 and core_v2; this stack's Secret holds tacacs_v1, so the blocks are read with these names.
	const n1, n2 = "tacacs_v1", "tacacs_v2"
	names := func(block string) string { return strings.ReplaceAll(block, "core_v", "tacacs_v") }

	tab := s.newPageCommands(t, nestedHelm(t, page))
	put := s.newPageCommands(t, nestedHelm(t, putPage))
	work := t.TempDir()                                                                              // where the reader keeps policy.yaml, inventory.yaml and the saved logs
	if err := os.Symlink(filepath.Join(root, "deploy"), filepath.Join(work, "deploy")); err != nil { // the pages' paths: deploy/helm/port49
		t.Fatal(err)
	}
	tab.dir, put.dir = work, work
	whole := s.newPageCommands(t, page) // the blocks outside the tabs: `port49 keys status`
	whole.dir = work
	secrets := filepath.Join(tab.home, "port49-secrets")
	if err := os.MkdirAll(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	// "Put your saved ~/port49-secrets back first": the stack's key as the saved file of version 1.
	oldKey := readFile(t, s.pkiFile("keys/tacacs_v1"))
	writeFile(t, filepath.Join(secrets, n1), oldKey)
	if err := os.Chmod(filepath.Join(secrets, n1), 0o600); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(work, "inventory.yaml"), readFile(t, filepath.Join(filepath.Dir(s.policy), "inventory.yaml")))
	original := readFile(t, s.policy)
	writeFile(t, filepath.Join(work, "policy.yaml"), original)

	brokerAddr := s.forward("svc/"+release+"-broker", 8443)
	target := s.target("t-port49d-0")
	oldDev := shapetest.Device{T: t, Addr: target, Key: []byte(oldKey)}
	login := func(dev shapetest.Device, when string) uint8 {
		t.Helper()
		return dev.Login("alice", s.mint(brokerAddr)())
	}
	if st := login(oldDev, "before"); st != wire.AuthenStatusPass {
		t.Fatalf("a login with the first key before the rotation: status %d", st)
	}

	// Step 1: the new key.
	if out, err := tab.sh(names(tab.blockAt("key device core_v2", 0))); err != nil {
		t.Fatalf("the page's command that makes the key: %v: %s", err, out)
	}
	newFile := filepath.Join(secrets, n2)
	raw := readFile(t, newFile)
	if len(raw) < 32 {
		t.Fatalf("the page's command wrote %d bytes to %s", len(raw), n2)
	}
	newDev := shapetest.Device{T: t, Addr: target, Key: []byte(strings.TrimSuffix(raw, "\n"))} // a secret reference drops one trailing newline
	secretNames := func() string {
		return strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "secret", "port49-device-keys", "-o", `go-template={{range $k, $v := .data}}{{$k}} {{end}}`))
	}
	byHand := func(withOld bool) string {
		block := names(tab.blockAt("create secret generic port49-device-keys", 0))
		if !withOld {
			block = replaced(t, block, "  --from-file="+n1+"=\"$HOME/port49-secrets/"+n1+"\" \\\n", "")
		}
		return block
	}
	// The page's block, with the stack's names: the Secret is made again with a line for each key the policy names.
	writeFile(t, filepath.Join(secrets, n1), oldKey)
	if out, err := tab.sh(byHand(true)); err != nil {
		t.Fatalf("the page's block that makes the Secret again: %v: %s", err, out)
	}
	if got := secretNames(); !strings.Contains(got, n1) || !strings.Contains(got, n2) {
		t.Fatalf("after step 1 the Secret holds %q, want both %s and %s", got, n1, n2)
	}

	// Step 2: the policy, as the page shows it, with the stack's names and a last day of tomorrow.
	var keysYAML string
	for _, b := range docblocks.Lang(page, "yaml") {
		if strings.HasPrefix(b.Body, "keys:") {
			keysYAML = b.Body
		}
	}
	if keysYAML == "" {
		t.Fatal("the page has no policy.yaml block that starts with keys:")
	}
	tomorrow := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02")
	keysYAML = regexp.MustCompile(`retire_after: "[0-9-]+"`).ReplaceAllString(keysYAML, `retire_after: "`+tomorrow+`"`)
	keysYAML = replaced(t, keysYAML, "example-v1", n1, "example-v2", n2, "  example:", "  k:")
	withKeys := func(keys string) string {
		t.Helper()
		var pol, block map[string]any
		if err := yaml.Unmarshal([]byte(original), &pol); err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal([]byte(keys), &block); err != nil {
			t.Fatal(err)
		}
		pol["keys"] = block["keys"]
		out, err := yaml.Marshal(pol)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	both := withKeys(keysYAML)
	// The page "Put a policy in place": the text under policy: in values.yaml, then helm upgrade, then the check for every process.
	putIn := func(policy string) {
		t.Helper()
		writeFile(t, filepath.Join(work, "policy.yaml"), policy)
		put.edit(func(values map[string]any) { values["policy"] = policy })
		if out, err := put.try("helm upgrade t "); err != nil {
			t.Fatalf("the page's helm upgrade: %v: %s", err, out)
		}
	}
	putIn(both)
	// Step 3: every port49d logs `version 2 added`.
	logged := func(pod, text string) bool { return strings.Contains(s.c.Kubectl("-n", ns, "logs", pod), text) }
	for _, pod := range []string{"t-port49d-0", "t-port49d-1"} {
		shapetest.WaitFor(t, pod+" to log `version 2 added`", 5*time.Minute, func() bool { return logged(pod, "version 2 added") })
	}
	if out, err := put.try("sha256sum policy.yaml"); err != nil || !strings.Contains(out, "reload") && !strings.Contains(out, "in force") {
		t.Fatalf("the page's check of every process: %v\n%s", err, out)
	}

	// Step 5 (before the devices change): the logs saved as the page says, and the report.
	save := func() string {
		t.Helper()
		first := tab.blockAt("logs t-port49d-0", 0) // the page's block for the first pod
		if out, err := tab.sh(first); err != nil {
			t.Fatalf("the page's block that saves the log of the first port49d pod: %v: %s", err, out)
		}
		second := replaced(t, first, "t-port49d-0", "t-port49d-1", "port49d-a.log", "port49d-b.log")
		if out, err := tab.sh(second); err != nil {
			t.Fatalf("the page's block for the other port49d pod: %v: %s", err, out)
		}
		out, err := whole.try("port49 keys status")
		if err != nil {
			t.Fatalf("the page's port49 keys status: %v: %s", err, out)
		}
		return out
	}
	if st := login(oldDev, "old key during the rotation"); st != wire.AuthenStatusPass {
		t.Fatalf("the old key is refused while the policy accepts it: status %d", st)
	}
	if report := save(); !strings.Contains(report, "rotation not finished: smoke1") {
		t.Fatalf("keys status with the device on the old key does not say the rotation is not finished for smoke1:\n%s", report)
	}
	// Step 4: the device gets the new key.
	if st := login(newDev, "new key"); st != wire.AuthenStatusPass {
		t.Fatalf("the new key is refused: status %d", st)
	}
	if report := save(); strings.Contains(report, "rotation not finished") {
		t.Fatalf("keys status after the device logged in with the new key still says the rotation is not finished:\n%s", report)
	}

	// Step 6: the accept lines out of the policy and in place, then the old key out of the Secret.
	var onlyNew map[string]any
	if err := yaml.Unmarshal([]byte(keysYAML), &onlyNew); err != nil {
		t.Fatal(err)
	}
	delete(onlyNew["keys"].(map[string]any)["k"].(map[string]any), "accept")
	noAccept, err := yaml.Marshal(onlyNew)
	if err != nil {
		t.Fatal(err)
	}
	putIn(withKeys(string(noAccept)))
	for _, pod := range []string{"t-port49d-0", "t-port49d-1"} {
		shapetest.WaitFor(t, pod+" to log `version 1 removed`", 5*time.Minute, func() bool { return logged(pod, "version 1 removed") })
	}
	if out, err := tab.sh(byHand(false)); err != nil {
		t.Fatalf("the page's block that makes the Secret again without the old key: %v: %s", err, out)
	}
	shapetest.WaitFor(t, "the old key to leave the Secret", 3*time.Minute, func() bool { return !strings.Contains(secretNames(), n1) })

	// The end: the new key logs in and the old one does not.
	if st := login(newDev, "after the rotation"); st != wire.AuthenStatusPass {
		t.Fatalf("the new key is refused at the end: status %d", st)
	}
	if st, err := oldDev.TryLogin("alice", s.mint(brokerAddr)()); err == nil && st == wire.AuthenStatusPass {
		t.Fatal("the old key still logs in after step 6")
	}
}
