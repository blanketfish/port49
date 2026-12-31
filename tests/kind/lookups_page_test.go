package kind

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/tests/kind/kindtest"
)

// blocksWith is the blocks of blocks that have text in them.
func blocksWith(blocks []string, text string) int {
	n := 0
	for _, b := range blocks {
		if strings.Contains(b, text) {
			n++
		}
	}
	return n
}

// Every block that a cell looks up in a page by its text is there once, where the cell looks: a block that moved out of a tab, or was made two, shows here
// and not in a cluster that took 20 minutes to start.
func TestTheCellsFindTheirBlocksInThePages(t *testing.T) {
	root := kindtest.Root()
	backups := pageBlocks(helmTabs(readFile(t, filepath.Join(root, "docs", "site", "install", "backups.md"))))
	readme := pageBlocks(readFile(t, filepath.Join(root, "deploy", "helm", "port49", "README.md")))
	cert := readFile(t, filepath.Join(root, "docs", "site", brokerCertPage))
	same := cert[strings.Index(cert, "## With the same CA"):strings.Index(cert, "## From another CA")]
	helm, _ := docblocks.Tabs(same, "Helm")
	helmBlocks := pageBlocks(helm)
	for _, c := range []struct {
		what   string
		blocks []string
		text   string
	}{
		{"the backup page's Helm tab, run once", backups, "delete job snapshot-check --ignore-not-found"},
		{"the Helm README's init-enrollments Job", readme, "delete job port49-init-enrollments --ignore-not-found"},
		{"the broker certificate page's check, in the whole section", pageBlocks(same), "openssl s_client -connect"},
	} {
		if n := blocksWith(c.blocks, c.text); n != 1 {
			t.Errorf("%s: %d blocks have %q, want one", c.what, n, c.text)
		}
	}
	// the README's block for etcd's roles: the stack runs it as written, twice, and expects the Job's last line both times
	block := etcdInitBlock(t, readFile(t, filepath.Join(root, "deploy", "helm", "port49", "README.md")))
	for _, w := range []string{"delete secret port49-etcd-root --ignore-not-found", "-n port49-etcd apply -f deploy/helm/port49/examples/etcd/etcd-init-job.yaml", "wait --for=condition=complete job/etcd-init", "logs job/etcd-init", "roles.sh"} {
		if !strings.Contains(block, w) {
			t.Errorf("the README's block for etcd's roles lacks %q:\n%s", w, block)
		}
	}
	if !strings.Contains(readFile(t, filepath.Join(root, "deploy", "helm", "port49", "examples", "etcd", "etcd-init-job.yaml")), "etcd-init: the roles are applied") {
		t.Error("the Job's script no longer ends with the line `etcd-init: the roles are applied`")
	}
	// Every ConfigMap and Secret that the block creates, as the stack runs it, is one that the Job's volumes name: etcd's objects are not part of the release,
	// so the block's names are the page's (a rewrite of them into the release's t- names leaves the Job waiting for objects that don't exist).
	job := readFile(t, filepath.Join(root, "deploy", "helm", "port49", "examples", "etcd", "etcd-init-job.yaml"))
	made := regexp.MustCompile(`create (?:configmap|secret generic) (\S+)`).FindAllStringSubmatch(block, -1)
	if len(made) != 2 {
		t.Fatalf("the block creates %d ConfigMaps and Secrets, want two:\n%s", len(made), block)
	}
	for _, m := range made {
		if !strings.Contains(job, "name: "+m[1]) && !strings.Contains(job, "secretName: "+m[1]) && !strings.Contains(job, "{name: "+m[1]) {
			t.Errorf("the block creates %s, and the Job's volumes don't name it", m[1])
		}
	}
	// Cell device_key: the blocks of the device key page's Helm tab and of the page "Put a policy in place" that it runs, and the policy it reads.
	keyPage := readFile(t, filepath.Join(root, "docs", "site", "operate", "keys", "device-key.md"))
	keyHelm := pageBlocks(nestedHelm(t, keyPage))
	for text, n := range map[string]int{"key device core_v2": 1, "create secret generic port49-device-keys": 1, `"op": "remove"`: 1, "vault kv put -mount=secret -cas=0 port49/devices/core-v2": 1, "apply -f external-secret.yaml": 1} {
		if got := blocksWith(keyHelm, text); got != n {
			t.Errorf("the device key page's Helm tab has %d blocks with %q, want %d", got, text, n)
		}
	}
	fromLogs := readFile(t, filepath.Join(root, "docs", "site", "agents", "operate.md"))
	if got := blocksWith(pageBlocks(nestedHelm(t, fromLogs)), "get pods -l app.kubernetes.io/component=port49d"); got != 1 {
		t.Errorf("the detail page's Helm tab has %d blocks that save the logs, want one", got)
	}
	if got := blocksWith(pageBlocks(fromLogs), "port49 keys status --policy"); got != 1 {
		t.Errorf("the detail page has %d blocks with `port49 keys status --policy`, want one", got)
	}
	var entry bool
	for _, b := range docblocks.Lang(nestedHelm(t, keyPage), "yaml") {
		entry = entry || strings.Contains(b.Body, "    - secretKey: core_v2\n")
	}
	if !entry {
		t.Error("the device key page's Helm tab has no yaml block with the entry core_v2 at the indent of the ExternalSecret's data list")
	}
	putPage := readFile(t, filepath.Join(root, "docs", "site", "operate", "policy", "put-in-place.md"))
	putHelm := pageBlocks(nestedHelm(t, putPage))
	for text, n := range map[string]int{"helm upgrade t ": 1, "sha256sum policy.yaml": 1} {
		if got := blocksWith(putHelm, text); got != n {
			t.Errorf("the put-in-place page's Helm tab has %d blocks with %q, want %d", got, text, n)
		}
	}
	var keysBlock string
	for _, b := range docblocks.Lang(keyPage, "yaml") {
		if strings.HasPrefix(b.Body, "keys:") {
			keysBlock = b.Body
		}
	}
	for _, w := range []string{"  example:", "example-v1", "example-v2", "retire_after: \""} {
		if !strings.Contains(keysBlock, w) {
			t.Errorf("the device key page's policy block lacks %q:\n%s", w, keysBlock)
		}
	}
	// Cell issuer_page: the three blocks of "Rotate it", Helm, tab "Kubernetes Secret", and the table row for the staged files.
	caPage := readFile(t, filepath.Join(root, "docs", "site", "operate", "keys", "issuing-ca.md"))
	rotate := caPage[strings.Index(caPage, "## Rotate it {#rotate-issuing-ca}"):strings.Index(caPage, "## Check it")]
	if sec, ok := docblocks.Tabs(rotate, "Kubernetes Secret"); !ok {
		t.Error("the issuing CA page's \"Rotate it\" has no Helm tab \"Kubernetes Secret\"")
	} else {
		for _, step := range []string{"key issuing-ca stage", "key issuing-ca switch", "key issuing-ca finish"} {
			if got := blocksWith(pageBlocks(sec), step); got != 1 {
				t.Errorf("the issuing CA page's Kubernetes Secret tab has %d blocks with %q, want 1", got, step)
			}
		}
	}
	if !strings.Contains(caPage, "| Helm | `kubectl -n port49 patch secret port49-issuing-ca --type=json") {
		t.Error("the issuing CA page's leak table has no Helm row with the kubectl patch that removes the staged files")
	}
	// The broker takes its certificate without a restart, and the page says so: a restart in the Helm tab, or anywhere in "With the same CA", is
	// the old page, and the cell broker_certificate proves that nothing is restarted.
	if n := blocksWith(helmBlocks, "rollout restart") + blocksWith(pageBlocks(same), "rollout restart"); n != 0 {
		t.Errorf("the broker certificate page restarts the brokers again in \"With the same CA\" (%d blocks): the cell proves that it needs no restart", n)
	}
}
