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
	// The broker takes its certificate without a restart, and the page says so: a restart in the Helm tab, or anywhere in "With the same CA", is
	// the old page, and the cell broker_certificate proves that nothing is restarted.
	if n := blocksWith(helmBlocks, "rollout restart") + blocksWith(pageBlocks(same), "rollout restart"); n != 0 {
		t.Errorf("the broker certificate page restarts the brokers again in \"With the same CA\" (%d blocks): the cell proves that it needs no restart", n)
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
}
