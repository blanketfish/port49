package kind

import (
	"path/filepath"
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
}
