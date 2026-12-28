package compose

import (
	"os"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

const backupsPage = "../../docs/site/install/backups.md"

// pageBlock is the one shell block with text in it, from the Containers tab of the part of a page below heading. A page that has no such block, or
// two, fails the test: the commands are read from the page, never copied here.
func pageBlock(t *testing.T, path, heading, text string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(body), "\n"+heading)
	if !ok {
		t.Fatalf("%s has no heading %q", path, heading)
	}
	if i := strings.Index(after, "\n## "); i >= 0 {
		after = after[:i]
	}
	tab, ok := docblocks.Tabs(after, "Containers")
	if !ok {
		t.Fatalf("%s: %q has no Containers tab", path, heading)
	}
	var found []string
	for _, b := range docblocks.Lang(tab, "sh") {
		if strings.Contains(b.Body, text) {
			found = append(found, b.Body)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: the Containers tab of %q has %d shell blocks with %q, want 1", path, heading, len(found), text)
	}
	return found[0]
}

// exportLine is the line of block that sets SNAP, which the test replaces with its own path.
func exportLine(t *testing.T, block string) string {
	t.Helper()
	for _, l := range strings.Split(block, "\n") {
		if strings.HasPrefix(l, "export SNAP=") {
			return l
		}
	}
	t.Fatalf("the block has no line `export SNAP=...`:\n%s", block)
	return ""
}

// The restore page's Containers tab has the blocks that TestComposeRestorePageMovesNothingWhenItCannotRestore runs, and the backup page the snapshot
// command it starts from.
func TestTheRestorePageHasTheBlocksTheRestoreRunUses(t *testing.T) {
	stop := pageBlock(t, restorePage, "## 1. Stop port49", "docker compose stop port49-broker port49d")
	step1 := pageBlock(t, restorePage, "## 2. Restore etcd", "export SNAP=")
	step2 := pageBlock(t, restorePage, "## 2. Restore etcd", "mkdir before-restore")
	snapshot := pageBlock(t, backupsPage, "## 1. Back up etcd", "snapshot save")
	exportLine(t, step1)
	for _, c := range []struct{ what, block, want string }{
		{"step 1", step1, "snapshot restore"},
		{"step 2", step2, "/vol/etcd-$n-data"},
		{"the snapshot", snapshot, "/var/backups/port49"},
	} {
		if !strings.Contains(c.block, c.want) {
			t.Errorf("%s does not contain %q:\n%s", c.what, c.want, c.block)
		}
	}
	if !strings.Contains(stop, "stop port49-broker port49d") {
		t.Errorf("the stop is %q", stop)
	}
}
