package compose

import (
	"github.com/blanketfish/port49/tests/shapes/shapetest"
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

// containerBlocks are the shell blocks of the Containers tab of the part of a page below heading, and the tab's text; ok is false when the part has no
// Containers tab. A caller that needs the tab fails when ok is false.
func containerBlocks(t *testing.T, path, heading string) (blocks []string, text string, ok bool) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(body), "\n"+heading)
	if !found {
		t.Fatalf("%s has no heading %q", path, heading)
	}
	if i := strings.Index(after[1:], "\n## "); i >= 0 {
		after = after[:i+1]
	}
	text, ok = docblocks.Tabs(after, "Containers")
	for _, b := range docblocks.Lang(text, "sh") {
		blocks = append(blocks, b.Body)
	}
	return blocks, text, ok
}

const (
	issuingCAPage     = "../../docs/site/operate/keys/issuing-ca.md"
	encryptionKeyPage = "../../docs/site/operate/keys/encryption-key.md"
)

// "If the CA is lost" has a Containers tab with the blocks that find the old fingerprint, clear the volume and make the new CA, and forget the old one; the
// encryption key page has a block that puts a saved key back.
func TestTheKeyPagesHaveTheCompleteContainerBlocks(t *testing.T) {
	blocks, _, ok := containerBlocks(t, issuingCAPage, "## If the CA is lost {#if-the-ca-is-lost}")
	if !ok {
		t.Fatal("operate/keys/issuing-ca.md has no Containers tab under \"If the CA is lost\"")
	}
	all := strings.Join(blocks, "\n")
	for _, w := range []string{"issuing as", "docker compose stop port49-broker", "port49_broker-state", "init-issuing-ca", "forget-issuing-ca --current sha256:<the old fingerprint>", "docker compose start port49-broker"} {
		if !strings.Contains(all, w) {
			t.Errorf("the Containers tab of \"If the CA is lost\" lacks %q:\n%s", w, all)
		}
	}
	body, err := os.ReadFile(encryptionKeyPage)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "{#put-back}") {
		t.Fatal("operate/keys/encryption-key.md has no section \"Put a saved key back\"")
	}
	put := pageBlockAfter(t, string(body), "{#put-back}")
	for _, w := range []string{"docker compose run --rm setup", "tar -C", "key sealing --id e2 --import", "port49_port49d-etc", "port49_broker-etc"} {
		if !strings.Contains(put, w) {
			t.Errorf("the block that puts a saved key back lacks %q:\n%s", w, put)
		}
	}
}

// pageBlockAfter is the first shell block below marker.
func pageBlockAfter(t *testing.T, page, marker string) string {
	t.Helper()
	_, after, ok := strings.Cut(page, marker)
	if !ok {
		t.Fatalf("no %q", marker)
	}
	bs := docblocks.Lang(after, "sh")
	if len(bs) == 0 {
		t.Fatalf("no shell block below %q", marker)
	}
	return bs[0].Body
}

// replaced is body with each old text made the new one, as shapetest.Replace does, and fails the test when a shipped file or page no longer has an old text.
func replaced(t *testing.T, body string, oldnew ...string) string {
	t.Helper()
	out, err := shapetest.Replace(body, oldnew...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
