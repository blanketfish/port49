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
	// "Rotate it" and "After a leak": the three blocks the rotation test runs, and the table's command for the staged files.
	rot, _, ok := containerBlocks(t, issuingCAPage, "## Rotate it {#rotate-issuing-ca}")
	if !ok || len(rot) != 3 || !strings.Contains(rot[0], "rotate-issuing-ca") || !strings.Contains(rot[0], "restart port49-broker") ||
		!strings.Contains(rot[1], "rotate-issuing-ca") || !strings.Contains(rot[2], "port49-setup:dev /a/issuing-ca-previous.pem") || !strings.Contains(rot[2], "port49_broker-state") {
		t.Errorf("the Containers tab of \"Rotate it\" no longer has the three blocks (stage, switch, remove the old CA), found %d:\n%s", len(rot), strings.Join(rot, "\n--\n"))
	}
	if !strings.Contains(readText(t, issuingCAPage), "| Containers | On the broker server: `docker run --rm -v port49_broker-state:/a --entrypoint rm port49-setup:dev -f /a/issuing-ca-next.pem /a/issuing-ca-next.key` |") {
		t.Error("the leak steps' table has no Containers row with the command that removes both staged files")
	}
	// The broker certificate page: "With the same CA" has one Containers block, and the openssl command is the page's.
	same, _, ok := containerBlocks(t, "../../docs/site/operate/keys/broker-certificate.md", "## With the same CA {#with-the-same-ca}")
	if !ok || len(same) != 1 || !strings.Contains(same[0], "docker compose run --rm setup") || !strings.Contains(same[0], "kill -s HUP port49-broker") {
		t.Errorf("the Containers tab of \"With the same CA\" no longer has the one block that runs setup and sends the broker SIGHUP, found %d", len(same))
	}
	if !strings.Contains(readText(t, "../../docs/site/operate/keys/broker-certificate.md"), "openssl s_client -connect broker.example.com:8443") {
		t.Error("the broker certificate page has no openssl s_client -connect broker.example.com:8443 command")
	}
	// Item 5's pages: the etcd certificates page, the health check and backup blocks it uses, the device key steps.
	for _, c := range []struct {
		path, heading string
		n             int
	}{
		{"../../docs/site/operate/keys/etcd-certificates.md", "## See when they end", 1},
		{"../../docs/site/operate/keys/etcd-certificates.md", "## Renew the certificates {#renew}", 3},
		{"../../docs/site/operate/keys/etcd-certificates.md", "## Replace the CA {#replace-the-ca}", 1},
		{"../../docs/site/operate/check-health.md", "## 2. Check etcd {#store-status}", 1},
		{"../../docs/site/operate/policy/put-in-place.md", "## Steps", 2},
		{keysFromLogsPage, "## Who still has an old TACACS+ key, from the logs {#keys-from-logs}", 1},
		{"../../docs/site/operate/keys/device-key.md", "## 6. Take the old key away", 1},
	} {
		if got, _, ok := containerBlocks(t, c.path, c.heading); !ok || len(got) != c.n {
			t.Errorf("%s, %q: the Containers tab has %d blocks (tab found: %t), the cells run %d", c.path, c.heading, len(got), ok, c.n)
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
	for _, w := range []string{"docker compose run --rm setup", "tar -C", "key encryption --id e2 --import", "port49_port49d-etc", "port49_broker-etc"} {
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

// readText is the file at path as text.
func readText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The inventory's certificate step runs the Containers tab of "Renew the certificates": three blocks, the first of them `docker compose up -d`, and the page's
// sentence about port49-inventory names local/etcd and that command.
func TestTheEtcdCertificatesPageHasTheBlocksTheInventoryStepUses(t *testing.T) {
	const page = "../../docs/site/operate/keys/etcd-certificates.md"
	renew, _, ok := containerBlocks(t, page, "## Renew the certificates {#renew}")
	if !ok || len(renew) != 3 || strings.TrimSpace(renew[0]) != "docker compose up -d" {
		t.Fatalf("the Containers tab of \"Renew the certificates\" has %d blocks (found: %t) and the first is not `docker compose up -d`", len(renew), ok)
	}
	raw, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "port49-inventory's certificate comes from the same CA") || !strings.Contains(string(raw), "put them in `local/etcd/` and run `docker compose up -d`") {
		t.Error("the page no longer says how containers replace port49-inventory's certificate")
	}
}
