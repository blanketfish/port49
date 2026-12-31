//go:build systemd

package systemd

import (
	"github.com/blanketfish/port49/tests/shapes/shapetest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// The cells that rotate a key or a certificate run the commands of the page that says how, as the page writes them: the cell reads the
// page, so a page that changes a command is the command the next run uses, and a page that loses one fails
// TestTheRotationPagesHaveTheCellsBlocks before any container starts.

// docPage is the text of a page of the docs site, by its path under docs/site.
func docPage(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "docs", "site", filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// section is the part of a page from the heading line that holds heading, up to the next heading of the same level or a higher one.
func section(t *testing.T, page, heading string) string {
	t.Helper()
	lines := strings.Split(page, "\n")
	start, level := -1, 0
	for i, l := range lines {
		if strings.HasPrefix(l, "#") && strings.Contains(l, heading) {
			start, level = i, len(l)-len(strings.TrimLeft(l, "#"))
			break
		}
	}
	if start < 0 {
		t.Fatalf("the page has no heading with %q", heading)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		l := lines[i]
		if n := len(l) - len(strings.TrimLeft(l, "#")); n > 0 && n <= level && strings.HasPrefix(l, "#") && strings.HasPrefix(strings.TrimLeft(l, "#"), " ") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// tab is the text of every tab of a section named name, one after the other.
func tab(t *testing.T, text, name string) string {
	t.Helper()
	got, ok := docblocks.Tabs(text, name)
	if !ok {
		t.Fatalf("the text has no %q tab", name)
	}
	return got
}

// shBlocks are the shell blocks of text, as written.
func shBlocks(text string) []string {
	var out []string
	for _, b := range docblocks.Lang(text, "sh") {
		out = append(out, b.Body)
	}
	return out
}

// systemdBlocks are the shell blocks of the systemd tab of the section of a page with heading, and the tab's text for the steps said in words.
func systemdBlocks(t *testing.T, page, heading string) (blocks []string, text string) {
	t.Helper()
	text = tab(t, section(t, page, heading), "systemd")
	return shBlocks(text), text
}

// inlineCommand is the command that a step names in a code span, such as `sudo systemctl restart port49-broker`, found by its start.
func inlineCommand(t *testing.T, text, start string) string {
	t.Helper()
	m := regexp.MustCompile("`(" + regexp.QuoteMeta(start) + "[^`]*)`").FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("the page names no command that starts %q", start)
	}
	return m[1]
}

const (
	issuingCAPage = "operate/keys/issuing-ca.md"
	rotateHeading = "{#rotate-issuing-ca}"
)

// The issuing CA's systemd steps are what the cell runs: block 1 stages and copies, block 2 switches and copies, block 3 removes the old
// CA, and the restarts are named in the steps' words.
func TestTheRotationPagesHaveTheCellsBlocks(t *testing.T) {
	blocks, text := systemdBlocks(t, docPage(t, issuingCAPage), rotateHeading)
	want := []string{"port49-broker rotate-issuing-ca", "port49-broker rotate-issuing-ca", "rm /var/lib/port49-broker/issuing-ca-previous.pem"}
	if len(blocks) != len(want) {
		t.Fatalf("the systemd tab of %s has %d blocks of commands, want %d:\n%s", issuingCAPage, len(blocks), len(want), strings.Join(blocks, "\n--\n"))
	}
	for i, w := range want {
		if !strings.Contains(blocks[i], w) {
			t.Errorf("block %d lacks %q:\n%s", i+1, w, blocks[i])
		}
	}
	if got := inlineCommand(t, text, "sudo systemctl restart port49-broker"); got != "sudo systemctl restart port49-broker" {
		t.Errorf("the restart is %q", got)
	}
}

const encryptionPage = "operate/keys/encryption-key.md"

// yamlBlock is the body of the one yaml block of text.
func yamlBlock(t *testing.T, text string) string {
	t.Helper()
	y := docblocks.Lang(text, "yaml")
	if len(y) != 1 {
		t.Fatalf("the text has %d yaml blocks, want 1", len(y))
	}
	return y[0].Body
}

// The encryption key's systemd steps: step 1 has the commands that make and copy the key, then the config block and the commands that check and
// restart; step 3 has the commands that remove the old file.
func TestTheEncryptionPageHasTheCellsBlocks(t *testing.T) {
	page := docPage(t, encryptionPage)
	one, text := systemdBlocks(t, page, "## Step 1")
	// The restart and the readiness check may be one block or two (the page may say to wait between them).
	all := strings.Join(one, "\n")
	if len(one) < 2 || !strings.Contains(one[0], "port49d key encryption --id e2 --import") || !strings.Contains(all, "systemctl restart port49d port49-broker") ||
		!strings.Contains(all, "readyz") {
		t.Fatalf("step 1's systemd tabs have the blocks:\n%s", strings.Join(one, "\n--\n"))
	}
	if y := yamlBlock(t, text); !strings.Contains(y, "current: {id: e1,") || !strings.Contains(y, "previous: {id: e2,") {
		t.Errorf("step 1's config block is not the e1 and e2 of the cell:\n%s", y)
	}
	three, _ := systemdBlocks(t, page, "## Step 3")
	if len(three) != 1 || !strings.Contains(three[0], "rm /etc/port49/secrets/encryption.key /etc/port49/secrets/broker-encryption.key") {
		t.Errorf("step 3's systemd tab has the blocks:\n%s", strings.Join(three, "\n--\n"))
	}
}

const deviceKeyPage = "operate/keys/device-key.md"

// keysFromLogsPage has the way to see who still has the old key without the broker.
const keysFromLogsPage = "agents/operate.md"

// keysBlockRE is the policy's keys: block, which the cell replaces with the page's.
var keysBlockRE = regexp.MustCompile(`(?m)^keys:\n(  .*\n)+`)

// The TACACS+ key's systemd steps: step 1 makes and copies the key, step 2's policy block names it, step 5 saves the log, step 6 removes the file.
func TestTheDeviceKeyPageHasTheCellsBlocks(t *testing.T) {
	page := docPage(t, deviceKeyPage)
	one, _ := systemdBlocks(t, page, "## 1. Make the new key")
	if len(one) != 2 || !strings.Contains(one[0], "port49d key device example-v2") || !strings.Contains(one[1], "install -o root -g port49d -m 0440") {
		t.Fatalf("step 1's systemd tab has the blocks:\n%s", strings.Join(one, "\n--\n"))
	}
	y := yamlBlock(t, section(t, page, "## 2. Name it in the policy"))
	for _, w := range []string{"keys:", "  example:", `current: {version: 2, secret_ref: "file:/etc/port49/keys/example-v2"}`, "accept:", "retire_after:"} {
		if !strings.Contains(y, w) {
			t.Errorf("step 2's policy block lacks %q:\n%s", w, y)
		}
	}
	five, _ := systemdBlocks(t, docPage(t, keysFromLogsPage), "## Who still has an old TACACS+ key")
	if len(five) != 1 || !strings.Contains(five[0], "journalctl -u port49d") {
		t.Errorf("step 5's systemd tab has the blocks:\n%s", strings.Join(five, "\n--\n"))
	}
	six, _ := systemdBlocks(t, page, "## 6. Take the old key away")
	if len(six) != 1 || !strings.Contains(six[0], "rm /etc/port49/keys/example-v1") {
		t.Errorf("step 6's systemd tab has the blocks:\n%s", strings.Join(six, "\n--\n"))
	}
}

const (
	etcdCertsPage   = "operate/keys/etcd-certificates.md"
	checkHealthPage = "operate/check-health.md"
	backupsPage     = "install/backups.md"
)

// The etcd certificates' systemd steps: the listing of when they end, the restart after a renewal, the restart of an etcd member, the two store-status
// commands and the manual backup that the page points to.
func TestTheEtcdCertificatesPageHasTheCellsBlocks(t *testing.T) {
	page := docPage(t, etcdCertsPage)
	see, _ := systemdBlocks(t, page, "## See when they end")
	if len(see) != 1 || !strings.Contains(see[0], "openssl x509") || !strings.Contains(see[0], "/etc/etcd/pki/*.pem") {
		t.Errorf("the listing is %q", see)
	}
	renew, _ := systemdBlocks(t, page, "## Renew the certificates")
	if r := strings.Join(renew, "\n"); len(renew) < 1 || !strings.Contains(r, "systemctl restart port49d port49-broker") || !strings.Contains(r, "readyz") {
		t.Errorf("the renewal's restart is %q", renew)
	}
	_, replace := systemdBlocks(t, page, "## Replace the CA")
	if got := inlineCommand(t, replace, "sudo systemctl restart etcd@etcd-1"); got == "" {
		t.Error("the replacement of the CA names no restart of an etcd member")
	}
	health, _ := systemdBlocks(t, docPage(t, checkHealthPage), "{#store-status}")
	if len(health) != 2 || !strings.Contains(health[0], "port49d store-status") || !strings.Contains(health[1], "port49-broker store-status") {
		t.Errorf("the store-status commands are %q", health)
	}
	backup, _ := systemdBlocks(t, docPage(t, backupsPage), "## 1. Back up etcd")
	var start bool
	for _, b := range backup {
		start = start || strings.Contains(b, "\nsystemctl start port49-etcd-snapshot.service\n") || strings.HasPrefix(b, "systemctl start port49-etcd-snapshot.service\n")
	}
	if !start {
		t.Errorf("the backup page has no `systemctl start port49-etcd-snapshot.service` in its systemd tab: %q", backup)
	}
}

// "If the CA is lost" has a systemd tab with the blocks that look at the journal, clear what is left, and make the new CA and forget the old one; "If the CA's
// key leaked" says what to do when the last rotation is not finished.
func TestTheIssuingCAPageHasTheBadDayBlocks(t *testing.T) {
	page := docPage(t, issuingCAPage)
	text, ok := docblocks.Tabs(section(t, page, lostHeading), "systemd")
	if !ok {
		t.Fatal("operate/keys/issuing-ca.md has no systemd tab under \"If the CA is lost\"")
	}
	all := strings.Join(shBlocks(text), "\n")
	for _, w := range []string{"issuing as", "systemctl stop port49-broker", "rm -f", "init-issuing-ca", "forget-issuing-ca --current sha256:<the old fingerprint>"} {
		if !strings.Contains(all, w) {
			t.Errorf("the systemd tab of \"If the CA is lost\" lacks %q:\n%s", w, all)
		}
	}
	if sec := section(t, page, "{#leaked-steps}"); !strings.Contains(sec, "If the last rotation isn't finished") || !strings.Contains(sec, "issuing-ca-previous.pem") {
		t.Error("the section on a leak does not say what to do before the last rotation is finished")
	}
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

// The broker certificate page's systemd tabs: one block in each of "With the same CA" and "From another CA", the openssl command that shows the end date, and the
// setting's name in the yaml.
func TestTheBrokerCertificatePageHasTheCellsBlocks(t *testing.T) {
	page := docPage(t, brokerCertPage)
	same, _ := systemdBlocks(t, page, "## With the same CA")
	other, text := systemdBlocks(t, page, "## From another CA")
	if len(same) != 1 || !strings.Contains(same[0], "check-config") || !strings.Contains(same[0], "systemctl kill -s HUP port49-broker") {
		t.Errorf("the systemd tab of \"With the same CA\" has %d blocks, want the one that checks the config and sends SIGHUP", len(same))
	}
	if len(other) != 1 || !strings.Contains(other[0], "systemctl restart port49-broker") {
		t.Errorf("the systemd tab of \"From another CA\" has %d blocks, want the one that checks the config and restarts", len(other))
	}
	if !strings.Contains(yamlBlock(t, text), "tls_ca_bundle_file: /etc/port49/broker/broker-ca-bundle.pem") {
		t.Error("the systemd tab of \"From another CA\" does not name the bundle in its yaml")
	}
	found := 0
	for _, blk := range shBlocks(section(t, page, "## With the same CA")) {
		if strings.Contains(blk, "openssl s_client -connect broker.example.com:8443") {
			found++
		}
	}
	if found != 1 {
		t.Errorf("\"With the same CA\" has %d openssl s_client blocks with broker.example.com:8443, want 1", found)
	}
}
