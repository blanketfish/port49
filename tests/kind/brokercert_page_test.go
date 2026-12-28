package kind

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/tests/kind/kindtest"
)

// brokerCertPage is the page that says how to give the broker a new HTTPS certificate.
const brokerCertPage = "operate/keys/broker-certificate.md"

// brokerTLSCommand is the install's command that makes the Secret port49-broker-tls, as the Helm README writes it: the statement from its first
// line to the line that does not end in a backslash.
func brokerTLSCommand(t *testing.T, readme string) string {
	t.Helper()
	const start = "kubectl -n port49 create secret generic port49-broker-tls"
	var out []string
	in := false
	for _, l := range strings.Split(readme, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, start) {
			in = true
		}
		if in {
			out = append(out, strings.TrimSuffix(l, "\\"))
			if !strings.HasSuffix(l, "\\") {
				break
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("the Helm README has no command that makes port49-broker-tls")
	}
	return strings.Join(out, " ")
}

// The cell's commands are the page's, so a page that loses one fails here, without a cluster: the Helm tab of "With the same CA" restarts the
// brokers and waits, the page names what the Secret is made again with, and its last step shows the certificate the broker serves.
func TestTheBrokerCertificatePageHasTheCellsCommands(t *testing.T) {
	path := filepath.Join(kindtest.Root(), "docs", "site", "operate", "keys", "broker-certificate.md")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the kind cell broker_certificate reads %s: %v", path, err)
	}
	page := readFile(t, path)
	same := page[strings.Index(page, "## With the same CA"):strings.Index(page, "## From another CA")]
	helm, ok := docblocks.Tabs(same, "Helm")
	if !ok {
		t.Fatal("the page has no Helm tab under \"With the same CA\"")
	}
	blocks := pageBlocks(helm)
	// Two blocks: the force-sync of the ExternalSecret (the cell's release has a plain Secret, so it does not run that one), then the restart.
	if len(blocks) != 2 || !strings.Contains(blocks[0], "annotate externalsecret port49-broker-tls force-sync=") ||
		!strings.Contains(blocks[1], "rollout restart statefulset/t-broker\n") || !strings.Contains(blocks[1], "rollout status statefulset/t-broker\n") {
		t.Fatalf("the Helm tab has the blocks %q, want a force-sync, then one that restarts the brokers and waits", blocks)
	}
	if !strings.Contains(same, "`--dry-run=client -o yaml | kubectl apply -f -`") {
		t.Error("the page no longer says to make port49-broker-tls again with --dry-run=client -o yaml | kubectl apply -f -")
	}
	if got := brokerTLSCommand(t, readFile(t, filepath.Join(kindtest.Root(), "deploy", "helm", "port49", "README.md"))); !strings.Contains(got, "tls.crt=") || !strings.Contains(got, "tls.key=") {
		t.Errorf("the install's command is %q", got)
	}
	var check string
	for _, b := range pageBlocks(same) { // the check is outside the tabs
		if strings.Contains(b, "openssl s_client -connect") {
			check = b
		}
	}
	if !strings.Contains(check, "openssl x509 -noout -enddate") {
		t.Errorf("the page has no check that shows the certificate's end:\n%s", same)
	}
}
