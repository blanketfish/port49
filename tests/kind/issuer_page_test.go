//go:build kind

package kind

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/tests/kind/kindtest"
)

// issuerPageSteps is the page's three blocks for the Helm tab "Kubernetes Secret" of "Rotate it", as pageBlocks reads them for this release, and
// the page's Helm command for the staged files from the table of "After a leak".
func (s *smoke) issuerPageSteps(t *testing.T) (tab pageCommands, removeStaged string) {
	t.Helper()
	page := readFile(t, filepath.Join(s.root, "docs", "site", "operate", "keys", "issuing-ca.md"))
	rotate := page[strings.Index(page, "## Rotate it {#rotate-issuing-ca}"):strings.Index(page, "## Check it")]
	text, ok := docblocks.Tabs(rotate, "Kubernetes Secret")
	if !ok {
		t.Fatal("the page's \"Rotate it\" has no Helm tab \"Kubernetes Secret\"")
	}
	tab = s.newPageCommands(t, text)
	_, leak, _ := strings.Cut(page, "{#leaked-steps}")
	for _, l := range strings.Split(leak, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "| Helm |") {
			if i := strings.Index(l, "`kubectl"); i >= 0 {
				removeStaged = strings.TrimPrefix(l[i:], "`")
				removeStaged = removeStaged[:strings.Index(removeStaged, "`")]
			}
		}
	}
	if !strings.Contains(removeStaged, "issuing-ca-next.pem") || !strings.Contains(removeStaged, "issuing-ca-next.key") {
		t.Fatalf("the page's table has no Helm command that removes both staged files, found %q", removeStaged)
	}
	return tab, removeStaged
}

// Cell issuer_page: "Rotate it" and "After a leak" (operate/keys/issuing-ca.md), Helm, with the page's own blocks and no command of the test's own: stage,
// switch, finish, each with the restart and the wait the block has, then the leak case. The mixed state of one restarted pod is issuer_rotate's.
// At the end the certificates of every earlier CA are refused and a new sign-in works.
func (s *smoke) cellIssuerPage(t *testing.T) {
	tab, removeStaged := s.issuerPageSteps(t)
	block := func(step string) (string, error) { return tab.try("key issuing-ca " + step) }
	must := func(step string) {
		t.Helper()
		if out, err := block(step); err != nil {
			t.Fatalf("the page's block for %s: %v\n%s", step, err, kindtest.Filter(out))
		}
	}
	trusting := func() bool {
		for _, p := range []string{"t-broker-0", "t-broker-1"} {
			if !strings.Contains(s.c.Kubectl("-n", ns, "logs", p), "trusting the staged next CA too") {
				return false
			}
		}
		return true
	}
	c1 := s.signInAt("t-broker-0")
	s.wantMint("t-broker-1", c1, "the first CA's certificate before the rotation")

	// "Rotate it".
	must("stage")
	if !trusting() {
		t.Fatal("after the page's stage block a broker did not log `trusting the staged next CA too`")
	}
	s.wantMint("t-broker-0", c1, "the first CA's certificate after stage")
	rv := s.resourceVersion()
	must("stage") // "If a block stops halfway, run it again: a step that is done says so, changes nothing, and the restart still comes."
	if s.resourceVersion() != rv {
		t.Fatal("the stage block run again changed the Secret")
	}
	must("switch")
	c2 := s.signInAt("t-broker-0")
	s.wantMint("t-broker-1", c1, "the first CA's certificate after switch")
	s.wantMint("t-broker-1", c2, "the second CA's certificate after switch")
	must("finish")
	s.wantRefused("t-broker-0", c1, "the first CA's certificate after finish")
	s.wantMint("t-broker-1", c2, "the second CA's certificate after finish")

	// "After a leak": a CA staged, and its files taken out with the page's command.
	must("stage")
	if got := s.caFiles(); !strings.Contains(got, "issuing-ca-next.pem") {
		t.Fatalf("after stage the Secret holds %q", got)
	}
	if out, err := tab.sh(removeStaged); err != nil {
		t.Fatalf("the page's command that removes the staged files: %v\n%s", err, kindtest.Filter(out))
	}
	if got := s.caFiles(); strings.Contains(got, "next") {
		t.Fatalf("after the page's command the Secret still holds %q", got)
	}
	// A rotation that is switched and not finished: a stage over it is refused with what to do when the CA leaked, and changes nothing.
	must("stage")
	must("switch")
	c3 := s.signInAt("t-broker-0")
	s.wantMint("t-broker-1", c2, "the second CA's certificate after the second switch")
	s.wantMint("t-broker-1", c3, "the third CA's certificate after the second switch")
	rv = s.resourceVersion()
	if out, err := block("stage"); err == nil || !strings.Contains(out, "If that CA leaked, don't wait") {
		t.Fatalf("a stage over an unfinished rotation must be refused with what to do when the CA leaked (%v):\n%s", err, kindtest.Filter(out))
	}
	if s.resourceVersion() != rv {
		t.Fatal("the refused stage changed the Secret")
	}
	// The page's order: finish the last rotation now, and rotate again with the old CA out at once.
	must("finish")
	s.wantRefused("t-broker-0", c2, "the second CA's certificate after the last rotation was finished")
	must("stage")
	must("switch")
	c4 := s.signInAt("t-broker-0")
	must("finish")
	if got := s.caFiles(); strings.Contains(got, "next") || strings.Contains(got, "previous") {
		t.Fatalf("at the end the Secret holds %q", got)
	}
	s.wantRefused("t-broker-0", c3, "the third CA's certificate at the end")
	s.wantMint("t-broker-1", c4, "the fourth CA's certificate at the end")
	shapetestWaitSameCA(t, s)
}

// shapetestWaitSameCA is the check of the page's "Check it": both brokers log the same fingerprint.
func shapetestWaitSameCA(t *testing.T, s *smoke) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		a, b := s.fingerprint("t-broker-0"), s.fingerprint("t-broker-1")
		if a == b {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the two brokers issue as different CAs at the end: %s and %s", a, b)
		}
		time.Sleep(2 * time.Second)
	}
}
