//go:build systemd

package systemd

import (
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const lostHeading = "{#if-the-ca-is-lost}"

// caCase is what the cells of the issuing CA's bad days share: the OIDC broker, two certificates' worth of helpers and the page's rotation blocks.
type caCase struct {
	t        *testing.T
	u        stack
	b        box
	rotation []string // the three systemd blocks of "Rotate it": stage and copy, switch and copy, remove the old CA
	restart  string   // the page's restart of the broker
}

func newCACase(t *testing.T, u stack) caCase {
	t.Helper()
	oidcBroker(t, u)
	blocks, text := systemdBlocks(t, docPage(t, issuingCAPage), rotateHeading)
	if len(blocks) != 3 {
		t.Fatalf("the systemd tab of %s has %d blocks, want 3", issuingCAPage, len(blocks))
	}
	return caCase{t: t, u: u, b: u.b, rotation: blocks, restart: inlineCommand(t, text, "sudo systemctl restart port49-broker")}
}

func (c caCase) signIn() shapetest.Person {
	c.t.Helper()
	return shapetest.SignIn(c.t, c.u.oidc.idp, c.u.brokerDir, "127.0.0.1:8443", "alice@example.com")
}

// signInRefused is a sign-in that does not give a certificate: the status it got, which is 200 for no sign-in that worked.
func (c caCase) signInRefused() bool {
	c.t.Helper()
	status, _, _ := shapetest.TrySignIn(c.t, c.u.oidc.idp, c.u.brokerDir, "127.0.0.1:8443", "alice@example.com")
	return status != 200
}

func (c caCase) mints(p shapetest.Person) bool {
	c.t.Helper()
	a := shapetest.MintAnswerWith(c.t, c.u.brokerDir, p, "127.0.0.1:8443", "smoke1")
	return a.Status == 200 && a.Login
}

func (c caCase) restartBroker() {
	c.t.Helper()
	c.b.runPage(issuingCAPage, "the restart", c.restart)
	shapetest.Ready(c.t, "127.0.0.1:9050")
}

// rotate is the page's steps 1 to 4: stage, restart, switch, restart.
func (c caCase) rotate() {
	c.t.Helper()
	c.b.runPage(issuingCAPage, "step 1", c.rotation[0])
	c.restartBroker()
	c.b.runPage(issuingCAPage, "step 3", c.rotation[1])
	c.restartBroker()
}

// removePrevious is the page's step 5 and the restart after it.
func (c caCase) removePrevious() {
	c.t.Helper()
	c.b.runPage(issuingCAPage, "step 5", c.rotation[2])
	c.restartBroker()
}

// issuingCALostCell is "If the CA is lost" for systemd: every broker lost its CA files and no copy exists. The broker runs and refuses every sign-in; the page's
// blocks make a new CA and have etcd forget the old one; a sign-in works, and a certificate of the lost CA is refused.
func issuingCALostCell(t *testing.T, u stack) {
	t.Helper()
	text, ok := docblocks.Tabs(section(t, docPage(t, issuingCAPage), lostHeading), "systemd")
	if !ok {
		// A skip would end the whole smoke, which runs every cell in one test: the cell says why it did not run, and returns.
		t.Log("CELL NOT RUN: operate/keys/issuing-ca.md has no systemd tab under \"If the CA is lost\" yet (docs-batch writes it: accuracy finding 3)")
		return
	}
	blocks := shBlocks(text)
	var look, clear, create, copyOver string
	for _, blk := range blocks {
		switch {
		case strings.Contains(blk, "journalctl") && strings.Contains(blk, "issuing as"):
			look = blk
		case strings.Contains(blk, "systemctl stop port49-broker") && strings.Contains(blk, "rm -f"):
			clear = blk
		case strings.Contains(blk, "init-issuing-ca") && strings.Contains(blk, "forget-issuing-ca"):
			create = blk
		case strings.Contains(blk, "ssh host") && strings.Contains(blk, "issuing-ca.key"):
			copyOver = blk // the other brokers' files: the other server is this one
		}
	}
	if look == "" || clear == "" || create == "" || !strings.Contains(create, "<the old fingerprint>") {
		t.Fatalf("the systemd tab of \"If the CA is lost\" has the blocks:\n%s", strings.Join(blocks, "\n--\n"))
	}
	start := "sudo systemctl start port49-broker"
	if strings.Contains(text, "`"+start+"`") {
		start = inlineCommand(t, text, start)
	}
	c := newCACase(t, u)
	b := c.b
	old := issuingAs(b)
	c1 := c.signIn()
	if !c.mints(c1) {
		t.Fatal("C1 got no token before the CA was lost")
	}

	// The loss: no file of the CA is left on the broker, and the broker is started again.
	b.sh("systemctl stop port49-broker; cd /var/lib/port49-broker && rm -f issuing-ca.pem issuing-ca.key issuing-ca-previous.pem issuing-ca-next.pem issuing-ca-next.key; systemctl start port49-broker")
	shapetest.Ready(t, "127.0.0.1:9050")
	if !c.signInRefused() {
		t.Fatal("a sign-in worked on a broker with no issuing CA")
	}

	// The page: the old fingerprint from the journal, stop and clear, make the new CA and forget the old one, start.
	if out := b.sh(look); !strings.Contains(out, "sha256:"+old) {
		t.Fatalf("the page's look in the journal does not show the old fingerprint %s:\n%s", old, out)
	}
	b.runPage(issuingCAPage, "the loss, clear", clear)
	b.runPage(issuingCAPage, "the loss, make and forget", strings.ReplaceAll(create, "<the old fingerprint>", old))
	if copyOver != "" {
		b.runPage(issuingCAPage, "the loss, copy to the other servers", copyOver)
	}
	b.runPage(issuingCAPage, "the loss, start", start)
	shapetest.Ready(t, "127.0.0.1:9050")
	shapetest.WaitFor(t, "the broker to say `issuing as` with a new fingerprint", time.Minute, func() bool {
		return issuingAsRE.MatchString(b.journal("port49-broker", 0)) && issuingAs(b) != old
	})
	// The ending: a sign-in works and gets a token, and the certificate of the lost CA is refused.
	if !c.mints(c.signIn()) {
		t.Fatal("a new sign-in got no token after the page's steps")
	}
	if c.mints(c1) {
		t.Fatal("C1, a certificate of the lost CA, still gets a token")
	}
}

// issuingCALeakCell is "If the CA's key leaked" in the middle of a rotation: the switch is done and finish is not. The program says to wait; the page
// says to finish first, without the day's wait, and then to do the steps again. At the end the CAs of C1 and C2 are refused and C3 works.
func issuingCALeakCell(t *testing.T, u stack) {
	t.Helper()
	sec := section(t, docPage(t, issuingCAPage), "{#leaked}")
	if !strings.Contains(sec, "If the last rotation isn't finished") {
		t.Log("CELL NOT RUN: operate/keys/issuing-ca.md does not say what to do when the CA leaks before the last rotation is finished yet (docs-batch writes it: accuracy finding 4)")
		return
	}
	if !strings.Contains(sec, "issuing-ca-previous.pem") {
		t.Fatal("the section on a leak does not name issuing-ca-previous.pem")
	}
	c := newCACase(t, u)
	b := c.b
	cA := c.signIn()
	c.rotate() // switch done, no finish
	cB := c.signIn()
	if !c.mints(cA) || !c.mints(cB) {
		t.Fatal("after the switch both the old and the new CA's certificates must still get a token")
	}

	// The program's own refusal says to wait; it also says what to do when the CA leaked.
	out, err := b.exec("", "sudo", "-u", "port49-broker", "port49-broker", "rotate-issuing-ca")
	if err == nil {
		t.Fatalf("a staging over an unfinished rotation was accepted:\n%s", filter(out))
	}
	if !strings.Contains(out, "If that CA leaked, don't wait") {
		t.Fatalf("the refusal does not say what to do when the CA leaked:\n%s", lastLine(out))
	}

	// The page: finish the last rotation without the wait (remove the previous CA, restart), then do the steps again, and remove the previous CA
	// again at once.
	c.removePrevious()
	cB2 := c.signIn()
	if !c.mints(cB) || c.mints(cA) {
		t.Fatal("after the previous CA was removed, the new CA's certificate must work and the old one's must not")
	}
	c.rotate()
	c.removePrevious()
	if got := stateFile(b, "issuing-ca-previous.pem"); got != "" {
		t.Fatalf("issuing-ca-previous.pem is still there at the end: %q", got)
	}
	if got := stateFile(b, "issuing-ca-next.pem"); got != "" {
		t.Fatalf("issuing-ca-next.pem is still there at the end: %q", got)
	}
	cC := c.signIn()
	if !c.mints(cC) {
		t.Fatal("a sign-in at the end got no token")
	}
	for name, p := range map[string]shapetest.Person{"the first CA's": cA, "the second CA's": cB, "the second CA's, issued after the first finish": cB2} {
		if c.mints(p) {
			t.Fatalf("a certificate of %s CA still gets a token after the leak steps", name)
		}
	}
}
