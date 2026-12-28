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
		t.Fatal("operate/keys/issuing-ca.md has no systemd tab under \"If the CA is lost\"")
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
	// The page's lines one at a time, as it says to when only the last one fails: make the CA; then forget with "sha256:" and 64 zeros, which the page says
	// removes nothing and prints the fingerprint etcd has; then forget with that one.
	var initLine, forgetLine string
	for _, l := range strings.Split(create, "\n") {
		switch {
		case strings.Contains(l, "init-issuing-ca"):
			initLine = l
		case strings.Contains(l, "forget-issuing-ca"):
			forgetLine = l
		}
	}
	if initLine == "" || forgetLine == "" {
		t.Fatalf("the page's block that makes the CA and forgets the old one has no line for each:\n%s", create)
	}
	b.runPage(issuingCAPage, "the loss, make the CA", initLine)
	zeros := "sha256:" + strings.Repeat("0", 64)
	out, err := b.exec("", "sh", "-c", "cd "+pageHome+"; "+strings.ReplaceAll(forgetLine, "sha256:<the old fingerprint>", zeros)+" 2>&1")
	if err == nil || !strings.Contains(out, "sha256:"+old) || !strings.Contains(out, "nothing removed") {
		t.Fatalf("forget-issuing-ca with 64 zeros should fail, print the fingerprint etcd has (%s) and say nothing was removed: %v\n%s", old, err, filter(out))
	}
	b.runPage(issuingCAPage, "the loss, forget the old CA", strings.ReplaceAll(forgetLine, "<the old fingerprint>", old))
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
	sec := section(t, docPage(t, issuingCAPage), "{#leaked-steps}")
	if !strings.Contains(sec, "If the last rotation isn't finished") {
		t.Fatal("operate/keys/issuing-ca.md does not say what to do when the CA leaks before the last rotation is finished")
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

	// The program stages a new CA over the unfinished rotation, and refuses the next run, the promotion: it says to wait, and what to do when the CA leaked.
	// The current CA and its key stay as they were.
	current := func() string { // the files' hashes, to compare and never to print
		out, _ := b.exec("", "sha256sum", "/var/lib/port49-broker/issuing-ca.pem", "/var/lib/port49-broker/issuing-ca.key")
		return out
	}
	was := current()
	if strings.Count(was, "\n") != 2 {
		t.Fatal("could not hash the current CA and its key")
	}
	if out, err := b.exec("", "sudo", "-u", "port49-broker", "port49-broker", "rotate-issuing-ca"); err != nil {
		t.Fatalf("the first run over an unfinished rotation was refused, it stages:\n%s", filter(out))
	}
	if stateFile(b, "issuing-ca-next.pem") == "" {
		t.Fatal("the run staged no issuing-ca-next.pem")
	}
	out, err := b.exec("", "sudo", "-u", "port49-broker", "port49-broker", "rotate-issuing-ca")
	if err == nil {
		t.Fatalf("a second run over an unfinished rotation was accepted:\n%s", filter(out))
	}
	if !strings.Contains(out, "If that CA leaked, don't wait") {
		t.Fatalf("the refusal does not say what to do when the CA leaked:\n%s", lastLine(out))
	}
	if current() != was {
		t.Fatal("the refused run changed the current CA or its key")
	}

	// The page's {#leaked-steps}, in its order. 1: remove both staged files, with the systemd row's command.
	var rm string
	for _, l := range strings.Split(sec, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "| systemd |") {
			if i := strings.Index(l, "`sudo rm -f "); i >= 0 {
				rm = strings.TrimPrefix(l[i:], "`")
				rm = rm[:strings.Index(rm, "`")]
			}
		}
	}
	if !strings.Contains(rm, "issuing-ca-next.pem") || !strings.Contains(rm, "issuing-ca-next.key") {
		t.Fatalf("the page's table has no systemd command that removes both staged files, found %q", rm)
	}
	b.runPage(issuingCAPage, "leak step 1, remove the staged files", rm)
	if stateFile(b, "issuing-ca-next.pem") != "" || stateFile(b, "issuing-ca-next.key") != "" {
		t.Fatal("the page's command left a staged file")
	}
	// 2: finish the last rotation now (remove the previous CA, restart), 3: rotate, and remove the old one at once.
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
