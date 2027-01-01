//go:build compose

package compose

import (
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// issuingCARotationsAfterTheLoss is "Rotate it" and "After a leak" (operate/keys/issuing-ca.md), Containers tab, run as written on the stack that
// TestComposeIssuingCAIsLostAndMadeAgain has just made a new CA on: a sign-in by OIDC works before and after each step, a certificate of a CA that was
// taken out is refused, and the leak steps follow the page's order. signIn gives a person's certificate from the broker's current CA, mints says
// whether a certificate gets a login credential.
func issuingCARotationsAfterTheLoss(t *testing.T, s stack, r restoreRun, signIn func() shapetest.Person, mints func(shapetest.Person) bool) {
	t.Helper()
	blocks, _, ok := containerBlocks(t, issuingCAPage, "## Rotate it {#rotate-issuing-ca}")
	if !ok || len(blocks) != 3 {
		t.Fatalf("the Containers tab of \"Rotate it\" has %d blocks (tab found: %t), want 3: stage and restart, switch and restart, remove the old CA and restart", len(blocks), ok)
	}
	stage, switchTo, finish := blocks[0], blocks[1], replaced(t, blocks[2], "port49_broker-state", project+"_broker-state")
	_, leakText, _ := strings.Cut(readText(t, issuingCAPage), "{#leaked-steps}")
	var removeStaged string
	for _, l := range strings.Split(leakText, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "| Containers |") {
			if i := strings.Index(l, "`docker run"); i >= 0 {
				removeStaged = strings.TrimPrefix(l[i:], "`")
				removeStaged = removeStaged[:strings.Index(removeStaged, "`")]
			}
		}
	}
	if !strings.Contains(removeStaged, "issuing-ca-next.pem") || !strings.Contains(removeStaged, "issuing-ca-next.key") {
		t.Fatalf("the page's table has no Containers command that removes both staged files, found %q", removeStaged)
	}
	removeStaged = replaced(t, removeStaged, "port49_broker-state", project+"_broker-state")

	run := func(what, block string) {
		t.Helper()
		r.must(what, block)
		s.ready("127.0.0.1:9050")
	}
	inState := func(args string) string { // a look into the volume from a throwaway container: names and hashes, never the key
		out, _ := r.sh("docker run --rm -v " + project + "_broker-state:/a port49-setup:dev -c '" + args + "' 2>&1")
		return strings.TrimSpace(out)
	}
	logsHave := func(text string) bool { return strings.Contains(s.run("logs", "--no-color", "port49-broker"), text) }

	// "Rotate it", the page's three blocks.
	c1 := signIn()
	run("the page's block that stages the new CA and restarts", stage)
	shapetest.WaitFor(t, "the broker to log `trusting the staged next CA too`", time.Minute, func() bool { return logsHave("trusting the staged next CA too") })
	if !mints(c1) || !mints(signIn()) {
		t.Fatal("after the stage, a certificate of the current CA got no login credential")
	}
	run("the page's block that switches and restarts", switchTo)
	c2 := signIn() // the new CA's
	if !mints(c1) || !mints(c2) {
		t.Fatal("after the switch both the old and the new CA's certificates must get a login credential")
	}
	run("the page's block that removes the old CA and restarts", finish)
	if mints(c1) || !mints(c2) {
		t.Fatal("after the old CA was removed, the old certificate must be refused and the new one must work")
	}

	// "After a leak": a rotation that is switched and not finished, a stage over it that is accepted, and the second run refused.
	run("the page's block that stages and restarts", stage)
	run("the page's block that switches and restarts", switchTo)
	c3 := signIn()
	if !mints(c2) || !mints(c3) {
		t.Fatal("after the second switch both the old and the new CA's certificates must get a login credential")
	}
	rotateCmd := "docker compose exec port49-broker port49-broker rotate-issuing-ca 2>&1"
	hash := func() string { return inState("sha256sum /a/issuing-ca.pem /a/issuing-ca.key") }
	was := hash()
	if strings.Count(was, "\n") != 1 {
		t.Fatal("could not hash the current CA and its key")
	}
	if out, err := r.sh(rotateCmd); err != nil || !strings.Contains(inState("ls /a"), "issuing-ca-next.pem") {
		t.Fatalf("the first run over an unfinished rotation must stage (%v):\n%s", err, out)
	}
	if out, err := r.sh(rotateCmd); err == nil || !strings.Contains(out, "If that CA leaked, don't wait") {
		t.Fatalf("the second run over an unfinished rotation must be refused with what to do when the CA leaked (%v):\n%s", err, out)
	}
	if hash() != was {
		t.Fatal("the refused run changed the current CA or its key")
	}
	// The page's order: the staged files out, the last rotation finished now, then the steps again, and the old CA out at once.
	r.must("the page's command that removes both staged files", removeStaged)
	if names := inState("ls /a"); strings.Contains(names, "issuing-ca-next") {
		t.Fatalf("the page's command left a staged file: %s", names)
	}
	run("the page's block that finishes the last rotation (the old CA out)", finish)
	if mints(c2) || !mints(c3) {
		t.Fatal("after finishing the last rotation, the older certificate must be refused and the newer one must work")
	}
	run("the page's block that stages and restarts", stage)
	run("the page's block that switches and restarts", switchTo)
	c4 := signIn()
	run("the page's block that removes the old CA and restarts", finish)
	if names := inState("ls /a"); strings.Contains(names, "issuing-ca-previous") || strings.Contains(names, "issuing-ca-next") {
		t.Fatalf("a staged or previous CA file is still there at the end: %s", names)
	}
	if !mints(c4) || !mints(signIn()) {
		t.Fatal("at the end a certificate of the current CA got no login credential")
	}
	for name, p := range map[string]shapetest.Person{"the first": c1, "the second": c2, "the third": c3} {
		if mints(p) {
			t.Fatalf("a certificate of %s CA still gets a login credential after the leak steps", name)
		}
	}
}
