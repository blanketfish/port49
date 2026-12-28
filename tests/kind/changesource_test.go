//go:build kind

package kind

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/sot/sottest"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const changeSourcePage = "operate/devices/change-source.md"

// pickBlock is the one block of p that has all of want in it and none of not.
func pickBlock(t *testing.T, p pageCommands, want []string, not ...string) string {
	t.Helper()
	var found []string
next:
	for _, b := range p.blocks {
		for _, w := range want {
			if !strings.Contains(b, w) {
				continue next
			}
		}
		for _, n := range not {
			if strings.Contains(b, n) {
				continue next
			}
		}
		found = append(found, b)
	}
	if len(found) != 1 {
		t.Fatalf("the pages' Helm tabs have %d blocks with %q and without %q, want one", len(found), want, not)
	}
	return found[0]
}

// changeSource is operate/devices/change-source.md, the Helm tab, run on the cluster of cell inventory while its service reads the NetBox nb: the
// second NetBox is the new source. The Secret gets the two new files (the page's pointer is to the signing key page's block, with two more --from-file lines, and
// without its restart), the edited values go in through the page's `helm template | kubectl apply` and the running service takes them with no restart (the same pod,
// the same restart count), the dry run says the file has changed and names a changed device, the page's helm upgrade and the sync follow, and what waits is
// approved with the page's dry-run command and its ID. The page's way back ends it: the old lines put back, the same two steps, and what waits approved again. It
// returns the number of the inventory port49d and the broker hold at the end.
func (s *smoke) changeSource(t *testing.T, page pageCommands, nb *shapetest.NetBox, m shapetest.Move, seq float64, oldSync any, home func(string) string) float64 {
	t.Helper()
	read := func(p string) string { return readFile(t, strings.TrimSpace(s.root)+"/docs/site/"+p) }
	cs := s.newPageCommands(t, helmAnywhere(t, read(changeSourcePage)))
	cs.home = page.home // one values.yaml, the reader's
	ss := s.newPageCommands(t, helmAnywhere(t, read("operate/devices/start-a-sync.md"))+helmAnywhere(t, read("operate/devices/held-changes.md")))
	startSync := pickBlock(t, ss, []string{"port49-inventory sync"}, "--dry-run", "--approve", "webhook")
	dryRun := pickBlock(t, ss, []string{"port49-inventory sync --dry-run"})
	step, err := oneStep(cs.steps, "netbox_new", "helm upgrade")
	if err != nil {
		t.Fatal(err)
	}
	template := pickBlock(t, cs, []string{"helm template", "kubectl", "apply"})

	nb2 := shapetest.NewNetBox(t, s.gateway, "18444")
	nb2.Serve(10, s.gateway)
	writeFile(t, home("new-token"), shapetest.NetBoxToken)
	writeFile(t, home("new-ca.pem"), string(nb2.CA))

	// The files into the Secret: the page points to the signing key page's command and says to add the files. That command ends with a restart of the
	// service, which this step must not do, so the cell leaves that one line out and says so in the failure message of the check below.
	secret := pickBlock(t, page, []string{`--from-file=signing.key="$HOME/port49-inventory/signing/signing.key"`, "--server-side", "rollout restart"})
	var lines []string
	cut := 0
	for _, l := range strings.Split(strings.TrimRight(secret, "\n"), "\n") {
		switch {
		case strings.Contains(l, "rollout restart"):
			cut++
		case strings.Contains(l, "--from-file=source-ca.pem=") && strings.HasSuffix(l, " |"):
			lines = append(lines, strings.TrimSuffix(l, " |")+" \\",
				"  --from-file=new-token=\"$HOME/port49-inventory/new-token\" \\",
				"  --from-file=new-ca.pem=\"$HOME/port49-inventory/new-ca.pem\" |")
		default:
			lines = append(lines, l)
		}
	}
	if cut != 1 || len(lines) != len(strings.Split(strings.TrimRight(secret, "\n"), "\n"))+1 {
		t.Fatalf("the signing key page's block no longer has the shape the cell adds the two files to:\n%s", secret)
	}
	if out, err := page.sh(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatalf("the Secret with the two new files: %v: %s", err, kindtest.Filter(out))
	}
	for _, f := range []string{"new-token", "new-ca.pem", "source-token", "source-ca.pem", "signing.key"} {
		if !strings.Contains(s.c.Kubectl("-n", ns, "get", "secret", "port49-inventory", "-o", "go-template={{range $k, $v := .data}}{{$k}} {{end}}"), f) {
			t.Fatalf("the Secret port49-inventory lacks %s after the page's command with the two files added", f)
		}
	}

	// The edit of values.yaml as the page writes it, with this NetBox's address, and the page's `helm template | kubectl apply`.
	cs.edit(func(values map[string]any) {
		if err := applyValues(values, step.Values); err != nil {
			t.Fatal(err)
		}
		values["inventoryService"].(map[string]any)["sync"].([]any)[0].(map[string]any)["url"] = nb2.URL
	})
	uid, restarts := inventoryState(s)
	if out, err := cs.sh(template); err != nil {
		t.Fatalf("the page's helm template | kubectl apply: %v: %s", err, kindtest.Filter(out))
	}
	// The page: up to two minutes until the pod has the file and the Secret; the first line of the dry run says that the file has changed.
	var dry string
	shapetest.WaitFor(t, "the dry run to say that the file has changed since the service started", 5*time.Minute, func() bool {
		dry, _ = ss.sh(dryRun)
		return strings.Contains(dry, "has changed since the service started")
	})
	if u, r := inventoryState(s); u != uid || r != restarts {
		t.Fatalf("the service restarted while it took the edited file: pod %s with %s restarts, then %s with %s", uid, restarts, u, r)
	}
	if !strings.Contains(dry, sottest.Name(2)) {
		t.Fatalf("the dry run does not name %s, whose address the new source has differently:\n%s", sottest.Name(2), kindtest.Filter(dry))
	}

	// Step 4: the page's helm upgrade, the sync, and the approval of what waits.
	approveAll := func(what string) {
		t.Helper()
		for i := 0; i < 3; i++ {
			out, _ := ss.sh(dryRun)
			id := approveID.FindStringSubmatch(out)
			if id == nil {
				return
			}
			if out, err := ss.sh(replaced(t, dryRun, "--dry-run", "--approve "+id[1])); err != nil {
				t.Fatalf("%s: approving %s: %v: %s", what, id[1], err, kindtest.Filter(out))
			}
		}
		t.Fatalf("%s: something still waits for approval after three approvals", what)
	}
	upgrade := func(what string) {
		t.Helper()
		if out, err := cs.sh(step.Commands); err != nil {
			t.Fatalf("%s: the page's helm upgrade: %v: %s\npods:\n%s", what, err, kindtest.Filter(out), s.podFacts())
		}
		if out, err := ss.sh(startSync); err != nil && !strings.Contains(out, "Waiting for approval") {
			t.Fatalf("%s: the sync: %v: %s", what, err, kindtest.Filter(out))
		}
		approveAll(what)
		seq = m.Taken(t, seq)
	}
	upgrade("moving to the new source")
	if out, err := ss.sh(dryRun); err != nil || !strings.Contains(out, "nothing would change") {
		t.Fatalf("step 5: a dry run after the move must say `nothing would change` (%v): %s", err, kindtest.Filter(out))
	}
	m.Login("on a device after the move to the new source", sottest.Name(1))

	// The way back, as the page says: the old lines back, and steps 3 and 4 again.
	cs.edit(func(values map[string]any) { values["inventoryService"].(map[string]any)["sync"] = oldSync })
	upgrade("going back to the old source")
	if out, err := ss.sh(dryRun); err != nil || !strings.Contains(out, "nothing would change") {
		t.Fatalf("a dry run after the way back must say `nothing would change` (%v): %s", err, kindtest.Filter(out))
	}
	m.Login("on a device after the way back", sottest.Name(1))
	return seq
}

var approveID = regexp.MustCompile(`--approve ([0-9a-f]{16})`)

func inventoryState(s *smoke) (uid, restarts string) {
	uid = s.c.Kubectl("-n", ns, "get", "pod", "t-inventory-0", "-o", "jsonpath={.metadata.uid}")
	restarts = s.c.Kubectl("-n", ns, "get", "pod", "t-inventory-0", "-o", "jsonpath={.status.containerStatuses[0].restartCount}")
	return
}

// helmAnywhere is the text of every Helm tab of a page, at any depth: a tab inside a numbered step is indented, and helmTabs reads only the first level.
func helmAnywhere(t *testing.T, page string) string {
	t.Helper()
	text, ok := docblocks.Tabs(page, "Helm")
	if !ok {
		t.Fatal("the page has no Helm tab")
	}
	return text
}
