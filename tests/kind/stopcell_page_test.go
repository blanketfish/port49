package kind

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The cell's commands are the page's, so a page that loses or changes one fails here, without a cluster.
func TestTheBreakGlassPageHasTheStopCellsCommands(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(filepath.Join(root, "docs", "site", "operate", "troubleshooting", "index.md"))
	if err != nil {
		t.Fatal(err)
	}
	blocks := stopTabBlocks(string(page), "t")
	if len(blocks) != 2 {
		t.Fatalf("the Kubernetes tab has %d blocks of commands, want 2 (stop, start):\n%s", len(blocks), strings.Join(blocks, "\n--\n"))
	}
	stop, start := blocks[0], blocks[1]
	for _, want := range []string{"-n port49 get statefulset/t-port49d -o jsonpath='{.spec.replicas}{\"\\n\"}'",
		"-n port49 scale statefulset/t-port49d --replicas=0",
		"-n port49 wait --for=delete pod -l app.kubernetes.io/name=port49,app.kubernetes.io/instance=t,app.kubernetes.io/component=port49d --timeout=3m"} {
		if !strings.Contains(stop, want) {
			t.Errorf("the stop block lacks %q:\n%s", want, stop)
		}
	}
	if !strings.HasPrefix(stop, "kubectl -n port49 get statefulset/t-port49d") {
		t.Errorf("the stop block must print the replicas first, the cell reads its first line:\n%s", stop)
	}
	for _, want := range []string{"-n port49 scale statefulset/t-port49d --replicas=<replicas>", "-n port49 rollout status statefulset/t-port49d"} {
		if !strings.Contains(start, want) {
			t.Errorf("the start block lacks %q:\n%s", want, start)
		}
	}
	if left := regexp.MustCompile(`<[a-z]+>`).FindAllString(stop+start, -1); len(left) != 1 || left[0] != "<replicas>" {
		t.Errorf("placeholders left besides <replicas>: %v", left)
	}
	// Nothing else on the page may change the cell's meaning: every line of both blocks is a kubectl command.
	for _, l := range strings.Split(stop+"\n"+start, "\n") {
		if !strings.HasPrefix(l, "kubectl ") {
			t.Errorf("a line that is no kubectl command, which the cell runs under a shim of kubectl only: %q", l)
		}
	}
}

func TestDialOutcomeNamesWhatTheConnectionDid(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if what, _, ok := dialOutcome(addr, time.Second); what != "answered" || !ok {
		t.Errorf("a listening port: %q %v", what, ok)
	}
	l.Close()
	if what, _, ok := dialOutcome(addr, time.Second); what != "refused" || ok {
		t.Errorf("a closed port: %q %v", what, ok)
	}
}
