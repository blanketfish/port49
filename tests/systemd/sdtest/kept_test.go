package sdtest

import (
	"strings"
	"testing"
)

// A file that a service was just saving is not one that the removal took; the state file itself, and a file of that
// name outside the state directories, still are.
func TestARemovalMayNotTakeAFileButASavesOwnTemporaryOne(t *testing.T) {
	before := KeptFiles("/var/lib/port49-broker/witness.json f port49-broker:port49-broker 600\n" +
		"/var/lib/port49-broker/.tmp-witness.json-2475014278 f port49-broker:port49-broker 600\n" +
		"/etc/port49/.tmp-policy.yaml f root:root 644")
	if p := KeptProblems(before, KeptFiles("/var/lib/port49-broker/witness.json f port49-broker:port49-broker 600\n"+
		"/etc/port49/.tmp-policy.yaml f root:root 644")); len(p) != 0 {
		t.Errorf("a save's temporary file is named as taken: %q", p)
	}
	want := "/etc/port49/.tmp-policy.yaml is gone; /var/lib/port49-broker/witness.json is gone"
	if got := strings.Join(KeptProblems(before, map[string]string{}), "; "); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
