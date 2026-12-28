//go:build kind

package kind

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// Cell 11: a new sealing key, with the commands of the Helm tabs on the page "Rotate the encryption key". It is the last cell: it leaves the
// release on e2, and the old file is out of the Secret, so a cell that installs with the stack's values (c1) after it breaks.
func (s *smoke) cellSealingKey(t *testing.T) {
	tab := s.newPageCommands(t, helmTabs(readFile(t, filepath.Join(s.root, "docs", "site", "operate", "keys", "encryption-key.md"))))
	login := func(when string) shapetest.Device {
		t.Helper()
		dev := s.device("t-port49d-0")
		if st := dev.Login("alice", s.mint(s.forward("pod/t-broker-0", 8443))()); st != wire.AuthenStatusPass {
			t.Fatalf("%s: a login: status %d", when, st)
		}
		if !dev.Permits("alice") {
			t.Fatalf("%s: the session's authorization was refused", when)
		}
		return dev
	}
	// files is the names in the Secret, never what is in them.
	files := func() string {
		t.Helper()
		return strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "secret", "port49-encryption", "-o", `go-template={{range $k, $v := .data}}{{$k}} {{end}}`))
	}
	// used is the page's check: the name of every key file that the two ConfigMaps give.
	used := func() string {
		t.Helper()
		var names []string
		for _, l := range strings.Split(strings.TrimSpace(tab.run("get configmap")), "\n") {
			names = append(names, l[strings.LastIndex(l, "/")+1:])
		}
		return strings.Join(names, " ")
	}
	want := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: %q, want %q", what, got, want)
		}
	}

	login("before the rotation")
	if out := tab.run("helm get values"); !strings.Contains(out, "id: c1") || !strings.Contains(out, "key: encryption.key") {
		t.Fatalf("the page's command doesn't show the names in use: %s", kindtest.Filter(out))
	}
	if err := os.Mkdir(filepath.Join(tab.home, "port49-secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The way by hand: one block makes the key, one puts it into the Secret.
	tab.run("port49d key sealing --id e2 ")
	if out := tab.run("create secret generic"); strings.Count(out, "32 bytes") != 2 {
		t.Fatalf("the page's describe doesn't show two keys of 32 bytes: %s", kindtest.Filter(out))
	}
	want("the Secret after the new key", files(), "encryption-e2 encryption.key")
	tab.upgrade("# step 1", "rollout status statefulset/t-broker", nil)
	want("the key files of step 1", used(), "encryption.key encryption-e2 encryption.key encryption-e2")
	login("after step 1")

	tab.upgrade("# step 2", "rollout status statefulset/t-broker", nil)
	want("the key files of step 2", used(), "encryption-e2 encryption.key encryption-e2 encryption.key")
	if !s.device("t-port49d-0").Permits("alice") {
		t.Fatal("after step 2, a session from before it is refused: the old key doesn't open it")
	}
	login("after step 2")

	// What the page warns about: helm says yes, and the page's check shows the old key.
	s.helmRun("upgrade", release, s.chart, "--reuse-values", "--set", "encryption.previous=null")
	want("the key files after encryption.previous=null", used(), "encryption-e2 encryption.key encryption-e2 encryption.key")

	tab.upgrade("# step 3", "rollout status statefulset/t-broker", nil)
	want("the key files of step 3", used(), "encryption-e2 encryption-e2")
	login("after step 3")
	if out := tab.run(`"op": "remove"`); !strings.Contains(out, "encryption-e2:") || strings.Contains(out, "encryption.key:") {
		t.Fatalf("the page's describe doesn't show what is left: %s", kindtest.Filter(out))
	}
	want("the Secret after step 3", files(), "encryption-e2")

	// Every process reads the Secret again, and opens what was sealed before the restart.
	s.c.Kubectl("-n", ns, "rollout", "restart", "statefulset/t-port49d", "statefulset/t-broker")
	for _, name := range []string{"port49d", "broker"} {
		s.c.Kubectl("-n", ns, "rollout", "status", "statefulset/t-"+name, "--timeout=6m")
	}
	if !s.device("t-port49d-0").Permits("alice") {
		t.Fatal("a session from before the restart is refused: the new key doesn't open it")
	}
	login("after a restart without the old file")
}
