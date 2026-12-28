//go:build kind

package kind

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// Cell 11: a new sealing key, with the commands of the Helm tabs on the page "Rotate the encryption key". It is the last cell: it leaves the
// release on e2, and the old file is out of the Secret, so a cell that installs with the stack's values (c1) after it breaks.
func (s *smoke) cellSealingKey(t *testing.T) { s.sealingKeyRotation(t, false) }

// Cell eso_sealing_key: the same rotation on the cluster whose Secrets External Secrets makes, with the page's blocks for it: the key made in
// ~/port49-secrets and put into Vault (a stand-in `vault` that keeps what it is given, which the test then puts into the fake store), the entry
// added to the example file and the file applied, and in step 3 the old entry taken out and the file applied again. The example file is edited
// in the work tree as a reader edits it, and put back when the cell ends.
func (s *smoke) cellESOSealingKey(t *testing.T) { s.sealingKeyRotation(t, true) }

func (s *smoke) sealingKeyRotation(t *testing.T, eso bool) {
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
	tab.run("port49d key sealing --id e2 ")
	const esoApply = "apply -f deploy/helm/port49/examples/external-secret-install.yaml"
	const exampleEntry = "    - secretKey: encryption.key\n      remoteRef: {key: port49/encryption/c1, property: value, decodingStrategy: Base64}\n"
	// original is the shipped file; mine is the reader's copy of it, with the entries this stack needs uncommented (UseCommentedEntries, the same text that
	// made the cluster's ExternalSecrets). Applying the shipped file as it is would take idp-ca.pem out of the Secret, and the brokers name it.
	var example struct{ path, original, mine string }
	describeUntil := func(block string, done func(out string) bool) string {
		t.Helper()
		var out string
		shapetest.WaitFor(t, "the page's describe to show the Secret as the step wants it", 3*time.Minute, func() bool {
			var err error
			if out, err = tab.sh(block); err != nil {
				t.Fatalf("the page's commands: %v: %s", err, kindtest.Filter(out))
			}
			return done(out)
		})
		return out
	}
	if eso {
		example.path = filepath.Join(s.root, "deploy", "helm", "port49", "examples", "external-secret-install.yaml")
		example.original = readFile(t, example.path)
		var err error
		if example.mine, err = UseCommentedEntries("external-secret-install.yaml", example.original); err != nil {
			t.Fatal(err)
		}
		// Whatever happens, the example file is as it was, and the ExternalSecret has the first key's entry again, so that a failure here does not leave
		// a config that names a file the Secret no longer has.
		t.Cleanup(func() {
			writeFile(t, example.path, example.original)
			if _, err := s.c.KubectlTry(example.mine, "-n", ns, "apply", "-f", "-"); err != nil {
				t.Logf("applying the example file again: %v", err)
			}
		})
		writeFile(t, example.path, example.mine) // the reader's file: edited for what their install needs
		if !strings.Contains(example.mine, exampleEntry) {
			t.Fatal("external-secret-install.yaml no longer has the entry for encryption.key that the page says to add below")
		}
		// The page's `vault kv put` is run with a stand-in that keeps the value it is given, so the page's base64 pipeline runs as written.
		kept := filepath.Join(tab.home, "vault-value")
		writeFile(t, filepath.Join(tab.bin, "vault"), "#!/bin/sh\n[ \"$*\" = 'kv put -mount=secret -cas=0 port49/encryption/e2 value=-' ] || { echo \"vault: unexpected arguments: $*\" >&2; exit 2; }\ncat > '"+kept+"'\n")
		if err := os.Chmod(filepath.Join(tab.bin, "vault"), 0o700); err != nil {
			t.Fatal(err)
		}
		tab.run("vault kv put -mount=secret -cas=0 port49/encryption/e2")
		value := strings.TrimSpace(readFile(t, kept))
		if value == "" {
			t.Fatal("the page's block gave `vault kv put` nothing")
		}
		s.esoData["port49/encryption/e2"] = map[string]string{"value": value}
		s.applyStore()
		// The entry as the page shows it, below the one for encryption.key.
		var entry string
		for _, b := range docblocks.Lang(helmTabs(readFile(t, filepath.Join(s.root, "docs", "site", "operate", "keys", "encryption-key.md"))), "yaml") {
			if strings.Contains(b.Body, "secretKey: encryption-e2") {
				entry = b.Body
			}
		}
		if entry == "" {
			t.Fatal("the page's Helm tab has no yaml block with the entry encryption-e2")
		}
		before := s.c.Kubectl("-n", ns, "get", "secret", "port49-encryption", "-o", "jsonpath={.data.encryption\\.key}")
		writeFile(t, example.path, replaced(t, example.mine, exampleEntry, exampleEntry+strings.TrimRight(entry, "\n")+"\n"))
		out := describeUntil(tab.blockAt(esoApply, 0), func(out string) bool { return strings.Contains(out, "encryption-e2") })
		if strings.Count(out, "32 bytes") != 2 {
			t.Fatalf("the page's describe doesn't show two keys of 32 bytes: %s", kindtest.Filter(out))
		}
		if s.c.Kubectl("-n", ns, "get", "secret", "port49-encryption", "-o", "jsonpath={.data.encryption\\.key}") != before {
			t.Fatal("the first key's bytes changed when the second entry was added")
		}
	} else {
		// The way by hand: one block makes the key, one puts it into the Secret.
		if out := tab.run("create secret generic"); strings.Count(out, "32 bytes") != 2 {
			t.Fatalf("the page's describe doesn't show two keys of 32 bytes: %s", kindtest.Filter(out))
		}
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
	if eso {
		// The entry for encryption.key out of the example file, and the file applied. Run again until the file is gone from the Secret.
		writeFile(t, example.path, replaced(t, readFile(t, example.path), exampleEntry, ""))
		out := describeUntil(tab.blockAt(esoApply, 1), func(out string) bool { return !strings.Contains(out, "encryption.key:") })
		if !strings.Contains(out, "encryption-e2:") {
			t.Fatalf("the page's describe doesn't show the new key: %s", kindtest.Filter(out))
		}
		// The old file stays out when a sync is asked for: the store still holds the first key.
		// syncedResourceVersion covers the generation, labels and annotations, so it changes when the annotation is synced; refreshTime has whole
		// seconds and can read the same.
		refreshed := func() string {
			return s.c.Kubectl("-n", ns, "get", "externalsecret", "port49-encryption", "-o", "jsonpath={.status.syncedResourceVersion}")
		}
		was := refreshed()
		s.c.Kubectl("-n", ns, "annotate", "externalsecret", "port49-encryption", "force-sync="+strconv.FormatInt(time.Now().Unix(), 10), "--overwrite")
		shapetest.WaitFor(t, "the ExternalSecret to sync again when asked", 3*time.Minute, func() bool { return refreshed() != was })
		time.Sleep(20 * time.Second)
	} else if out := tab.run(`"op": "remove"`); !strings.Contains(out, "encryption-e2:") || strings.Contains(out, "encryption.key:") {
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
