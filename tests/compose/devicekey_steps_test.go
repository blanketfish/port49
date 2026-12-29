//go:build compose

package compose

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const putInPlacePage = "../../docs/site/operate/policy/put-in-place.md"

// deviceKeyStepsOnTheStack is steps 2 to 6 of "Rotate a device key" (operate/keys/device-key.md), Containers tab, after the page's step 1 has made tacacs_v2 in
// the volume: the page's yaml (its names read as the stack's: the key set k, the files tacacs_v1 and tacacs_v2, the last day tomorrow) in config/policy.yaml,
// "Put a policy in place" (setup, both check-configs, the check of the logs), port49d's `version 2 added` with no restart, a device login with each key,
// the page's log block and `port49 keys status` (smoke1 on the old version, then on the new), the accept lines out and `version 1 removed`, the page's
// block that deletes the old file; at the end the new key logs in and the old one is refused.
func deviceKeyStepsOnTheStack(t *testing.T, s stack, v2 []byte) {
	t.Helper()
	page := keyRotationPage
	put, _, ok1 := containerBlocks(t, putInPlacePage, "## Steps")
	five, _, ok5 := containerBlocks(t, keysFromLogsPage, "## Who still has an old TACACS+ key, from the logs {#keys-from-logs}")
	six, _, ok6 := containerBlocks(t, page, "## 6. Take the old key away")
	if !ok1 || !ok5 || !ok6 || len(put) != 2 || len(five) != 1 || len(six) != 1 {
		t.Fatalf("the Containers tabs have %d (put in place), %d (step 5) and %d (step 6) blocks, want 2, 1 and 1 (tabs found: %t %t %t)", len(put), len(five), len(six), ok1, ok5, ok6)
	}
	setupAndCheck, check := put[0], put[1]
	body, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	var yml string
	for _, blk := range shBlocksOfYAML(string(body)) {
		if strings.HasPrefix(blk, "keys:") {
			yml = blk
		}
	}
	if yml == "" {
		t.Fatal("the page has no policy.yaml block that starts with keys:")
	}
	tomorrow := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02")
	withAccept := regexp.MustCompile(`retire_after: "[0-9-]+"`).ReplaceAllString(replaced(t, yml, "example-v1", "tacacs_v1", "example-v2", "tacacs_v2", "  example:", "  k:"), `retire_after: "`+tomorrow+`"`)

	r := newRestoreRun(t, s)
	if err := os.Symlink(s.config, filepath.Join(r.dir, "config")); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if out, err := exec.Command("go", "build", "-o", filepath.Join(bin, "port49"), "../../cmd/port49").CombinedOutput(); err != nil {
		t.Fatalf("building the port49 client for the page's command: %v\n%s", err, out)
	}
	withPath := func(script string) string { return "PATH=" + bin + ":$PATH; " + script }
	policyPath := filepath.Join(s.config, "policy.yaml")
	orig, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	keysAt := strings.Index(string(orig), "\nkeys:\n")
	if keysAt < 0 || strings.Contains(string(orig)[keysAt+1:], "\n\n") || strings.Count(string(orig), "\nkeys:\n") != 1 {
		t.Fatal("the stack's policy does not end with its one keys: block")
	}
	policyWith := func(keys string) string { return string(orig)[:keysAt+1] + keys }
	t.Cleanup(func() { os.WriteFile(policyPath, orig, 0o644) })

	v1, err := os.ReadFile(filepath.Join(s.local, "keys", "tacacs_v1"))
	if err != nil {
		t.Fatal(err)
	}
	key1, key2 := []byte(strings.TrimSuffix(string(v1), "\n")), []byte(strings.TrimSuffix(string(v2), "\n"))
	brokerDir := filepath.Join(s.local, "broker")
	try := func(key []byte, tok string) bool {
		st, err := shapetest.Device{T: t, Addr: "127.0.0.1:49", Key: key}.TryLogin("alice", tok)
		return err == nil && st == wire.AuthenStatusPass
	}
	waitLogin := func(what string, key []byte) {
		t.Helper()
		tok := shapetest.MintAfterStart(t, brokerDir, "127.0.0.1:8443", "smoke1") // a wrong key's refusal leaves a token unused: one token is tried until the answer comes
		shapetest.WaitFor(t, what, 90*time.Second, func() bool { return try(key, tok) })
	}
	s.ready("127.0.0.1:9050")
	waitLogin("a login with the first key at the start", key1)
	ids := func() string {
		a, _ := exec.Command("docker", "compose", "-p", project, "-f", s.file, "ps", "-q", "port49d").Output()
		return string(a)
	}
	was := ids()

	// 2 and 3: the page's policy, put in place with the page's blocks.
	if err := os.WriteFile(policyPath, []byte(policyWith(withAccept)), 0o644); err != nil {
		t.Fatal(err)
	}
	r.must("put in place: setup and the two check-configs", setupAndCheck)
	shapetest.WaitFor(t, "port49d to log `version 2 added`", 90*time.Second, func() bool {
		return strings.Contains(s.run("logs", "--no-color", "port49d"), "version 2 added")
	})
	r.must("put in place: the check", check)
	if ids() != was {
		t.Fatal("port49d was recreated while the policy was put in place")
	}
	waitLogin("the old key to log in while it is accepted", key1)
	waitLogin("the new key to log in", key2)

	// 5: the log, and the report: smoke1 used the old key last, then the new.
	status := func() string {
		t.Helper()
		r.must("step 5, the log", withPath(five[0]))
		if err := os.WriteFile(filepath.Join(r.dir, "policy.yaml"), []byte(policyWith(withAccept)), 0o644); err != nil {
			t.Fatal(err)
		}
		inv, err := os.ReadFile(filepath.Join(s.config, "inventory.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.dir, "inventory.yaml"), inv, 0o644); err != nil {
			t.Fatal(err)
		}
		return r.must("step 5, port49 keys status", withPath("port49 keys status --policy policy.yaml --inventory inventory.yaml port49d-a.log"))
	}
	waitLogin("the old key to log in once more, last", key1)
	if rep := status(); !strings.Contains(rep, "rotation not finished: smoke1") {
		t.Fatalf("keys status with the last login on the old key does not say the rotation is not finished for smoke1:\n%s", rep)
	}
	waitLogin("the new key to log in last", key2)
	if rep := status(); strings.Contains(rep, "rotation not finished") {
		t.Fatalf("keys status after the last login with the new key still says the rotation is not finished:\n%s", rep)
	}

	// 6: the accept lines out, put in place, `version 1 removed`, then the old file.
	onlyNew := strings.Split(withAccept, "    accept:")[0]
	if err := os.WriteFile(policyPath, []byte(policyWith(onlyNew)), 0o644); err != nil {
		t.Fatal(err)
	}
	r.must("put in place again", setupAndCheck)
	shapetest.WaitFor(t, "port49d to log `version 1 removed`", 90*time.Second, func() bool {
		return strings.Contains(s.run("logs", "--no-color", "port49d"), "version 1 removed")
	})
	r.must("step 6, the old file", replaced(t, six[0], "port49_port49d-keys", project+"_port49d-keys"))
	if _, err := os.Stat(filepath.Join(s.local, "keys", "tacacs_v1")); err == nil {
		t.Fatal("the page's command left local/keys/tacacs_v1")
	}
	waitLogin("the new key to log in at the end", key2)
	if try(key1, shapetest.MintAfterStart(t, brokerDir, "127.0.0.1:8443", "smoke1")) {
		t.Fatal("the old key still logs in after step 6")
	}
	waitLogin("the new key to log in after the old one was refused", key2)
}

// shBlocksOfYAML is the yaml blocks of a page, as written.
func shBlocksOfYAML(text string) []string {
	var out []string
	for _, b := range yamlBodies(text) {
		out = append(out, b)
	}
	return out
}

func yamlBodies(text string) []string {
	var out []string
	for _, b := range docblocks.Lang(text, "yaml") {
		out = append(out, b.Body)
	}
	return out
}
