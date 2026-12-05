package port49d

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/secretref"
)

// writeMode writes body to dir/name at exactly mode.
func writeMode(t *testing.T, dir, name, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// check refuses what build refuses, in build's words, and every fault, not the first: a reference outside
// key_secret_refs, a missing file, a world-readable one, and an env: one, which is recorded, not refused.
func TestCheckRefusesEveryKeyFaultInBuildsWords(t *testing.T) {
	dir := safeDir(t)
	allow := secretref.Allowance{EnvPrefix: "PORT49_KEY_", FileDir: dir}
	worldReadable := writeMode(t, dir, "wide", "not-a-real-secret", 0o644)
	current := map[string]string{
		"a": "{version: 1, secret_ref: file:/etc/elsewhere}",
		"b": "{version: 1, secret_ref: file:" + filepath.Join(dir, "gone") + "}",
		"c": "{version: 1, secret_ref: file:" + worldReadable + "}",
		"d": "{version: 1, secret_ref: env:PORT49_KEY_D}",
	}
	var all strings.Builder
	all.WriteString("keys:\n")
	for _, ref := range []string{"a", "b", "c", "d"} {
		all.WriteString("  " + ref + ":\n    current: " + current[ref] + "\n")
	}
	res := secretref.NewChecking()
	errs := newLiveKeys(res, allow).check(keyedPolicy(t, all.String()))
	if len(errs) != 3 {
		t.Fatalf("want 3 refusals, got %d: %v", len(errs), errs)
	}
	for i, ref := range []string{"a", "b", "c"} {
		one := keyedPolicy(t, "keys:\n  "+ref+":\n    current: "+current[ref]+"\n")
		_, berr := newLiveKeys(secretref.New(), allow).build(one)
		if berr == nil || berr.Error() != errs[i].Error() {
			t.Errorf("%s: build %v, check %v", ref, berr, errs[i])
		}
	}
	if got := res.Unchecked(); !slices.Equal(got, []string{"keys.d version 1 secret_ref"}) {
		t.Fatalf("Unchecked %q", got)
	}
}

// check holds nothing and puts nothing: a build after it still reads the file.
func TestCheckHoldsNothing(t *testing.T) {
	dir := safeDir(t)
	allow := secretref.Allowance{EnvPrefix: "PORT49_KEY_", FileDir: dir}
	f := writeMode(t, dir, "k", "not-a-real-secret\n", 0o600)
	pol := keyedPolicy(t, "keys:\n  k:\n    current: {version: 1, secret_ref: file:"+f+"}\n")
	k := newLiveKeys(secretref.NewChecking(), allow)
	if errs := k.check(pol); len(errs) != 0 {
		t.Fatal(errs)
	}
	if len(k.held) != 0 || len(k.seen) != 0 {
		t.Fatalf("check held %d secrets and saw %d keys", len(k.held), len(k.seen))
	}
}

// The reload path is build, so a reload still refuses a missing key file with the start's line.
func TestAReloadRefusesAMissingKeyFileInTheStartsWords(t *testing.T) {
	t.Setenv("PORT49_KEY_RUN", "run-test-secret")
	dir := safeDir(t)
	allow := secretref.Allowance{EnvPrefix: "PORT49_KEY_", FileDir: dir}
	rig := newReloadRig(t, minimalPolicy)
	rig.r.keys = newLiveKeys(secretref.New(), allow)
	kb, err := rig.r.keys.build(rig.b.Policy.Load())
	if err != nil {
		t.Fatal(err)
	}
	rig.r.keys.put(kb)
	v2 := filepath.Join(dir, "v2")
	body := strings.Replace(minimalPolicy, runKeys, "keys:\n  k:\n    current: {version: 2, secret_ref: file:"+
		v2+"}\n    accept: [{version: 1, secret_ref: env:PORT49_KEY_RUN, retire_after: 2099-01-01}]\n"+labKeyRun, 1)
	pol, err := policy.Parse([]byte(body), policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	_, berr := newLiveKeys(secretref.New(), allow).build(pol)
	if berr == nil {
		t.Fatal("build accepted a missing key file")
	}
	rig.write(t, body)
	rig.pollTwice()
	rig.with(func() { rig.r.poll(context.Background()) })
	if !strings.Contains(rig.out.String(), berr.Error()) {
		t.Fatalf("the reload's refusal lacks build's text %q:\n%s", berr, rig.out.String())
	}
}
