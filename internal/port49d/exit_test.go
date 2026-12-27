package port49d

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A start that fails after the metrics listener is up says why, as its last line, and exits 1: the cause here is a policy
// whose device key is outside key_secret_refs, which is what a Compose policy is on a chart that mounts the keys elsewhere.
func TestAStartThatFailsSaysWhyAndExitsOne(t *testing.T) {
	var out syncBuffer
	e, o := stderr, stdout
	stderr, stdout = &out, &syncBuffer{}
	t.Cleanup(func() { stderr, stdout = e, o })
	dir := safeDir(t)
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keys := filepath.Join(dir, "keys")
	if err := os.Mkdir(keys, 0o750); err != nil {
		t.Fatal(err)
	}
	write("enc.key", string(make([]byte, 32)), 0o400)
	write("inventory.yaml", "devices:\n  - {name: smoke1, platform: arista_eos, addresses: [127.0.0.1]}\n", 0o644)
	pol, err := os.ReadFile("../../deploy/compose/config/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// the policy names /etc/port49/keys/..., and the config allows only keys under dir/keys
	write("policy.yaml", strings.ReplaceAll(string(pol), "172.30.49.0/24", "127.0.0.0/8"), 0o644)
	cfg := write("port49d.yaml", "listen: 127.0.0.1:0\nmetrics_listen: 127.0.0.1:0\n"+
		"encryption: {current: {id: c1, secret_ref: \"file:"+filepath.Join(dir, "enc.key")+"\"}}\n"+
		"inventory_file: "+filepath.Join(dir, "inventory.yaml")+"\n"+
		"policy: {file: "+filepath.Join(dir, "policy.yaml")+"}\n"+
		"key_secret_refs: {file_dir: "+keys+"}\n"+
		"accounting: {spool_path: "+filepath.Join(dir, "acct.jsonl")+"}\n", 0o600)
	if code := Main([]string{"--config", cfg}); code != 1 {
		t.Fatalf("exit %d", code)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	last := lines[len(lines)-1]
	if len(lines) < 2 || !strings.HasPrefix(last, "port49d: ") || !strings.Contains(last, "outside key_secret_refs") {
		t.Fatalf("the last line says nothing of why it stopped:\n%s", out.String())
	}
}

// An error with no text still says that it stopped, and that it is a bug.
func TestAnExitWithAnErrorWithNoTextSaysSo(t *testing.T) {
	var out syncBuffer
	e := stderr
	stderr = &out
	t.Cleanup(func() { stderr = e })
	sayExit("port49d", errors.New(""))
	if got := out.String(); !strings.HasPrefix(got, "port49d: stopped with an error that has no text") {
		t.Fatalf("%q", got)
	}
}
