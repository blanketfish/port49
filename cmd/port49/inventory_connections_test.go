package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// port49 inventory diff refuses what port49d refuses, with the ID that lets it through.
func TestInventoryDiffCountsChangedKeys(t *testing.T) {
	_, pol, _, write := diffFiles(t)
	pinned := func(key string, n int) string {
		var b strings.Builder
		b.WriteString("devices:\n")
		for i := 1; i <= n; i++ {
			d := string(rune('0' + i))
			b.WriteString("  - {name: sw" + d + ", platform: arista_eos, addresses: [10.0.1." + d + "], key_ref: " + key + "}\n")
		}
		return b.String()
	}
	diff := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := run(append([]string{"inventory", "diff", "--policy", pol}, args...), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	old, new := write("k1.yaml", pinned("prod_key", 4)), write("k2.yaml", pinned("lab_key", 4))
	code, out := diff("--old", old, "--new", new)
	m := regexp.MustCompile(`inventory\.approve_changes: ([0-9a-f]{16}) in port49d\.yaml`).FindStringSubmatch(out)
	if code != 1 || m == nil || !strings.Contains(out, "refused: the new inventory gives 4 devices another TACACS+ key, "+
		"transport or address, more than inventory.max_connection_changes (3): key prod_key → lab_key: 4 devices (sw1, sw2, sw3, sw4)") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if code, out := diff("--max-connection-changes", "4", "--old", old, "--new", new); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	cfg := write("allow.yaml", "inventory: {approve_changes: "+m[1]+"}\n")
	if code, out := diff("--port49d-config", cfg, "--old", old, "--new", new); code != 0 {
		t.Fatalf("the ID is not read from the config: exit %d: %s", code, out)
	}
	if code, _ := diff("--port49d-config", cfg, "--old", new, "--new", old); code != 1 {
		t.Fatal("the ID lets the way back through")
	}
	for _, args := range [][]string{{"--max-connection-changes", "-1"}, {"--port49d-config", cfg, "--max-connection-changes", "4"}} {
		if code, out := diff(append(args, "--old", old, "--new", new)...); code != 2 {
			t.Fatalf("%v: exit %d: %s", args, code, out)
		}
	}
}
