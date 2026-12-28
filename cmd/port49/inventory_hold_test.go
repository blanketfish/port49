package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/testpki"
)

// The way through for a planned change: look at it, allow the list that was shown, or one device of it.
func TestInventorySyncShowsAndAllowsHeldChanges(t *testing.T) {
	svc := startService(t) // its limit is 0, so every change is held
	const two = "  - {name: leaf-01, platform: arista_eos, addresses: [10.0.0.1], transport: TR}\n" +
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.0.2], transport: TR}\n"
	svc.writeSource(t, strings.ReplaceAll(two, "TR", "tls"))
	svc.sync(t)
	svc.writeSource(t, strings.ReplaceAll(two, "TR", "tcp"))
	sync := func(flags ...string) (int, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := run(append([]string{"inventory", "sync", "--service", svc.url, "--ca", svc.ca, "--cert", svc.cert, "--key", svc.key},
			flags...), &out, &errOut)
		return code, out.String() + errOut.String()
	}

	code, out := sync("--dry-run", "--json")
	var res inventory.Result
	if err := json.Unmarshal([]byte(out), &res); code != 1 || err != nil || len(res.HeldID) != 16 || !res.DryRun {
		t.Fatalf("exit %d, %v: %s", code, err, out)
	}
	code, out = sync("--dry-run")
	for _, want := range []string{"dry run, nothing was published", "would hold", "from TLS to the TACACS+ key, which is less secure: 2 devices",
		"the same people may log in to them", "--allow-changes " + res.HeldID, "held: leaf-01: tls → key ", "held: leaf-02: tls → key "} {
		if code != 1 || !strings.Contains(out, want) {
			t.Errorf("exit %d, want %q in:\n%s", code, want, out)
		}
	}
	// The service names the command of its own host, which a person elsewhere doesn't have.
	if !strings.HasSuffix(out, "Here, use `port49 inventory sync` with the same flags as before in place of `port49-inventory sync`.\n") {
		t.Errorf("the last line doesn't say what to run here:\n%s", out)
	}
	if seq := svc.syncer.Current().Doc.Sequence; seq != 1 {
		t.Errorf("a dry run published bundle %d", seq)
	}

	if code, out := sync("--allow-changes", "0000000000000000"); code != 1 || !strings.Contains(out, "run `port49 inventory sync --dry-run`") {
		t.Errorf("exit %d: %s", code, out)
	}
	if code, out := sync("--allow-changes", res.HeldID, "--device", "leaf-09"); code != 1 || !strings.Contains(out, "is not on the list") {
		t.Errorf("exit %d: %s", code, out)
	}
	if code, out := sync("--allow-changes", res.HeldID, "--device", "leaf-02"); code != 0 || !strings.Contains(out, "allowed: ") ||
		!strings.Contains(out, "1 device (leaf-02)") || !strings.Contains(out, "port49 holds back every such change") {
		t.Errorf("exit %d: %s", code, out)
	}
	// The same list again: leaf-02 is done, leaf-01 is still as it was shown.
	if code, out := sync("--allow-changes", res.HeldID); code != 0 || !strings.Contains(out, "1 device (leaf-01)") {
		t.Errorf("exit %d: %s", code, out)
	}
	if code, out := sync("--allow-changes", res.HeldID); code != 0 || !strings.Contains(out, "no device has a change of this list any more") {
		t.Errorf("exit %d: %s", code, out)
	}
	if code, out := sync("--dry-run"); code != 0 || !strings.Contains(out, "nothing would change") {
		t.Errorf("exit %d: %s", code, out)
	}
}

// Two devices swap their addresses while nothing may change. Leave for one isn't enough, and the command says so and exits 1.
func TestInventorySyncNamesWhoHasAHeldAddress(t *testing.T) {
	svc := startService(t) // its limit is 0, so every change is held
	const two = "  - {name: leaf-01, platform: arista_eos, addresses: [10.0.0.A]}\n  - {name: leaf-02, platform: arista_eos, addresses: [10.0.0.B]}\n"
	svc.writeSource(t, strings.NewReplacer("0.A", "0.1", "0.B", "0.2").Replace(two))
	svc.sync(t)
	svc.writeSource(t, strings.NewReplacer("0.A", "0.2", "0.B", "0.1").Replace(two))
	sync := func(want int, flags []string, parts ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		code := run(append([]string{"inventory", "sync", "--service", svc.url, "--ca", svc.ca, "--cert", svc.cert, "--key", svc.key},
			flags...), &out, &errOut)
		for _, p := range parts {
			if code != want || !strings.Contains(out.String()+errOut.String(), p) {
				t.Errorf("exit %d, want %d and %q in:\n%s%s", code, want, p, out.String(), errOut.String())
			}
		}
		return out.String()
	}
	out := sync(1, []string{"--dry-run"}, "2 devices keep their old address", "held: leaf-01: address 10.0.0.1 → 10.0.0.2",
		"\n  port49 still treats whoever connects from 10.0.0.1 as leaf-01. The inventory says it's leaf-02 now\n",
		"\n  port49 still treats whoever connects from 10.0.0.2 as leaf-02. The inventory says it's leaf-01 now\n")
	_, after, _ := strings.Cut(out, "--allow-changes ")
	id := after[:16]
	if out := sync(1, []string{"--allow-changes", id, "--device", "leaf-01"}, "leaf-01 stays held", "Allow it together with leaf-02"); strings.Contains(out, "no device has a change") {
		t.Errorf("%s", out)
	}
	sync(0, []string{"--allow-changes", id}, "allowed: another address: 2 devices (leaf-01, leaf-02)")
}

func TestInventorySyncFlagsThatDoNotGoTogether(t *testing.T) {
	for _, flags := range [][]string{{"--dry-run", "--allow-changes", "7f3a91c2d4e5b608"}, {"--device", "leaf-01"}, {"--allow-changes", "x y"}} {
		var out, errOut bytes.Buffer
		if code := run(append([]string{"inventory", "sync", "--service", "https://inv.example", "--ca", "a", "--cert", "b", "--key", "c"},
			flags...), &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d: %s", flags, code, errOut.String())
		}
	}
}

// An older service would take a dry run for a sync if it were asked at the same path. It is told to be updated instead.
func TestInventorySyncToAnOlderServicePublishesNothing(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	pki := filepath.Join(dir, "pki")
	if err := testpki.WriteInventoryLab(pki, time.Now()); err != nil {
		t.Fatal(err)
	}
	published := 0
	url := serveAny(t, pki, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // today's API at these paths
		if r.URL.Path == "/v1/sync" {
			published++
			w.Write([]byte(`{"outcome":"published","sequence":2}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"not_found"}`))
	}))
	for _, flags := range [][]string{{"--dry-run"}, {"--allow-changes", "7f3a91c2d4e5b608"}} {
		var out, errOut bytes.Buffer
		code := run(append([]string{"inventory", "sync", "--service", url, "--ca", filepath.Join(pki, testpki.InvCA), "--cert",
			filepath.Join(pki, testpki.InvOperatorCert), "--key", filepath.Join(pki, testpki.InvOperatorKey)}, flags...), &out, &errOut)
		if code != 1 || published != 0 || !strings.Contains(errOut.String(), "older than this command") ||
			!strings.Contains(errOut.String(), "update port49-inventory") {
			t.Errorf("%v: exit %d, published %d: %s", flags, code, published, errOut.String())
		}
	}
}
