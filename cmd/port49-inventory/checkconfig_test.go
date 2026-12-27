package main

import (
	"bytes"
	"context"
	"github.com/blanketfish/port49/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

func TestCheckConfig(t *testing.T) {
	replace := func(old, new string) func(*testing.T, fixture) {
		return func(t *testing.T, f fixture) {
			t.Helper()
			raw, err := os.ReadFile(f.cfg)
			if err != nil || !strings.Contains(string(raw), old) {
				t.Fatalf("%v: no %q in the config", err, old)
			}
			if err := os.WriteFile(f.cfg, []byte(strings.Replace(string(raw), old, new, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write := func(path func(fixture) string, body string, mode os.FileMode) func(*testing.T, fixture) {
		return func(t *testing.T, f fixture) {
			t.Helper()
			if err := os.WriteFile(path(f), []byte(body), mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path(f), mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	state := func(mode os.FileMode) func(*testing.T, fixture) {
		return func(t *testing.T, f fixture) {
			t.Helper()
			dir := filepath.Join(f.dir, "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(dir, 0o700) })
		}
	}
	in := func(name string) func(fixture) string {
		return func(f fixture) string { return filepath.Join(f.dir, name) }
	}
	netbox := func(ref string) func(*testing.T, fixture) {
		return func(t *testing.T, f fixture) {
			t.Helper()
			raw, err := os.ReadFile(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			raw = append(bytes.TrimSuffix(bytes.TrimSpace(raw), []byte("]")), []byte(", {name: nb, type: netbox, url: \"https://netbox.test\", ca_file: "+
				filepath.Join(f.pki, testpki.InvCA)+", token_secret_ref: \""+strings.ReplaceAll(ref, "DIR", f.dir)+"\"}]\n")...)
			if err := os.WriteFile(f.cfg, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		edit     func(*testing.T, fixture)
		refusals int
		want     []string
	}{
		"a good config":             {func(*testing.T, fixture) {}, 0, []string{"0 refusals, 2 not checked; the offline checks pass"}},
		"an unknown key":            {replace("state_dir:", "nope: 1\nstate_dir:"), 1, []string{"an unknown field", "a start would fail"}},
		"no signing key":            {func(t *testing.T, f fixture) { os.Remove(in("signing.key")(f)) }, 1, []string{"signing_key_file "}},
		"a signing key for all":     {func(t *testing.T, f fixture) { os.Chmod(in("signing.key")(f), 0o644) }, 1, []string{"signing_key_file "}},
		"the same CA twice":         {replace(testpki.InvSyncerCA, testpki.InvCA), 1, []string{"are the same CA"}},
		"a broken policy":           {write(in("policy.yaml"), "roles: [", 0o600), 0, []string{"warning: policy_file ", "a start would go on"}},
		"a broken file source":      {write(in("inventory.yaml"), "devices: [", 0o644), 0, []string{"warning: sync[0] (lab_file): "}},
		"a state_dir for others":    {state(0o770), 0, []string{"warning: state_dir ", "has mode 0770. Set it to 0700", "`port49-inventory sync` won't work"}},
		"a state_dir without write": {state(0o500), 1, []string{"can't write to"}},
		"a closed state_dir":        {state(0o700), 0, []string{"0 refusals, 2 not checked"}},
		"no token file":             {netbox("file:DIR/token"), 1, []string{"sync[1]", "token_secret_ref"}},
		"a token file that is far too long": {func(t *testing.T, f fixture) {
			write(in("token"), strings.Repeat("x", 1<<14), 0o600)(t, f)
			netbox("file:DIR/token")(t, f)
		}, 1, []string{"token_secret_ref names a secret that is not "}},
		"a token of the service's environment": {netbox("env:PORT49_NETBOX_TOKEN_NOT_SET"), 0,
			[]string{"an env: reference", "sync[1]", "0 refusals, 3 not checked"}},
		"the default tag": {netbox("env:PORT49_NETBOX_TOKEN_NOT_SET"), 0,
			[]string{`check-config: source nb reads the devices that have the tag "port49" (the default; filter.tags changes it)`}},
		"a written tag list": {func(t *testing.T, f fixture) {
			netbox("env:PORT49_NETBOX_TOKEN_NOT_SET")(t, f)
			replace(`type: netbox,`, `type: netbox, filter: {tags: [edge]},`)(t, f)
		}, 0, []string{`check-config: source nb reads the devices that have the tags "edge"`}},
		"an empty tag list": {func(t *testing.T, f fixture) {
			netbox("env:PORT49_NETBOX_TOKEN_NOT_SET")(t, f)
			replace(`type: netbox,`, `type: netbox, filter: {tags: []},`)(t, f)
		}, 0, []string{`check-config: source nb reads every device (filter.tags is [])`}},
		"a mirror": {replace("state_dir:", "mirror_dir: /nowhere\nstate_dir:"), 0, []string{"mirror_dir /nowhere"}},
	} {
		t.Run(name, func(t *testing.T) {
			if os.Geteuid() == 0 && name == "a state_dir without write" {
				t.Skip("root may write anywhere")
			}
			f := newFixture(t, 0o600)
			c.edit(t, f)
			before := tree(t, f.dir)
			var out strings.Builder
			if n := checkConfig(f.cfg, &out); n != c.refusals {
				t.Errorf("%d refusals, want %d: %s", n, c.refusals, out.String())
			}
			for _, want := range c.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("want %q in:\n%s", want, out.String())
				}
			}
			if after := tree(t, f.dir); after != before {
				t.Errorf("it changed a file:\n%s\n%s", before, after)
			}
		})
	}
}

// tree is each path under dir with its mode and its time.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.Walk(dir, func(path string, fi os.FileInfo, err error) error {
		if fi != nil {
			b.WriteString(path + " " + fi.Mode().String() + " " + fi.ModTime().Format(time.RFC3339Nano) + "\n")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The token is a secret: check-config finds its file and its size, and never has its text.
func TestCheckConfigReadsNoSecret(t *testing.T) {
	f := newFixture(t, 0o600)
	for _, name := range []string{"signing.key", filepath.Join("pki", testpki.InvServerKey)} {
		// Garbage where a key is: only a reader would mind.
		if err := os.WriteFile(filepath.Join(f.dir, name), []byte("garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out strings.Builder
	if n := checkConfig(f.cfg, &out); n != 0 || strings.Contains(out.String(), "garbage") {
		t.Fatalf("%d: %s", n, out.String())
	}
}

// dropLine takes the config line that starts with prefix out of the fixture's file.
func dropLine(t *testing.T, f fixture, prefix string) {
	t.Helper()
	raw, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	n := 0
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
			continue
		}
		kept = append(kept, l)
	}
	if n != 1 {
		t.Fatalf("%d lines start with %q", n, prefix)
	}
	if err := os.WriteFile(f.cfg, []byte(strings.Join(kept, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// check-config prints every path in use, and marks the ones the config left to a default.
func TestCheckConfigMarksThePathsItTookFromTheLayout(t *testing.T) {
	f := newFixture(t, 0o600)
	dropLine(t, f, "policy_file:")
	l := config.Layout
	l.Etc = f.dir // policy.yaml is there
	defer config.UseLayout(l)()
	var out strings.Builder
	if n := checkConfig(f.cfg, &out); n != 0 {
		t.Fatalf("%d refusals: %s", n, out.String())
	}
	for _, want := range []string{
		"port49-inventory check-config: path policy_file: " + filepath.Join(f.dir, "policy.yaml") + " (default)\n",
		"port49-inventory check-config: path signing_key_file: " + filepath.Join(f.dir, "signing.key") + "\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}

// A default with nothing at it is a refusal that says so, in check-config and at the start.
func TestAMissingDefaultFileIsRefusedByCheckConfigAndTheStart(t *testing.T) {
	f := newFixture(t, 0o600)
	dropLine(t, f, "policy_file:")
	l := config.Layout
	l.Etc = filepath.Join(f.dir, "no-etc")
	defer config.UseLayout(l)()
	want := "policy_file is not set, so the default " + filepath.Join(l.Etc, "policy.yaml") + " is used"
	var out strings.Builder
	if n := checkConfig(f.cfg, &out); n == 0 || !strings.Contains(out.String(), want) ||
		!strings.Contains(out.String(), "or set policy_file to the one you use") {
		t.Fatalf("%d refusals:\n%s", n, out.String())
	}
	err := run(context.Background(), f.cfg, make(chan os.Signal))
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("the start: %v", err)
	}
}
