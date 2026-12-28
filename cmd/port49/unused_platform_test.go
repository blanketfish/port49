package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
	"github.com/blanketfish/port49/internal/policy"
)

// Both commands say why they ask nothing about a platform no device has, and what the inventory they looked at has: a
// wrong file can only be seen by a reader.
func TestAMovedSetSaysWhatItDidNotAskAbout(t *testing.T) {
	const (
		unused = "no device in the inventory has this platform"
		stop   = "if you do have juniper_junos devices in use, don't deploy this policy: they are missing from this inventory, and the move can lock " +
			"people out of them. Use the inventory that port49d has now. If you run the inventory service, port49 inventory export " +
			"saves it. Then read " + policy.JunosClassesPage + "\n"
		gate = "port49 policy diff fails on the move until every gated entry above"
	)
	for _, c := range []struct {
		what, inventory, from, to string
		code                      int // policy diff's
		want, never               []string
	}{
		{"only Junos", "  - {name: a, platform: juniper_junos, addresses: [10.0.0.1]}\n", "0.9.0", "1.4.0", 1,
			[]string{unused, "inventory: 1 device: 1 juniper_junos. Check that no platform you use is missing\n"},
			[]string{"if you do have", "Did you mean"}},
		{"Arista and a misspelled one", "  - {name: a, platform: arista_eos, addresses: [10.0.0.1]}\n" +
			"  - {name: b, platform: Arista-EOS, addresses: [10.0.0.2]}\n  - {name: c, platform: arista_eos, addresses: [10.0.0.3]}\n",
			"0.9.0", "1.4.0", 1,
			[]string{"inventory: 3 devices: 1 Arista-EOS, 2 arista_eos. Check that no platform you use is missing. " +
				"port49 has no settings for Arista-EOS. Did you mean arista_eos?\n", stop}, nil},
		{"one Arista", "  - {name: a, platform: arista_eos, addresses: [10.0.0.1]}\n", "0.9.0", "1.4.0", 1,
			[]string{unused, "{platform: arista_eos, field: config_checks,"}, []string{"{platform: cisco_iosxe,"}},
		// NX-OS is the same in both sets: a move asks for nothing, and policy diff ends 0.
		{"only NX-OS", "  - {name: a, platform: cisco_nxos, addresses: [10.0.0.1]}\n", "0.9.0", "1.4.0", 0,
			[]string{unused}, []string{"under acknowledge:", "{platform: cisco_nxos,"}},
		{"no devices", "", "0.9.0", "1.4.0", 1,
			[]string{"inventory: it has no devices, so port49 asks about every platform. Check that it is the right file\n",
				"{platform: juniper_junos, field: bits,"}, []string{unused, "if you do have"}},
		{"back", "  - {name: a, platform: arista_eos, addresses: [10.0.0.1]}\n", "1.4.0", "0.9.0", 1,
			[]string{"{platform: juniper_junos, field: command_projection,"}, []string{unused, "inventory: "}},
	} {
		t.Run(c.what, func(t *testing.T) {
			pol, _ := policyFixture(t)
			body := string(readFile(t, pol))
			body, _, _ = strings.Cut(body, "tests:\n")
			body = strings.Replace(body, "platform_set: 1.4.0\n", "", 1) // the pins below are the case's own
			dir := t.TempDir()
			write := func(name, text string) string {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			}
			groups := "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: k}]\n"
			inv := write("inventory.yaml", "devices:\n"+c.inventory+groups)
			if c.inventory == "" {
				inv = write("inventory.yaml", "devices: []\n"+groups)
			}
			was, is := write("old.yaml", "platform_set: "+c.from+"\n"+body), write("new.yaml", "platform_set: "+c.to+"\n"+body)
			for _, cmd := range []struct {
				args []string
				code int
			}{
				{[]string{"platform", "upgrade", "--policy", was, "--inventory", inv, "--to", c.to}, 0},
				{[]string{"policy", "diff", "--old", was, "--new", is, "--inventory", inv}, c.code},
			} {
				var out, errb bytes.Buffer
				if code := run(cmd.args, &out, &errb); code != cmd.code {
					t.Errorf("%s: exit %d, want %d\n%s%s", cmd.args[0], code, cmd.code, out.String(), errb.String())
				}
				for _, want := range c.want {
					if !strings.Contains(out.String(), want) {
						t.Errorf("%s: missing %q in\n%s", cmd.args[0], want, out.String())
					}
				}
				for _, never := range c.never {
					if strings.Contains(out.String(), never) {
						t.Errorf("%s: has %q\n%s", cmd.args[0], never, out.String())
					}
				}
				if cmd.args[0] == "platform" && strings.Contains(out.String(), gate) != (c.code == 1) {
					t.Errorf("the upgrade report foretells the wrong end of policy diff:\n%s", out.String())
				}
			}
		})
	}
}

// With --write the file is changed by the time anyone reads the report, and port49d may have loaded it.
func TestAWrittenMoveSaysHowToUndoIt(t *testing.T) {
	for _, c := range []struct{ pin, to, inventory, undo string }{
		{"platform_set: " + platformtest.Version + "\n", platform.DefaultSet, "arista_eos", "put platform_set back to " + platformtest.Version + " now"},
		{"platform_set: " + platform.DefaultSet + "\n", platformtest.Version, "arista_eos", ""},
		{"platform_set: " + platformtest.Version + "\n", platform.DefaultSet, "juniper_junos", ""},
	} {
		pol, inv := policyFixture(t)
		for path, edit := range map[string]func(string) string{
			pol: func(s string) string {
				s, _, _ = strings.Cut(s, "tests:\n")
				return c.pin + strings.Replace(s, "platform_set: 1.4.0\n", "", 1)
			},
			inv: func(s string) string { return strings.ReplaceAll(s, "arista_eos", c.inventory) },
		} {
			if err := os.WriteFile(path, []byte(edit(string(readFile(t, path)))), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		args := []string{"platform", "upgrade", "--policy", pol, "--inventory", inv, "--to", c.to}
		for _, write := range []bool{false, true} {
			var out, errb bytes.Buffer
			if write {
				args = append(args, "--write")
			}
			if code := run(args, &out, &errb); code != 0 {
				t.Fatalf("exit %d: %s", code, errb.String())
			}
			if said := strings.Contains(out.String(), "is already changed"); said != (write && c.undo != "") ||
				said && !strings.HasSuffix(out.String(), c.undo+"\n") {
				t.Errorf("%q on %s, --write %v:\n%s", c.pin, c.inventory, write, out.String())
			}
		}
	}
}
