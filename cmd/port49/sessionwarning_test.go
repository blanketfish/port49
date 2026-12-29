package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
)

// policy test --port49d-config counts the session warning where that port49d.yaml sends it to Junos, and says once that Junos
// does not show it.
func TestPolicyTestCountsTheSessionWarning(t *testing.T) {
	write, _ := policyKeysFixture(t)
	inv := write("junos.yaml", "devices:\n  - {name: srx-01, platform: juniper_junos, addresses: [10.20.0.8]}\n")
	// 217 bytes: under the limit alone, over it with the warning.
	pol := write("p.yaml", "platform_set: "+platform.DefaultSet+"\nscopes: [{name: all_devices, match: {}}]\n"+
		"roles: [{name: r, privilege: readonly, permit: [show **], deny: [show snmp **]}]\n"+
		"subjects: [{name: s, principal: [\"user:alice@example.com\"], username: alice, token_ttl: 60s, api: [revoke_others]}]\n"+
		"grants: [{subject: s, scope: all_devices, roles: [r]}]\n"+
		"key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: k}]\nkeys: {k: {current: {version: 1, secret_ref: env:PORT49_KEY_A}}}\n"+
		"tests:\n  - {subject: s, device: srx-01, command: \"show version\", expect: permit}\n")
	const over, notice = "Over 255 bytes may lock the user out", "notice: session.ceiling_warning_platforms in your port49d.yaml lists juniper_junos."
	for name, c := range map[string]struct {
		config string // "" for no --port49d-config
		says   string
		over   bool
		notice int
	}{
		"listed":              {"session: {ceiling_warning_platforms: [juniper_junos]}\n", "; the reply is 217 bytes, and up to 267 with the session warning.", true, 1},
		"turned off":          {"session: {ceiling_warning: 0s, ceiling_warning_platforms: [juniper_junos]}\n", "; the reply is 217 bytes\n", false, 0},
		"not listed":          {"listen: \":49\"\n", "; the reply is 217 bytes\n", false, 0},
		"no --port49d-config": {"", "; the reply is 217 bytes, and up to 269 with the session warning, if your port49d.yaml sends it to this platform: pass --port49d-config to check\n", false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			args := []string{"policy", "test", "--policy", pol, "--inventory", inv}
			if c.config != "" {
				args = append(args, "--port49d-config", write("port49d.yaml", c.config))
			}
			var out, errOut bytes.Buffer
			if code := run(args, &out, &errOut); code != 0 {
				t.Errorf("exit %d", code)
			}
			if got := out.String(); !strings.Contains(got, c.says) || strings.Contains(got, over) != c.over ||
				strings.Count(got, notice) != c.notice {
				t.Errorf("want %q, the warning %v, the notice %d times:\n%s%s", c.says, c.over, c.notice, got, errOut.String())
			}
		})
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"policy", "test", "--policy", pol, "--inventory", inv, "--port49d-config",
		write("bad.yaml", "session: {ceiling_warning: 25h}\n")}, &out, &errOut); code != 1 ||
		!strings.Contains(errOut.String(), "session.ceiling_warning is 25h0m0s") {
		t.Errorf("a setting that port49d refuses: exit %d\n%s", code, errOut.String())
	}
}
