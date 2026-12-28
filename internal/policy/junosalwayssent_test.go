package policy

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
)

// On the shipped set Junos always gets its rules: no platforms: block can turn that off. A block that starts from
// nothing, one that empties command_projection, and one that leaves the key out are each refused or keep the projection.
func TestNoBlockStopsTheRulesToJunos(t *testing.T) {
	rest := scopeOK + roleOK + subjOK + grantOK
	const names = "[local-user-name, user-permissions, allow-commands, deny-commands, allow-configuration, " +
		"deny-configuration, allow-commands-regexps, deny-commands-regexps, allow-configuration-regexps, " +
		"deny-configuration-regexps]"
	for name, block := range map[string]string{
		"replace: true with the full privilege_attributes": "  juniper_junos:\n    replace: true\n    supports: [session]\n" +
			"    privilege_attributes: " + names + "\n",
		"an empty command_projection": "  juniper_junos:\n    command_projection: \"\"\n",
	} {
		_, err := parseSet([]byte("platform_set: "+platform.DefaultSet+"\nplatforms:\n"+block+rest), env())
		if err == nil || !strings.Contains(err.Error(), "platforms.juniper_junos.") {
			t.Errorf("%s: %v, want a refusal naming the platform", name, err)
		}
	}
	p, err := parseSet([]byte("platform_set: "+platform.DefaultSet+"\nplatforms:\n  juniper_junos: {shows_server_msg: false}\n"+rest), env())
	if err != nil || !p.Dialect("juniper_junos").Projected() {
		t.Errorf("a block with no command_projection key: %v", err)
	}
}
