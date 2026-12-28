package policy

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
)

// A policy on a set older than the newest one this port49 has is told so, in one line with the command to run. A
// policy on the newest, or on a set newer than this port49 has, is told nothing.
func TestOlderSetNotice(t *testing.T) {
	body := scopeOK + roleOK + subjOK + grantOK
	newer := env()
	newer.Sets = map[string]map[string]platform.Dialect{"9.0.0": {}}
	newer.Generics = map[string]platform.Dialect{"9.0.0": {}}
	for _, c := range []struct {
		name, set string
		env       Env
		want      string
	}{
		{"an older set", platformtest.Version, env(), "this policy uses platform set " + platformtest.Version + ", and the newest in this port49 is " +
			platform.DefaultSet + ". Nothing changes until you move. To see what would change, run port49 platform upgrade " +
			"--policy /a/policy.yaml --inventory '/a b/it'\\''s.yaml' --to " + platform.DefaultSet},
		{"the newest set", platform.DefaultSet, env(), ""},
		{"a set newer than this port49 has", "9.0.0", newer, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := Parse(body2(c.set, body), c.env)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.OlderSetNotice("/a/policy.yaml", "/a b/it's.yaml"); got != c.want {
				t.Errorf("notice %q, want %q", got, c.want)
			}
			if strings.Contains(c.want, "\n") {
				t.Error("the notice is one line")
			}
		})
	}
}
