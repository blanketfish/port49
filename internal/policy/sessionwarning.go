package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/platform"
)

// SessionWarning is session.ceiling_warning and session.ceiling_warning_platforms (spec §5.6): port49d adds a warning to
// a permit on these platforms when the session ends within Within.
type SessionWarning struct {
	Within    time.Duration
	Platforms []string
}

// longestSessionWarning bounds the warning where port49d.yaml was not read.
var longestSessionWarning = len(platform.SessionWarning(platform.MaxCeilingWarning))

// sessionWarningBytes is the most the session warning adds to a login reply on a platform, for someone whose roles set
// age, and whether port49d.yaml was read to know it. A session with no end carries none, and one that ends sooner than
// Within never has more than its own length left.
func (p *Policy) sessionWarningBytes(name string, age SessionAge) (n int, known bool) {
	w := p.env.SessionWarning
	switch {
	case age.Never:
		return 0, true
	case w == nil:
		return longestSessionWarning, false
	case w.Within <= 0 || !platform.CeilingWarning(name, w.Platforms):
		return 0, true
	case age.Least > 0:
		return len(platform.SessionWarning(min(w.Within, age.Least))), true
	}
	return len(platform.SessionWarning(w.Within)), true
}

// SessionWarningNotice says that port49d.yaml makes the login replies of Junos devices longer for a warning that Junos
// did not show (L34); "" where it does not, or was not read.
func (p *Policy) SessionWarningNotice() string {
	w := p.env.SessionWarning
	if w == nil || w.Within <= 0 {
		return ""
	}
	var on []string
	for _, d := range p.env.Devices {
		if name := platform.Name(d.Platform); p.dialect(d.Platform).Projected() && platform.CeilingWarning(d.Platform, w.Platforms) &&
			!slices.Contains(on, name) {
			on = append(on, name)
		}
	}
	if len(on) == 0 {
		return ""
	}
	slices.Sort(on)
	names := strings.Join(on, " and ")
	return fmt.Sprintf("session.ceiling_warning_platforms in your port49d.yaml lists %s. In a login shortly before the session "+
		"ends, that makes the reply up to %d bytes longer. Junos did not show this warning in our tests, so you lose nothing "+
		"if you take %s off the list", names, len(platform.SessionWarning(w.Within)), names)
}

// OlderSetNotice says that port49 has a newer platform set than the policy names, or "". It is never a finding: a policy
// may stay on its set for as long as port49 has it.
// The command it names is written with the policy file and the inventory file that were loaded, quoted for a shell where
// they need it, so that it runs as printed.
func (p *Policy) OlderSetNotice(policyFile, inventoryFile string) string {
	cmd := p.UpgradeCommand(policyFile, inventoryFile)
	if cmd == "" {
		return ""
	}
	return fmt.Sprintf("this policy uses platform set %s, and the newest in this port49 is %s. Nothing changes until you "+
		"move. To see what would change, run %s", p.set, platform.DefaultSet, cmd)
}

// UpgradeCommand is the command that shows what moving the policy to the newest platform set would change, written
// for a shell with the files given, or "" when the policy is already on the newest.
func (p *Policy) UpgradeCommand(policyFile, inventoryFile string) string {
	if !platform.NewerSet(p.set, platform.DefaultSet) {
		return ""
	}
	return fmt.Sprintf("port49 platform upgrade --policy %s --inventory %s --to %s",
		shellWord(policyFile), shellWord(inventoryFile), platform.DefaultSet)
}

// shellWord is s as one word of a POSIX shell: as it is when it has only safe characters, else in single quotes.
func shellWord(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-+=:,./@%", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
