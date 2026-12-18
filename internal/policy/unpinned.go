package policy

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/blanketfish/port49/internal/platform"
)

// What a report says of a platform that is sent no command rules. The set notice and UnenforcedRules share it.
const (
	rulesNotSent = "the permit and deny rules"
	deviceRules  = "what a user can run there depends on the login class on the device and on any attributes: in this policy"
)

// JunosSetSteps is the page with the order of the move that first sends a Junos device its command rules. Done in
// another order it leaves people logged in with almost nothing they can run, so a message links to the steps and
// gives none of them.
const JunosSetSteps = "https://blanketfish.github.io/port49/latest/admin/platform-sets/#junos-from-1-0-0"

// PlatformSetNotice says which platform set a policy that names none gets, and what that costs the devices the
// inventory has; "" for a policy that names one. It refuses nothing: such a policy renders the same on every
// later build (spec §8). No command in it is in backticks: the output redactor reads a quoted span's words, and
// would hide the version (RedactQuoted).
func (p *Policy) PlatformSetNotice() string {
	if !p.unpinned {
		return ""
	}
	says := fmt.Sprintf("the policy names no platform_set, so port49 uses set %s, the oldest. ", p.set)
	count, changed := map[string]int{}, false
	for _, d := range p.env.Devices {
		if p.newestSends(d.Platform) {
			count[d.Platform]++
		}
		changed = changed || p.newestDiffers(d.Platform)
	}
	if len(count) > 0 {
		var on []string
		total := 0
		for _, name := range sortedKeys(count) {
			total += count[name]
			on = append(on, fmt.Sprintf("%s on %s", plural(count[name], "device"), platform.Name(name)))
		}
		are := "are"
		if total == 1 {
			are = "is"
		}
		return says + fmt.Sprintf("%s %s not sent %s in this policy: %s. Set %s sends them. Do not add platform_set: "+
			"%s to the live policy file yet: done in the wrong order, the change can leave people unable to run commands "+
			"on those devices. Follow %s", strings.Join(on, " and "), are, rulesNotSent, deviceRules, platform.DefaultSet,
			platform.DefaultSet, JunosSetSteps)
	}
	if len(p.env.Devices) > 0 && !changed {
		says += fmt.Sprintf("Set %s, the newest, changes nothing for the devices you have now. ", platform.DefaultSet)
	}
	return says + fmt.Sprintf("To use the newest settings, run port49 platform upgrade --policy FILE --inventory FILE "+
		"--to %s --write on a copy of the policy: it adds the line platform_set: %s. It lists Junos settings even if you "+
		"have no Junos device, and port49 policy diff asks you to acknowledge them", platform.DefaultSet, platform.DefaultSet)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// newestSends is whether the newest set sends a platform its command rules and the policy's set does not, though
// the device never asks about a command.
func (p *Policy) newestSends(name string) bool {
	d := p.dialect(name)
	if d.Authorizes("commands") || d.Projected() {
		return false
	}
	base, ok := p.baseUnder(name, p.overrides[name], platform.DefaultSet)
	return ok && base.Projected()
}

// newestDiffers is whether the newest set's adapter for a platform is another than the policy's set's.
func (p *Policy) newestDiffers(name string) bool {
	was, ok1 := p.baseUnder(name, p.overrides[name], p.set)
	is, ok2 := p.baseUnder(name, p.overrides[name], platform.DefaultSet)
	return ok1 != ok2 || !reflect.DeepEqual(was, is)
}
