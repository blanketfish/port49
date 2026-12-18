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

// JunosSetPage says what to do with Junos devices already in use on the oldest set. The move that first sends them
// their command rules has not been measured, and in the wrong order it leaves people logged in with almost nothing
// they can run, so a message links here and gives no command.
const JunosSetPage = "https://blanketfish.github.io/port49/latest/admin/platform-sets/#junos-from-1-0-0"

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
		return says + fmt.Sprintf("%s %s not sent %s in this policy: %s. Do not add platform_set to "+
			"a live policy yet: moving Junos devices already in use has not been measured, and the wrong order can lock "+
			"people out. First try it apart from the live system, with its own broker and store, and one device: %s",
			strings.Join(on, " and "), are, rulesNotSent, deviceRules, JunosSetPage)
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
