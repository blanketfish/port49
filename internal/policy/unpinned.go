package policy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/blanketfish/port49/internal/platform"
)

// What UnenforcedRules says of a platform that is sent no command rules.
const (
	rulesNotSent = "the permit and deny rules"
	deviceRules  = "what a user can run there depends on the login class on the device and on any attributes: in this policy"
)

// JunosClassesPage says why the login classes go on the devices before the policy, and how. Where Junos gets other
// replies than before, people can be locked out or get more rights in the wrong order (L101), so a message links to
// the steps and gives no command.
const JunosClassesPage = "https://blanketfish.github.io/port49/latest/install/device/juniper-junos/#junos-classes-first"

// ErrNoPlatformSet is what a policy file with no platform_set line is refused with (spec §8). A policy that names
// none would render with settings the operator never chose, and an upgrade could change them without their knowing.
var ErrNoPlatformSet = errors.New("platform_set is missing")

// errNoSet carries the whole text of a missing platform_set and is ErrNoPlatformSet to errors.Is.
type errNoSet struct{ text string }

func (e errNoSet) Error() string        { return e.text }
func (e errNoSet) Is(target error) bool { return target == ErrNoPlatformSet }

// noPlatformSet is the error for a policy that names no set. It says what is missing, why it matters and the line
// to write. No command in it is in backticks: the output redactor reads a quoted span's words, and would hide the
// version (RedactQuoted).
func (p *Policy) noPlatformSet(f file) error {
	says := fmt.Sprintf("%v. It says which version of port49's settings for each device platform this policy uses, so that "+
		"an upgrade of port49 never changes what your devices get. Write platform_set: %s at the top of the policy file",
		ErrNoPlatformSet, platform.DefaultSet)
	return errNoSet{says + p.classesFirst(f)}
}

// noSuchSet is the error for a policy that names a set this port49 doesn't have.
func (p *Policy) noSuchSet(f file) error {
	name := platform.Name(p.set)
	says := fmt.Sprintf("platform_set: this port49 has no platform set %s. It has %s. ", name, strings.Join(platform.Sets(), ", "))
	if setVersionShape.MatchString(p.set) && platform.NewerSet(platform.DefaultSet, p.set) {
		return fmt.Errorf("%sSet %s is from a newer port49, so upgrade this program first", says, name)
	}
	return fmt.Errorf("%sWrite platform_set: %s in the policy file and run port49 policy test before you deploy it%s",
		says, platform.DefaultSet, p.classesFirst(f))
}

// classesFirst is what both add where the inventory has devices that get their rules at login, or "".
func (p *Policy) classesFirst(f file) string {
	count := map[string]int{}
	for _, d := range p.env.Devices {
		if base, ok := p.baseUnder(d.Platform, f.Platforms[d.Platform], platform.DefaultSet); ok && base.Projected() {
			count[d.Platform]++
		}
	}
	if len(count) == 0 {
		return ""
	}
	var on []string
	total := 0
	for _, name := range sortedKeys(count) {
		total += count[name]
		on = append(on, plural(count[name], platform.Name(name)+" device"))
	}
	them := "them"
	if total == 1 && len(on) == 1 {
		them = "it"
	}
	return fmt.Sprintf(". The policy covers %s. If people already log in to %s through port49, load the login classes on "+
		"the devices first, or people can be locked out or get more rights than before: %s", strings.Join(on, " and "), them,
		JunosClassesPage)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
