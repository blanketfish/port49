package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/platform"
)

// DeniesNotSent names each role whose deny rules do nothing on devices it reaches at now, because the policy's platform
// set does not send them there and the newest one does: Junos under set 1.0.0 (spec §12). UnenforcedRules reports each
// subject's rules in policy test; this is what a start says, so it is one line for each role and names no device. A role
// reaches a device through a grant in force, or through a scope that attaches it to the people or the machines that have
// one there.
func (p *Policy) DeniesNotSent(now time.Time) []Finding {
	if !slices.ContainsFunc(sortedKeys(p.roles), func(r string) bool { return len(p.roles[r].Deny) > 0 }) {
		return nil
	}
	var devs []admission.Device
	unsent := map[string]bool{}
	for _, d := range p.env.Devices {
		if _, known := unsent[d.Platform]; !known {
			unsent[d.Platform] = p.newestSends(d.Platform)
		}
		if unsent[d.Platform] {
			devs = append(devs, d)
		}
	}
	on := map[string]map[string]int{} // role, then platform
	for _, class := range p.deviceClasses(devs) {
		d := devs[class[0]]
		for role := range p.rolesReaching(d, now) {
			if len(p.roles[role].Deny) == 0 {
				continue
			}
			if on[role] == nil {
				on[role] = map[string]int{}
			}
			on[role][d.Platform] += len(class)
		}
	}
	var out []Finding
	for _, role := range sortedKeys(on) {
		out = append(out, Finding{Kind: FindingDenyNotSent, Message: fmt.Sprintf("the deny rules of role %q do nothing on %s, "+
			"because platform set %s does not send them. Unless attributes: in this policy already block those commands, block "+
			"them with deny-commands in the login class on the device until you move to set %s, and check there that they are "+
			"refused: it applies to everyone in that class, and it does not stop statements typed in configuration mode. Do not just change platform_set: the login classes have to "+
			"change first, or people can be locked out or get more rights than before. The steps are here: %s",
			role, platformDevices(on[role]), p.set, platform.DefaultSet, JunosSetPage)})
	}
	return out
}

// rolesReaching is every role in a composition that some subject gets on d at now.
func (p *Policy) rolesReaching(d admission.Device, now time.Time) map[string]bool {
	roles, domains := map[string]bool{}, map[string]bool{}
	for _, g := range p.grants {
		if !g.Expires.IsZero() && !now.Before(g.Expires) {
			continue
		}
		if ok, _ := p.scopes[g.Scope].selects(d); !ok {
			continue
		}
		domains[p.subs[g.Subject].Domain] = true
		for _, r := range g.Roles {
			roles[r] = true
		}
	}
	for _, s := range p.scopes {
		if len(s.Attached) == 0 {
			continue
		}
		if ok, _ := s.selects(d); !ok {
			continue
		}
		for domain := range domains {
			for _, r := range s.Attached[domain] {
				roles[r] = true
			}
		}
	}
	return roles
}

// platformDevices is a count of devices for each platform, as a sentence says it.
func platformDevices(count map[string]int) string {
	var on []string
	for _, name := range sortedKeys(count) {
		on = append(on, plural(count[name], platform.Name(name)+" device"))
	}
	return strings.Join(on, " and ")
}
