package policy

import (
	"fmt"
	"time"
)

// EnableGap is a subject whose enable is on and who has no limit on a device:
// enable reaches level 15 there (spec §5.1).
type EnableGap struct{ Subject, Enable, Device string }

// noEnable are the platforms that have no enable command: Junos has none, and
// the lab measured NX-OS answering `enable` with `% Invalid command`
// (tests/lab/results/L3-nxos-cisco_nxos.md). IOS XR and SR Linux are not
// measured, so they keep the note.
var noEnable = map[string]bool{"juniper_junos": true, "cisco_nxos": true}

// EnableWithoutLimit is, per subject whose enable is `auto` or `token`, the
// first device of the inventory where the subject resolves at now to no
// max_privilege, on a platform that has enable. It reads the result that
// `policy test` prints as `max_privilege none` on a session line, so a limit
// set by another grant, a grant that has expired, and a device whose platform has no enable give no gap. Sorted by subject.
func (p *Policy) EnableWithoutLimit(now time.Time) []EnableGap {
	var out []EnableGap
	for _, name := range sortedKeys(p.subs) {
		s := p.subs[name]
		if s.Enable != "auto" && s.Enable != "token" {
			continue
		}
		for _, d := range p.env.Devices {
			if noEnable[p.WirePlatform(d.Platform)] {
				continue
			}
			res, err := p.resolveNow(s, d, now)
			if err == nil && res.Ceiling == "" {
				out = append(out, EnableGap{Subject: name, Enable: s.Enable, Device: d.Name})
				break
			}
		}
	}
	return out
}

// RulePlace says where a role holds a rule, such as `permit 2`: its place in
// the role's permit or deny list, counted from 1. A message that prints the
// rule with a value hidden adds it, so two rules that print alike can be told
// apart. It is empty where the role has no such rule.
func (p *Policy) RulePlace(role, verdict, rule string) string {
	r, ok := p.roles[role]
	if !ok {
		return ""
	}
	list := r.Permit
	if verdict == "deny" {
		list = r.Deny
	}
	for i, have := range list {
		if have == rule {
			return fmt.Sprintf("%s %d", verdict, i+1)
		}
	}
	return ""
}
