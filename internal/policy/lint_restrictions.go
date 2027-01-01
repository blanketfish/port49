package policy

import (
	"fmt"
	"strings"
)

// The finding kinds of lintRestrictions.
const (
	// FindingGroupNameRestriction is a group subject that takes something
	// away and names its group by its name: port49 ignores a name as soon as
	// two groups under groups_base_dn have it. A warning, never a failure.
	FindingGroupNameRestriction = "group_name_restriction"
	// FindingAttachedRestrictionExclude is a scope chosen by attribute whose
	// attached role asks for a second factor or shortens sessions, without
	// on_missing: include: a device that loses the attribute loses that too.
	// A warning, never a refusal to load.
	FindingAttachedRestrictionExclude = "attached_restriction_on_missing_exclude"
)

// lintRestrictions reports restrictions that can lift without anyone editing
// the policy.
func (p *Policy) lintRestrictions(add func(kind, format string, args ...any)) {
	for _, name := range sortedKeys(p.subs) {
		if s := p.subs[name]; s.Group != "" && s.groupDN == "" && p.takesAway(s) {
			dn := fmt.Sprintf("group: \"cn=%s,ou=groups,dc=example,dc=com\"", s.Group)
			if p.onlyRestricts(s) {
				add(FindingGroupNameRestriction, "subject %q only takes something away and names its group %q by its name: when "+
					"a second group gets that name, what it takes away still applies, and also to the people in the second "+
					"group, but not when the directory lookup stops at a limit; write the group's full DN, such as %s", name, s.Group, dn)
			} else {
				add(FindingGroupNameRestriction, "subject %q takes something away and names its group %q by its name: when "+
					"a second group gets that name, people lose what it gives, and what it takes away no longer applies to "+
					"the access they have from elsewhere; write the group's full DN, such as %s", name, s.Group, dn)
			}
		}
	}
	for _, name := range sortedKeys(p.scopes) {
		s := p.scopes[name]
		if len(s.Match) == 0 || pinnedByName(s.Match) || (s.onMissingDeclared && s.OnMissing == "include") ||
			!p.grantedWithoutAttribute(s) {
			continue
		}
		for _, domain := range []string{DomainHumans, DomainWorkloads} {
			for _, r := range s.Attached[domain] {
				role := p.roles[r]
				what := ""
				switch {
				case role.PerLoginMFA != nil:
					what = "asks for a second factor"
				case role.MaxSessionAge != nil:
					what = "shortens sessions"
				default:
					continue
				}
				add(FindingAttachedRestrictionExclude, "scope %q attaches role %q, which %s, and a device that loses %s "+
					"is left out of the scope, while a grant still reaches it, and loses that too; put the role on a scope of its "+
					"own with the same match and on_missing: include", name, r, what, strings.Join(sortedKeys(s.Match), " or "))
			}
		}
	}
}

// grantedWithoutAttribute is whether a grant reaches a device that lacks one
// of the attributes s matches on, which the scope then leaves out: a grant on a
// scope that does not match on it. A device with no platform gets no token at
// all, so platform is not one.
func (p *Policy) grantedWithoutAttribute(s *Scope) bool {
	for _, g := range p.grants {
		sc := p.scopes[g.Scope]
		for key := range s.Match {
			if _, has := sc.Match[key]; !has && key != "platform" && key != "name" {
				return true
			}
		}
	}
	return false
}

// takesAway is whether s's roles deny a command, shorten a session or ask for
// a second factor.
func (p *Policy) takesAway(s *Subject) bool {
	for _, g := range p.grants {
		if g.Subject != s.Name {
			continue
		}
		for _, r := range g.Roles {
			if role := p.roles[r]; len(role.Deny) > 0 || role.MaxSessionAge != nil || role.PerLoginMFA != nil {
				return true
			}
		}
	}
	return false
}
