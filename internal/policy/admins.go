package policy

import (
	"fmt"
	"slices"
	"strings"
)

// AdminState is whether anyone can end another person's access (spec §12; decision 86).
type AdminState int

const (
	// EnoughAdmins: a group of people holds revoke_others, or two named people do.
	EnoughAdmins AdminState = iota
	// OneAdminPerson: the only admin is one person named by principal:, and no group holds the right.
	OneAdminPerson
	// NoAdmin: no subject of people holds revoke_others. A workload does not count.
	NoAdmin
)

// Admins counts the policy's admins: the subjects of people (principal: user:... or group:) that hold revoke_others.
// A group counts as enough, since port49 can't count its members here.
func (p *Policy) Admins() AdminState {
	people := p.adminPeople()
	switch {
	case len(people) == 0:
		return NoAdmin
	case len(people) == 1 && people[0].Group == "":
		return OneAdminPerson
	}
	return EnoughAdmins
}

// adminPeople is each subject of people that holds revoke_others, and each named person that is one.
func (p *Policy) adminPeople() []*Subject {
	var out []*Subject
	for _, name := range sortedKeys(p.subs) {
		s := p.subs[name]
		if s.Domain == DomainWorkloads || !slices.Contains(s.API, RightRevokeOthers) {
			continue
		}
		if s.Group != "" {
			out = append(out, s)
			continue
		}
		// One subject may list several people: each is an admin.
		for _, id := range s.Identity {
			if strings.HasPrefix(id, "user:") {
				one := *s
				one.Identity = []string{id}
				out = append(out, &one)
			}
		}
	}
	return out
}

// oneAdminName is the identity of the only admin when Admins is OneAdminPerson.
func (p *Policy) oneAdminName() string {
	if people := p.adminPeople(); len(people) == 1 && len(people[0].Identity) == 1 {
		return people[0].Identity[0]
	}
	return ""
}

// AdminFinding is the report of Admins, worded as policy test words it; "" for both when the policy has enough admins.
func (p *Policy) AdminFinding() (kind, message string) {
	switch p.Admins() {
	case NoAdmin:
		return FindingNoAdmin, "nobody can end another person's access, for instance when a laptop is stolen. " +
			"Give at least one person that right: add api: [revoke_others] to their entry under subjects. " +
			"Not in the policy yet? Add an entry such as {name: admins, principal: [\"user:you@example.com\"], api: [revoke_others]}, " +
			"or one with group: for a directory group"
	case OneAdminPerson:
		return FindingOneAdminPerson, fmt.Sprintf("the only admin is %s, named by principal:, and no group holds revoke_others. "+
			"That is fine for a trial. Before production, give a group the right too, so that someone else can end "+
			"another person's access when that person is away or locked out", p.oneAdminName())
	}
	return "", ""
}
