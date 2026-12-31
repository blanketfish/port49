package policy

import (
	"fmt"
	"slices"
	"time"
)

// ReviewRow is one grant row a subject appears in, as access review renders
// it (spec §12): the flat grant table is the report, not an investigation.
type ReviewRow struct {
	Scope        string
	Roles        []string
	MaxPrivilege string
	Expires      time.Time // zero: never
	Expired      bool
	// Devices is how many devices in the inventory the scope selects now.
	Devices int
	// PerLoginMFA are the per-login levels this row carries: defaults, each
	// of its roles and its scope (spec §5.1.5). The effective requirement is
	// per device and per subject, and explain is where it is read.
	PerLoginMFA []MFALevel
}

// Review lists every grant row naming subject, in file order, with its
// scope's size against the inventory and whether it has expired at now.
func (p *Policy) Review(subject string, now time.Time) ([]ReviewRow, error) {
	if _, ok := p.subs[subject]; !ok {
		return nil, fmt.Errorf("subject %q is not declared", subject)
	}
	var out []ReviewRow
	for _, g := range p.Grants(subject) {
		row := ReviewRow{Scope: g.Scope, Roles: slices.Clone(g.Roles), MaxPrivilege: g.MaxPrivilege, Expires: g.Expires,
			Expired: !g.Expires.IsZero() && !now.Before(g.Expires)}
		add := func(name string, m *PerLoginMFA) {
			if m != nil {
				row.PerLoginMFA = append(row.PerLoginMFA, MFALevel{Level: name, Accept: m.Accept, ReuseFor: m.ReuseFor,
					AppliesToWorkloads: m.AppliesToWorkloads})
			}
		}
		add("defaults", p.defaults.PerLoginMFA)
		for _, r := range g.Roles {
			add("role "+r, p.roles[r].PerLoginMFA)
		}
		add("scope "+g.Scope, p.scopes[g.Scope].PerLoginMFA)
		for _, d := range p.env.Devices {
			if ok, _ := p.scopes[g.Scope].selects(d); ok {
				row.Devices++
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// ServedUsernames is every username port49 would mint a token under for the
// device at now, by the subject that claims it: each principal-list subject a
// grant reaches the device with. A group subject's usernames come from the
// directory one per member, and so does a principal subject's that declares
// none (a spiffe://-only one under the workload mapping), so groups names the
// subjects that reach it whose usernames the check cannot list.
func (p *Policy) ServedUsernames(device string, now time.Time) (usernames map[string]string, groups []string, err error) {
	d, ok := p.device(device)
	if !ok {
		return nil, nil, fmt.Errorf("device %q is not in the inventory", device)
	}
	usernames = map[string]string{}
	for _, name := range sortedKeys(p.subs) {
		s := p.subs[name]
		if len(p.compose(s, d, now).grants) == 0 {
			continue
		}
		if s.Group != "" || s.Username == "" {
			groups = append(groups, name)
			continue
		}
		usernames[s.Username] = name
	}
	return usernames, groups, nil
}
