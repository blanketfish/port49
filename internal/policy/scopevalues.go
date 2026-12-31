package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/platform"
)

// valuesListed is how many values AbsentScopeValues names of each list, and
// namesListed how many names like a missing device's.
const (
	valuesListed = 10
	namesListed  = 3
)

// AbsentScopeValues names every value or re: pattern in a scope's match that
// no device in the inventory has, one finding for each scope and attribute
// (spec §12): a misspelled site in a deny's scope lifts the deny, and the
// policy loads. A name is FindingScopeNameAbsent. A comparison that no device meets
// is what a patched fleet looks like, and an inventory with no devices has
// nothing to compare with. restricting asks only for the scopes that deliver
// a deny or ask for a second factor.
func (p *Policy) AbsentScopeValues(restricting bool) []Finding {
	if len(p.env.Devices) == 0 {
		return nil
	}
	secrets := p.HiddenValues()
	list := func(values []string, quote bool) string {
		shown := make([]string, 0, valuesListed)
		for _, v := range values[:min(len(values), valuesListed)] {
			if quote {
				shown = append(shown, platform.QuoteShown(secrets, v))
			} else {
				shown = append(shown, platform.Name(platform.RedactValues(secrets, v)))
			}
		}
		out := strings.Join(shown, ", ")
		if more := len(values) - len(shown); more > 0 {
			out += fmt.Sprintf(" and %d more", more)
		}
		return out
	}
	// Each attribute's values are gathered once: a fleet has thousands of
	// devices, and a policy may have as many scopes.
	known := map[string][]string{}
	valuesOf := func(key string) []string {
		values, ok := known[key]
		if !ok {
			set := map[string]bool{}
			for _, d := range p.env.Devices {
				if v, present := scopeValue(d, key); present {
					set[v] = true
				}
			}
			values = slices.Sorted(maps.Keys(set))
			known[key] = values
		}
		return values
	}
	var out []Finding
	for _, name := range sortedKeys(p.scopes) {
		s := p.scopes[name]
		l := p.restricts(s)
		if restricting && l == (restriction{}) {
			continue
		}
		for _, key := range sortedKeys(s.Match) {
			have := valuesOf(key)
			var absent []string
			what, none := "", ""
			if re := s.res[key]; re != nil {
				if slices.ContainsFunc(have, re.MatchString) {
					continue
				}
				what = "re: " + platform.QuoteShown(secrets, s.Match[key].Cmp["re"])
				none = "has a " + key + " that fits"
			} else {
				for _, v := range s.Match[key].Equal {
					if _, found := slices.BinarySearch(have, v); !found && !slices.Contains(absent, v) {
						absent = append(absent, v)
					}
				}
				if len(absent) == 0 {
					continue
				}
				what, none = list(absent, true), "has it"
				if len(absent) > 1 {
					none = "has any of these"
				}
			}
			if key == "name" {
				near := nearestFirst(have, absent)
				out = append(out, Finding{Kind: FindingScopeNameAbsent, Message: fmt.Sprintf("scope %q matches the device name "+
					"%s, and no device in this inventory %s.%s Check the spelling. The nearest names: %s.", name, what, none,
					l.lost("there"), list(near[:min(len(near), namesListed)], false))})
				continue
			}
			if len(have) == 0 {
				none = "has a " + key
			}
			msg := fmt.Sprintf("scope %q matches %s %s, and no device in this inventory %s.", name, key, what, none)
			switch {
			case len(have) > 0:
				msg += l.lost("there") + " Check the spelling. Values that devices have: " +
					list(nearestFirst(have, absent), false) + "."
			default:
				// With no value anywhere, on_missing decides for every device.
				if s.OnMissing == "include" {
					msg += l.kept()
				} else {
					msg += l.lost("to any device")
				}
				msg += fmt.Sprintf(" Check the spelling of %s, and whether the inventory sets it.", key)
			}
			out = append(out, Finding{Kind: FindingScopeValueAbsent, Message: msg})
		}
	}
	return out
}

// restriction is what a scope takes away where it selects a device.
type restriction struct{ deny, factor bool }

// restricts is s's. A role the scope attaches, or a grant on it holds, brings
// its own second factor, as a granted role's deny does: every role that
// reaches a device counts for a login there, so another grant may still give
// the access without it. A workload is asked only with applies_to_workloads.
func (p *Policy) restricts(s *Scope) restriction {
	l := restriction{deny: s.deliversDeny, factor: s.PerLoginMFA != nil}
	roles := func(domain string, names []string) {
		for _, r := range names {
			m := p.roles[r].PerLoginMFA
			l.factor = l.factor || m != nil && (domain == DomainHumans || m.AppliesToWorkloads)
		}
	}
	for domain, names := range s.Attached {
		roles(domain, names)
	}
	for _, g := range p.grants {
		if g.Scope == s.Name {
			roles(p.subs[g.Subject].Domain, g.Roles)
		}
	}
	return l
}

// lost is the sentence for a restriction that doesn't apply where.
func (l restriction) lost(where string) string {
	switch l {
	case restriction{deny: true}:
		return " The scope delivers a deny, which doesn't apply " + where + "."
	case restriction{factor: true}:
		return " The scope asks for a second factor at each login (per_login_mfa), which doesn't apply " + where + "."
	case restriction{deny: true, factor: true}:
		return " The scope delivers a deny and asks for a second factor at each login (per_login_mfa), and these don't " +
			"apply " + where + "."
	}
	return ""
}

// kept is the sentence for one that applies to more devices than was meant.
func (l restriction) kept() string {
	const so, applies = " The scope is on_missing: include, so this doesn't stop ",
		" to every device that the rest of the match selects."
	switch l {
	case restriction{deny: true}:
		return so + "the deny: it applies" + applies
	case restriction{factor: true}:
		return so + "the second factor at each login (per_login_mfa): it applies" + applies
	case restriction{deny: true, factor: true}:
		return so + "the deny or the second factor at each login (per_login_mfa): they apply" + applies
	}
	return ""
}

// nearestFirst is values, those spelled most like one of wrong first, and in
// their own order where two are as near.
func nearestFirst(values, wrong []string) []string {
	if len(wrong) == 0 {
		return values
	}
	near := make(map[string]int, len(values))
	for _, v := range values {
		best := edits(v, wrong[0])
		for _, w := range wrong[1:] {
			best = min(best, edits(v, w))
		}
		near[v] = best
	}
	out := slices.Clone(values)
	slices.SortStableFunc(out, func(a, b string) int { return near[a] - near[b] })
	return out
}

// edits is how many letters have to be added, dropped or replaced to make b
// of a, in any case.
func edits(a, b string) int {
	x, y := []rune(strings.ToLower(a)), []rune(strings.ToLower(b))
	row := make([]int, len(y)+1)
	for j := range row {
		row[j] = j
	}
	for i, r := range x {
		diagonal := row[0]
		row[0] = i + 1
		for j, q := range y {
			replaced := diagonal
			if r != q {
				replaced++
			}
			diagonal = row[j+1]
			row[j+1] = min(replaced, row[j]+1, diagonal+1)
		}
	}
	return row[len(y)]
}
