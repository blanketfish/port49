package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/platform"
)

// valuesListed is how many values AbsentScopeValues names of each list.
const valuesListed = 10

// AbsentScopeValues names every value or re: pattern in a scope's match that
// no device in the inventory has, one finding for each scope and attribute
// (spec §12): a misspelled site in a deny's scope lifts the deny, and the
// policy loads. A name is FindingPinAbsent's, and a comparison that no device
// meets is what a patched fleet looks like. An inventory with no devices has
// nothing to compare with. denies asks for the scopes that deliver a deny
// alone.
func (p *Policy) AbsentScopeValues(denies bool) []Finding {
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
		if denies && !s.deliversDeny {
			continue
		}
		for _, key := range sortedKeys(s.Match) {
			if key == "name" {
				continue
			}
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
			if len(have) == 0 {
				none = "has a " + key
			}
			msg := fmt.Sprintf("scope %q matches %s %s, and no device in this inventory %s.", name, key, what, none)
			switch {
			case len(have) > 0:
				if s.deliversDeny {
					msg += " The scope delivers a deny, which doesn't apply there."
				}
				msg += " Check the spelling. Values that devices have: " + list(nearestFirst(have, absent), false) + "."
			default:
				// With no value anywhere, on_missing decides for every device.
				if s.deliversDeny && s.OnMissing == "include" {
					msg += " The scope delivers a deny, which applies anyway, because the scope is on_missing: include."
				} else if s.deliversDeny {
					msg += " The scope delivers a deny, which applies to no device."
				}
				msg += fmt.Sprintf(" Check the spelling of %s, and whether the inventory sets it.", key)
			}
			out = append(out, Finding{Kind: FindingScopeValueAbsent, Message: msg})
		}
	}
	return out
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
